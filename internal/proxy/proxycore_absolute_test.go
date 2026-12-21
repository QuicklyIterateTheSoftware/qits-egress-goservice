package proxy_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os/exec"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
)

// coreForms is EgressProxyFormsTest's fixture: qits-edge holds "suite" (/base, X-Api-Key) and
// "deeper" (/base/deeper, bearer) on one recording upstream.
func coreForms(t *testing.T) (*coreRig, *coreUpstream) {
	t.Helper()
	up := coreNewUpstream(t, false, nil)
	rig := coreStart(t, coreRigOptions{secrets: map[string]string{"SUITE_KEY": coreSecret}})
	rig.adopt(
		coreRoute("application:qits-edge", "suite", up.URL+"/base", "SUITE_KEY", "header:X-Api-Key"),
		coreRoute("application:qits-edge", "deeper", up.URL+"/base/deeper", "SUITE_KEY", "bearer"),
	)
	return rig, up
}

// EgressProxyFormsTest.noProxyCredentialIs407WithABasicChallenge.
func TestCoreAbsoluteFormWithoutProxyCredentialIs407(t *testing.T) {
	rig, up := coreForms(t)
	target := up.URL + "/base/v1"
	for _, c := range []struct {
		name, req, reason, method string
	}{
		{"none", coreHead("GET", target), "no-credentials", "GET"},
		{"target-authorization", coreHead("GET", target, "Authorization", "Bearer "+rig.appToken(t, "qits-edge")), "no-credentials", "GET"},
		{"bad-basic", coreHead("GET", target, "Proxy-Authorization", coreBasic("not-a-jwt")), "bad-credentials", "GET"},
		{"connect", "CONNECT 127.0.0.1:" + up.port() + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "no-credentials", "CONNECT"},
	} {
		a := rig.raw(t, c.req)
		if a.status != 407 || a.header.Get("Proxy-Authenticate") != `Basic realm="qits-egress"` || a.header.Get("WWW-Authenticate") != "" {
			t.Fatalf("%s: %d %v", c.name, a.status, a.header)
		}
		if a.json(t)["error"] == nil {
			t.Fatalf("%s: no error in %s", c.name, a.body)
		}
		if l := rig.auditLine(t); !strings.Contains(l, " method="+c.method+" ") || !strings.HasSuffix(l, " reason="+c.reason) {
			t.Fatalf("%s: audit %q", c.name, l)
		}
	}
	up.assertUntouched(t)
}

// EgressProxyFormsTest.anAbsoluteFormRequestGetsTheSecretInjected / theLongestBasePathPicksTheRoute...
func TestCoreAbsoluteFormInjectsTheSecret(t *testing.T) {
	rig, up := coreForms(t)
	token := rig.appToken(t, "qits-edge")
	a := rig.raw(t, coreHead("GET", up.URL+"/base/v1/zones?name=q",
		"Proxy-Authorization", coreBasic(token),
		"Authorization", "Bearer caller-own-target-credential",
		"Proxy-Connection", "keep-alive"))
	if a.status != 200 || a.body != "upstream answered" {
		t.Fatalf("answer %d %s", a.status, a.body)
	}
	got := up.next(t)
	if got.uri != "/base/v1/zones?name=q" || got.header.Get("X-Api-Key") != coreSecret ||
		got.header.Get("Authorization") != "" || got.header.Get("Proxy-Authorization") != "" || got.header.Get("Proxy-Connection") != "" {
		t.Fatalf("upstream saw %s %v", got.uri, got.header)
	}
	line := rig.auditLine(t)
	if !strings.HasPrefix(line, "egress decision=ALLOW principal=application:qits-edge route=suite method=GET target=127.0.0.1 path=/base/v1/zones status=200") ||
		strings.Contains(line, token) {
		t.Fatalf("audit %q", line)
	}

	a = rig.raw(t, coreHead("GET", up.URL+"/base/deeper/x", "Proxy-Authorization", "Bearer "+token))
	if a.status != 200 {
		t.Fatalf("deeper %d %s", a.status, a.body)
	}
	if auth := up.next(t).header.Get("Authorization"); auth != "Bearer "+coreSecret {
		t.Fatalf("deeper auth %q", auth)
	}
	if l := rig.auditLine(t); !strings.Contains(l, " route=deeper method=GET") {
		t.Fatalf("audit %q", l)
	}
}

// EgressProxyFormsTest.theJdksOwnProxySupportGetsTheSecretInjected, as Go's own proxy support:
// the client sends its proxy credential as Basic and the target never sees it.
func TestCoreGoProxySupportGetsTheSecretInjected(t *testing.T) {
	rig, up := coreForms(t)
	proxyURL := &url.URL{Scheme: "http", Host: rig.proxyAddr(), User: url.UserPassword("anyone", rig.appToken(t, "qits-edge"))}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	res, err := client.Get(up.URL + "/base/go?via=proxy")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != "upstream answered" {
		t.Fatalf("answer %d %s", res.StatusCode, body)
	}
	got := up.next(t)
	if got.uri != "/base/go?via=proxy" || got.header.Get("X-Api-Key") != coreSecret || got.header.Get("Proxy-Authorization") != "" {
		t.Fatalf("upstream saw %s %v", got.uri, got.header)
	}
	if l := rig.auditLine(t); !strings.Contains(l, "decision=ALLOW principal=application:qits-edge route=suite") {
		t.Fatalf("audit %q", l)
	}
}

// EgressProxyFormsTest.curlThroughTheProxyGetsTheSecretInjected.
func TestCoreCurlThroughTheProxyGetsTheSecretInjected(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("no curl in this image")
	}
	rig, up := coreForms(t)
	out, err := exec.Command(curl, "-sS", "--max-time", "20", "--noproxy", "", "-x", "http://"+rig.proxyAddr(),
		"-U", "anyone:"+rig.appToken(t, "qits-edge"), up.URL+"/base/curl").CombinedOutput()
	if err != nil || string(out) != "upstream answered" {
		t.Fatalf("curl: %v %s", err, out)
	}
	got := up.next(t)
	if got.uri != "/base/curl" || got.header.Get("X-Api-Key") != coreSecret || got.header.Get("Proxy-Authorization") != "" {
		t.Fatalf("upstream saw %s %v", got.uri, got.header)
	}
	if l := rig.auditLine(t); !strings.Contains(l, "decision=ALLOW principal=application:qits-edge route=suite") {
		t.Fatalf("audit %q", l)
	}
}

// EgressProxyFormsTest.anAbsoluteFormRequestNoRouteCoversIsForbidden, plus the malformed targets.
func TestCoreAbsoluteFormRefusals(t *testing.T) {
	rig, up := coreForms(t)
	cred := coreBasic(rig.appToken(t, "qits-edge"))
	cases := []struct {
		name, method, target string
		status               int
		body                 map[string]any
		lineHas, reason      string
	}{
		{"no-route-covers", "GET", "http://127.0.0.1:1/base/v1", 403,
			map[string]any{"error": "no grant", "target": "http://127.0.0.1:1", "route": nil}, " path=/base/v1 ", "no-grant"},
		{"method-not-granted", "DELETE", up.URL + "/base/v1", 403,
			map[string]any{"route": "suite", "method": "DELETE", "target": up.URL}, " route=suite method=DELETE ", "method-not-granted"},
		{"userinfo-target", "GET", "http://user:pw@127.0.0.1:" + up.port() + "/base/v1", 400,
			map[string]any{"error": "the request target is not an http(s) URL"}, " target=- path=- ", "bad-target"},
		{"dot-segments", "GET", up.URL + "/base/%2e%2e/admin", 400,
			map[string]any{"error": "a path with dot segments is refused"}, " target=127.0.0.1 path=/base/%2e%2e/admin ", "bad-path"},
	}
	for _, c := range cases {
		a := rig.raw(t, coreHead(c.method, c.target, "Proxy-Authorization", cred))
		if a.status != c.status {
			t.Fatalf("%s: %d %s", c.name, a.status, a.body)
		}
		got := a.json(t)
		for k, v := range c.body {
			if got[k] != v {
				t.Fatalf("%s: %s=%v want %v (%s)", c.name, k, got[k], v, a.body)
			}
		}
		if l := rig.auditLine(t); !strings.Contains(l, c.lineHas) || !strings.HasSuffix(l, " reason="+c.reason) {
			t.Fatalf("%s: audit %q", c.name, l)
		}
	}
	up.assertUntouched(t)
}

// coreProjectNet resolves pub.example.org to a public address and dials the given test server.
func coreProjectNet(dial string) fakeNet {
	return fakeNet{
		resolved: map[string][]netip.Addr{
			"pub.example.org": {netip.MustParseAddr("203.0.113.7")},
			"alt.example.org": {netip.MustParseAddr("203.0.113.8")},
		},
		dialAddr: dial,
	}
}

// ProjectGrantsTest: a project's route reaches its agents (cookie injected, Set-Cookie dropped), the
// project itself at the gateway, and nobody of another project — whom the passthrough judges instead.
func TestCoreProjectGrants(t *testing.T) {
	up := coreNewUpstream(t, false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "portal=upstream-session")
		w.Header().Set("X-Upstream", "kept")
		_, _ = io.WriteString(w, "upstream answered")
	})
	public := coreNewUpstream(t, false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=fresh-from-the-login-page; Path=/")
		_, _ = io.WriteString(w, "public answered")
	})
	rig := coreStart(t, coreRigOptions{
		secrets:     map[string]string{"PORTAL_SESSION": "project-session-secret-value"},
		passthrough: proxy.NewPassthrough(true, []int{443}, []int{80}, "qits.example.test", coreProjectNet(public.Listener.Addr().String())),
	})
	rig.adopt(coreRoute("project:qits", "portal", up.URL+"/portal", "PORTAL_SESSION", "cookie:sid"))

	// An agent of the project, by origin.
	agent := rig.agentToken(t, "developer", "qits")
	a := rig.raw(t, coreHead("GET", up.URL+"/portal/v1/me?x=1", "Proxy-Authorization", coreBasic(agent), "Cookie", "mine=1"))
	if a.status != 200 || a.body != "upstream answered" || a.header.Get("Set-Cookie") != "" || a.header.Get("X-Upstream") != "kept" {
		t.Fatalf("agent: %d %s %v", a.status, a.body, a.header)
	}
	got := up.next(t)
	if got.uri != "/portal/v1/me?x=1" || strings.Join(got.header.Values("Cookie"), "|") != "sid=project-session-secret-value" ||
		got.header.Get("Authorization") != "" || got.header.Get("Proxy-Authorization") != "" {
		t.Fatalf("upstream saw %s %v", got.uri, got.header)
	}
	line := rig.auditLine(t)
	if !strings.HasPrefix(line, "egress decision=ALLOW principal=agent:developer route=portal method=GET") ||
		strings.Contains(line, "passthrough=true") || strings.Contains(line, "project-session-secret-value") {
		t.Fatalf("audit %q", line)
	}

	// The project itself, at the gateway.
	if a := rig.raw(t, coreHead("GET", "/portal/v1/me", "Authorization", "Bearer "+rig.projectToken(t, "qits"))); a.status != 200 || a.header.Get("Set-Cookie") != "" {
		t.Fatalf("project: %d %s", a.status, a.body)
	}
	if got := up.next(t); got.uri != "/portal/v1/me" || got.header.Get("Cookie") != "sid=project-session-secret-value" {
		t.Fatalf("project upstream %s %v", got.uri, got.header)
	}
	if l := rig.auditLine(t); !strings.HasPrefix(l, "egress decision=ALLOW principal=project:qits route=portal method=GET") {
		t.Fatalf("audit %q", l)
	}

	// An agent of another project: no route at the gateway; by origin the passthrough refuses the port.
	stranger := rig.agentToken(t, "stranger", "other")
	a = rig.raw(t, coreHead("GET", "/portal/v1/me", "Authorization", "Bearer "+stranger))
	if a.status != 403 || a.json(t)["error"] != "no grant" {
		t.Fatalf("stranger gateway: %d %s", a.status, a.body)
	}
	if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=no-grant") {
		t.Fatalf("audit %q", l)
	}
	a = rig.raw(t, coreHead("GET", up.URL+"/portal/v1/me", "Proxy-Authorization", coreBasic(stranger)))
	if a.status != 403 || a.json(t)["error"] != "passthrough refused" || a.json(t)["reason"] != "port" {
		t.Fatalf("stranger origin: %d %s", a.status, a.body)
	}
	if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=passthrough-port") {
		t.Fatalf("audit %q", l)
	}
	up.assertUntouched(t)

	// ProjectGrantsTest.thePassthroughInjectsNothingAndKeepsSetCookie.
	a = rig.raw(t, coreHead("GET", "http://pub.example.org/login", "Proxy-Authorization", coreBasic(stranger),
		"Cookie", "mine=the-callers-own", "Authorization", "Bearer the-callers-own"))
	if a.status != 200 || a.header.Get("Set-Cookie") != "session=fresh-from-the-login-page; Path=/" {
		t.Fatalf("passthrough: %d %s %v", a.status, a.body, a.header)
	}
	got = public.next(t)
	if got.header.Get("Cookie") != "mine=the-callers-own" || got.header.Get("Authorization") != "Bearer the-callers-own" ||
		got.host != "pub.example.org" || got.header.Get("Proxy-Authorization") != "" {
		t.Fatalf("passthrough upstream %s %v", got.host, got.header)
	}
	line = rig.auditLine(t)
	if !strings.HasPrefix(line, "egress decision=ALLOW principal=agent:stranger route=- method=GET") || !strings.HasSuffix(line, " passthrough=true") {
		t.Fatalf("audit %q", line)
	}
}

// The passthrough's refusals and its non-default port, for plain HTTP and for CONNECT.
func TestCorePassthroughRefusalsAndPorts(t *testing.T) {
	public := coreNewUpstream(t, false, nil)
	gone := httptest.NewServer(http.NotFoundHandler())
	goneAddr := gone.Listener.Addr().String()
	gone.Close()

	rig := coreStart(t, coreRigOptions{
		passthrough: proxy.NewPassthrough(true, []int{443}, []int{80, 8080}, "qits.example.test", coreProjectNet(public.Listener.Addr().String())),
	})
	cred := coreBasic(rig.projectToken(t, "p1"))

	// A non-default port is named in the Host header; the query travels.
	a := rig.raw(t, coreHead("GET", "http://pub.example.org:8080/q?x=1", "Proxy-Authorization", cred))
	if a.status != 200 {
		t.Fatalf("8080: %d %s", a.status, a.body)
	}
	if got := public.next(t); got.host != "pub.example.org:8080" || got.uri != "/q?x=1" {
		t.Fatalf("passthrough saw host=%q uri=%q", got.host, got.uri)
	}
	rig.auditLine(t)

	for _, c := range []struct {
		name, req     string
		status        int
		errMsg, cause string
	}{
		{"http-unresolved", coreHead("GET", "http://missing.example.org/x", "Proxy-Authorization", cred), 502, "the target cannot be resolved", "unresolved"},
		{"http-private", coreHead("GET", "http://10.0.0.1/x", "Proxy-Authorization", cred), 403, "passthrough refused", "private-address"},
		{"connect-port", "CONNECT pub.example.org:8443 HTTP/1.1\r\nHost: pub.example.org:8443\r\nProxy-Authorization: " + cred + "\r\n\r\n", 403, "passthrough refused", "port"},
		{"connect-unresolved", "CONNECT missing.example.org:443 HTTP/1.1\r\nHost: missing.example.org:443\r\nProxy-Authorization: " + cred + "\r\n\r\n", 502, "the target cannot be resolved", "unresolved"},
	} {
		a := rig.raw(t, c.req)
		if a.status != c.status || a.json(t)["error"] != c.errMsg || a.json(t)["reason"] != c.cause || a.json(t)["principal"] != "project:p1" {
			t.Fatalf("%s: %d %s", c.name, a.status, a.body)
		}
		if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=passthrough-"+c.cause) || strings.Contains(l, "passthrough=true") {
			t.Fatalf("%s: audit %q", c.name, l)
		}
	}
	public.assertUntouched(t)

	// A checked address that cannot be dialled is a 502.
	deadNet := coreStart(t, coreRigOptions{
		passthrough: proxy.NewPassthrough(true, []int{443}, []int{80}, "qits.example.test", coreProjectNet(goneAddr)),
	})
	a = deadNet.raw(t, fmt.Sprintf("CONNECT pub.example.org:443 HTTP/1.1\r\nHost: pub.example.org:443\r\nProxy-Authorization: %s\r\n\r\n",
		coreBasic(deadNet.projectToken(t, "p1"))))
	if a.status != 502 || a.json(t)["error"] != "the target cannot be reached" {
		t.Fatalf("dead dial: %d %s", a.status, a.body)
	}
	if l := deadNet.auditLine(t); !strings.Contains(l, "decision=ALLOW") || !strings.HasSuffix(l, " reason=upstream-unreachable passthrough=true") {
		t.Fatalf("audit %q", l)
	}
}

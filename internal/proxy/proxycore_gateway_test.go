package proxy_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const coreSecret = "suite-secret-value-1234567890"

// coreHead builds one request head; extra holds header name/value pairs.
func coreHead(method, target string, extra ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: egress.test\r\n", method, target)
	for i := 0; i+1 < len(extra); i += 2 {
		fmt.Fprintf(&b, "%s: %s\r\n", extra[i], extra[i+1])
	}
	b.WriteString("Connection: close\r\n\r\n")
	return b.String()
}

// coreSuite is EgressGatewayTest's fixture: qits-edge holds "suite" (header injection, GET/POST),
// "suite-bearer" (bearer injection), "unheld" (a secret this process lacks) and "bad" (a broken
// injection); every route points at one recording upstream under /base.
func coreSuite(t *testing.T) (*coreRig, *coreUpstream) {
	t.Helper()
	up := coreNewUpstream(t, false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"upstream":"answered"}`)
	})
	rig := coreStart(t, coreRigOptions{secrets: map[string]string{"SUITE_KEY": coreSecret}})
	rig.adopt(
		coreRoute("application:qits-edge", "suite", up.URL+"/base", "SUITE_KEY", "header:X-Api-Key", "GET", "POST"),
		coreRoute("application:qits-edge", "suite-bearer", up.URL+"/base", "SUITE_KEY", "bearer"),
		coreRoute("application:qits-edge", "unheld", up.URL+"/base", "NOT_HELD", "bearer"),
		coreRoute("application:qits-edge", "bad", up.URL+"/base", "SUITE_KEY", "nonsense"),
		coreRoute("application:qits-edge", "bare", up.URL, "SUITE_KEY", "bearer"),
		coreRoute("application:qits-ci", "ci-only", up.URL, "SUITE_KEY", "bearer"),
	)
	return rig, up
}

// EgressGatewayTest.theSecretArrivesAndTheCallersCredentialsDoNot.
func TestCoreGatewaySecretArrivesCallersCredentialsDoNot(t *testing.T) {
	rig, up := coreSuite(t)
	token := rig.appToken(t, "qits-edge")
	body := `{"zone":"example"}`
	req := fmt.Sprintf("POST /suite/v1/zones/42?name=private-query-value HTTP/1.1\r\nHost: egress.test\r\n"+
		"Authorization: Bearer %s\r\nCookie: session=caller-cookie-value\r\nX-Qits-Caller: qits-edge\r\n"+
		"X-Qits-Project: qits\r\nX-Request-Note: kept\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		token, len(body), body)
	ans := rig.raw(t, req)
	if ans.status != 200 || ans.body != `{"upstream":"answered"}` {
		t.Fatalf("answer %d %s", ans.status, ans.body)
	}
	got := up.next(t)
	if got.method != "POST" || got.uri != "/base/v1/zones/42?name=private-query-value" || got.body != body {
		t.Fatalf("upstream saw %s %s %q", got.method, got.uri, got.body)
	}
	if got.header.Get("X-Api-Key") != coreSecret || got.header.Get("Authorization") != "" || got.header.Get("Cookie") != "" ||
		got.header.Get("X-Qits-Caller") != "" || got.header.Get("X-Qits-Project") != "" || got.header.Get("X-Request-Note") != "kept" {
		t.Fatalf("outbound headers %v", got.header)
	}
	if got.host != "127.0.0.1:"+up.port() {
		t.Fatalf("Host is the target's, got %q", got.host)
	}
	line := rig.auditLine(t)
	if !strings.HasPrefix(line, "egress decision=ALLOW principal=application:qits-edge route=suite method=POST target=127.0.0.1 path=/base/v1/zones/42 status=200 durationMs=") ||
		!strings.HasSuffix(line, " reason=-") {
		t.Fatalf("audit %q", line)
	}
	for _, never := range []string{coreSecret, "private-query-value", "caller-cookie-value", token, "name=", "auth="} {
		if strings.Contains(line, never) {
			t.Fatalf("the audit line carries %q: %s", never, line)
		}
	}
}

// EgressGatewayTest.aBearerRouteReplacesTheCallersAuthorization, plus a route with no base path.
func TestCoreGatewayBearerRouteAndBarePath(t *testing.T) {
	rig, up := coreSuite(t)
	token := rig.appToken(t, "qits-edge")
	if a := rig.raw(t, coreHead("GET", "/suite-bearer/me", "Authorization", "Bearer "+token)); a.status != 200 {
		t.Fatalf("answer %d %s", a.status, a.body)
	}
	got := up.next(t)
	if got.uri != "/base/me" || got.header.Get("Authorization") != "Bearer "+coreSecret {
		t.Fatalf("upstream saw %s auth=%q", got.uri, got.header.Get("Authorization"))
	}
	if l := rig.auditLine(t); !strings.Contains(l, "decision=ALLOW") {
		t.Fatalf("audit %q", l)
	}

	// The route itself with nothing after it reaches the target's root.
	if a := rig.raw(t, coreHead("GET", "/bare", "Authorization", "Bearer "+token)); a.status != 200 {
		t.Fatalf("answer %d %s", a.status, a.body)
	}
	if got := up.next(t); got.uri != "/" {
		t.Fatalf("an empty upstream path is /, got %q", got.uri)
	}
	rig.auditLine(t)
}

// EgressGatewayTest's refusals, each with its status, body and audit reason.
func TestCoreGatewayRefusals(t *testing.T) {
	rig, up := coreSuite(t)
	edge := rig.appToken(t, "qits-edge")
	agent := rig.agentToken(t, "developer", "qits")
	otherEnv := rig.idp.Mint(t, []string{"qits:system", "clients/prod-qits-edge"}, map[string]any{"sub": "prod-qits-edge"})

	cases := []struct {
		name       string
		method     string
		path       string
		auth       string
		status     int
		body       map[string]any
		linePrefix string
		reason     string
	}{
		{"ungranted-route", "GET", "/ci-only/x?secret=1", "Bearer " + edge, 403,
			map[string]any{"error": "no grant", "principal": "application:qits-edge", "route": "ci-only", "method": "GET"},
			"egress decision=DENY principal=application:qits-edge route=ci-only method=GET target=- path=/ci-only/x status=403", "no-grant"},
		{"method-outside-route", "DELETE", "/suite/v1/zones/42", "Bearer " + edge, 403,
			map[string]any{"method": "DELETE", "route": "suite"}, "egress decision=DENY", "method-not-granted"},
		{"agent-holds-no-route", "GET", "/suite/v1", "Bearer " + agent, 403,
			map[string]any{"principal": "agent:developer"}, "egress decision=DENY principal=agent:developer route=suite", "no-grant"},
		{"another-environment", "GET", "/suite/v1", "Bearer " + otherEnv, 403,
			map[string]any{"principal": "subject:prod-qits-edge"}, "egress decision=DENY principal=subject:prod-qits-edge", "no-grant"},
		{"no-bearer", "GET", "/suite/v1", "", 401,
			map[string]any{"error": "a bearer token is required"}, "egress decision=DENY principal=- route=suite", "no-credentials"},
		{"not-a-jwt", "GET", "/suite/v1", "Bearer not-a-jwt", 401, nil, "egress decision=DENY principal=- route=suite", "bad-credentials"},
		{"unknown-signer", "GET", "/suite/v1", "Bearer " + coreForeignToken(t), 401, nil, "egress decision=DENY", "bad-credentials"},
		{"wrong-audience", "GET", "/suite/v1",
			"Bearer " + rig.idp.Mint(t, []string{"qits:system"}, map[string]any{"sub": "dev-qits-edge", "aud": "somebody-else"}),
			401, nil, "egress decision=DENY", "bad-credentials"},
		{"refused-opaque", "GET", "/suite/v1", "Bearer qits_tok_suiteRefusedToken00000000000000000000000000", 401, nil, "egress decision=DENY", "bad-credentials"},
		{"unheld-secret", "GET", "/unheld/v1", "Bearer " + edge, 502,
			map[string]any{"error": "secret not configured"}, "egress decision=DENY principal=application:qits-edge route=unheld", "no-secret"},
		{"broken-route", "GET", "/bad/v1", "Bearer " + edge, 502, nil, "egress decision=DENY principal=application:qits-edge route=bad", "bad-route"},
		{"dot-segments", "GET", "/suite/v1/%2e%2e/admin", "Bearer " + edge, 400,
			map[string]any{"error": "a path with dot segments is refused"}, "egress decision=DENY", "bad-path"},
		{"no-route", "GET", "/", "Bearer " + edge, 404,
			map[string]any{"error": "no route: the gateway form is /<route>/<path>"}, "egress decision=DENY principal=application:qits-edge route=-", "no-route"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var a coreAnswer
			if c.auth == "" {
				a = rig.raw(t, coreHead(c.method, c.path))
			} else {
				a = rig.raw(t, coreHead(c.method, c.path, "Authorization", c.auth))
			}
			if a.status != c.status {
				t.Fatalf("status %d, want %d: %s", a.status, c.status, a.body)
			}
			if c.status == 401 && a.header.Get("WWW-Authenticate") != `Bearer realm="qits-egress"` {
				t.Fatalf("a gateway 401 challenges for a bearer, got %v", a.header)
			}
			got := a.json(t)
			for k, v := range c.body {
				if got[k] != v {
					t.Fatalf("body %s=%v, want %v (%s)", k, got[k], v, a.body)
				}
			}
			line := rig.auditLine(t)
			if !strings.HasPrefix(line, c.linePrefix) || !strings.HasSuffix(line, " reason="+c.reason) {
				t.Fatalf("audit %q", line)
			}
			up.assertUntouched(t)
		})
	}
}

// coreForeignToken is a well-formed bearer signed by a key the egress does not trust.
func coreForeignToken(t *testing.T) string {
	stranger := coreStart(t, coreRigOptions{})
	return stranger.appToken(t, "qits-edge")
}

// EgressGatewayTest.anOpaqueTokenIsIntrospectedOnceThenBelieved: an opaque token is introspected
// and its caller granted, call after call.
func TestCoreGatewayOpaqueToken(t *testing.T) {
	rig, up := coreSuite(t)
	opaque := "qits_tok_suiteAcceptedToken0000000000000000000000000"
	rig.idp.RegisterOpaque(opaque, rig.appToken(t, "qits-edge"))
	for _, p := range []string{"/suite-bearer/one", "/suite-bearer/two"} {
		if a := rig.raw(t, coreHead("GET", p, "Authorization", "Bearer "+opaque)); a.status != 200 {
			t.Fatalf("%s: %d %s", p, a.status, a.body)
		}
		if got := up.next(t); got.header.Get("Authorization") != "Bearer "+coreSecret {
			t.Fatalf("upstream auth %q", got.header.Get("Authorization"))
		}
		if l := rig.auditLine(t); !strings.Contains(l, "decision=ALLOW principal=application:qits-edge") || strings.Contains(l, opaque) {
			t.Fatalf("audit %q", l)
		}
	}
}

// EgressGatewayTest.noTableRefusesEveryCall and EgressReadinessIT.theDeployerPushesAndTheGatewayEnforces:
// until a table is pushed every call is 503, whatever its path; afterwards an agent is refused 403.
func TestCoreNoGrantTableRefusesEveryCall(t *testing.T) {
	up := coreNewUpstream(t, false, nil)
	rig := coreStart(t, coreRigOptions{secrets: map[string]string{"HETZNER_DNS": coreSecret}})
	edge := rig.appToken(t, "qits-edge")
	agent := rig.agentToken(t, "developer", "qits")
	for _, path := range []string{"/hetzner/v1/zones", "/", "/hetzner/%2e%2e/x"} {
		a := rig.raw(t, coreHead("GET", path, "Authorization", "Bearer "+agent))
		if a.status != 503 || a.json(t)["error"] != "no grant table yet" {
			t.Fatalf("%s: %d %s", path, a.status, a.body)
		}
		if l := rig.auditLine(t); !strings.Contains(l, "decision=DENY principal=agent:developer") || !strings.HasSuffix(l, " reason=no-table") {
			t.Fatalf("audit %q", l)
		}
	}
	// The absolute form and CONNECT are refused alike for a caller no passthrough serves.
	if a := rig.raw(t, coreHead("GET", up.URL+"/x", "Proxy-Authorization", "Bearer "+edge)); a.status != 503 {
		t.Fatalf("absolute: %d %s", a.status, a.body)
	}
	if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=no-table") {
		t.Fatalf("audit %q", l)
	}
	if a := rig.raw(t, "CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\nProxy-Authorization: Bearer "+edge+"\r\n\r\n"); a.status != 503 {
		t.Fatalf("connect: %d %s", a.status, a.body)
	}
	if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=no-table") {
		t.Fatalf("audit %q", l)
	}

	rig.adopt(coreRoute("application:qits-edge", "hetzner", up.URL, "HETZNER_DNS", "bearer", "GET", "POST"))
	a := rig.raw(t, coreHead("GET", "/hetzner/v1/zones", "Authorization", "Bearer "+agent))
	if a.status != 403 || a.json(t)["error"] != "no grant" || a.json(t)["principal"] != "agent:developer" {
		t.Fatalf("after the push: %d %s", a.status, a.body)
	}
	rig.auditLine(t)
	up.assertUntouched(t)

	// A proxy wired with no grant index at all behaves as one that never received a table.
	bare := coreStart(t, coreRigOptions{noGrants: true})
	if a := bare.raw(t, coreHead("GET", "/hetzner/v1", "Authorization", "Bearer "+bare.appToken(t, "qits-edge"))); a.status != 503 {
		t.Fatalf("no index: %d %s", a.status, a.body)
	}
}

// corePlatform is PlatformRouteTest's fixture: a platform service under /platform/<label> and a
// third-party route, both held by qits-edge.
func corePlatform(t *testing.T, o coreRigOptions) (*coreRig, *coreUpstream, *coreUpstream) {
	t.Helper()
	plat := coreNewUpstream(t, false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "platform_sess=keep")
		_, _ = io.WriteString(w, `{"platform":"answered"}`)
	})
	third := coreNewUpstream(t, false, nil)
	o.platformOrigin = plat.URL + "/platform/{label}"
	o.secrets = map[string]string{"THIRD_KEY": coreSecret}
	rig := coreStart(t, o)
	rig.adopt(
		coreRoute("application:qits-edge", "self-check", "platform:projects", "", ""),
		coreRoute("application:qits-edge", "third", third.URL+"/base", "THIRD_KEY", "bearer"),
	)
	return rig, plat, third
}

func coreJWTClaims(t *testing.T, bearer string) map[string]any {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(bearer, "Bearer "), ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", bearer)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// PlatformRouteTest.theTargetReceivesTheCallersSubjectActedByTheEgress / anExchangedBearerIsReused /
// aPlatformTokenIsNeverSentToAThirdParty / anAbsoluteFormRequestToThePlatformOriginIsExchangedToo.
func TestCorePlatformRouteExchangesTheBearer(t *testing.T) {
	rig, plat, third := corePlatform(t, coreRigOptions{})
	token := rig.appToken(t, "qits-edge")

	a := rig.raw(t, coreHead("GET", "/self-check/projects/api/projects?state=live",
		"Authorization", "Bearer "+token, "Cookie", "session=caller-cookie", "X-Qits-Project", "qits"))
	if a.status != 200 || a.body != `{"platform":"answered"}` || a.header.Get("Set-Cookie") != "platform_sess=keep" {
		t.Fatalf("answer %d %s %v", a.status, a.body, a.header)
	}
	got := plat.next(t)
	if got.uri != "/platform/projects/projects/api/projects?state=live" {
		t.Fatalf("platform uri %q", got.uri)
	}
	exchanged := got.header.Get("Authorization")
	if exchanged == "Bearer "+token || !strings.HasPrefix(exchanged, "Bearer ") {
		t.Fatalf("the platform must receive the exchanged bearer, got %q", exchanged)
	}
	if act, _ := coreJWTClaims(t, exchanged)["act"].(map[string]any); act["sub"] != "dev-qits-egress-goservice" {
		t.Fatalf("the egress is the actor: %v", act)
	}
	if got.header.Get("Cookie") != "" || got.header.Get("X-Qits-Project") != "" {
		t.Fatalf("no cookie, no X-Qits-*: %v", got.header)
	}
	line := rig.auditLine(t)
	if !strings.HasPrefix(line, "egress decision=ALLOW principal=application:qits-edge route=self-check method=GET target=127.0.0.1 path=/platform/projects/projects/api/projects status=200") ||
		!strings.HasSuffix(line, " reason=-") || strings.Contains(line, token) {
		t.Fatalf("audit %q", line)
	}

	// The exchanged bearer is cached for the same caller.
	if a := rig.raw(t, coreHead("GET", "/self-check/projects/api/two", "Authorization", "Bearer "+token)); a.status != 200 {
		t.Fatalf("second call %d", a.status)
	}
	if again := plat.next(t).header.Get("Authorization"); again != exchanged {
		t.Fatal("the cached exchanged bearer must be reused")
	}
	rig.auditLine(t)

	// A third-party route gets its own secret, never the exchanged bearer.
	if a := rig.raw(t, coreHead("GET", "/third/v1", "Authorization", "Bearer "+token)); a.status != 200 {
		t.Fatalf("third %d %s", a.status, a.body)
	}
	if auth := third.next(t).header.Get("Authorization"); auth != "Bearer "+coreSecret {
		t.Fatalf("third party saw %q", auth)
	}
	rig.auditLine(t)

	// A third-party origin with the platform route's path: no route, no exchange.
	a = rig.raw(t, coreHead("GET", "https://api.third-party.example/projects/api/projects", "Proxy-Authorization", "Bearer "+token))
	if a.status != 403 {
		t.Fatalf("third-party origin %d %s", a.status, a.body)
	}
	if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=no-grant") {
		t.Fatalf("audit %q", l)
	}

	// The absolute form to the platform origin is exchanged too.
	a = rig.raw(t, coreHead("GET", plat.URL+"/platform/projects/projects/api/x", "Proxy-Authorization", "Bearer "+token))
	if a.status != 200 {
		t.Fatalf("absolute platform %d %s", a.status, a.body)
	}
	if got := plat.next(t); got.uri != "/platform/projects/projects/api/x" || got.header.Get("Authorization") != exchanged {
		t.Fatalf("absolute platform saw %s %q", got.uri, got.header.Get("Authorization"))
	}
	if l := rig.auditLine(t); !strings.Contains(l, "decision=ALLOW principal=application:qits-edge route=self-check") {
		t.Fatalf("audit %q", l)
	}
	if n := rig.idp.ExchangeCalls(); n != 1 {
		t.Fatalf("one exchange for every call of one caller, got %d", n)
	}
	third.assertUntouched(t)
}

// PlatformRouteTest.aRefusedExchangeIsABadGateway, plus an unreachable identity provider and a
// proxy wired without platform bearers.
func TestCorePlatformRouteExchangeRefusals(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		rig, plat, _ := corePlatform(t, coreRigOptions{})
		rig.idp.SetRefuseExchange(true)
		a := rig.raw(t, coreHead("GET", "/self-check/projects/api/projects", "Authorization", "Bearer "+rig.appToken(t, "qits-edge")))
		if a.status != 502 || a.body != `{"error":"token exchange refused"}` {
			t.Fatalf("answer %d %s", a.status, a.body)
		}
		line := rig.auditLine(t)
		if !strings.Contains(line, "decision=DENY principal=application:qits-edge route=self-check") ||
			!strings.Contains(line, " status=502 ") || !strings.HasSuffix(line, " reason=exchange-refused") {
			t.Fatalf("audit %q", line)
		}
		plat.assertUntouched(t)
	})
	t.Run("idp-unreachable", func(t *testing.T) {
		gone := httptest.NewServer(http.NotFoundHandler())
		gone.Close()
		rig, plat, _ := corePlatform(t, coreRigOptions{exchangeIdpURL: gone.URL})
		a := rig.raw(t, coreHead("GET", "/self-check/projects/api/projects", "Authorization", "Bearer "+rig.appToken(t, "qits-edge")))
		if a.status != 503 || a.json(t)["error"] != "the identity provider cannot be reached" {
			t.Fatalf("answer %d %s", a.status, a.body)
		}
		if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=idp-unreachable") {
			t.Fatalf("audit %q", l)
		}
		plat.assertUntouched(t)
	})
	t.Run("no-platform-bearers", func(t *testing.T) {
		rig, plat, _ := corePlatform(t, coreRigOptions{noPlatformBearers: true})
		a := rig.raw(t, coreHead("GET", "/self-check/projects/api/projects", "Authorization", "Bearer "+rig.appToken(t, "qits-edge")))
		if a.status != 502 || a.json(t)["error"] != "token exchange refused" {
			t.Fatalf("answer %d %s", a.status, a.body)
		}
		if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=exchange-refused") {
			t.Fatalf("audit %q", l)
		}
		plat.assertUntouched(t)
	})
}

// coreStreamSuite is EgressStreamingTest's fixture: one secret route over an upstream that answers
// per path.
func coreStreamSuite(t *testing.T, release chan struct{}) (*coreRig, *coreUpstream) {
	t.Helper()
	b64 := base64.RawStdEncoding.EncodeToString([]byte(coreSecret))
	up := coreNewUpstream(t, false, func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		switch strings.TrimPrefix(r.URL.Path, "/base") {
		case "/split":
			_, _ = io.WriteString(w, "before "+coreSecret[:10])
			fl.Flush()
			_, _ = io.WriteString(w, coreSecret[10:]+" after")
		case "/fixed":
			body := "your key is " + coreSecret
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			_, _ = io.WriteString(w, body)
		case "/redirect":
			w.Header().Set("Location", "https://example.test/cb?key="+coreSecret)
			w.Header().Set("X-Echo", "Basic "+b64)
			w.WriteHeader(http.StatusFound)
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = io.WriteString(w, "compressed "+coreSecret)
		case "/stream", "/events":
			if r.URL.Path == "/base/events" {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: one\n\n")
			} else {
				_, _ = io.WriteString(w, "chunk-1\n")
			}
			fl.Flush()
			<-release
			if r.URL.Path == "/base/events" {
				_, _ = io.WriteString(w, "data: two\n\n")
			} else {
				_, _ = io.WriteString(w, "chunk-2\n")
			}
		default:
			_, _ = io.WriteString(w, "plain")
		}
	})
	rig := coreStart(t, coreRigOptions{secrets: map[string]string{"SUITE_KEY": coreSecret}})
	rig.adopt(coreRoute("application:qits-edge", "suite", up.URL+"/base", "SUITE_KEY", "header:X-Api-Key", "GET", "HEAD"))
	return rig, up
}

// EgressStreamingTest's scrubbing cases: split secrets, fixed lengths, redirects and encoded answers.
func TestCoreGatewayScrubsAnswers(t *testing.T) {
	rig, up := coreStreamSuite(t, nil)
	auth := "Bearer " + rig.appToken(t, "qits-edge")

	a := rig.raw(t, coreHead("GET", "/suite/split", "Authorization", auth))
	if a.status != 200 || a.body != "before [redacted] after" {
		t.Fatalf("split: %d %q", a.status, a.body)
	}
	if seen := up.next(t); seen.header.Get("X-Api-Key") != coreSecret || seen.header.Get("Accept-Encoding") != "identity" {
		t.Fatalf("the secret is injected and the answer asked readable: %v", seen.header)
	}
	rig.auditLine(t)

	a = rig.raw(t, coreHead("GET", "/suite/fixed", "Authorization", auth, "Accept-Encoding", "gzip, br"))
	if a.status != 200 || a.body != "your key is [redacted]" || a.header.Get("Content-Length") != "" {
		t.Fatalf("fixed: %d %q %v", a.status, a.body, a.header)
	}
	if seen := up.next(t); seen.header.Get("Accept-Encoding") != "identity" {
		t.Fatalf("accept-encoding %q", seen.header.Get("Accept-Encoding"))
	}
	rig.auditLine(t)

	a = rig.raw(t, coreHead("GET", "/suite/redirect", "Authorization", auth))
	if a.status != 302 || a.header.Get("Location") != "https://example.test/cb?key=[redacted]" || a.header.Get("X-Echo") != "Basic [redacted]" {
		t.Fatalf("redirect: %d %v", a.status, a.header)
	}
	up.next(t)
	rig.auditLine(t)

	a = rig.raw(t, coreHead("GET", "/suite/gzip", "Authorization", auth))
	if a.status != 502 || strings.Contains(a.body, coreSecret) || !strings.Contains(a.body, "content encoding") {
		t.Fatalf("gzip: %d %q", a.status, a.body)
	}
	up.next(t)
	line := rig.auditLine(t)
	if !strings.Contains(line, "decision=ALLOW") || !strings.Contains(line, "status=502") || !strings.HasSuffix(line, " reason=upstream-encoded") {
		t.Fatalf("audit %q", line)
	}

	// HEAD carries no body: the scrubber leaves the framing alone.
	a = rig.raw(t, coreHead("HEAD", "/suite/plain", "Authorization", auth))
	if a.status != 200 || a.body != "" {
		t.Fatalf("head: %d %q", a.status, a.body)
	}
}

// EgressStreamingTest.aChunkedResponseIsNotBuffered / anSseEventReachesTheClientBeforeTheUpstreamEnds:
// the first chunk is read while the upstream is still held open, so a buffering proxy would hang.
func TestCoreGatewayStreamsWithoutBuffering(t *testing.T) {
	for _, c := range []struct{ path, accept, first, rest string }{
		{"/suite/stream", "*/*", "chunk-1\n", "chunk-2\n"},
		{"/suite/events", "text/event-stream", "data: one\n\n", "data: two\n\n"},
	} {
		t.Run(c.path, func(t *testing.T) {
			release := make(chan struct{})
			rig, _ := coreStreamSuite(t, release)
			conn, err := net.Dial("tcp", rig.proxyAddr())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			fmt.Fprint(conn, coreHead("GET", c.path, "Authorization", "Bearer "+rig.appToken(t, "qits-edge"), "Accept", c.accept))
			res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "GET"})
			if err != nil {
				t.Fatal(err)
			}
			first := make([]byte, len(c.first))
			if _, err := io.ReadFull(res.Body, first); err != nil || string(first) != c.first {
				close(release)
				t.Fatalf("the first chunk must arrive before the upstream ends: %q %v", first, err)
			}
			close(release)
			rest, _ := io.ReadAll(res.Body)
			if string(rest) != c.rest {
				t.Fatalf("rest %q", rest)
			}
			if l := rig.auditLine(t); !strings.Contains(l, "status=200") {
				t.Fatalf("audit %q", l)
			}
		})
	}
}

// EgressStreamingTest.aWebSocketEchoesThroughWithTheSecretInjectedOnTheHandshake.
func TestCoreGatewayWebSocketInjectsOnTheHandshake(t *testing.T) {
	handshakes := make(chan http.Header, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Clone()
		h.Set("X-Seen-URI", r.RequestURI)
		handshakes <- h
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			typ, data, err := c.Read(context.Background())
			if err != nil {
				return
			}
			if err := c.Write(context.Background(), typ, data); err != nil {
				return
			}
		}
	}))
	defer up.Close()
	rig := coreStart(t, coreRigOptions{secrets: map[string]string{"SUITE_KEY": coreSecret}})
	rig.adopt(coreRoute("application:qits-edge", "suite", up.URL+"/base", "SUITE_KEY", "header:X-Api-Key"))
	token := rig.appToken(t, "qits-edge")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws://"+rig.proxyAddr()+"/suite/echo?x=1", &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization":  {"Bearer " + token},
			"Cookie":         {"session=caller-cookie"},
			"X-Qits-Project": {"qits"},
		},
	})
	if err != nil {
		t.Fatalf("dial through the gateway: %v", err)
	}
	if err := ws.Write(ctx, websocket.MessageText, []byte("hello through the gateway")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := ws.Read(ctx); err != nil || string(data) != "hello through the gateway" {
		t.Fatalf("echo %q %v", data, err)
	}
	h := <-handshakes
	if h.Get("X-Api-Key") != coreSecret || h.Get("Authorization") != "" || h.Get("Cookie") != "" || h.Get("X-Qits-Project") != "" ||
		!strings.EqualFold(h.Get("Upgrade"), "websocket") || h.Get("X-Seen-URI") != "/base/echo?x=1" {
		t.Fatalf("handshake %v", h)
	}
	if n := rig.p.InFlight().Count(); n != 1 {
		t.Fatalf("the open socket is a call in flight, got %d", n)
	}
	_ = ws.Close(websocket.StatusNormalClosure, "")
	line := rig.auditLine(t)
	if !strings.HasPrefix(line, "egress decision=ALLOW principal=application:qits-edge route=suite method=GET target=127.0.0.1 path=/base/echo status=101") ||
		!strings.HasSuffix(line, " reason=websocket") || strings.Contains(line, token) {
		t.Fatalf("audit %q", line)
	}
	deadline := time.Now().Add(5 * time.Second)
	for rig.p.InFlight().Count() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := rig.p.InFlight().Count(); n != 0 {
		t.Fatalf("a closed socket is no call in flight, got %d", n)
	}
}

// An upstream that refuses the connection: an idempotent GET is retried once on a fresh socket,
// then answered 502, and the audit line says nobody answered.
func TestCoreGatewayUnreachableUpstream(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	addr := gone.URL
	gone.Close()
	rig := coreStart(t, coreRigOptions{secrets: map[string]string{"SUITE_KEY": coreSecret}})
	rig.adopt(coreRoute("application:qits-edge", "gone", addr, "SUITE_KEY", "bearer", "GET", "POST"))
	auth := "Bearer " + rig.appToken(t, "qits-edge")
	for _, method := range []string{"GET", "POST"} {
		a := rig.raw(t, coreHead(method, "/gone/x", "Authorization", auth, "Content-Length", "0"))
		if a.status != 502 || a.json(t)["error"] != "upstream unreachable" {
			t.Fatalf("%s: %d %s", method, a.status, a.body)
		}
		if l := rig.auditLine(t); !strings.Contains(l, "decision=ALLOW") || !strings.HasSuffix(l, " reason=upstream-unreachable") {
			t.Fatalf("audit %q", l)
		}
	}
}

// EgressStreamingTest.aRequestInFlightAtShutdownCompletes: the drain waits for the call in flight,
// refuses new connections meanwhile, and closes the listeners once it is done.
func TestCoreDrainLetsTheCallInFlightComplete(t *testing.T) {
	arrived := make(chan struct{})
	release := make(chan struct{})
	up := coreNewUpstream(t, false, func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		_, _ = io.WriteString(w, "slow done")
	})
	rig := coreStart(t, coreRigOptions{secrets: map[string]string{"SUITE_KEY": coreSecret}})
	rig.adopt(coreRoute("application:qits-edge", "suite", up.URL, "SUITE_KEY", "bearer"))
	auth := "Bearer " + rig.appToken(t, "qits-edge")

	slow, err := net.Dial("tcp", rig.proxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	_ = slow.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprint(slow, coreHead("GET", "/suite/slow", "Authorization", auth))
	answer := make(chan coreAnswer, 1)
	go func() {
		res, err := http.ReadResponse(bufio.NewReader(slow), nil)
		if err != nil {
			answer <- coreAnswer{body: err.Error()}
			return
		}
		body, _ := io.ReadAll(res.Body)
		answer <- coreAnswer{status: res.StatusCode, body: string(body)}
	}()
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the call did not reach the upstream")
	}

	drained := make(chan struct{})
	go func() {
		rig.p.Drain(time.Millisecond, 30*time.Second, time.Millisecond)
		close(drained)
	}()
	// Wait until the drain has started refusing: a newcomer's connection is closed unanswered.
	deadline := time.Now().Add(10 * time.Second)
	for !rig.p.InFlight().Draining() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	newcomer, err := net.Dial("tcp", rig.proxyAddr())
	if err == nil {
		_ = newcomer.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(newcomer, coreHead("GET", "/suite/fixed", "Authorization", auth))
		if _, err := http.ReadResponse(bufio.NewReader(newcomer), nil); err == nil {
			t.Fatal("a new connection must be refused while draining")
		}
		newcomer.Close()
	}
	select {
	case <-drained:
		t.Fatal("the drain must wait for the call in flight")
	default:
	}

	close(release)
	a := <-answer
	if a.status != 200 || a.body != "slow done" {
		t.Fatalf("the call in flight must complete: %d %q", a.status, a.body)
	}
	select {
	case <-drained:
	case <-time.After(10 * time.Second):
		t.Fatal("the drain did not end once the call settled")
	}
	if rig.p.InFlight().Count() != 0 {
		t.Fatalf("in flight %d", rig.p.InFlight().Count())
	}
	if _, err := net.DialTimeout("tcp", rig.proxyAddr(), time.Second); err == nil {
		t.Fatal("the listeners close once the drain is over")
	}
}

// A drain that times out reports what is still open and closes regardless; a request that arrives on
// an already-open connection after the drain closed is hung up on unanswered.
func TestCoreDrainTimeoutAndClosedExchanges(t *testing.T) {
	up := coreNewUpstream(t, false, nil)
	rig := coreStart(t, coreRigOptions{secrets: map[string]string{"SUITE_KEY": coreSecret}})
	rig.adopt(coreRoute("application:qits-edge", "suite", up.URL, "SUITE_KEY", "bearer"))
	auth := "Bearer " + rig.appToken(t, "qits-edge")

	conn, err := net.Dial("tcp", rig.proxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)
	keep := strings.Replace(coreHead("GET", "/suite/one", "Authorization", auth), "Connection: close", "Connection: keep-alive", 1)
	if a := coreExchange(t, conn, br, keep); a.status != 200 {
		t.Fatalf("first: %d %s", a.status, a.body)
	}
	rig.auditLine(t)

	held := rig.p.InFlight().Open(nil) // something that never settles
	if rem := rig.p.InFlight().Drain(time.Millisecond); rem != 1 || !rig.p.InFlight().Closed() {
		t.Fatalf("drain rem=%d closed=%v", rem, rig.p.InFlight().Closed())
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(conn, keep)
	if _, err := http.ReadResponse(br, nil); err == nil {
		t.Fatal("a request after the drain closed must be hung up on")
	}
	up.next(t)
	up.assertUntouched(t)

	rig.p.Drain(time.Millisecond, time.Millisecond, time.Millisecond)
	held.Settle(200)
	if _, err := net.DialTimeout("tcp", rig.proxyAddr(), time.Second); err == nil {
		t.Fatal("Drain closes the listeners even with an exchange still open")
	}
}

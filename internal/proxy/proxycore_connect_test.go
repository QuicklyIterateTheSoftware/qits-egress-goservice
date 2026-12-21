package proxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
)

func coreConnectHead(authority string, extra ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", authority, authority)
	for i := 0; i+1 < len(extra); i += 2 {
		fmt.Fprintf(&b, "%s: %s\r\n", extra[i], extra[i+1])
	}
	b.WriteString("\r\n")
	return b.String()
}

// EgressProxyFormsTest.aConnectWithoutAGrantIsForbidden, plus every other CONNECT refusal.
func TestCoreConnectRefusals(t *testing.T) {
	plain := coreNewUpstream(t, false, nil)
	rig := coreStart(t, coreRigOptions{
		secrets:     map[string]string{"SUITE_KEY": coreSecret},
		claudeHosts: []string{"api.anthropic.com"},
	})
	rig.adopt(
		// A plain-http route is never tunnelled, even one whose methods hold CONNECT.
		coreRoute("application:qits-edge", "plain", plain.URL, "SUITE_KEY", "bearer", "CONNECT", "GET"),
		coreRoute("application:qits-edge", "zz-route", "https://tls.example", "SUITE_KEY", "bearer", "GET"),
		coreRoute("application:qits-edge", "aa-route", "https://tls.example/v2", "SUITE_KEY", "bearer", "GET"),
	)
	cred := coreBasic(rig.appToken(t, "qits-edge"))
	plainAuthority := "127.0.0.1:" + plain.port()

	cases := []struct {
		name, req string
		status    int
		body      map[string]any
		lineHas   string
		reason    string
	}{
		{"plain-route", coreConnectHead(plainAuthority, "Proxy-Authorization", cred), 403,
			map[string]any{"error": "no grant", "method": "CONNECT", "route": nil, "target": plainAuthority},
			" route=- method=CONNECT target=" + plainAuthority + " path=- status=403", "no-grant"},
		{"no-route-reaches", coreConnectHead("api.example:443", "Proxy-Authorization", cred), 403,
			map[string]any{"target": "api.example:443"}, " target=api.example:443 ", "no-grant"},
		{"reached-without-connect", coreConnectHead("tls.example:443", "Proxy-Authorization", cred), 403,
			map[string]any{"route": "aa-route", "method": "CONNECT", "target": "tls.example:443"}, " route=aa-route method=CONNECT ", "method-not-granted"},
		{"bad-authority", coreConnectHead("api.example:0", "Proxy-Authorization", cred), 400,
			map[string]any{"error": "CONNECT takes host:port"}, " target=- path=- ", "bad-target"},
	}
	for _, c := range cases {
		a := rig.raw(t, c.req)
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

	// A Claude host is intercepted only while a usable login is held; without one (and with no
	// passthrough) it is no grant like any other host.
	agent := coreBasic(rig.agentToken(t, "a1", "p1"))
	a := rig.raw(t, coreConnectHead("api.anthropic.com:443", "Proxy-Authorization", agent))
	if a.status != 403 || a.json(t)["principal"] != "agent:a1" {
		t.Fatalf("claude without a login: %d %s", a.status, a.body)
	}
	if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=no-grant") || strings.Contains(l, "route=claude") {
		t.Fatalf("audit %q", l)
	}
	plain.assertUntouched(t)
}

// coreTLSRoute starts a TLS upstream and a rig holding an https route to it that grants CONNECT.
func coreTLSRoute(t *testing.T, o coreRigOptions) (*coreRig, *coreUpstream, string) {
	t.Helper()
	up := coreNewUpstream(t, true, nil)
	o.secrets = map[string]string{"SUITE_KEY": coreSecret}
	o.upstreamTLS = &tls.Config{InsecureSkipVerify: true}
	rig := coreStart(t, o)
	rig.adopt(coreRoute("project:p1", "tls", "https://localhost:"+up.port()+"/org", "SUITE_KEY", "bearer", "CONNECT", "GET"))
	return rig, up, "localhost:" + up.port()
}

// Without a leaf for the host, a granted CONNECT cannot be intercepted: 503, nothing dialled.
func TestCoreConnectWithoutALeaf(t *testing.T) {
	for name, o := range map[string]coreRigOptions{
		"no-leaf-manager": {noLeaves: true},
		"issuer-refuses":  {leafIssuer: coreFailingIssuer{}},
	} {
		t.Run(name, func(t *testing.T) {
			rig, up, authority := coreTLSRoute(t, o)
			a := rig.raw(t, coreConnectHead(authority, "Proxy-Authorization", coreBasic(rig.projectToken(t, "p1"))))
			if a.status != 503 || a.json(t)["error"] != "no certificate for the host yet" {
				t.Fatalf("%d %s", a.status, a.body)
			}
			if l := rig.auditLine(t); !strings.Contains(l, " route=tls ") || !strings.HasSuffix(l, " reason=no-leaf") {
				t.Fatalf("audit %q", l)
			}
			up.assertUntouched(t)
		})
	}

	// The interception listener cannot complete a handshake without a leaf manager.
	rig := coreStart(t, coreRigOptions{noLeaves: true})
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", rig.p.InterceptionPort()), &tls.Config{ServerName: "localhost", InsecureSkipVerify: true})
	if err == nil {
		conn.Close()
		t.Fatal("a handshake without a leaf manager must fail")
	}
}

// coreOpenTunnel sends CONNECT on conn and completes TLS against the interception leaf.
func coreOpenTunnel(t *testing.T, rig *coreRig, conn net.Conn, authority string, extra ...string) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	a := coreExchange(t, conn, bufio.NewReader(conn), coreConnectHead(authority, extra...))
	if a.status != 200 {
		t.Fatalf("CONNECT %s: %d %s", authority, a.status, a.body)
	}
	host, _, _ := net.SplitHostPort(authority)
	tc := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: rig.ca.Pool, NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake against the interception leaf: %v", err)
	}
	return tc, bufio.NewReader(tc)
}

// coreAuditUntil collects audit lines until one satisfies match.
func (r *coreRig) auditUntil(t *testing.T, match func(string) bool) string {
	t.Helper()
	for i := 0; i < 16; i++ {
		if l := r.auditLine(t); match(l) {
			return l
		}
	}
	t.Fatal("no matching audit line")
	return ""
}

// A tunnel opened over a forward carries the forward's caller: its inner requests are audited
// via=forward and granted the caller's routes.
func TestCoreInterceptedTunnelThroughAForward(t *testing.T) {
	rig, up, authority := coreTLSRoute(t, coreRigOptions{})
	conn, err := net.Dial("tcp", rig.proxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fwd := &proxy.Forward{Verdict: identity.Admit(identity.NewPrincipal("agent", "a1", "p1")), Bearer: "forwarded-bearer"}
	port := conn.LocalAddr().(*net.TCPAddr).Port
	rig.forwards.Register(port, fwd)
	defer rig.forwards.Release(port, fwd)

	tc, br := coreOpenTunnel(t, rig, conn, authority)
	a := coreExchange(t, tc, br, fmt.Sprintf("GET /org/info HTTP/1.1\r\nHost: %s\r\nAuthorization: Basic caller\r\n\r\n", authority))
	if a.status != 200 || a.body != "upstream answered" {
		t.Fatalf("inner: %d %s", a.status, a.body)
	}
	if got := up.next(t); got.uri != "/org/info" || got.header.Get("Authorization") != "Bearer "+coreSecret {
		t.Fatalf("upstream saw %s %v", got.uri, got.header)
	}
	line := rig.auditUntil(t, func(l string) bool { return strings.Contains(l, " method=GET ") })
	if !strings.HasPrefix(line, "egress decision=ALLOW principal=agent:a1 route=tls method=GET target=localhost path=/org/info status=200") ||
		!strings.Contains(line, " tls=intercepted") || !strings.HasSuffix(line, " via=forward") {
		t.Fatalf("inner audit %q", line)
	}
	tc.Close()
	outer := rig.auditUntil(t, func(l string) bool { return strings.Contains(l, " method=CONNECT ") })
	if !strings.Contains(outer, "decision=ALLOW principal=agent:a1 route=tls") || !strings.Contains(outer, " leafSerial=") || !strings.HasSuffix(outer, " via=forward") {
		t.Fatalf("outer audit %q", outer)
	}
}

// A connection to the interception listener that no CONNECT opened is refused 403, and an inner
// request arriving after the drain closed is hung up on.
func TestCoreInterceptionRefusesStrangersAndClosedDrains(t *testing.T) {
	rig, up, authority := coreTLSRoute(t, coreRigOptions{})
	if _, err := rig.leaves.IssueNow(context.Background(), "localhost"); err != nil {
		t.Fatal(err)
	}
	direct, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", rig.p.InterceptionPort()), &tls.Config{ServerName: "localhost", RootCAs: rig.ca.Pool})
	if err != nil {
		t.Fatal(err)
	}
	a := coreExchange(t, direct, bufio.NewReader(direct), "GET /org/x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	direct.Close()
	if a.status != 403 || a.json(t)["error"] != "not a tunnel this proxy opened" {
		t.Fatalf("direct: %d %s", a.status, a.body)
	}
	if l := rig.auditLine(t); !strings.Contains(l, " path=/org/x ") || !strings.HasSuffix(l, " reason=no-tunnel tls=intercepted") {
		t.Fatalf("audit %q", l)
	}

	conn, err := net.Dial("tcp", rig.proxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tc, br := coreOpenTunnel(t, rig, conn, authority, "Proxy-Authorization", coreBasic(rig.projectToken(t, "p1")))
	inner := fmt.Sprintf("GET /org/a HTTP/1.1\r\nHost: %s\r\n\r\n", authority)
	if a := coreExchange(t, tc, br, inner); a.status != 200 {
		t.Fatalf("inner: %d %s", a.status, a.body)
	}
	up.next(t)
	if rem := rig.p.InFlight().Drain(time.Millisecond); rem != 1 {
		t.Fatalf("the open tunnel is the one exchange left, got %d", rem)
	}
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(tc, inner)
	if _, err := http.ReadResponse(br, nil); err == nil {
		t.Fatal("an inner request after the drain closed must be hung up on")
	}
	up.assertUntouched(t)
}

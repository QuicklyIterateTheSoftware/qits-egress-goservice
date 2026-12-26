package proxy_test

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
)

// unboundClaims are the claims of a work agent's token without a project.
func unboundClaims(kind string) map[string]any {
	return map[string]any{"sub": "tok-1", "agent": "a1", "agent_id": "a1", "context_kind": kind}
}

func (r *coreRig) unboundToken(t *testing.T, kind string) string {
	return r.idp.Mint(t, []string{"qits:agent"}, unboundClaims(kind))
}

func TestAgentsOfAllProjectsGetThePassthroughAndTheModels(t *testing.T) {
	principal := func(kind string, extra map[string]any) identity.Principal {
		c := unboundClaims(kind)
		c["groups"] = []any{"qits:agent"}
		maps.Copy(c, extra)
		return identity.FromClaims(c, "dev")
	}
	pt := proxy.NewPassthrough(true, []int{443}, []int{80}, "", nil)
	claudeHosts := proxy.NewClaudeHosts([]string{"api.anthropic.com"})
	agyHosts := proxy.NewAgyHosts([]string{"oauth2.googleapis.com"})
	for _, tc := range []struct {
		name string
		p    identity.Principal
		want bool
	}{
		{"workspace", principal("workspace", nil), true},
		{"workspace-admin", principal("workspace-admin", nil), true},
		{"desk-delivery", principal("desk-delivery", nil), true},
		{"with a project", principal("workspace", map[string]any{"project": "p1"}), true},
		{"node-mirror", principal("node-mirror", nil), false},
		{"agent-container", principal("agent-container", nil), false},
		{"differing ids", principal("workspace", map[string]any{"agent_id": "a2"}), false},
	} {
		if got := pt.Applies(tc.p); got != tc.want {
			t.Errorf("%s: pass-through %v", tc.name, got)
		}
		if got := claudeHosts.Serves(tc.p, "api.anthropic.com", 443); got != tc.want {
			t.Errorf("%s: claude %v", tc.name, got)
		}
		if got := agyHosts.Serves(tc.p, "oauth2.googleapis.com", 443); got != tc.want {
			t.Errorf("%s: agy %v", tc.name, got)
		}
	}
	if claudeHosts.Serves(principal("workspace", nil), "api.anthropic.com", 8443) || agyHosts.Serves(principal("workspace", nil), "example.org", 443) {
		t.Error("only the listed hosts, on 443")
	}
}

// Through the real listener: the internet, our public ingress and the grants of two projects.
func TestATokenWithoutAProjectThroughTheListener(t *testing.T) {
	public := coreNewUpstream(t, false, nil)
	first := coreNewUpstream(t, false, nil)
	second := coreNewUpstream(t, false, nil)
	network := coreProjectNet(public.Listener.Addr().String())
	network.resolved["nodes.public.example.test"] = []netip.Addr{netip.MustParseAddr("203.0.113.9")}
	rig := coreStart(t, coreRigOptions{
		secrets: map[string]string{"FIRST": "first-secret-value", "SECOND": "second-secret-value"},
		passthrough: proxy.NewPassthrough(true, []int{443}, []int{80}, "qits.example.test", network).
			WithPublicIngress("public.example.test", []int{8443}),
	})
	// Both projects call their route "api". The second may also POST to the first one's host.
	rig.adopt(
		coreRoute("project:p2", "api", second.URL, "SECOND", "bearer"),
		coreRoute("project:p2", "writer", first.URL, "SECOND", "bearer", "POST"),
		coreRoute("project:p1", "api", first.URL, "FIRST", "bearer"),
	)
	agent := rig.unboundToken(t, "workspace")
	cred := coreBasic(agent)

	granted := func(name, request string, up *coreUpstream, secret, route string) {
		t.Helper()
		if a := rig.raw(t, request); a.status != 200 {
			t.Fatalf("%s: %d %s", name, a.status, a.body)
		}
		if got := up.next(t).header.Get("Authorization"); got != "Bearer "+secret {
			t.Fatalf("%s: the upstream got another secret", name)
		}
		if l := rig.auditLine(t); !strings.HasPrefix(l, "egress decision=ALLOW principal=agent:a1 route="+route+" ") {
			t.Fatalf("%s: audit %q", name, l)
		}
	}
	granted("by name", coreHead("GET", "/api/x", "Authorization", "Bearer "+agent), first, "first-secret-value", "api")
	granted("by the first host", coreHead("GET", first.URL+"/x", "Proxy-Authorization", cred), first, "first-secret-value", "api")
	granted("by the second host", coreHead("GET", second.URL+"/x", "Proxy-Authorization", cred), second, "second-secret-value", "api")
	granted("the method of the second project", coreHead("POST", first.URL+"/x", "Proxy-Authorization", cred, "Content-Length", "0"),
		first, "second-secret-value", "writer")

	// A host with routes, none of them for the method: refused by the first project's route.
	a := rig.raw(t, coreHead("DELETE", first.URL+"/x", "Proxy-Authorization", cred))
	if a.status != 403 || a.json(t)["route"] != "api" {
		t.Fatalf("DELETE: %d %s", a.status, a.body)
	}
	rig.auditLine(t)

	if a := rig.raw(t, coreHead("GET", "http://pub.example.org/x", "Proxy-Authorization", cred)); a.status != 200 {
		t.Fatalf("pass-through: %d %s", a.status, a.body)
	}
	public.next(t)
	if l := rig.auditLine(t); !strings.Contains(l, "principal=agent:a1 ") || !strings.HasSuffix(l, " passthrough=true") {
		t.Fatalf("audit %q", l)
	}
	for _, authority := range []string{"pub.example.org:443", "nodes.public.example.test:8443"} {
		if a := rig.raw(t, coreConnectHead(authority, "Proxy-Authorization", cred)); a.status != 200 {
			t.Fatalf("CONNECT %s: %d %s", authority, a.status, a.body)
		}
		rig.auditLine(t)
	}

	// A kind that is not in the list, and a token whose two ids differ, get nothing.
	differ := unboundClaims("workspace")
	differ["agent_id"] = "a2"
	for name, token := range map[string]string{
		"node-mirror":   rig.unboundToken(t, "node-mirror"),
		"no kind":       rig.unboundToken(t, ""),
		"differing ids": rig.idp.Mint(t, []string{"qits:agent"}, differ),
	} {
		for _, request := range []string{
			coreHead("GET", "/api/x", "Authorization", "Bearer "+token),
			coreHead("GET", first.URL+"/x", "Proxy-Authorization", coreBasic(token)),
			coreHead("GET", "http://pub.example.org/x", "Proxy-Authorization", coreBasic(token)),
			coreConnectHead("pub.example.org:443", "Proxy-Authorization", coreBasic(token)),
			coreConnectHead("nodes.public.example.test:8443", "Proxy-Authorization", coreBasic(token)),
		} {
			a := rig.raw(t, request)
			if a.status != 403 || a.json(t)["error"] != "no grant" {
				t.Fatalf("%s, %s: %d %s", name, strings.SplitN(request, "\r\n", 2)[0], a.status, a.body)
			}
			if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=no-grant") {
				t.Fatalf("%s: audit %q", name, l)
			}
		}
	}
	first.assertUntouched(t)
	second.assertUntouched(t)
	public.assertUntouched(t)
}

// A granted CONNECT, and the calls inside its tunnel, find the route of a later project.
func TestAnAgentOfAllProjectsConnectsToAGrantedHost(t *testing.T) {
	rig, up, authority := coreTLSRoute(t, coreRigOptions{})
	target := "https://" + authority + "/org"
	rig.adopt(
		coreRoute("project:p0", "tls", target, "SUITE_KEY", "bearer", "GET"), // no CONNECT
		coreRoute("project:p1", "tls", target, "SUITE_KEY", "bearer", "CONNECT", "GET"),
	)
	conn, err := net.Dial("tcp", rig.proxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tc, br := coreOpenTunnel(t, rig, conn, authority, "Proxy-Authorization", coreBasic(rig.unboundToken(t, "refinement")))
	a := coreExchange(t, tc, br, fmt.Sprintf("GET /org/info HTTP/1.1\r\nHost: %s\r\n\r\n", authority))
	if a.status != 200 || up.next(t).header.Get("Authorization") != "Bearer "+coreSecret {
		t.Fatalf("inner: %d %s", a.status, a.body)
	}
}

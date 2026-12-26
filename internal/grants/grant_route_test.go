package grants

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// routeOf builds a pre-qits-2659 route (application, no principal) as GrantRouteTest.route does.
func routeOf(name, target string, secret, inject *string) Route {
	return Route{
		Application:     strPtr("qits-edge"),
		Environment:     strPtr("dev"),
		DeployedVersion: strPtr("1"),
		Name:            name,
		Target:          target,
		Secret:          secret,
		Inject:          inject,
		Methods:         []string{"get", "POST"},
	}
}

func compileOf(t *testing.T, r Route, allowPlain bool) *CompiledRoute {
	t.Helper()
	r.Normalize()
	return Compile(r, "https://{label}.qits.wohlben.eu", allowPlain)
}

// GrantRouteTest.anHttpsTargetCompiles
func TestGrantRouteAnHTTPSTargetCompiles(t *testing.T) {
	r := compileOf(t, routeOf("hetzner", "https://api.hetzner.cloud/v1/", strPtr("HETZNER_DNS"), strPtr("bearer")), false)
	if r.Problem != "" || r.TargetProblem != "" {
		t.Fatalf("unexpected problem %q / %q", r.Problem, r.TargetProblem)
	}
	if !r.SSL || r.Scheme() != "https" || r.Host != "api.hetzner.cloud" || r.Port != -1 || r.DialPort() != 443 || r.BasePath != "/v1" {
		t.Fatalf("unexpected target: %+v", r)
	}
	if r.Authority() != "api.hetzner.cloud" {
		t.Fatalf("authority without a port is the host, got %q", r.Authority())
	}
	if r.InjectHeader != "Authorization" || r.InjectPrefix != "Bearer " {
		t.Fatalf("unexpected injection %q %q", r.InjectHeader, r.InjectPrefix)
	}
	var methods []string
	for m := range r.Methods {
		methods = append(methods, m)
	}
	sort.Strings(methods)
	if strings.Join(methods, ",") != "GET,POST" {
		t.Fatalf("methods are upper-cased: %v", methods)
	}
	if r.Principal != "application:qits-edge" {
		t.Fatalf("principal falls back to the application: %q", r.Principal)
	}
}

// GrantRouteTest.aHeaderInjectionNamesItsHeader
func TestGrantRouteAHeaderInjectionNamesItsHeader(t *testing.T) {
	r := compileOf(t, routeOf("x", "https://h.example:8443", strPtr("KEY"), strPtr("header:X-Api-Key")), false)
	if r.Problem != "" || r.InjectHeader != "X-Api-Key" || r.InjectPrefix != "" {
		t.Fatalf("unexpected header route: %+v", r)
	}
	if r.Authority() != "h.example:8443" || r.BasePath != "" || r.DialPort() != 8443 {
		t.Fatalf("unexpected target: authority=%q base=%q port=%d", r.Authority(), r.BasePath, r.DialPort())
	}
}

// GrantRouteTest.plainHttpIsRefusedUnlessTheSuiteAllowsIt
func TestGrantRoutePlainHTTPIsRefusedUnlessAllowed(t *testing.T) {
	plain := routeOf("x", "http://127.0.0.1:1/b", strPtr("KEY"), strPtr("bearer"))
	if p := compileOf(t, plain, false).Problem; p != "the target is not https" {
		t.Fatalf("plain http must be refused, got %q", p)
	}
	allowed := compileOf(t, plain, true)
	if allowed.Problem != "" || allowed.SSL || allowed.Scheme() != "http" || allowed.DialPort() != 1 {
		t.Fatalf("plain http allowed by the suite: %+v", allowed)
	}
	noPort := compileOf(t, routeOf("x", "http://h.example/b", strPtr("KEY"), strPtr("bearer")), true)
	if noPort.DialPort() != 80 {
		t.Fatalf("plain http dials 80 by default, got %d", noPort.DialPort())
	}
}

// GrantRouteTest.badRoutesCarryTheirProblem, plus the parse failures Go adds.
func TestGrantRouteBadRoutesCarryTheirProblem(t *testing.T) {
	cases := []struct {
		name, target, secret, inject, want string
		targetProblem                      bool
	}{
		{"user info", "https://u:p@h.example", "KEY", "bearer", "the target names no plain host", true},
		{"query", "https://h.example/?q=1", "KEY", "bearer", "the target carries a query or a fragment", true},
		{"fragment", "https://h.example/#top", "KEY", "bearer", "the target carries a query or a fragment", true},
		{"lower-case secret", "https://h.example", "key", "bearer", "the secret name is not [A-Z][A-Z0-9_]*", false},
		{"bad header name", "https://h.example", "KEY", "header:Bad Name", "the injection is neither bearer, basic:<username>, header:<Name> nor cookie:<name>", false},
		{"bare basic", "https://h.example", "KEY", "basic", "the injection is neither bearer, basic:<username>, header:<Name> nor cookie:<name>", false},
		{"no scheme", "h.example/path", "KEY", "bearer", "the target is not a URI", true},
		{"unparsable", "https://h.example/%zz", "KEY", "bearer", "the target is not a URI", true},
		{"ftp", "ftp://h.example", "KEY", "bearer", "the target is not https", true},
		{"no host", "https:///path", "KEY", "bearer", "the target names no plain host", true},
		{"port zero", "https://h.example:0", "KEY", "bearer", "the target is not a URI", true},
		{"port too big", "https://h.example:65536", "KEY", "bearer", "the target is not a URI", true},
		// The target problem wins over a bad injection or secret.
		{"target before inject", "ftp://h.example", "key", "nonsense", "the target is not https", true},
		{"target before basic", "ftp://h.example", "KEY", "basic:bad user", "the target is not https", true},
		{"target before header", "ftp://h.example", "KEY", "header:Bad Name", "the target is not https", true},
		{"target before cookie", "ftp://h.example", "KEY", "cookie:a b", "the target is not https", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := compileOf(t, routeOf("x", c.target, strPtr(c.secret), strPtr(c.inject)), false)
			if r.Problem != c.want {
				t.Fatalf("problem = %q, want %q", r.Problem, c.want)
			}
			if (r.TargetProblem != "") != c.targetProblem {
				t.Fatalf("target problem = %q, want set=%v", r.TargetProblem, c.targetProblem)
			}
		})
	}
}

// GrantRouteTest.aPlatformTargetKeepsItsLabel
func TestGrantRouteAPlatformTargetKeepsItsLabel(t *testing.T) {
	r := compileOf(t, routeOf("self-check", "platform:projects", nil, nil), false)
	if !r.IsPlatform() || r.Platform != "projects" || r.Problem != "" {
		t.Fatalf("unexpected platform route: %+v", r)
	}
	if !r.SSL || r.Host != "projects.qits.wohlben.eu" || r.DialPort() != 443 || r.BasePath != "" {
		t.Fatalf("unexpected platform target: %+v", r)
	}
}

// GrantRouteTest.aPlatformTargetIsThePlatformOriginOfItsLabel
func TestGrantRouteAPlatformTargetIsThePlatformOriginOfItsLabel(t *testing.T) {
	r := Compile(routeOf("self-check", "platform:idp", nil, nil), "http://127.0.0.1:9/{label}", true)
	if r.Host != "127.0.0.1" || r.DialPort() != 9 || r.BasePath != "/idp" || r.TargetProblem != "" {
		t.Fatalf("unexpected platform origin expansion: %+v", r)
	}
	bad := compileOf(t, routeOf("x", "platform:Bad.Label", nil, nil), false)
	if bad.Problem == "" || bad.TargetProblem != bad.Problem || bad.Platform != "Bad.Label" || bad.Port != -1 {
		t.Fatalf("a label is a plain DNS label: %+v", bad)
	}
}

// GrantRouteTest.aConnectOnlyRouteHasADiallableTarget
func TestGrantRouteAConnectOnlyRouteHasADiallableTarget(t *testing.T) {
	r := compileOf(t, routeOf("registry", "https://registry.example", nil, nil), false)
	if r.Problem == "" {
		t.Fatal("no secret, no injection: not servable as a call")
	}
	if r.TargetProblem != "" {
		t.Fatalf("but a tunnel needs only the target: %q", r.TargetProblem)
	}
}

// GrantRouteTest.aCookieInjectionIsTheCookieHeaderWithTheName
func TestGrantRouteACookieInjectionIsTheCookieHeaderWithTheName(t *testing.T) {
	r := compileOf(t, routeOf("portal", "https://portal.example", strPtr("KEY"), strPtr("cookie:sid")), false)
	if r.Problem != "" || r.InjectHeader != "Cookie" || r.InjectPrefix != "sid=" {
		t.Fatalf("unexpected cookie route: %+v", r)
	}
	for inject, ok := range map[string]bool{
		"cookie:__Host-a.b~c":               true,
		"cookie:":                           false,
		"cookie:a=b":                        false,
		"cookie:a b":                        false,
		"cookie:" + strings.Repeat("a", 65): false,
		"cookie:" + strings.Repeat("a", 64): true,
		"header:X-Ok":                       true,
		"header:":                           false,
		"basic:x-access-token":              true,
		"bearer ":                           true, // trimmed
		"Bearer":                            false,
	} {
		got := compileOf(t, routeOf("x", "https://h.example", strPtr("KEY"), strPtr(inject)), false).Problem == ""
		if got != ok {
			t.Errorf("inject %q servable = %v, want %v", inject, got, ok)
		}
	}
}

// GrantRouteTest.aResolvedProjectSecretNameIsServable
func TestGrantRouteAResolvedProjectSecretNameIsServable(t *testing.T) {
	longest := "PROJECT_" + strings.Repeat("P", 63) + "_" + strings.Repeat("N", 64)
	if p := compileOf(t, routeOf("x", "https://h.example", strPtr(longest), strPtr("bearer")), false).Problem; p != "" {
		t.Fatalf("the longest resolved project secret is servable, got %q", p)
	}
	if p := compileOf(t, routeOf("x", "https://h.example", strPtr(longest+"X"), strPtr("bearer")), false).Problem; p == "" {
		t.Fatal("one character more is not")
	}
	if p := compileOf(t, routeOf("x", "https://h.example", strPtr(" KEY "), strPtr("bearer")), false); p.Problem != "" || p.Secret != "KEY" {
		t.Fatalf("a secret name is trimmed: %+v", p)
	}
}

// GrantRouteTest.aRouteOfATableWithoutPrincipalIsItsApplications
func TestGrantRouteARouteOfATableWithoutPrincipalIsItsApplications(t *testing.T) {
	old := routeOf("hetzner", "https://api.hetzner.cloud", strPtr("HETZNER_DNS"), strPtr("bearer"))
	old.Normalize()
	if old.Principal == nil || *old.Principal != "application:qits-edge" {
		t.Fatalf("route principal = %v", old.Principal)
	}
	if got := Compile(old, "", false).Principal; got != "application:qits-edge" {
		t.Fatalf("compiled principal = %q", got)
	}

	refusedOf := func(principal, application *string) *string {
		r := Refused{Principal: principal, Application: application, DeployedVersion: strPtr("1"), Reason: "bad"}
		r.Normalize()
		return r.Principal
	}
	if p := refusedOf(nil, strPtr(" qits-edge ")); p == nil || *p != "application:qits-edge" {
		t.Fatalf("refused principal falls back to the application: %v", p)
	}
	if p := refusedOf(nil, nil); p != nil {
		t.Fatalf("no principal and no application is no principal: %q", *p)
	}
	if p := refusedOf(strPtr("  "), strPtr("")); p != nil {
		t.Fatalf("blank principal and blank application is no principal: %q", *p)
	}
	if p := refusedOf(strPtr("project:p"), nil); p == nil || *p != "project:p" {
		t.Fatalf("an explicit principal is kept: %v", p)
	}

	noApp := Route{Principal: strPtr(" "), Name: "x"}
	noApp.Normalize()
	if noApp.Principal != nil || noApp.Methods == nil {
		t.Fatalf("a blank principal without an application is nil, methods non-nil: %+v", noApp)
	}
}

func TestGrantTableNormalizeFillsNilSlices(t *testing.T) {
	var tbl GrantTable
	tbl.Normalize()
	if tbl.Routes == nil || tbl.Refused == nil {
		t.Fatalf("Normalize leaves nil slices: %+v", tbl)
	}
	raw, _ := json.Marshal(tbl)
	if string(raw) != `{"version":0,"routes":[],"refused":[]}` {
		t.Fatalf("an empty table marshals with empty arrays, got %s", raw)
	}
	tbl = GrantTable{
		Routes:  []Route{{Application: strPtr("a"), Name: "r"}},
		Refused: []Refused{{Application: strPtr("b")}},
	}
	tbl.Normalize()
	if *tbl.Routes[0].Principal != "application:a" || *tbl.Refused[0].Principal != "application:b" {
		t.Fatalf("Normalize applies the fallback to every entry: %+v", tbl)
	}
}

func TestCompiledRouteAuthorityBracketsIPv6(t *testing.T) {
	r := compileOf(t, routeOf("x", "https://[::1]:8443/api", strPtr("KEY"), strPtr("bearer")), false)
	if r.Problem != "" || r.Host != "::1" || r.Authority() != "[::1]:8443" {
		t.Fatalf("unexpected IPv6 route: host=%q authority=%q problem=%q", r.Host, r.Authority(), r.Problem)
	}
}

func appPrincipal(name string) testPrincipal { return testPrincipal{kind: "application", name: name} }

// GrantRouteTest.theIndexIsByPrincipalAndNameAndKeepsTheFirstDuplicate
func TestIndexIsByPrincipalAndNameAndKeepsTheFirstDuplicate(t *testing.T) {
	var logs bytes.Buffer
	idx := NewIndex(Options{Log: slog.New(slog.NewTextHandler(&logs, nil))})
	ci := routeOf("hetzner", "https://ci.example", strPtr("C"), strPtr("bearer"))
	ci.Application = strPtr("qits-ci")
	idx.Adopt(GrantTable{
		Version: 7,
		Routes: []Route{
			routeOf("hetzner", "https://first.example", strPtr("A"), strPtr("bearer")),
			routeOf("hetzner", "https://second.example", strPtr("B"), strPtr("bearer")),
			ci,
			{Name: "orphan", Target: "https://orphan.example"},                           // no principal: skipped
			{Principal: strPtr("application:qits-edge"), Name: " ", Target: "https://x"}, // no name: skipped
			routeOf("broken", "ftp://broken.example", strPtr("K"), strPtr("bearer")),
		},
	})
	tbl := idx.Current()
	if tbl.Version != 7 {
		t.Fatalf("version = %d", tbl.Version)
	}
	if r := tbl.Route(appPrincipal("qits-edge"), "hetzner"); r == nil || r.Host != "first.example" {
		t.Fatalf("the first duplicate is kept: %+v", r)
	}
	if r := tbl.Route(appPrincipal("qits-ci"), "hetzner"); r == nil || r.Host != "ci.example" {
		t.Fatalf("qits-ci's own route: %+v", r)
	}
	if r := tbl.Route(appPrincipal("qits-deployments"), "hetzner"); r != nil {
		t.Fatalf("nothing granted to qits-deployments: %+v", r)
	}
	if r := tbl.Route(nil, "hetzner"); r != nil {
		t.Fatalf("a nil caller holds nothing: %+v", r)
	}
	if r := tbl.Route(appPrincipal("qits-edge"), "orphan"); r != nil {
		t.Fatalf("a route without principal is not indexed: %+v", r)
	}
	if r := tbl.Route(appPrincipal("qits-edge"), "broken"); r == nil || r.Problem == "" {
		t.Fatalf("a broken route is indexed with its problem: %+v", r)
	}
	for _, want := range []string{"duplicate egress grant route ignored", "egress grant route has a problem"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("expected a %q warning in %s", want, logs.String())
		}
	}

	// An older or equal version is ignored; a newer one replaces the table.
	idx.Adopt(GrantTable{Version: 7})
	idx.Adopt(GrantTable{Version: 3})
	if idx.Current() != tbl {
		t.Fatal("an older or equal table must not replace the current one")
	}
	idx.Adopt(GrantTable{Version: 8})
	if idx.Current().Version != 8 || idx.Current().Route(appPrincipal("qits-edge"), "hetzner") != nil {
		t.Fatalf("a newer table replaces the old one: %+v", idx.Current())
	}
	idx.Clear()
	if idx.Current() != nil {
		t.Fatal("Clear drops the table")
	}
}

// GrantRouteTest.anAgentHoldsItsOwnRoutesThenItsProjects
func TestIndexAnAgentHoldsItsOwnRoutesThenItsProjects(t *testing.T) {
	projectRoute := func(project, name, target string) Route {
		return Route{
			Principal: strPtr("project:" + project), DeployedVersion: strPtr("0f1e2d3c4b5a"),
			Name: name, Target: target, Secret: strPtr("PROJECT_P_SESSION"), Inject: strPtr("cookie:sid"),
			Methods: []string{"GET"},
		}
	}
	idx := NewIndex(Options{})
	idx.Adopt(GrantTable{Version: 9, Routes: []Route{
		projectRoute("p", "portal", "https://portal.example"),
		projectRoute("p", "shared", "https://project.example"),
		projectRoute("q", "other", "https://q.example"),
		{Principal: strPtr("agent:a1"), DeployedVersion: strPtr("1"), Name: "shared", Target: "https://agent.example",
			Secret: strPtr("S"), Inject: strPtr("bearer"), Methods: []string{"GET"}},
	}})
	tbl := idx.Current()
	agent := testPrincipal{kind: "agent", name: "a1", project: "p"}
	project := testPrincipal{kind: "project", name: "p"}
	stranger := testPrincipal{kind: "agent", name: "a2", project: "q"}
	loner := testPrincipal{kind: "agent", name: "a9"}

	holders := func(p PrincipalKey) string { return strings.Join(tbl.Holders(p), ",") }
	if got := holders(agent); got != "agent:a1,project:p" {
		t.Errorf("holders(agent) = %s", got)
	}
	if got := holders(project); got != "project:p" {
		t.Errorf("holders(project) = %s", got)
	}
	if got := holders(loner); got != "agent:a9" {
		t.Errorf("holders(agent without project) = %s", got)
	}
	if got := tbl.Holders(nil); len(got) != 0 {
		t.Errorf("holders(nil) = %v", got)
	}

	if r := tbl.Route(agent, "portal"); r == nil || r.Host != "portal.example" {
		t.Errorf("agent inherits its project's portal: %+v", r)
	}
	if r := tbl.Route(agent, "shared"); r == nil || r.Host != "agent.example" {
		t.Errorf("its own route first: %+v", r)
	}
	if r := tbl.Route(project, "shared"); r == nil || r.Host != "project.example" {
		t.Errorf("the project's own route: %+v", r)
	}
	if r := tbl.Route(stranger, "portal"); r != nil {
		t.Errorf("another project's agent: %+v", r)
	}
	if r := tbl.Route(appPrincipal("p"), "portal"); r != nil {
		t.Errorf("an application is never a project: %+v", r)
	}

	hostsOf := func(m map[string]*CompiledRoute) string {
		var hs []string
		for _, r := range m {
			hs = append(hs, r.Host)
		}
		sort.Strings(hs)
		return strings.Join(hs, ",")
	}
	if got := hostsOf(tbl.Routes(agent)); got != "agent.example,portal.example" {
		t.Errorf("routes(agent) = %s", got)
	}
	if got := hostsOf(tbl.Routes(stranger)); got != "q.example" {
		t.Errorf("routes(stranger) = %s", got)
	}
	if got := tbl.Routes(loner); len(got) != 0 {
		t.Errorf("routes(agent without grants) = %v", got)
	}
	if got := tbl.Routes(nil); got == nil || len(got) != 0 {
		t.Errorf("routes(nil) is an empty map, got %v", got)
	}
	var nilTable *Table
	if nilTable.Route(agent, "portal") != nil || len(nilTable.Routes(agent)) != 0 || nilTable.HTTPSHosts() != nil || nilTable.SelfCheckTarget("x") != nil {
		t.Error("a nil table grants nothing")
	}
}

func TestTableHTTPSHostsAndSelfCheckTarget(t *testing.T) {
	sc := func(app, target string, methods ...string) Route {
		return Route{Principal: strPtr("application:" + app), Name: "tls-self-check", Target: target,
			Secret: strPtr("K"), Inject: strPtr("bearer"), Methods: methods}
	}
	idx := NewIndex(Options{PlatformOrigin: "https://{label}.qits.example.test", AllowPlainHTTP: true})
	idx.Adopt(GrantTable{Version: 1, Routes: []Route{
		sc("ok", "https://API.Example.com", "CONNECT"),
		sc("no-connect", "https://b.example.com", "GET"),
		sc("plain", "http://c.example.com", "CONNECT"),
		sc("platform", "platform:projects", "CONNECT"),
		sc("broken", "https://u:p@d.example.com", "CONNECT"),
		{Principal: strPtr("application:other"), Name: "dup-host", Target: "https://api.example.com/v2",
			Secret: strPtr("K"), Inject: strPtr("bearer")},
	}})
	tbl := idx.Current()
	hosts := tbl.HTTPSHosts()
	sort.Strings(hosts)
	if strings.Join(hosts, ",") != "api.example.com,b.example.com" {
		t.Fatalf("HTTPSHosts = %v: external, https, problem-free, distinct", hosts)
	}
	if r := tbl.SelfCheckTarget("ok"); r == nil || r.Host != "api.example.com" {
		t.Fatalf("self-check target for ok: %+v", r)
	}
	for _, app := range []string{"", "missing", "no-connect", "plain", "platform", "broken"} {
		if r := tbl.SelfCheckTarget(app); r != nil {
			t.Errorf("SelfCheckTarget(%q) = %+v, want nil", app, r)
		}
	}
	if tbl.SelfCheckTarget("other") != nil {
		t.Error("an application without a tls-self-check route has no target")
	}
}

func TestIndexObserverPanicIsContained(t *testing.T) {
	var logs bytes.Buffer
	idx := NewIndex(Options{Log: slog.New(slog.NewTextHandler(&logs, nil))})
	var seen []int64
	idx.OnAdopted(func(*Table) { panic("observer broke") })
	idx.OnAdopted(func(tbl *Table) { seen = append(seen, tbl.Version) })
	idx.Adopt(GrantTable{Version: 4})
	if len(seen) != 1 || seen[0] != 4 {
		t.Fatalf("the observer after a panicking one still runs: %v", seen)
	}
	if !strings.Contains(logs.String(), "grant table observer panicked") {
		t.Fatalf("the panic is logged: %s", logs.String())
	}
}

func TestIndexDefaultsAndRefreshWithoutRepo(t *testing.T) {
	idx := NewIndex(Options{})
	if idx.refreshEvery <= 0 || idx.log == nil {
		t.Fatalf("defaults not applied: every=%v log=%v", idx.refreshEvery, idx.log)
	}
	if err := idx.Refresh(t.Context()); err != nil || idx.Current() != nil {
		t.Fatalf("an index without a repository refreshes to nothing: %v", err)
	}
}

// DeploymentsGrantTableTest: what qits-deployments pushes, as its golden masters record
// getEgressGrants, binds to GrantTable and indexes the way the proxy looks routes up. The
// bodies under testdata/deployments-golden-masters are copies of qits-deployments-goservice's
// golden-masters/<state>/getEgressGrants.json.
func deploymentsIndexed(t *testing.T, state string) *Table {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "deployments-golden-masters", state, "getEgressGrants.json"))
	if err != nil {
		t.Fatalf("%s is recorded: %v", state, err)
	}
	var tbl GrantTable
	if err := json.Unmarshal(raw, &tbl); err != nil {
		t.Fatalf("%s binds to GrantTable: %v", state, err)
	}
	idx := NewIndex(Options{PlatformOrigin: "https://{label}.qits.wohlben.eu"})
	idx.Adopt(tbl)
	if idx.Current() == nil {
		t.Fatalf("%s was not adopted", state)
	}
	return idx.Current()
}

func TestDeploymentsGrantTableAProjectRouteIsHeldByItsProjectAndItsAgents(t *testing.T) {
	tbl := deploymentsIndexed(t, "an-egress-grant-table-with-a-project-route")
	project := "00000000-0000-4000-8000-000000000001"
	portal := tbl.Route(testPrincipal{kind: "project", name: project}, "portal")
	if portal == nil {
		t.Fatal("the project holds its portal route")
	}
	if portal.Principal != "project:"+project || portal.Problem != "" || portal.InjectHeader != "Cookie" ||
		portal.InjectPrefix != "sid=" || portal.Secret != "PROJECT_CONTRACT_SESSION" {
		t.Fatalf("the deployer's project route is servable here: %+v", portal)
	}
	if got := tbl.Route(testPrincipal{kind: "agent", name: "any-agent", project: project}, "portal"); got != portal {
		t.Fatalf("its agents hold the same route: %+v", got)
	}
	if got := tbl.Route(testPrincipal{kind: "agent", name: "any-agent", project: "another"}, "portal"); got != nil {
		t.Fatalf("another project's agent holds nothing: %+v", got)
	}
	hetzner := tbl.Route(appPrincipal("qits-edge"), "hetzner")
	if hetzner == nil || hetzner.Problem != "" {
		t.Fatalf("the application route sits beside it: %+v", hetzner)
	}
	if got := tbl.Route(testPrincipal{kind: "project", name: project}, "hetzner"); got != nil {
		t.Fatalf("the project does not hold the application's route: %+v", got)
	}
}

func TestDeploymentsGrantTableAnApplicationRouteIsHeldByItsApplication(t *testing.T) {
	tbl := deploymentsIndexed(t, "an-egress-grant-table-with-one-route")
	hetzner := tbl.Route(appPrincipal("qits-edge"), "hetzner")
	if hetzner == nil || hetzner.Principal != "application:qits-edge" || hetzner.Problem != "" {
		t.Fatalf("unexpected hetzner route: %+v", hetzner)
	}
}

func TestDeploymentsGrantTableAnEmptyTableIndexesEmpty(t *testing.T) {
	tbl := deploymentsIndexed(t, "an-empty-egress-grant-table")
	if len(tbl.routes) != 0 || len(tbl.HTTPSHosts()) != 0 {
		t.Fatalf("an empty table indexes empty: %+v", tbl.routes)
	}
}

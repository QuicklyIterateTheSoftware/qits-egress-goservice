package grants

import (
	"strings"
	"testing"
)

type testPrincipal struct {
	kind, name, project string
	all                 bool
}

func (p testPrincipal) Kind() string      { return p.kind }
func (p testPrincipal) Project() string   { return p.project }
func (p testPrincipal) AllProjects() bool { return p.all }
func (p testPrincipal) String() string    { return p.kind + ":" + p.name }

func strPtr(s string) *string { return &s }

func TestCompileExternalAndPlatformRoutes(t *testing.T) {
	ext := Compile(Route{
		Principal: strPtr("application:qits-dns"),
		Name:      "hetzner",
		Target:    "https://api.hetzner.cloud/v1/",
		Secret:    strPtr("HETZNER_DNS"),
		Inject:    strPtr("bearer"),
		Methods:   []string{"get", "POST"},
	}, "https://{label}.qits.example.test", false)
	if ext.Problem != "" || ext.Host != "api.hetzner.cloud" || ext.DialPort() != 443 || ext.BasePath != "/v1" {
		t.Fatalf("unexpected external route: %+v", ext)
	}
	if !ext.Allows("GET") || !ext.Allows("post") || ext.Allows("DELETE") {
		t.Fatalf("unexpected method checks on %+v", ext.Methods)
	}
	if ext.InjectHeader != "Authorization" || ext.InjectPrefix != "Bearer " {
		t.Fatalf("unexpected injection: %q %q", ext.InjectHeader, ext.InjectPrefix)
	}

	hdr := Compile(Route{
		Principal: strPtr("project:p1"),
		Name:      "api",
		Target:    "https://api.example.com:8443",
		Secret:    strPtr("API_KEY"),
		Inject:    strPtr("header:X-Api-Key"),
		Methods:   []string{"GET"},
	}, "https://{label}.qits.example.test", false)
	if hdr.Problem != "" || hdr.InjectHeader != "X-Api-Key" || hdr.InjectPrefix != "" || hdr.Authority() != "api.example.com:8443" {
		t.Fatalf("unexpected header route: %+v", hdr)
	}

	ck := Compile(Route{
		Principal: strPtr("project:p1"),
		Name:      "sess",
		Target:    "https://app.example.com",
		Secret:    strPtr("SESS_VAL"),
		Inject:    strPtr("cookie:sid"),
		Methods:   []string{"GET"},
	}, "https://{label}.qits.example.test", false)
	if ck.Problem != "" || ck.InjectHeader != "Cookie" || ck.InjectPrefix != "sid=" {
		t.Fatalf("unexpected cookie route: %+v", ck)
	}

	plat := Compile(Route{
		Principal: strPtr("project:p1"),
		Name:      "projects",
		Target:    "platform:projects",
		Methods:   []string{"GET"},
	}, "https://{label}.qits.example.test", false)
	if plat.Problem != "" || !plat.IsPlatform() || plat.Host != "projects.qits.example.test" || plat.Secret != "" {
		t.Fatalf("unexpected platform route: %+v", plat)
	}

	badHTTP := Compile(Route{
		Principal: strPtr("project:p1"),
		Name:      "plain",
		Target:    "http://insecure.example.com",
		Secret:    strPtr("KEY"),
		Inject:    strPtr("bearer"),
		Methods:   []string{"GET"},
	}, "https://{label}.qits.example.test", false)
	if badHTTP.Problem != "the target is not https" {
		t.Fatalf("expected https refusal, got %q", badHTTP.Problem)
	}

	badLabel := Compile(Route{
		Principal: strPtr("project:p1"),
		Name:      "badplat",
		Target:    "platform:BAD_LABEL",
		Methods:   []string{"GET"},
	}, "https://{label}.qits.example.test", false)
	if badLabel.Problem == "" {
		t.Fatal("expected invalid platform label problem")
	}
}

func TestCompileBasicAuthInjection(t *testing.T) {
	validCases := []string{
		"basic:x-access-token",
		"basic:git_bot.1",
		"basic:A",
		"basic:" + strings.Repeat("a", 64),
	}
	for _, inj := range validCases {
		user := strings.TrimPrefix(inj, "basic:")
		r := Compile(Route{
			Principal: strPtr("project:p1"),
			Name:      "github-git",
			Target:    "https://github.com/org/repo.git",
			Secret:    strPtr("GITHUB_TOKEN"),
			Inject:    strPtr(inj),
			Methods:   []string{"GET", "POST"},
		}, "https://{label}.qits.example.test", false)
		if r.Problem != "" {
			t.Fatalf("expected valid basic inject %q, got problem %q", inj, r.Problem)
		}
		if r.InjectHeader != "Authorization" || r.InjectPrefix != "Basic " || r.InjectBasicUser != user {
			t.Fatalf("unexpected basic route for %q: header=%q prefix=%q user=%q",
				inj, r.InjectHeader, r.InjectPrefix, r.InjectBasicUser)
		}
	}

	const wantProblem = "the injection is neither bearer, basic:<username>, header:<Name> nor cookie:<name>"
	invalidCases := []string{
		"basic:",
		"basic",
		"basic:user:pass",
		"basic:bad user",
		"basic:user\tname",
		"basic:user/name",
		"basic:" + strings.Repeat("a", 65),
	}
	for _, inj := range invalidCases {
		r := Compile(Route{
			Principal: strPtr("project:p1"),
			Name:      "github-git",
			Target:    "https://github.com/org/repo.git",
			Secret:    strPtr("GITHUB_TOKEN"),
			Inject:    strPtr(inj),
			Methods:   []string{"GET"},
		}, "https://{label}.qits.example.test", false)
		if r.Problem != wantProblem {
			t.Fatalf("for invalid inject %q: expected problem %q, got %q", inj, wantProblem, r.Problem)
		}
		if r.InjectBasicUser != "" {
			t.Fatalf("for invalid inject %q: expected empty InjectBasicUser, got %q", inj, r.InjectBasicUser)
		}
	}
}

func TestIndexHoldersAndAgentProjectFallback(t *testing.T) {
	idx := NewIndex(Options{PlatformOrigin: "https://{label}.qits.example.test"})
	var observed int64
	idx.OnAdopted(func(tbl *Table) { observed = tbl.Version })

	idx.Adopt(GrantTable{
		Version: 10,
		Routes: []Route{
			{
				Principal: strPtr("project:p1"),
				Name:      "github",
				Target:    "https://api.github.com",
				Secret:    strPtr("GH_PROJ"),
				Inject:    strPtr("bearer"),
				Methods:   []string{"GET"},
			},
			{
				Principal: strPtr("agent:a1"),
				Name:      "github",
				Target:    "https://api.github.com",
				Secret:    strPtr("GH_AGENT"),
				Inject:    strPtr("bearer"),
				Methods:   []string{"GET", "POST"},
			},
			{
				Application: strPtr("qits-egress-goservice"),
				Name:        "tls-self-check",
				Target:      "https://api.hetzner.cloud",
				Secret:      strPtr("HETZNER_DNS"),
				Inject:      strPtr("bearer"),
				Methods:     []string{"CONNECT", "HEAD"},
			},
		},
	})
	if observed != 10 {
		t.Fatalf("expected observer version 10, got %d", observed)
	}

	tbl := idx.Current()
	agentA1 := testPrincipal{kind: "agent", name: "a1", project: "p1"}
	if r := tbl.Route(agentA1, "github"); r == nil || r.Secret != "GH_AGENT" {
		t.Fatalf("expected agent's own route to shadow project route, got %+v", r)
	}
	agentA2 := testPrincipal{kind: "agent", name: "a2", project: "p1"}
	if r := tbl.Route(agentA2, "github"); r == nil || r.Secret != "GH_PROJ" {
		t.Fatalf("expected agent a2 to inherit project route, got %+v", r)
	}
	app := testPrincipal{kind: "application", name: "qits-dns", project: ""}
	if r := tbl.Route(app, "github"); r != nil {
		t.Fatalf("application must never inherit project route: %+v", r)
	}
	if sc := tbl.SelfCheckTarget("qits-egress-goservice"); sc == nil || sc.Host != "api.hetzner.cloud" {
		t.Fatalf("expected self-check target, got %+v", sc)
	}
	if hosts := tbl.HTTPSHosts(); len(hosts) != 2 {
		t.Fatalf("expected 2 HTTPS hosts, got %v", hosts)
	}
}

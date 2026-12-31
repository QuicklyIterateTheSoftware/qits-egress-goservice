package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/api"
	"qits.wohlben.eu/qits-egress-goservice/internal/apigen"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

const grantDoorPath = "/egress/api/grant-table"

type grantDoorEnv struct {
	*testkit.Env
	publisher string
}

func grantDoorStart(t *testing.T) *grantDoorEnv {
	t.Helper()
	env := testkit.Start(t, testkit.Options{})
	return &grantDoorEnv{
		Env:       env,
		publisher: env.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-deployments"}, map[string]any{"sub": "dev-qits-deployments"}),
	}
}

func (e *grantDoorEnv) caller(t *testing.T, sub string, roles ...string) string {
	return e.Idp.Mint(t, roles, map[string]any{"sub": sub})
}

// grantDoorTable is ProviderStates.TABLE at a version: one hetzner route for qits-edge.
func grantDoorTable(version int64) string {
	raw, _ := json.Marshal(map[string]any{
		"version": version,
		"routes": []map[string]any{{
			"principal": "application:qits-edge", "application": "qits-edge", "environment": "dev",
			"deployedVersion": "2026.1201.101010", "name": "hetzner", "target": "https://api.hetzner.cloud",
			"secret": "HETZNER_DNS", "inject": "bearer", "methods": []string{"GET"},
		}},
		"refused": []any{},
	})
	return string(raw)
}

type grantDoorApp string

func (a grantDoorApp) Kind() string      { return "application" }
func (a grantDoorApp) Project() string   { return "" }
func (a grantDoorApp) AllProjects() bool { return false }
func (a grantDoorApp) String() string    { return "application:" + string(a) }

type grantDoorProject string

func (p grantDoorProject) Kind() string      { return "project" }
func (p grantDoorProject) Project() string   { return string(p) }
func (p grantDoorProject) AllProjects() bool { return false }
func (p grantDoorProject) String() string    { return "project:" + string(p) }

func grantDoorStatus(t *testing.T, res *http.Response, body string, want int) {
	t.Helper()
	if res.StatusCode != want {
		t.Fatalf("status %d, want %d: %s", res.StatusCode, want, body)
	}
}

// GrantTableDoorTest.anAnonymousCallerIsUnauthenticated
func TestGrantTableDoorAnAnonymousCallerIsUnauthenticated(t *testing.T) {
	e := grantDoorStart(t)
	res, b := e.Request(t, http.MethodPut, grantDoorPath, "", grantDoorTable(10))
	grantDoorStatus(t, res, b, http.StatusUnauthorized)
	res, b = e.Request(t, http.MethodGet, grantDoorPath, "", "")
	grantDoorStatus(t, res, b, http.StatusUnauthorized)
}

// GrantTableDoorTest.theDeployersOwnClientPushes
func TestGrantTableDoorTheDeployersOwnClientPushes(t *testing.T) {
	e := grantDoorStart(t)
	res, b := e.Request(t, http.MethodPut, grantDoorPath, e.publisher, grantDoorTable(10))
	grantDoorStatus(t, res, b, http.StatusNoContent)
	held, err := e.Repo.HeldGrantTable(context.Background())
	if err != nil || held == nil || held.Version != 10 || held.ReceivedFrom != "application:qits-deployments" {
		t.Fatalf("held: %+v %v", held, err)
	}
	if cur := e.Grants.Current(); cur == nil || cur.Version != 10 {
		t.Fatal("the replica that took the push enforces it")
	}
}

// GrantTableDoorTest: anotherSystemClientIsRefused, theDeployersSubjectWithoutItsClientGroupIsRefused,
// aSystemCallerWithNoTokenIsRefused, theDeployerInAnotherEnvironmentIsRefused, anAdminOrAnAgentCannotPush.
func TestGrantTableDoorOnlyTheDeployersOwnClientPushes(t *testing.T) {
	e := grantDoorStart(t)
	refused := map[string]string{
		"another system client":         e.caller(t, "dev-qits-edge", "qits:system", "clients/dev-qits-edge"),
		"deployer without client group": e.caller(t, "dev-qits-deployments", "qits:system"),
		"deployer without system role":  e.caller(t, "dev-qits-deployments", "clients/dev-qits-deployments", "qits:admin"),
		"deployer of another env":       e.caller(t, "prod-qits-deployments", "qits:system", "clients/prod-qits-deployments"),
		"admin":                         e.caller(t, "person", "qits:admin"),
		"agent":                         e.caller(t, "agent", "qits:agent"),
	}
	for name, tok := range refused {
		res, b := e.Request(t, http.MethodPut, grantDoorPath, tok, grantDoorTable(10))
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: PUT %d, want 403: %s", name, res.StatusCode, b)
		}
	}
	res, b := e.Request(t, http.MethodPut, grantDoorPath, refused["another system client"], grantDoorTable(10))
	if !strings.Contains(b, "the grant table is pushed and read back by qits-deployments' own client only") {
		t.Fatalf("NOT_THE_PUBLISHER body: %d %s", res.StatusCode, b)
	}
	res, b = e.Request(t, http.MethodGet, grantDoorPath, refused["another system client"], "")
	grantDoorStatus(t, res, b, http.StatusForbidden)
	if held, _ := e.Repo.HeldGrantTable(context.Background()); held != nil {
		t.Fatalf("nothing stored: %+v", held)
	}
}

// GrantTableDoorTest.theSameVersionIsIdempotentAndAnOlderOneConflicts
func TestGrantTableDoorTheSameVersionIsIdempotentAndAnOlderOneConflicts(t *testing.T) {
	e := grantDoorStart(t)
	for _, step := range []struct {
		version int64
		status  int
	}{{20, 204}, {20, 204}, {19, 409}, {21, 204}} {
		res, b := e.Request(t, http.MethodPut, grantDoorPath, e.publisher, grantDoorTable(step.version))
		grantDoorStatus(t, res, b, step.status)
		if step.status == http.StatusConflict {
			var m map[string]any
			_ = json.Unmarshal([]byte(b), &m)
			if m["held"] != float64(20) {
				t.Fatalf("409 names the held version: %s", b)
			}
		}
	}
	held, _ := e.Repo.HeldGrantTable(context.Background())
	if held.Version != 21 || e.Grants.Current().Version != 21 {
		t.Fatalf("held %d, enforced %d", held.Version, e.Grants.Current().Version)
	}
}

// GrantTableDoorTest.aTableWithoutAVersionIsRefused
func TestGrantTableDoorATableWithoutAVersionIsRefused(t *testing.T) {
	e := grantDoorStart(t)
	for _, body := range []string{`{"routes":[],"refused":[]}`, `{"version":-1}`, `not json`, `{"version":"7"}`} {
		res, b := e.Request(t, http.MethodPut, grantDoorPath, e.publisher, body)
		grantDoorStatus(t, res, b, http.StatusBadRequest)
		if !strings.Contains(b, "a grant table carries a positive version") {
			t.Fatalf("400 body: %s", b)
		}
	}
}

// GrantTableDoorTest.noTableIsA404
func TestGrantTableDoorNoTableIsA404(t *testing.T) {
	e := grantDoorStart(t)
	res, b := e.Request(t, http.MethodGet, grantDoorPath, e.publisher, "")
	grantDoorStatus(t, res, b, http.StatusNotFound)
	if !strings.Contains(b, `"error":"no grant table is held"`) || e.Grants.Current() != nil {
		t.Fatalf("404 body: %s", b)
	}
}

// GrantTableDoorTest.theDeployerPeopleAndAgentsReadTheHeldTable
func TestGrantTableDoorTheDeployerPeopleAndAgentsReadTheHeldTable(t *testing.T) {
	e := grantDoorStart(t)
	res, b := e.Request(t, http.MethodPut, grantDoorPath, e.publisher, grantDoorTable(30))
	grantDoorStatus(t, res, b, http.StatusNoContent)
	readers := map[string]string{
		"publisher":   e.publisher,
		"admin":       e.caller(t, "person", "qits:admin"),
		"admin-agent": e.caller(t, "admin-agent", "qits:admin-agent"),
		"desk-admin":  e.caller(t, "desk", "qits:desk-admin"),
		"agent":       e.caller(t, "agent", "qits:agent"),
	}
	for name, tok := range readers {
		res, b := e.Request(t, http.MethodGet, grantDoorPath, tok, "")
		grantDoorStatus(t, res, b, http.StatusOK)
		var held apigen.HeldGrantTable
		if err := json.Unmarshal([]byte(b), &held); err != nil {
			t.Fatal(err)
		}
		if held.Version != 30 || held.ReceivedAt.IsZero() || time.Since(held.ReceivedAt) > time.Hour ||
			len(held.Routes) != 1 || held.Routes[0].Name != "hetzner" || *held.Routes[0].Secret != "HETZNER_DNS" ||
			held.Refused == nil || len(held.Refused) != 0 {
			t.Fatalf("%s read %s", name, b)
		}
	}
	if res, _ := e.Request(t, http.MethodGet, grantDoorPath, e.caller(t, "runner", "qits:target-runner"), ""); res.StatusCode != http.StatusForbidden {
		t.Fatalf("the runner reads no grant table: %d", res.StatusCode)
	}
}

// GrantTableDoorTest.aTableWithoutPrincipalsStillLoadsAndIsServedWithThem
func TestGrantTableDoorATableWithoutPrincipalsStillLoadsAndIsServedWithThem(t *testing.T) {
	e := grantDoorStart(t)
	old := `{"version":40,"routes":[{"application":"qits-edge","environment":"dev",` +
		`"deployedVersion":"2026.1201.101010","name":"hetzner","target":"https://api.hetzner.cloud",` +
		`"secret":"HETZNER_DNS","inject":"bearer","methods":["GET"]}],` +
		`"refused":[{"application":"qits-ci","deployedVersion":"1","reason":"bad"}]}`
	res, b := e.Request(t, http.MethodPut, grantDoorPath, e.publisher, old)
	grantDoorStatus(t, res, b, http.StatusNoContent)
	if r := e.Grants.Current().Route(grantDoorApp("qits-edge"), "hetzner"); r == nil || r.Host != "api.hetzner.cloud" {
		t.Fatalf("indexed under its application: %+v", r)
	}
	res, b = e.Request(t, http.MethodGet, grantDoorPath, e.caller(t, "person", "qits:admin"), "")
	grantDoorStatus(t, res, b, http.StatusOK)
	var held apigen.HeldGrantTable
	_ = json.Unmarshal([]byte(b), &held)
	if *held.Routes[0].Principal != "application:qits-edge" || *held.Routes[0].Application != "qits-edge" ||
		*held.Refused[0].Principal != "application:qits-ci" {
		t.Fatalf("served with principals: %s", b)
	}
	// The replica that did not take the push loads it from the store: see grants' index_refresh_test.go.
}

// GrantTableDoorTest.aProjectRouteIsHeldAndServedUnderItsPrincipal
func TestGrantTableDoorAProjectRouteIsHeldAndServedUnderItsPrincipal(t *testing.T) {
	e := grantDoorStart(t)
	table := `{"version":50,"routes":[{"principal":"project:p-1","application":null,"environment":null,` +
		`"deployedVersion":"0f1e2d3c4b5a","name":"portal","target":"https://portal.example.com",` +
		`"secret":"PROJECT_P_1_SESSION","inject":"cookie:sid","methods":["GET","HEAD"]}],` +
		`"refused":[{"principal":"project:p-2","application":null,"deployedVersion":"abc","reason":"unparsable"}]}`
	res, b := e.Request(t, http.MethodPut, grantDoorPath, e.publisher, table)
	grantDoorStatus(t, res, b, http.StatusNoContent)
	r := e.Grants.Current().Route(grantDoorProject("p-1"), "portal")
	if r == nil || r.InjectHeader != "Cookie" || r.InjectPrefix != "sid=" || r.Problem != "" {
		t.Fatalf("project route: %+v", r)
	}
	res, b = e.Request(t, http.MethodGet, grantDoorPath, e.caller(t, "person", "qits:admin"), "")
	grantDoorStatus(t, res, b, http.StatusOK)
	var m struct {
		Routes  []map[string]any `json:"routes"`
		Refused []map[string]any `json:"refused"`
	}
	_ = json.Unmarshal([]byte(b), &m)
	if m.Routes[0]["principal"] != "project:p-1" || m.Routes[0]["application"] != nil ||
		m.Routes[0]["inject"] != "cookie:sid" || m.Refused[0]["principal"] != "project:p-2" {
		t.Fatalf("served: %s", b)
	}
}

func TestGrantTableDoorAStoredTableThatIsNotAGrantTableIs500(t *testing.T) {
	e := grantDoorStart(t)
	if _, err := e.Repo.StoreGrantTable(context.Background(), 3, []byte(`{"routes":"not a list"}`), "x"); err != nil {
		t.Fatal(err)
	}
	res, b := e.Request(t, http.MethodGet, grantDoorPath, e.publisher, "")
	grantDoorStatus(t, res, b, http.StatusInternalServerError)
	if !strings.Contains(b, "corrupt grant table") {
		t.Fatalf("body: %s", b)
	}
}

// grantDoorExec runs SQL statements in the env's isolated schema.
func grantDoorExec(t *testing.T, pool *db.Pool, stmts ...string) {
	t.Helper()
	for _, s := range stmts {
		if _, err := pool.Exec(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

func TestManagementDoorsAnswer500WhenTheStoreFails(t *testing.T) {
	e := grantDoorStart(t)
	writer := e.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-workspaces"}, map[string]any{"sub": "dev-qits-workspaces"})
	login := doorLogin("sk-a", "sk-r", doorMillis(doorComfortable))
	grantDoorExec(t, e.Pool, "drop table egress_grant_table", "drop table egress_claude_credential")

	for _, c := range []struct {
		method, path, bearer, body, want string
	}{
		{http.MethodPut, grantDoorPath, e.publisher, grantDoorTable(1), "could not store grant table"},
		{http.MethodGet, grantDoorPath, e.publisher, "", "could not read grant table"},
		{http.MethodPut, doorCredentialPath + "?mode=adopt", writer, login, "could not check claude credential"},
		{http.MethodPut, doorCredentialPath + "?mode=replace", writer, login, "could not store claude credential"},
		{http.MethodGet, doorCredentialPath, writer, "", "could not read claude credential"},
	} {
		res, b := e.Request(t, c.method, c.path, c.bearer, c.body)
		if res.StatusCode != http.StatusInternalServerError || !strings.Contains(b, c.want) {
			t.Errorf("%s %s: %d %s, want 500 %q", c.method, c.path, res.StatusCode, b, c.want)
		}
	}
}

func TestClaudeCredentialDoorAdoptThatLosesARaceConflicts(t *testing.T) {
	e := grantDoorStart(t)
	writer := e.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-workspaces"}, map[string]any{"sub": "dev-qits-workspaces"})
	// A row inserted between the check and the adopt: the insert is silently skipped.
	grantDoorExec(t, e.Pool,
		`create function door_skip() returns trigger language plpgsql as $$ begin return null; end $$`,
		`create trigger door_skip before insert on egress_claude_credential for each row execute function door_skip()`)
	res, b := e.Request(t, http.MethodPut, doorCredentialPath+"?mode=adopt", writer, doorLogin("sk-a", "sk-r", doorMillis(doorComfortable)))
	if res.StatusCode != http.StatusConflict || !strings.Contains(b, `"held":true`) {
		t.Fatalf("adopt that inserted nothing: %d %s", res.StatusCode, b)
	}

	// An insert that fails outright is a 500.
	grantDoorExec(t, e.Pool,
		`create or replace function door_skip() returns trigger language plpgsql as $$ begin raise exception 'refused by test'; end $$`)
	res, b = e.Request(t, http.MethodPut, doorCredentialPath+"?mode=adopt", writer, doorLogin("sk-a", "sk-r", doorMillis(doorComfortable)))
	if res.StatusCode != http.StatusInternalServerError || !strings.Contains(b, "could not store claude credential") {
		t.Fatalf("adopt that failed: %d %s", res.StatusCode, b)
	}
}

// grantDoorAs injects claims as the ingress gate would, for a handler without a Validator.
func grantDoorAs(h http.Handler, c *auth.Claims) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c != nil {
			r = r.WithContext(auth.WithClaims(r.Context(), c))
		}
		h.ServeHTTP(w, r)
	})
}

func grantDoorDo(t *testing.T, h http.Handler, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr.Code, rr.Body.String()
}

// A Handler wired without a Validator, grant index or credential holder (as contract tests and
// partial wirings build it) still answers correctly.
func TestManagementHandlerWithoutOptionalDependencies(t *testing.T) {
	env := grantDoorStart(t)
	h := api.Handler{Repo: env.Repo, Publisher: "qits-deployments-client"}

	// No Validator, no claims: GET is unauthenticated, PUT is not the publisher.
	bare := api.New(h)
	if code, _ := grantDoorDo(t, bare, http.MethodGet, grantDoorPath, ""); code != http.StatusUnauthorized {
		t.Fatalf("GET without claims: %d", code)
	}
	if code, _ := grantDoorDo(t, bare, http.MethodPut, grantDoorPath, grantDoorTable(1)); code != http.StatusForbidden {
		t.Fatalf("PUT without claims: %d", code)
	}
	// No Probes: the started probe and the OpenAPI document are still served.
	if code, b := grantDoorDo(t, bare, http.MethodGet, "/egress/q/health/started", ""); code != http.StatusOK || !strings.Contains(b, `"status":"UP"`) {
		t.Fatalf("started: %d %s", code, b)
	}
	if code, b := grantDoorDo(t, bare, http.MethodGet, "/egress/q/openapi", ""); code != http.StatusOK || !strings.Contains(b, "/egress/api/grant-table") {
		t.Fatalf("openapi: %d %.80s", code, b)
	}
	if code, _ := grantDoorDo(t, bare, http.MethodGet, "/egress/api/forward", ""); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		t.Fatalf("no forward door is mounted without one: %d", code)
	}

	// A publisher outside any environment is recorded under its subject; no index to adopt into.
	pub := &auth.Claims{Groups: []string{"qits:system", "clients/qits-deployments-client"}}
	pub.Subject = "qits-deployments-client"
	asPub := grantDoorAs(bare, pub)
	if code, b := grantDoorDo(t, asPub, http.MethodPut, grantDoorPath, grantDoorTable(5)); code != http.StatusNoContent {
		t.Fatalf("PUT as publisher: %d %s", code, b)
	}
	held, _ := env.Repo.HeldGrantTable(context.Background())
	if held == nil || held.ReceivedFrom != "subject:qits-deployments-client" {
		t.Fatalf("received from: %+v", held)
	}
	if env.Grants.Current() != nil {
		t.Fatal("the env's own index was not given the table")
	}

	// No credential holder: a comfortable login is stored as is, a spent one cannot be refreshed.
	if code, b := grantDoorDo(t, bare, http.MethodPut, doorCredentialPath+"?mode=adopt", doorLogin("sk-a", "sk-r", doorMillis(doorComfortable))); code != http.StatusNoContent {
		t.Fatalf("adopt without a holder: %d %s", code, b)
	}
	if c, _ := env.Repo.HeldClaudeCredential(context.Background()); c == nil || c.Source != "hand-over -" {
		t.Fatalf("a caller without claims is recorded as -: %+v", c)
	}
	code, b := grantDoorDo(t, bare, http.MethodPut, doorCredentialPath+"?mode=replace", doorLogin("sk-a", "sk-r", nil))
	if code != http.StatusUnprocessableEntity || !strings.Contains(b, `"status":null`) {
		t.Fatalf("a spent login without a holder: %d %s", code, b)
	}
	code, b = grantDoorDo(t, bare, http.MethodGet, doorCredentialPath, "")
	if code != http.StatusOK || !strings.Contains(b, `"held":true`) || !strings.Contains(b, `"usable":true`) || !strings.Contains(b, `"scopes":["user:inference","user:profile"]`) {
		t.Fatalf("status without a holder: %d %s", code, b)
	}
}

func TestClaudeCredentialStatusWithoutScopesIsAnEmptyList(t *testing.T) {
	e := grantDoorStart(t)
	writer := e.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-workspaces"}, map[string]any{"sub": "dev-qits-workspaces"})
	body := `{"accessToken":"sk-a","refreshToken":"sk-r","expiresAt":` + jsonNum(doorComfortable) + `}`
	res, b := e.Request(t, http.MethodPut, doorCredentialPath+"?mode=replace", writer, body)
	grantDoorStatus(t, res, b, http.StatusNoContent)
	res, b = e.Request(t, http.MethodGet, doorCredentialPath, writer, "")
	grantDoorStatus(t, res, b, http.StatusOK)
	if !strings.Contains(b, `"scopes":[]`) || !strings.Contains(b, `"subscriptionType":null`) || !strings.Contains(b, `"refreshExpiresAt":null`) {
		t.Fatalf("status: %s", b)
	}
}

package testkit_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func kitPostForm(t *testing.T, u string, vals url.Values) (int, map[string]any) {
	t.Helper()
	res, err := http.PostForm(u, vals)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func kitPostJSON(t *testing.T, u, body string) (int, map[string]any) {
	t.Helper()
	res, err := http.Post(u, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func kitValidate(t *testing.T, idp *testkit.Idp, tok string) *auth.Claims {
	t.Helper()
	c, err := (&auth.Validator{IdpURL: idp.URL}).Validate(context.Background(), tok)
	if err != nil {
		t.Fatalf("a minted token validates against the fake IdP's discovery and JWKS: %v", err)
	}
	return c
}

// The fake IdP serves discovery and a JWKS that real validation accepts, and Mint signs with it.
func TestIdpDiscoveryJWKSAndMint(t *testing.T) {
	idp := testkit.NewIdp(t)
	res, err := http.Get(idp.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var disc map[string]string
	_ = json.NewDecoder(res.Body).Decode(&disc)
	res.Body.Close()
	if disc["issuer"] != idp.URL || disc["jwks_uri"] != idp.URL+"/jwks" || disc["token_endpoint"] != idp.URL+"/token" {
		t.Fatalf("discovery: %v", disc)
	}

	tok := idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "agent-7", "project": "p1"})
	c := kitValidate(t, idp, tok)
	if c.Subject != "agent-7" || !c.HasRole("qits:agent") || c.Issuer != idp.URL {
		t.Fatalf("claims: %+v", c)
	}
	if def := kitValidate(t, idp, idp.Mint(t, nil, nil)); def.Subject != "dev-qits-deployments" {
		t.Fatalf("the default subject is dev-qits-deployments: %q", def.Subject)
	}
	// A token from another IdP's key is refused.
	other := testkit.NewIdp(t)
	if _, err := (&auth.Validator{IdpURL: idp.URL}).Validate(context.Background(), other.Mint(t, nil, nil)); err == nil {
		t.Fatal("a token signed by another key must not validate")
	}
}

// client_credentials mints the service's own qits:system token.
func TestIdpClientCredentials(t *testing.T) {
	idp := testkit.NewIdp(t)
	status, body := kitPostForm(t, idp.URL+"/token", url.Values{"grant_type": {"client_credentials"}})
	if status != http.StatusOK || body["token_type"] != "Bearer" || body["expires_in"] != float64(3600) {
		t.Fatalf("client_credentials: %d %v", status, body)
	}
	c := kitValidate(t, idp, body["access_token"].(string))
	if c.Subject != "dev-qits-egress-goservice" || !c.HasRole("qits:system") || !c.HasRole("clients/dev-qits-egress-goservice") {
		t.Fatalf("client token: %+v", c)
	}
	if status, _ := kitPostForm(t, idp.URL+"/token", url.Values{"grant_type": {"password"}}); status != http.StatusBadRequest {
		t.Fatalf("an unknown grant type is 400: %d", status)
	}
}

// RFC 8693 token exchange: an exchanged qits:agent token acting for the egress client,
// refusable on demand, and counted.
func TestIdpTokenExchange(t *testing.T) {
	idp := testkit.NewIdp(t)
	exchange := url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token": {"caller-token"},
	}
	status, body := kitPostForm(t, idp.URL+"/token", exchange)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d %v", status, body)
	}
	c := kitValidate(t, idp, body["access_token"].(string))
	if c.Subject != "exchanged-subject" || !c.HasRole("qits:agent") || !strings.Contains(string(c.Act), "dev-qits-egress-goservice") {
		t.Fatalf("exchanged token: %+v act=%s", c, c.Act)
	}

	noSubject := url.Values{"grant_type": exchange["grant_type"]}
	if status, _ := kitPostForm(t, idp.URL+"/token", noSubject); status != http.StatusBadRequest {
		t.Fatalf("an exchange without a subject token is 400: %d", status)
	}
	idp.SetRefuseExchange(true)
	if status, _ := kitPostForm(t, idp.URL+"/token", exchange); status != http.StatusBadRequest {
		t.Fatalf("a refused exchange is 400: %d", status)
	}
	idp.SetRefuseExchange(false)
	if status, _ := kitPostForm(t, idp.URL+"/token", exchange); status != http.StatusOK {
		t.Fatalf("exchange after refusal is lifted: %d", status)
	}
	if got := idp.ExchangeCalls(); got != 4 {
		t.Fatalf("ExchangeCalls = %d, want 4", got)
	}
}

// Introspection answers a registered opaque token with its JWT, and 404 / 400 otherwise.
func TestIdpIntrospection(t *testing.T) {
	idp := testkit.NewIdp(t)
	jwt := idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "tok-agent"})
	idp.RegisterOpaque("qits_tok_x", jwt)
	status, body := kitPostJSON(t, idp.URL+"/api/tokens/introspect", `{"token":"qits_tok_x"}`)
	if status != http.StatusOK || body["accessToken"] != jwt || body["expiresIn"] != float64(3600) {
		t.Fatalf("introspect: %d %v", status, body)
	}
	if status, _ := kitPostJSON(t, idp.URL+"/api/tokens/introspect", `{"token":"qits_tok_unknown"}`); status != http.StatusNotFound {
		t.Fatalf("unknown token: %d", status)
	}
	if status, _ := kitPostJSON(t, idp.URL+"/api/tokens/introspect", `not json`); status != http.StatusBadRequest {
		t.Fatalf("bad body: %d", status)
	}
}

// The CA issues real leaves that chain to its pool, with fresh serials.
func TestCAIssuesVerifiableLeaves(t *testing.T) {
	ca := testkit.NewTestCA(t)
	if !ca.Cert.IsCA || !strings.Contains(string(ca.CertPEM), "BEGIN CERTIFICATE") {
		t.Fatalf("CA: %+v", ca.Cert.Subject)
	}
	a, err := ca.Issue(context.Background(), "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ca.Issue(context.Background(), "api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if a.Host != "api.example.com" || a.Serial == b.Serial || !a.NotAfter.After(time.Now().Add(time.Hour)) {
		t.Fatalf("leaves: %v %v", a, b)
	}
	leaf, err := x509.ParseCertificate(a.Cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "api.example.com", Roots: ca.Pool}); err != nil {
		t.Fatalf("the leaf chains to the CA: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "other.example.com", Roots: ca.Pool}); err == nil {
		t.Fatal("the leaf names only its host")
	}
}

// Database gives each test its own migrated schema.
func TestDatabaseIsIsolatedAndMigrated(t *testing.T) {
	ctx := context.Background()
	a, b := testkit.Database(t), testkit.Database(t)
	var schemaA, schemaB string
	if err := a.QueryRow(ctx, "select current_schema()").Scan(&schemaA); err != nil {
		t.Fatal(err)
	}
	if err := b.QueryRow(ctx, "select current_schema()").Scan(&schemaB); err != nil {
		t.Fatal(err)
	}
	if schemaA == schemaB || !strings.HasPrefix(schemaA, "t_") {
		t.Fatalf("schemas %q and %q", schemaA, schemaB)
	}
	if _, err := a.Exec(ctx, `insert into egress_grant_table values ('egress', 1, '{}', now(), 'x')`); err != nil {
		t.Fatalf("the schema is migrated: %v", err)
	}
	var n int
	if err := b.QueryRow(ctx, "select count(*) from egress_grant_table").Scan(&n); err != nil || n != 0 {
		t.Fatalf("the other schema sees nothing: n=%d err=%v", n, err)
	}
}

// Start boots the management API behind the ingress gate, the proxy listeners, and wires the
// fake IdP, Claude token endpoint and CA as documented.
func TestStartBootsTheService(t *testing.T) {
	env := testkit.Start(t, testkit.Options{PlatformOrigin: "https://{label}.qits.other.test"})
	ctx := context.Background()

	res, body := env.Request(t, http.MethodGet, "/egress/q/health/ready", "", "")
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "UP") {
		t.Fatalf("ready: %d %s", res.StatusCode, body)
	}
	if res, _ := env.Request(t, http.MethodGet, "/egress/api/grant-table", "", ""); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the gate is in front: %d", res.StatusCode)
	}

	// The handler's publisher is the deployer's client in env dev; Request sends JSON bodies.
	pub := env.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-deployments"}, map[string]any{"sub": "dev-qits-deployments"})
	table := `{"version":3,"routes":[{"principal":"project:p","name":"api","target":"platform:projects","methods":["GET"]}],"refused":[]}`
	if res, b := env.Request(t, http.MethodPut, "/egress/api/grant-table", pub, table); res.StatusCode != http.StatusNoContent {
		t.Fatalf("push: %d %s", res.StatusCode, b)
	}
	if env.Handler.Publisher != "dev-qits-deployments" || env.Handler.Environment != "dev" {
		t.Fatalf("handler: %+v", env.Handler)
	}
	held, err := env.Repo.HeldGrantTable(ctx)
	if err != nil || held == nil || held.Version != 3 {
		t.Fatalf("Repo is the env's store: %+v %v", held, err)
	}
	var one int
	if err := env.Pool.QueryRow(ctx, "select count(*) from egress_grant_table").Scan(&one); err != nil || one != 1 {
		t.Fatalf("Pool is the env's database: %d %v", one, err)
	}
	r := env.Grants.Current().Route(kitProject("p"), "api")
	if r == nil || r.Host != "projects.qits.other.test" {
		t.Fatalf("the grant index uses Options.PlatformOrigin: %+v", r)
	}

	// The default fake Claude token endpoint rotates any refresh token.
	out := env.ClaudeCreds.RefreshUnstored(ctx, "any-refresh-token")
	if !out.Rotation.Succeeded() || out.Rotation.AccessToken != "rotated-access-token" ||
		*out.Rotation.RefreshToken != "rotated-refresh-token" || *out.Rotation.Scopes != "user:inference" ||
		out.Rotation.ExpiresAt.Before(time.Now().Add(time.Hour)) {
		t.Fatalf("fake Claude endpoint: %+v", out)
	}
	if env.ClaudeCreds.RefreshMargin() != time.Hour {
		t.Fatalf("refresh margin: %v", env.ClaudeCreds.RefreshMargin())
	}

	// Leaves come from the env's CA.
	leaf, err := env.Leaves.IssueNow(ctx, "api.example.com")
	if err != nil {
		t.Fatalf("leaf: %v", err)
	}
	if env.Leaves.LeafFor("api.example.com") == nil {
		t.Fatal("the issued leaf is held")
	}
	parsed, _ := x509.ParseCertificate(leaf.Cert.Certificate[0])
	if _, err := parsed.Verify(x509.VerifyOptions{DNSName: "api.example.com", Roots: env.CA.Pool}); err != nil {
		t.Fatalf("the leaf chains to env.CA: %v", err)
	}

	// The proxy listener is up and answers on its own.
	if env.Proxy.ProxyPort() == 0 || env.Proxy.InterceptionPort() == 0 {
		t.Fatalf("proxy ports: %d %d", env.Proxy.ProxyPort(), env.Proxy.InterceptionPort())
	}
	pres, err := http.Get("http://127.0.0.1:" + itoa(env.Proxy.ProxyPort()) + "/x")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, pres.Body)
	pres.Body.Close()
	if pres.StatusCode != http.StatusUnauthorized {
		t.Fatalf("proxy without a caller: %d", pres.StatusCode)
	}
}

func TestStartUsesTheGivenClaudeEndpointAndClock(t *testing.T) {
	fixed := time.Date(2030, 6, 1, 12, 0, 0, 0, time.UTC)
	env := testkit.Start(t, testkit.Options{ClaudeTokenURL: "http://127.0.0.1:1/v1/oauth/token", Now: func() time.Time { return fixed }})
	if !env.ClaudeCreds.Now().Equal(fixed) {
		t.Fatalf("Now: %v", env.ClaudeCreds.Now())
	}
	out := env.ClaudeCreds.RefreshUnstored(context.Background(), "r")
	if out.Rotation.Succeeded() {
		t.Fatal("an unreachable Claude endpoint cannot rotate")
	}
}

type kitProject string

func (p kitProject) Kind() string      { return "project" }
func (p kitProject) Project() string   { return string(p) }
func (p kitProject) AllProjects() bool { return false }
func (p kitProject) String() string    { return "project:" + string(p) }

func itoa(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

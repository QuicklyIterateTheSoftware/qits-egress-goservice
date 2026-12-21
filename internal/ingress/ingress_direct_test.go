package ingress_test

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-egress-goservice/internal/ingress"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestWrapRefusesAnOpenMode(t *testing.T) {
	for name, gate := range map[string]*auth.Normalizer{
		"no gate":      nil,
		"no validator": {},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				rec := recover()
				if rec == nil || !strings.Contains(rec.(string), "there is no open mode") {
					t.Fatalf("expected the open-mode panic, got %v", rec)
				}
			}()
			ingress.Wrap(http.NotFoundHandler(), ingress.Options{Gate: gate})
		})
	}
}

func directGet(t *testing.T, env *testkit.Env, path string, header map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, env.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res
}

// DirectIngressTest.anAnonymousCallIsRefusedByTheGateOnBothPorts (the plain port; the TLS port
// is covered by the root package's run test).
func TestDirectIngressAnAnonymousCallIsRefusedByTheGate(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	authority := strings.TrimPrefix(env.URL, "http://")
	for _, path := range []string{"/egress/api/grant-table", "/egress/api/claude-credential", "/egress/api/forward"} {
		res := directGet(t, env, path, nil)
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: status %d, want 401", path, res.StatusCode)
		}
		challenges := res.Header.Values("WWW-Authenticate")
		if len(challenges) != 2 || !strings.HasPrefix(challenges[0], "Bearer ") ||
			challenges[1] != `Basic realm="`+authority+`"` {
			t.Fatalf("%s: the gate's challenge is Bearer, then Basic; got %q", path, challenges)
		}
	}
}

// DirectIngressTest.healthStaysOpenForTheDeployersProbe
func TestDirectIngressHealthStaysOpenForTheDeployersProbe(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	for path, want := range map[string]int{
		"/egress/q/health/live":    http.StatusOK,
		"/egress/q/health/ready":   http.StatusOK,
		"/egress/q/health/started": http.StatusOK,
		"/egress/q/metrics":        http.StatusUnauthorized,
		"/egress/q/openapi":        http.StatusUnauthorized,
	} {
		if got := directGet(t, env, path, nil).StatusCode; got != want {
			t.Errorf("%s: status %d, want %d", path, got, want)
		}
	}
	if got := directGet(t, env, "/egress/q/health/../../api/grant-table", nil).StatusCode; got != http.StatusUnauthorized && got != http.StatusBadRequest {
		t.Errorf("a dot-segment path never reaches the API anonymously: %d", got)
	}
}

// DirectIngressTest.aPlatformBearerReachesTheApi
func TestDirectIngressAPlatformBearerReachesTheAPI(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	tok := env.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-deployments"}, map[string]any{"sub": "dev-qits-deployments"})
	if got := directGet(t, env, "/egress/api/grant-table", map[string]string{"Authorization": "Bearer " + tok}).StatusCode; got != http.StatusNotFound {
		t.Fatalf("past the gate, no table is held: %d", got)
	}
	foreign := env.Idp.Mint(t, []string{"qits:system"}, map[string]any{"aud": "dev-qits-ci"})
	if got := directGet(t, env, "/egress/api/grant-table", map[string]string{"Authorization": "Bearer " + foreign}).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("a token for another audience is refused: %d", got)
	}
}

// DirectIngressTest.aCommissionedTokenIsIntrospectedByTheGate
func TestDirectIngressACommissionedTokenIsIntrospectedByTheGate(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	jwt := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "tok-agent"})
	env.Idp.RegisterOpaque("qits_tok_from-a-workspace", jwt)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("token:qits_tok_from-a-workspace"))
	if got := directGet(t, env, "/egress/api/grant-table", map[string]string{"Authorization": basic}).StatusCode; got != http.StatusNotFound {
		t.Fatalf("the commissioned token reaches the API: %d", got)
	}
	unknown := "Basic " + base64.StdEncoding.EncodeToString([]byte("token:qits_tok_unknown"))
	if got := directGet(t, env, "/egress/api/grant-table", map[string]string{"Authorization": unknown}).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("an unknown commissioned token is refused: %d", got)
	}
}

// DirectIngressTest.theLandingPagesPreflightIsAnswered
func TestDirectIngressTheLandingPagesPreflightIsAnswered(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	req, _ := http.NewRequest(http.MethodOptions, env.URL+"/egress/api/grant-table", nil)
	req.Header.Set("Origin", "https://qits.example.test")
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "authorization")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent ||
		res.Header.Get("Access-Control-Allow-Origin") != "https://qits.example.test" ||
		!strings.Contains(strings.ToLower(res.Header.Get("Access-Control-Allow-Headers")), "authorization") {
		t.Fatalf("preflight: %d %v", res.StatusCode, res.Header)
	}
}

// DirectIngressTest.theProxyListenerKeepsItsOwnCallerCheck
func TestDirectIngressTheProxyListenerKeepsItsOwnCallerCheck(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	u := url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(env.Proxy.ProxyPort()), Path: "/suite/v1"}
	res, err := http.Get(u.String())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", res.StatusCode)
	}
	if got := res.Header.Values("WWW-Authenticate"); len(got) != 1 || got[0] != `Bearer realm="qits-egress"` {
		t.Fatalf("not the gate's challenge: %q", got)
	}
	if !strings.Contains(string(body), "error") {
		t.Fatalf("body: %s", body)
	}
}

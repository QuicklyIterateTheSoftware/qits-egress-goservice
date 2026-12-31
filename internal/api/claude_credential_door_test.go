package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

const (
	doorAccess  = "sk-ant-oat01-door-access-4b1c"
	doorRefresh = "sk-ant-ort01-door-refresh-9e2a"
	// doorComfortable is 2030-01-01T00:00:00Z: never refreshed at the door.
	doorComfortable    int64 = 1893456000000
	doorRotatedAccess        = "sk-ant-oat01-door-rotated-access"
	doorRotatedRefresh       = "sk-ant-ort01-door-rotated-refresh"
	doorRotatedScopes        = "user:inference user:profile user:sessions"
	doorCredentialPath       = "/egress/api/claude-credential"
)

// doorClaude is the Claude token endpoint ClaudeCredentialDoorTest's SuiteIdp plays.
type doorClaude struct {
	answer      atomic.Int32
	calls       atomic.Int32
	mu          sync.Mutex
	lastRefresh string
	// refreshExpiresIn is answered as refresh_token_expires_in when positive.
	refreshExpiresIn atomic.Int64
}

func (c *doorClaude) last() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastRefresh
}

func doorClaudeServer(t *testing.T) (*doorClaude, string) {
	t.Helper()
	c := &doorClaude{}
	c.answer.Store(200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.calls.Add(1)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		c.mu.Lock()
		c.lastRefresh = body["refresh_token"]
		c.mu.Unlock()
		if st := int(c.answer.Load()); st != 200 {
			w.WriteHeader(st)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		answer := map[string]any{
			"access_token":  doorRotatedAccess,
			"refresh_token": doorRotatedRefresh,
			"expires_in":    8 * 3600,
			"scope":         doorRotatedScopes,
		}
		if s := c.refreshExpiresIn.Load(); s > 0 {
			answer["refresh_token_expires_in"] = s
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(srv.Close)
	return c, srv.URL + "/v1/oauth/token"
}

// doorEnv is a booted service plus every body a door answered, swept for tokens at cleanup
// (ClaudeCredentialDoorTest.noTokenInAnyBody).
type doorEnv struct {
	*testkit.Env
	claude *doorClaude
	runner string
	mu     sync.Mutex
	bodies []string
}

func doorStart(t *testing.T) *doorEnv {
	t.Helper()
	c, url := doorClaudeServer(t)
	e := &doorEnv{Env: testkit.Start(t, testkit.Options{ClaudeTokenURL: url}), claude: c}
	e.runner = e.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-workspaces"}, map[string]any{"sub": "dev-qits-workspaces"})
	t.Cleanup(func() {
		for _, b := range e.bodies {
			for _, secret := range []string{doorAccess, doorRefresh, "door-access", "door-refresh", doorRotatedAccess, doorRotatedRefresh} {
				if strings.Contains(b, secret) {
					t.Errorf("a door body carries %q: %s", secret, b)
				}
			}
		}
	})
	return e
}

func (e *doorEnv) caller(t *testing.T, sub, role string) string {
	return e.Idp.Mint(t, []string{role}, map[string]any{"sub": sub})
}

func (e *doorEnv) put(t *testing.T, bearer, mode, body string) (*http.Response, string) {
	t.Helper()
	path := doorCredentialPath
	if mode != "" {
		path += "?mode=" + mode
	}
	res, b := e.Request(t, http.MethodPut, path, bearer, body)
	e.mu.Lock()
	e.bodies = append(e.bodies, b)
	e.mu.Unlock()
	return res, b
}

func (e *doorEnv) get(t *testing.T, bearer string) (*http.Response, map[string]any) {
	t.Helper()
	res, b := e.Request(t, http.MethodGet, doorCredentialPath, bearer, "")
	e.mu.Lock()
	e.bodies = append(e.bodies, b)
	e.mu.Unlock()
	var out map[string]any
	if res.StatusCode == http.StatusOK {
		if err := json.Unmarshal([]byte(b), &out); err != nil {
			t.Fatalf("status body: %v %s", err, b)
		}
	}
	return res, out
}

func (e *doorEnv) held(t *testing.T) *store.ClaudeCredential {
	t.Helper()
	c, err := e.Repo.HeldClaudeCredential(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func doorLogin(access, refresh string, expiresAt *int64) string {
	m := map[string]any{
		"accessToken":      access,
		"refreshToken":     refresh,
		"expiresAt":        expiresAt,
		"scopes":           []string{"user:inference", "user:profile"},
		"subscriptionType": "max",
		"rateLimitTier":    "tier-x",
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}

func doorMillis(v int64) *int64 { return &v }

func doorAgo(d time.Duration) *int64 { return doorMillis(time.Now().Add(-d).UnixMilli()) }

func doorExpect(t *testing.T, res *http.Response, body string, status int) {
	t.Helper()
	if res.StatusCode != status {
		t.Fatalf("status %d, want %d: %s", res.StatusCode, status, body)
	}
}

func doorJSON(t *testing.T, body string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("not JSON: %s", body)
	}
	return m
}

// ClaudeCredentialDoorTest.anAnonymousCallerIsUnauthenticated + onlyTheRunnerWrites
func TestClaudeCredentialDoorOnlyTheRunnerWrites(t *testing.T) {
	e := doorStart(t)
	res, b := e.put(t, "", "adopt", doorLogin(doorAccess, doorRefresh, doorMillis(doorComfortable)))
	doorExpect(t, res, b, http.StatusUnauthorized)
	if res, _ := e.get(t, ""); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous GET: %d", res.StatusCode)
	}
	for _, role := range []string{"qits:agent", "qits:system", "qits:admin", "qits:desk-admin", "qits:target-runner"} {
		res, b := e.put(t, e.caller(t, "someone", role), "replace", doorLogin(doorAccess, doorRefresh, doorMillis(doorComfortable)))
		doorExpect(t, res, b, http.StatusForbidden)
	}
	if e.held(t) != nil {
		t.Fatal("nothing was stored")
	}
}

// ClaudeCredentialDoorTest.adoptStoresWhenNothingIsHeldAndConflictsAfter + aComfortableLoginIsStoredWithoutACall
func TestClaudeCredentialDoorAdoptStoresWhenNothingIsHeldAndConflictsAfter(t *testing.T) {
	e := doorStart(t)
	res, b := e.put(t, e.runner, "adopt", doorLogin(doorAccess, doorRefresh, doorMillis(doorComfortable)))
	doorExpect(t, res, b, http.StatusNoContent)
	if e.claude.calls.Load() != 0 {
		t.Fatal("a comfortable login is stored without a refresh call")
	}
	held := e.held(t)
	if held.AccessToken != doorAccess || held.RefreshToken != doorRefresh || !held.ExpiresAt.Equal(time.UnixMilli(doorComfortable)) ||
		held.Scopes != "user:inference user:profile" || held.Source != "hand-over dev-qits-workspaces" ||
		*held.SubscriptionType != "max" || *held.RateLimitTier != "tier-x" {
		t.Fatalf("unexpected held login: %+v", held)
	}
	if cur := e.ClaudeCreds.Current(); cur == nil || cur.AccessToken != doorAccess {
		t.Fatal("this replica swaps it in at once")
	}

	res, b = e.put(t, e.runner, "adopt", doorLogin("sk-other-access", "sk-other-refresh", doorMillis(doorComfortable)))
	doorExpect(t, res, b, http.StatusConflict)
	if doorJSON(t, b)["held"] != true {
		t.Fatalf("409 body: %s", b)
	}
	if e.held(t).AccessToken != doorAccess {
		t.Fatal("the first adoption stays")
	}
}

// ClaudeCredentialDoorTest.replaceAlwaysStores
func TestClaudeCredentialDoorReplaceAlwaysStores(t *testing.T) {
	e := doorStart(t)
	res, b := e.put(t, e.runner, "adopt", doorLogin("sk-first-access", "sk-first-refresh", doorMillis(doorComfortable)))
	doorExpect(t, res, b, http.StatusNoContent)
	res, b = e.put(t, e.runner, "replace", doorLogin(doorAccess, doorRefresh, doorMillis(doorComfortable)))
	doorExpect(t, res, b, http.StatusNoContent)
	held := e.held(t)
	if held.AccessToken != doorAccess || held.Source != "sign-in dev-qits-workspaces" || held.LastRefreshError != nil {
		t.Fatalf("replaced: %+v", held)
	}
	if e.ClaudeCreds.Current().RefreshToken != doorRefresh {
		t.Fatal("the replica holds the replacement")
	}
}

// ClaudeCredentialDoorTest.aPlaceholderOrAnIncompleteLoginIsRefused
func TestClaudeCredentialDoorAPlaceholderOrAnIncompleteLoginIsRefused(t *testing.T) {
	e := doorStart(t)
	comfortable := doorMillis(doorComfortable)
	cases := []struct {
		mode, body, wantError string
	}{
		{"adopt", doorLogin(claude.Placeholder, doorRefresh, comfortable), "the placeholder is not a login"},
		{"replace", doorLogin(doorAccess, claude.Placeholder, comfortable), "the placeholder is not a login"},
		{"replace", doorLogin(doorAccess, "", comfortable), "accessToken and refreshToken are required"},
		{"replace", `{"accessToken":"` + doorAccess + `"}`, "accessToken and refreshToken are required"},
		{"replace", `{"accessToken":"  ","refreshToken":"x"}`, "accessToken and refreshToken are required"},
		{"", doorLogin(doorAccess, doorRefresh, comfortable), "mode is adopt or replace"},
		{"steal", doorLogin(doorAccess, doorRefresh, comfortable), "mode is adopt or replace"},
		{"adopt", "", "the body is the claudeAiOauth object"},
		{"adopt", "   ", "the body is the claudeAiOauth object"},
		{"adopt", `["not","an","object"]`, "the body is the claudeAiOauth object"},
	}
	for _, c := range cases {
		res, b := e.put(t, e.runner, c.mode, c.body)
		doorExpect(t, res, b, http.StatusBadRequest)
		if got := doorJSON(t, b)["error"]; got != c.wantError {
			t.Errorf("mode=%q body=%q: error %q, want %q", c.mode, c.body, got, c.wantError)
		}
	}
	if e.held(t) != nil {
		t.Fatal("nothing stored")
	}
}

// ClaudeCredentialDoorTest.theStatusIsReadByAgentsServicesAdminsAndTheRunner
func TestClaudeCredentialDoorTheStatusIsReadByAgentsServicesAdminsAndTheRunner(t *testing.T) {
	e := doorStart(t)
	res, status := e.get(t, e.caller(t, "agent", "qits:agent"))
	if res.StatusCode != http.StatusOK || status["held"] != false || status["usable"] != false || status["expiresAt"] != nil {
		t.Fatalf("empty status: %d %v", res.StatusCode, status)
	}
	refreshExp := doorComfortable + 86400000
	body := doorLogin(doorAccess, doorRefresh, doorMillis(doorComfortable))
	body = strings.Replace(body, `"expiresAt"`, `"refreshTokenExpiresAt":`+jsonNum(refreshExp)+`,"expiresAt"`, 1)
	r, b := e.put(t, e.runner, "adopt", body)
	doorExpect(t, r, b, http.StatusNoContent)
	for _, role := range []string{"qits:agent", "qits:system", "qits:admin", "qits:target-runner"} {
		res, status := e.get(t, e.caller(t, "reader", role))
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", role, res.StatusCode)
		}
		want := map[string]any{
			"held": true, "usable": true, "expiresAt": "2030-01-01T00:00:00Z",
			"refreshExpiresAt": "2030-01-02T00:00:00Z", "subscriptionType": "max", "rateLimitTier": "tier-x",
			"source": "hand-over dev-qits-workspaces", "lastRefreshError": nil, "lastRefreshAt": nil,
		}
		for k, v := range want {
			if status[k] != v {
				t.Errorf("%s: %s = %v, want %v", role, k, status[k], v)
			}
		}
		scopes, _ := json.Marshal(status["scopes"])
		if string(scopes) != `["user:inference","user:profile"]` {
			t.Errorf("%s: scopes = %s", role, scopes)
		}
		if _, ok := status["updatedAt"].(string); !ok {
			t.Errorf("%s: updatedAt missing: %v", role, status["updatedAt"])
		}
	}
	if res, _ := e.get(t, e.caller(t, "desk", "qits:desk-admin")); res.StatusCode != http.StatusForbidden {
		t.Fatalf("desk-admin reads no claude status: %d", res.StatusCode)
	}
}

func jsonNum(v int64) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

// ClaudeCredentialDoorTest.anExpiredHandOverIsRefreshedAndTheRotatedPairStored
func TestClaudeCredentialDoorAnExpiredHandOverIsRefreshedAndTheRotatedPairStored(t *testing.T) {
	e := doorStart(t)
	res, b := e.put(t, e.runner, "adopt", doorLogin(doorAccess, doorRefresh, doorAgo(30*24*time.Hour)))
	doorExpect(t, res, b, http.StatusNoContent)
	if e.claude.calls.Load() != 1 || e.claude.last() != doorRefresh {
		t.Fatalf("refreshed once, first, with the handed-over refresh token: calls=%d", e.claude.calls.Load())
	}
	held := e.held(t)
	if held.AccessToken != doorRotatedAccess || held.RefreshToken != doorRotatedRefresh {
		t.Fatal("never the stale token: the rotated pair is stored")
	}
	if !held.ExpiresAt.After(time.Now().Add(7*time.Hour)) || held.Scopes != doorRotatedScopes ||
		held.Source != "hand-over dev-qits-workspaces" || held.LastRefreshError != nil {
		t.Fatalf("unexpected held login: %+v", held)
	}
	if cur := e.ClaudeCreds.Current(); cur == nil || cur.AccessToken != doorRotatedAccess || !e.ClaudeCreds.Usable() {
		t.Fatal("the replica holds the rotated login")
	}
}

func TestClaudeCredentialDoorARefreshedHandOverStoresTheRefreshExpiryItIsGiven(t *testing.T) {
	e := doorStart(t)
	body := strings.Replace(doorLogin(doorAccess, doorRefresh, doorAgo(time.Hour)),
		`"expiresAt"`, `"refreshTokenExpiresAt":`+jsonNum(doorComfortable)+`,"expiresAt"`, 1)

	res, b := e.put(t, e.runner, "replace", body)
	doorExpect(t, res, b, http.StatusNoContent)
	if got := e.held(t).RefreshExpiresAt; got == nil || !got.Equal(time.UnixMilli(doorComfortable)) {
		t.Fatalf("no expiry answered: the body's is stored, got %v", got)
	}

	e.claude.refreshExpiresIn.Store(30 * 24 * 3600)
	before := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Microsecond)
	res, b = e.put(t, e.runner, "replace", body)
	doorExpect(t, res, b, http.StatusNoContent)
	after := time.Now().Add(30 * 24 * time.Hour)
	if got := e.held(t).RefreshExpiresAt; got == nil || got.Before(before) || got.After(after) {
		t.Fatalf("the answered expiry is stored, got %v, want between %v and %v", got, before, after)
	}
	if e.claude.calls.Load() != 2 {
		t.Fatalf("two refresh calls, got %d", e.claude.calls.Load())
	}
}

// ClaudeCredentialDoorTest.aLoginWithinTheMarginOrWithoutAnExpiryIsRefreshedToo
func TestClaudeCredentialDoorALoginWithinTheMarginOrWithoutAnExpiryIsRefreshedToo(t *testing.T) {
	e := doorStart(t)
	res, b := e.put(t, e.runner, "replace", doorLogin(doorAccess, doorRefresh, doorMillis(time.Now().Add(10*time.Minute).UnixMilli())))
	doorExpect(t, res, b, http.StatusNoContent)
	if e.held(t).AccessToken != doorRotatedAccess {
		t.Fatal("a login within the margin is refreshed")
	}
	res, b = e.put(t, e.runner, "replace", doorLogin(doorAccess, doorRefresh, nil))
	doorExpect(t, res, b, http.StatusNoContent)
	if e.held(t).AccessToken != doorRotatedAccess {
		t.Fatal("a login without an expiry is refreshed")
	}
	if e.claude.calls.Load() != 2 {
		t.Fatalf("two refresh calls, got %d", e.claude.calls.Load())
	}
}

// ClaudeCredentialDoorTest.anExpiredHandOverThatCannotBeRefreshedIsNotStored
func TestClaudeCredentialDoorAnExpiredHandOverThatCannotBeRefreshedIsNotStored(t *testing.T) {
	e := doorStart(t)
	e.claude.answer.Store(400)
	res, b := e.put(t, e.runner, "adopt", doorLogin(doorAccess, doorRefresh, doorAgo(30*24*time.Hour)))
	doorExpect(t, res, b, http.StatusUnprocessableEntity)
	m := doorJSON(t, b)
	if m["error"] != "login cannot be refreshed" || m["status"] != float64(400) {
		t.Fatalf("422 body: %s", b)
	}
	if e.held(t) != nil || e.ClaudeCreds.Current() != nil {
		t.Fatal("nothing stored")
	}
	if _, status := e.get(t, e.caller(t, "agent", "qits:agent")); status["held"] != false {
		t.Fatalf("status after a refused hand-over: %v", status)
	}
}

// ClaudeCredentialDoorTest.adoptWhileHeldConflictsBeforeAnyRefresh
func TestClaudeCredentialDoorAdoptWhileHeldConflictsBeforeAnyRefresh(t *testing.T) {
	e := doorStart(t)
	res, b := e.put(t, e.runner, "adopt", doorLogin(doorAccess, doorRefresh, doorMillis(doorComfortable)))
	doorExpect(t, res, b, http.StatusNoContent)
	res, b = e.put(t, e.runner, "adopt", doorLogin("sk-other-access", "sk-other-refresh", doorAgo(30*24*time.Hour)))
	doorExpect(t, res, b, http.StatusConflict)
	if e.claude.calls.Load() != 0 {
		t.Fatal("no refresh for a login not stored")
	}
	if e.held(t).AccessToken != doorAccess {
		t.Fatal("the held login stays")
	}
}

// ClaudeCredentialDoorTest.anExpiredReplaceThatCannotBeRefreshedLeavesTheHeldOneUntouched
func TestClaudeCredentialDoorAnExpiredReplaceThatCannotBeRefreshedLeavesTheHeldOneUntouched(t *testing.T) {
	e := doorStart(t)
	res, b := e.put(t, e.runner, "adopt", doorLogin(doorAccess, doorRefresh, doorMillis(doorComfortable)))
	doorExpect(t, res, b, http.StatusNoContent)
	before := e.held(t)
	e.claude.answer.Store(400)
	res, b = e.put(t, e.runner, "replace", doorLogin("sk-other-access", "sk-other-refresh", doorAgo(2*time.Hour)))
	doorExpect(t, res, b, http.StatusUnprocessableEntity)
	if m := doorJSON(t, b); m["error"] != "login cannot be refreshed" || m["status"] != float64(400) {
		t.Fatalf("422 body: %s", b)
	}
	after := e.held(t)
	if after.AccessToken != doorAccess || after.RefreshToken != doorRefresh || !after.ExpiresAt.Equal(before.ExpiresAt) ||
		after.Source != before.Source || !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("the held login was touched: before=%+v after=%+v", before, after)
	}
}

// doorHoldADeadLogin stores a login that expired an hour ago and whose refresh failed: held, not usable.
func doorHoldADeadLogin(t *testing.T, e *doorEnv) *store.ClaudeCredential {
	t.Helper()
	ctx := context.Background()
	if err := e.Repo.ReplaceClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken: doorAccess, RefreshToken: doorRefresh, ExpiresAt: time.Now().Add(-time.Hour),
		Scopes: "user:inference", SubscriptionType: strp("max"), RateLimitTier: strp("tier-x"), Source: "hand-over t",
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.ClaudeCreds.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if !e.ClaudeCreds.Usable() {
		t.Fatal("expired, but no refresh tried yet: usable")
	}
	e.claude.answer.Store(400)
	if res, err := e.ClaudeCreds.RefreshIfDue(ctx); err != nil || res != store.RefreshFailed {
		t.Fatalf("refresh of a dead login: %v %v", res, err)
	}
	if e.ClaudeCreds.Usable() {
		t.Fatal("held, but dead")
	}
	return e.held(t)
}

func strp(s string) *string { return &s }

// ClaudeCredentialDoorTest.adoptReplacesAHeldLoginThatCannotBeUsed
func TestClaudeCredentialDoorAdoptReplacesAHeldLoginThatCannotBeUsed(t *testing.T) {
	e := doorStart(t)
	doorHoldADeadLogin(t, e)
	e.claude.answer.Store(200)
	calls := e.claude.calls.Load()
	res, b := e.put(t, e.runner, "adopt", doorLogin("sk-live-access", "sk-live-refresh", doorMillis(doorComfortable)))
	doorExpect(t, res, b, http.StatusNoContent)
	if e.claude.calls.Load() != calls {
		t.Fatal("a comfortable hand-over makes no call")
	}
	held := e.held(t)
	if held.AccessToken != "sk-live-access" || held.RefreshToken != "sk-live-refresh" ||
		held.Source != "hand-over dev-qits-workspaces" || held.LastRefreshError != nil || !e.ClaudeCreds.Usable() {
		t.Fatalf("the dead login is replaced: %+v", held)
	}
	if _, status := e.get(t, e.caller(t, "agent", "qits:agent")); status["held"] != true || status["usable"] != true {
		t.Fatalf("status: %v", status)
	}
}

// ClaudeCredentialDoorTest.anExpiredAdoptOverADeadLoginThatCannotBeRefreshedLeavesItUntouched
func TestClaudeCredentialDoorAnExpiredAdoptOverADeadLoginThatCannotBeRefreshedLeavesItUntouched(t *testing.T) {
	e := doorStart(t)
	before := doorHoldADeadLogin(t, e)
	res, b := e.put(t, e.runner, "adopt", doorLogin("sk-other-access", "sk-other-refresh", doorAgo(30*24*time.Hour)))
	doorExpect(t, res, b, http.StatusUnprocessableEntity)
	if m := doorJSON(t, b); m["error"] != "login cannot be refreshed" || m["status"] != float64(400) {
		t.Fatalf("422 body: %s", b)
	}
	if e.claude.last() != "sk-other-refresh" {
		t.Fatal("the hand-over was tried")
	}
	after := e.held(t)
	if after.AccessToken != doorAccess || after.RefreshToken != doorRefresh || !after.ExpiresAt.Equal(before.ExpiresAt) ||
		!after.UpdatedAt.Equal(before.UpdatedAt) || *after.LastRefreshError != *before.LastRefreshError || e.ClaudeCreds.Usable() {
		t.Fatalf("the dead login was touched: before=%+v after=%+v", before, after)
	}
}

// ClaudeCredentialDoorTest.aHeldLoginExpiredWhoseRefreshFailedIsHeldButNotUsable
func TestClaudeCredentialDoorAHeldLoginExpiredWhoseRefreshFailedIsHeldButNotUsable(t *testing.T) {
	e := doorStart(t)
	ctx := context.Background()
	agent := e.caller(t, "agent", "qits:agent")
	doorHoldADeadLogin(t, e)
	_, status := e.get(t, agent)
	if status["held"] != true || status["usable"] != false || status["lastRefreshError"] != "the token endpoint answered 400" {
		t.Fatalf("dead status: %v", status)
	}

	// A successful refresh makes it usable again.
	e.claude.answer.Store(200)
	if res, err := e.ClaudeCreds.RefreshIfDue(ctx); err != nil || res != store.RefreshRotated {
		t.Fatalf("refresh: %v %v", res, err)
	}
	if _, status := e.get(t, agent); status["usable"] != true || status["lastRefreshAt"] == nil {
		t.Fatalf("after a successful refresh: %v", status)
	}

	// And so does a replace.
	doorHoldADeadLogin(t, e)
	e.claude.answer.Store(200)
	res, b := e.put(t, e.runner, "replace", doorLogin(doorAccess, doorRefresh, doorMillis(doorComfortable)))
	doorExpect(t, res, b, http.StatusNoContent)
	if !e.ClaudeCreds.Usable() {
		t.Fatal("a replace makes it usable")
	}
	if _, status := e.get(t, agent); status["usable"] != true {
		t.Fatalf("after a replace: %v", status)
	}
}

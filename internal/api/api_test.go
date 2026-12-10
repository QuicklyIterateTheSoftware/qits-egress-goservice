package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestGrantTableLifecycleAndAuth(t *testing.T) {
	var mirrored atomic.Int32
	javaMgmt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/egress/api/grant-table" {
			mirrored.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer javaMgmt.Close()

	env := testkit.Start(t, testkit.Options{JavaMgmtOrigin: javaMgmt.URL})
	pubTok := env.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-deployments"}, map[string]any{"sub": "dev-qits-deployments"})
	otherSysTok := env.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-other"}, map[string]any{"sub": "dev-qits-other"})
	agentTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "agent-1"})

	// 404 before push
	res, body := env.Request(t, http.MethodGet, "/egress/api/grant-table", pubTok, "")
	if res.StatusCode != http.StatusNotFound || !strings.Contains(body, "no grant table is held") {
		t.Fatalf("expected 404, got %d %s", res.StatusCode, body)
	}

	// Non-publisher qits:system refused on PUT and GET
	res, _ = env.Request(t, http.MethodPut, "/egress/api/grant-table", otherSysTok, `{"version":1,"routes":[],"refused":[]}`)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-publisher PUT, got %d", res.StatusCode)
	}
	res, _ = env.Request(t, http.MethodGet, "/egress/api/grant-table", otherSysTok, "")
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-publisher GET, got %d", res.StatusCode)
	}

	// Non-positive version -> 400
	res, _ = env.Request(t, http.MethodPut, "/egress/api/grant-table", pubTok, `{"version":0,"routes":[],"refused":[]}`)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for version 0, got %d", res.StatusCode)
	}

	// Valid PUT -> 204 and mirrored to Java
	res, _ = env.Request(t, http.MethodPut, "/egress/api/grant-table", pubTok, `{"version":100,"routes":[],"refused":[]}`)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", res.StatusCode)
	}
	if mirrored.Load() != 1 {
		t.Fatalf("expected 1 mirror call to Java, got %d", mirrored.Load())
	}

	// Idempotent same version -> 204
	res, _ = env.Request(t, http.MethodPut, "/egress/api/grant-table", pubTok, `{"version":100,"routes":[],"refused":[]}`)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on same version, got %d", res.StatusCode)
	}

	// Older version -> 409 with held: 100
	res, body = env.Request(t, http.MethodPut, "/egress/api/grant-table", pubTok, `{"version":50,"routes":[],"refused":[]}`)
	if res.StatusCode != http.StatusConflict || !strings.Contains(body, `"held":100`) {
		t.Fatalf("expected 409 held:100, got %d %s", res.StatusCode, body)
	}

	// Agent can GET
	res, body = env.Request(t, http.MethodGet, "/egress/api/grant-table", agentTok, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"version":100`) {
		t.Fatalf("expected 200 for agent GET, got %d %s", res.StatusCode, body)
	}
}

func TestClaudeCredentialDoorAndJavaFallback(t *testing.T) {
	javaMgmt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/egress/api/claude-credential" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"held":true,"usable":true,"source":"hand-over java-runner"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer javaMgmt.Close()

	var refreshStatus atomic.Int32
	refreshStatus.Store(200)
	claudeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := int(refreshStatus.Load())
		if st != 200 {
			w.WriteHeader(st)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "super-secret-rotated-access",
			"refresh_token": "super-secret-rotated-refresh",
			"expires_in":    7200,
			"scope":         "user:inference",
		})
	}))
	defer claudeSrv.Close()

	env := testkit.Start(t, testkit.Options{
		JavaMgmtOrigin: javaMgmt.URL,
		ClaudeTokenURL: claudeSrv.URL + "/v1/oauth/token",
	})
	runnerTok := env.Idp.Mint(t, []string{"qits:target-runner"}, map[string]any{"sub": "runner-1"})

	// While Go holds none, GET falls back to Java!
	res, body := env.Request(t, http.MethodGet, "/egress/api/claude-credential", runnerTok, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"held":true`) || !strings.Contains(body, "java-runner") {
		t.Fatalf("expected Java fallback status, got %d %s", res.StatusCode, body)
	}

	// Placeholder rejected -> 400
	res, _ = env.Request(t, http.MethodPut, "/egress/api/claude-credential?mode=adopt", runnerTok,
		`{"accessToken":"qits-egress-placeholder","refreshToken":"r1"}`)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for placeholder, got %d", res.StatusCode)
	}

	// Spent token with failing refresh -> 422
	refreshStatus.Store(400)
	res, body = env.Request(t, http.MethodPut, "/egress/api/claude-credential?mode=adopt", runnerTok,
		`{"accessToken":"secret-a","refreshToken":"secret-r","expiresAt":1000}`)
	if res.StatusCode != http.StatusUnprocessableEntity || strings.Contains(body, "secret-a") || strings.Contains(body, "secret-r") {
		t.Fatalf("expected 422 without leaking tokens, got %d %s", res.StatusCode, body)
	}

	// Spent token with succeeding refresh -> 204 and stored rotated pair
	refreshStatus.Store(200)
	res, _ = env.Request(t, http.MethodPut, "/egress/api/claude-credential?mode=adopt", runnerTok,
		`{"accessToken":"secret-a","refreshToken":"secret-r","expiresAt":1000,"scopes":["user:inference"]}`)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 after unstored refresh, got %d", res.StatusCode)
	}

	// Now Go holds its own login; GET returns Go's status and never leaks tokens
	res, body = env.Request(t, http.MethodGet, "/egress/api/claude-credential", runnerTok, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "hand-over runner-1") {
		t.Fatalf("expected Go status, got %d %s", res.StatusCode, body)
	}
	for _, secret := range []string{"secret-a", "secret-r", "super-secret-rotated-access", "super-secret-rotated-refresh"} {
		if strings.Contains(body, secret) {
			t.Fatalf("GET claude-credential leaked secret %q in body: %s", secret, body)
		}
	}

	// Second adopt while usable -> 409
	farFuture := time.Now().Add(48 * time.Hour).UnixMilli()
	payload, _ := json.Marshal(map[string]any{
		"accessToken":  "other-a",
		"refreshToken": "other-r",
		"expiresAt":    farFuture,
	})
	res, _ = env.Request(t, http.MethodPut, "/egress/api/claude-credential?mode=adopt", runnerTok, string(payload))
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on second adopt, got %d", res.StatusCode)
	}

	// Replace -> 204
	res, _ = env.Request(t, http.MethodPut, "/egress/api/claude-credential?mode=replace", runnerTok, string(payload))
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on replace, got %d", res.StatusCode)
	}
}

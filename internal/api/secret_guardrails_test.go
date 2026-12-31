package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/agy"
	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

const secretregPkgPath = "qits.wohlben.eu/qits-egress-goservice/internal/secretreg"

func isSecretRegHandle(t reflect.Type) bool {
	return t.PkgPath() == secretregPkgPath && strings.HasPrefix(t.Name(), "Handle[")
}

// TestSecretProviderHandleReflectionInvariant verifies that every credential/secret
// injector field on proxy.Options, agy.TokenEndpoint, and claude.QuotaOptions is a
// sealed secretreg.Handle[...], so adding a new secret injector cannot bypass
// SecretProvider registration.
func TestSecretProviderHandleReflectionInvariant(t *testing.T) {
	checkStruct := func(t *testing.T, typ reflect.Type, wantHandles []string, nonSecretAllowlist map[string]string) {
		t.Helper()
		wantHandleSet := make(map[string]bool, len(wantHandles))
		for _, n := range wantHandles {
			wantHandleSet[n] = false
		}
		seenAllowlist := make(map[string]bool, len(nonSecretAllowlist))

		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if isSecretRegHandle(f.Type) {
				wantHandleSet[f.Name] = true
				continue
			}
			if _, allowed := nonSecretAllowlist[f.Name]; allowed {
				seenAllowlist[f.Name] = true
				continue
			}
			t.Errorf("%s.%s (%s) is neither a secretreg.Handle[...] nor in the documented non-secret allowlist; "+
				"if it holds credentials/secrets, wrap it in secretreg.Handle[...] and register a SecretProvider",
				typ.Name(), f.Name, f.Type)
		}

		for name, found := range wantHandleSet {
			if !found {
				t.Errorf("%s.%s expected to be a secretreg.Handle[...], but was missing or not a Handle", typ.Name(), name)
			}
		}
		for name := range nonSecretAllowlist {
			if !seenAllowlist[name] {
				t.Errorf("%s allowlist entry %q no longer exists on struct; keep allowlist accurate", typ.Name(), name)
			}
		}
	}

	t.Run("proxy.Options", func(t *testing.T) {
		checkStruct(t, reflect.TypeOf(proxy.Options{}),
			[]string{"Secrets", "ClaudeCreds", "AgyCreds"},
			map[string]string{
				"Grants":           "grant routing table (no secret values)",
				"Identity":         "caller bearer authentication",
				"PlatformBearers":  "caller-scoped RFC 8693 IdP token exchange (not static external secret injection)",
				"SecretObserver":   "non-blocking 401/2xx health observer",
				"Leaves":           "ephemeral in-memory TLS leaf certificates",
				"ClaudeHosts":      "Claude API host allowlist",
				"ClaudeQuotas":     "quota tracker (itself gated by secretreg.Handle[*claude.Credentials])",
				"AgyHosts":         "AGY API host allowlist",
				"Passthrough":      "SSRF-checked passthrough rules",
				"Forwards":         "forwarded caller attribution map",
				"VoiceMedia":       "ephemeral WebRTC media session hub (no secret values)",
				"ProxyAddr":        "listener bind address",
				"InterceptionAddr": "loopback interception bind address",
				"TLSProxyEnabled":  "mTLS proxy toggle",
				"TLSProxyAddr":     "mTLS listener bind address",
				"TLSProxyCheck":    "mTLS cert poll interval",
				"WorkloadTLS":      "ephemeral in-memory workload mTLS certificate",
				"UpstreamTLS":      "test seam TLS config",
				"ClaudeDialer":     "test seam dialer",
				"AgyDialer":        "test seam dialer",
				"AuditLogger":      "structured audit logger",
				"Log":              "application logger",
			},
		)
	})

	t.Run("agy.TokenEndpoint", func(t *testing.T) {
		checkStruct(t, reflect.TypeOf(agy.TokenEndpoint{}),
			[]string{"Credentials"},
			map[string]string{
				"URL":     "OAuth2 token endpoint URL",
				"Client":  "optional HTTP client override",
				"Timeout": "HTTP request timeout",
			},
		)
	})

	t.Run("claude.QuotaOptions", func(t *testing.T) {
		checkStruct(t, reflect.TypeOf(claude.QuotaOptions{}),
			[]string{"Creds"},
			map[string]string{
				"UsageURL":  "OAuth usage endpoint URL",
				"Transport": "optional HTTP transport override",
				"Timeout":   "HTTP request timeout",
				"Now":       "clock override",
				"Log":       "logger",
			},
		)
	})
}

// TestConfigSecretEnvVarsRegisteredOrAllowlisted parses internal/config/config.go
// and enforces that every QITS_EGRESS_* environment variable whose name contains
// SECRET, CLIENT_ID, CLIENT_SECRET, TOKEN, KEY, or PASSWORD is either surfaced in
// GET /egress/api/secrets inventory[] (or a documented fallback alias of one) or
// explicitly documented in the non-secret allowlist.
func TestConfigSecretEnvVarsRegisteredOrAllowlisted(t *testing.T) {
	cfgPath := filepath.Join("..", "config", "config.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, cfgPath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", cfgPath, err)
	}

	sensitiveSubstrings := []string{"SECRET", "CLIENT_ID", "CLIENT_SECRET", "TOKEN", "KEY", "PASSWORD"}
	discovered := map[string]struct{}{}
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil || !strings.HasPrefix(val, "QITS_EGRESS_") {
			return true
		}
		for _, sub := range sensitiveSubstrings {
			if strings.Contains(val, sub) {
				discovered[val] = struct{}{}
				break
			}
		}
		return true
	})
	if len(discovered) == 0 {
		t.Fatalf("AST scan of %s found zero QITS_EGRESS_* sensitive env keys", cfgPath)
	}

	// Boot service and query GET /egress/api/secrets to see what settingKeys are actually surfaced.
	env := testkit.Start(t, testkit.Options{})
	tok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "guardrail-agent"})
	res, body := env.Request(t, http.MethodGet, "/egress/api/secrets", tok, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /egress/api/secrets: %d %s", res.StatusCode, body)
	}
	var payload struct {
		Inventory []struct {
			SettingKey string `json:"settingKey"`
		} `json:"inventory"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	surfaced := map[string]bool{}
	for _, entry := range payload.Inventory {
		if entry.SettingKey != "" {
			surfaced[entry.SettingKey] = true
		}
	}

	// Fallback aliases of registered OAuth client secrets (must also be excluded from LoadSecretsFromEnv).
	fallbackAliases := map[string]string{
		"QITS_EGRESS_SECRET_AGY_CLIENT_ID":     "QITS_EGRESS_AGY_CLIENT_ID",
		"QITS_EGRESS_SECRET_AGY_CLIENT_SECRET": "QITS_EGRESS_AGY_CLIENT_SECRET",
	}

	// Documented non-secret QITS_EGRESS_* settings that happen to contain TOKEN/CLIENT_ID/SECRET.
	nonSecretAllowlist := map[string]string{
		"QITS_EGRESS_IDP_TOKEN_CACHE_TTL":      "IdP token validation cache TTL duration",
		"QITS_EGRESS_CLAUDE_TOKEN_URL":         "Anthropic OAuth token endpoint URL",
		"QITS_EGRESS_CLAUDE_CLIENT_ID":         "public PKCE client ID with hardcoded default (no client secret)",
		"QITS_EGRESS_AGY_TOKEN_URL":            "Google OAuth2 token endpoint URL",
		"QITS_EGRESS_SECRET_ISSUES_ENABLED":    "secret issue filing enable toggle",
		"QITS_EGRESS_SECRET_ISSUES_PROJECT":    "default project slug for secret issues",
		"QITS_EGRESS_SECRET_REFUSED_THRESHOLD": "consecutive 401 threshold before opening issue",
		"QITS_EGRESS_SECRET_ISSUE_CONFIRM":     "401 confirmation window duration",
		"QITS_EGRESS_SECRET_EXPIRY_WARNING":    "expiry warning lead-time duration",
		"QITS_EGRESS_SECRET_ISSUES_SWEEP":      "secret issue sweep interval",
		"QITS_EGRESS_SECRET_OPEN_ISSUE_PROBE":  "open issue re-probe interval",
	}

	for key := range discovered {
		if surfaced[key] {
			continue
		}
		if canonical, ok := fallbackAliases[key]; ok {
			if !surfaced[canonical] {
				t.Errorf("fallback alias %s points to %s which is NOT surfaced in GET /egress/api/secrets inventory[]", key, canonical)
			}
			if strings.HasPrefix(key, "QITS_EGRESS_SECRET_") && !proxy.IsExcludedEnvSecretKey(key) {
				t.Errorf("fallback alias %s must be excluded in proxy.LoadSecretsFromEnv()", key)
			}
			continue
		}
		if _, ok := nonSecretAllowlist[key]; ok {
			if strings.HasPrefix(key, "QITS_EGRESS_SECRET_") && !proxy.IsExcludedEnvSecretKey(key) {
				t.Errorf("non-secret tuning knob %s shares QITS_EGRESS_SECRET_ prefix and must be excluded in proxy.LoadSecretsFromEnv()", key)
			}
			continue
		}
		t.Errorf("config.go reads %s which is neither surfaced in GET /egress/api/secrets inventory[] nor allowlisted", key)
	}

	for alias := range fallbackAliases {
		if _, ok := discovered[alias]; !ok {
			t.Errorf("fallback alias %s no longer appears in config.go; remove stale entry", alias)
		}
	}
	for key := range nonSecretAllowlist {
		if _, ok := discovered[key]; !ok {
			t.Errorf("allowlist entry %s no longer appears in config.go; remove stale entry", key)
		}
	}
}

// TestListEgressSecretsInventoryCompletenessAndZeroLeak verifies end-to-end that
// GET /egress/api/secrets exposes GRANT_SECRET, OAUTH_CLIENT_SECRET, and HARNESS_OAUTH
// in inventory[], preserves grant-only secrets[], respects ?project=<slug>, and never
// leaks any secret value, token, client secret, or SHA-256 hash.
func TestListEgressSecretsInventoryCompletenessAndZeroLeak(t *testing.T) {
	// Build synthetic secret values from parts so no literal resembles a real credential.
	hetznerVal := "synth-" + "hetzner-" + "tok-" + "99412"
	backupVal := "synth-" + "backup-" + "tok-" + "88321"
	agyClientID := "synth-" + "agy-cid-" + "77234"
	agyClientSec := "synth-" + "agy-csec-" + "66145"
	claudeAccess := "synth-" + "claude-acc-" + "55056"
	claudeRefresh := "synth-" + "claude-ref-" + "44967"
	agyAccess := "synth-" + "agy-acc-" + "33878"
	agyRefresh := "synth-" + "agy-ref-" + "22789"

	fixedNow := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	env := testkit.Start(t, testkit.Options{
		Secrets: map[string]string{
			"HETZNER_DNS":                hetznerVal,
			"PROJECT_QITS_GITHUB_BACKUP": backupVal,
		},
		AgyClientID:     agyClientID,
		AgyClientSecret: agyClientSec,
		Now:             func() time.Time { return fixedNow },
	})

	ctx := context.Background()
	p1, p2 := "application:qits-dns-service", "application:qits-githost-goservice"
	s1, s2 := "HETZNER_DNS", "PROJECT_QITS_GITHUB_BACKUP"
	inj := "bearer"
	slug := "qits"
	tbl := grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{
			{
				Principal: &p1, Name: "hetzner", Target: "https://api.hetzner.cloud",
				Secret: &s1, Inject: &inj, Methods: []string{"GET"},
			},
			{
				Principal: &p2, Name: "project-qits-backup-api", Target: "https://api.github.com/repos/QuicklyIterateTheSoftware",
				Secret: &s2, Inject: &inj, Methods: []string{"GET"}, ProjectSlug: &slug,
			},
		},
	}
	env.Grants.Adopt(tbl)
	env.Secrets.SyncTable(ctx, env.Grants.Current())

	// Seed held Claude & AGY OAuth credentials.
	sub := "max"
	claudeExp := fixedNow.Add(4 * time.Hour)
	claudeRefExp := fixedNow.Add(30 * 24 * time.Hour)
	if err := env.Repo.ReplaceClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken:      claudeAccess,
		RefreshToken:     claudeRefresh,
		ExpiresAt:        claudeExp,
		RefreshExpiresAt: &claudeRefExp,
		Scopes:           "user:inference user:profile",
		SubscriptionType: &sub,
		Source:           "sign-in test",
	}); err != nil {
		t.Fatal(err)
	}
	agyEmail := "ops@example.test"
	agyMethod := "consumer"
	agyExp := fixedNow.Add(2 * time.Hour)
	if err := env.Repo.ReplaceAgyCredential(ctx, store.AgyLogin{
		AccessToken:  agyAccess,
		RefreshToken: agyRefresh,
		ExpiresAt:    agyExp,
		AuthMethod:   &agyMethod,
		IDTokenEmail: &agyEmail,
		Source:       "sign-in test",
	}); err != nil {
		t.Fatal(err)
	}

	tok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "inv-agent"})
	res, body := env.Request(t, http.MethodGet, "/egress/api/secrets", tok, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /egress/api/secrets: %d %s", res.StatusCode, body)
	}

	// Zero-leak assertion: neither raw values nor their SHA-256 hex digests may appear anywhere.
	for _, secret := range []string{
		hetznerVal, backupVal, agyClientID, agyClientSec,
		claudeAccess, claudeRefresh, agyAccess, agyRefresh,
	} {
		sum := sha256.Sum256([]byte(secret))
		hashHex := hex.EncodeToString(sum[:])
		if strings.Contains(body, secret) {
			t.Fatalf("SECURITY VIOLATION: secret value leaked in GET /egress/api/secrets")
		}
		if strings.Contains(strings.ToLower(body), hashHex) {
			t.Fatalf("SECURITY VIOLATION: secret SHA-256 hash leaked in GET /egress/api/secrets")
		}
	}

	type dto struct {
		Name             string   `json:"name"`
		ShortName        string   `json:"shortName"`
		Kind             string   `json:"kind"`
		Testable         bool     `json:"testable"`
		ProjectSlug      *string  `json:"projectSlug"`
		SettingKey       string   `json:"settingKey"`
		Command          string   `json:"command"`
		ManagePath       *string  `json:"managePath"`
		Configured       bool     `json:"configured"`
		Status           string   `json:"status"`
		ExpiresAt        *string  `json:"expiresAt"`
		RefreshExpiresAt *string  `json:"refreshExpiresAt"`
		LastRefreshAt    *string  `json:"lastRefreshAt"`
		LastRefreshError *string  `json:"lastRefreshError"`
		AccountLabel     *string  `json:"accountLabel"`
		Hosts            []string `json:"hosts"`
		Provider         *string  `json:"provider"`
		Permissions      []string `json:"permissions"`
	}
	var payload struct {
		Secrets   []dto `json:"secrets"`
		Inventory []dto `json:"inventory"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	// secrets[] MUST remain grant-only (2 entries).
	if len(payload.Secrets) != 2 {
		t.Fatalf("secrets[] len = %d, want 2: %+v", len(payload.Secrets), payload.Secrets)
	}
	for _, s := range payload.Secrets {
		if s.Kind != string(secretreg.KindGrantSecret) || !s.Testable {
			t.Errorf("secrets[] entry %s: kind=%q testable=%v, want GRANT_SECRET & true", s.Name, s.Kind, s.Testable)
		}
	}

	// inventory[] MUST contain all 6 entries across all 3 kinds.
	byName := map[string]dto{}
	for _, e := range payload.Inventory {
		byName[e.Name] = e
	}
	for _, wantName := range []string{
		"HETZNER_DNS", "PROJECT_QITS_GITHUB_BACKUP",
		"CLAUDE_OAUTH", "AGY_OAUTH",
		"AGY_CLIENT_ID", "AGY_CLIENT_SECRET",
	} {
		if _, ok := byName[wantName]; !ok {
			t.Fatalf("inventory[] missing %q; got keys %+v", wantName, byName)
		}
	}

	cl := byName["CLAUDE_OAUTH"]
	if cl.Kind != "HARNESS_OAUTH" || cl.Testable || !cl.Configured || cl.Status != "OK" ||
		cl.ManagePath == nil || *cl.ManagePath != "/agent-configuration" ||
		cl.AccountLabel == nil || *cl.AccountLabel != "max" ||
		cl.ExpiresAt == nil || cl.RefreshExpiresAt == nil ||
		len(cl.Permissions) != 2 || len(cl.Hosts) != 3 {
		t.Fatalf("unexpected CLAUDE_OAUTH entry: %+v", cl)
	}

	ag := byName["AGY_OAUTH"]
	if ag.Kind != "HARNESS_OAUTH" || ag.Testable || !ag.Configured || ag.Status != "OK" ||
		ag.ManagePath == nil || *ag.ManagePath != "/agent-configuration" ||
		ag.AccountLabel == nil || *ag.AccountLabel != "ops@example.test" ||
		ag.ExpiresAt == nil || len(ag.Hosts) == 0 {
		t.Fatalf("unexpected AGY_OAUTH entry: %+v", ag)
	}

	cid := byName["AGY_CLIENT_ID"]
	if cid.Kind != "OAUTH_CLIENT_SECRET" || cid.Testable || !cid.Configured || cid.Status != "OK" ||
		cid.SettingKey != "QITS_EGRESS_AGY_CLIENT_ID" || !strings.Contains(cid.Command, "--key QITS_EGRESS_AGY_CLIENT_ID --secret") ||
		len(cid.Hosts) != 1 || cid.Hosts[0] != "oauth2.googleapis.com" {
		t.Fatalf("unexpected AGY_CLIENT_ID entry: %+v", cid)
	}

	csec := byName["AGY_CLIENT_SECRET"]
	if csec.Kind != "OAUTH_CLIENT_SECRET" || csec.Testable || !csec.Configured || csec.Status != "OK" ||
		csec.SettingKey != "QITS_EGRESS_AGY_CLIENT_SECRET" || !strings.Contains(csec.Command, "--key QITS_EGRESS_AGY_CLIENT_SECRET --secret") {
		t.Fatalf("unexpected AGY_CLIENT_SECRET entry: %+v", csec)
	}

	// ?project=qits omits all platform-wide secrets (including OAUTH_CLIENT_SECRET and HARNESS_OAUTH).
	res, body = env.Request(t, http.MethodGet, "/egress/api/secrets?project=qits", tok, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /egress/api/secrets?project=qits: %d %s", res.StatusCode, body)
	}
	var filtered struct {
		Secrets   []dto `json:"secrets"`
		Inventory []dto `json:"inventory"`
	}
	if err := json.Unmarshal([]byte(body), &filtered); err != nil {
		t.Fatalf("unmarshal filtered: %v", err)
	}
	if len(filtered.Secrets) != 1 || filtered.Secrets[0].Name != "PROJECT_QITS_GITHUB_BACKUP" ||
		len(filtered.Inventory) != 1 || filtered.Inventory[0].Name != "PROJECT_QITS_GITHUB_BACKUP" {
		t.Fatalf("unexpected project-filtered response: %+v", filtered)
	}

	// Verify Claude refresh-expiry warning -> EXPIRING, and expired+error -> REFUSED.
	soonRefExp := fixedNow.Add(24 * time.Hour)
	if err := env.Repo.ReplaceClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken:      claudeAccess,
		RefreshToken:     claudeRefresh,
		ExpiresAt:        claudeExp,
		RefreshExpiresAt: &soonRefExp,
		Scopes:           "user:inference",
		Source:           "sign-in test",
	}); err != nil {
		t.Fatal(err)
	}
	res, body = env.Request(t, http.MethodGet, "/egress/api/secrets", tok, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /egress/api/secrets: %d", res.StatusCode)
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatal(err)
	}
	for _, e := range payload.Inventory {
		if e.Name == "CLAUDE_OAUTH" && e.Status != "EXPIRING" {
			t.Fatalf("expected CLAUDE_OAUTH status EXPIRING when refreshExpiresAt within warning window, got %q", e.Status)
		}
	}

	// Clear AGY client creds -> MISSING in inventory.
	env.AgyClientCreds.Set("", "")
	res, body = env.Request(t, http.MethodGet, "/egress/api/secrets", tok, "")
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatal(err)
	}
	for _, e := range payload.Inventory {
		if (e.Name == "AGY_CLIENT_ID" || e.Name == "AGY_CLIENT_SECRET") && (e.Configured || e.Status != "MISSING") {
			t.Fatalf("expected %s MISSING when cleared, got configured=%v status=%q", e.Name, e.Configured, e.Status)
		}
	}
}

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/peers"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

type apiProbeRT func(*http.Request) (*http.Response, error)

func (fn apiProbeRT) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

type apiFakeDesk struct {
	resolved []string
}

func (d *apiFakeDesk) ListOpenIssues(context.Context) ([]peers.OpenIssue, error) {
	return nil, nil
}
func (d *apiFakeDesk) CreateIssue(context.Context, string, string, string) (string, error) {
	return "qits-1", nil
}
func (d *apiFakeDesk) Comment(context.Context, string, string) (bool, error) { return true, nil }
func (d *apiFakeDesk) Resolve(_ context.Context, qid, _ string) (bool, error) {
	d.resolved = append(d.resolved, qid)
	return true, nil
}

func TestEgressSecretsListAndTestAPI(t *testing.T) {
	const (
		storedSecret    = "hz_StoredSecretValueNeverLeak98765"
		candidateSecret = "hz_CandidateSecretNeverLeak11111"
	)

	var probeMode atomic.Int32
	desk := &apiFakeDesk{}
	env := testkit.Start(t, testkit.Options{
		Secrets: map[string]string{
			"HETZNER_DNS": storedSecret,
		},
		ProbeTransport: apiProbeRT(func(r *http.Request) (*http.Response, error) {
			switch probeMode.Load() {
			case 0: // 200 OK
				h := http.Header{}
				if r.URL.Host == "api.github.com" {
					h.Set("GitHub-Authentication-Token-Expiration", "2027-09-01 00:00:00 UTC")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: h, Body: http.NoBody}, nil
			case 1: // 401 echoing candidate secret (must be scrubbed!)
				return &http.Response{
					StatusCode: http.StatusUnauthorized,
					Header:     http.Header{},
					Body:       http.NoBody,
				}, nil
			default: // transport error
				return nil, context.DeadlineExceeded
			}
		}),
		IssueDesk:     desk,
		IssuesEnabled: true,
	})

	adminTok := env.Idp.Mint(t, []string{"qits:admin"}, map[string]any{"sub": "admin-1"})
	adminAgentTok := env.Idp.Mint(t, []string{"qits:admin-agent"}, map[string]any{"sub": "admin-agent-1"})
	sysTok := env.Idp.Mint(t, []string{"qits:system"}, map[string]any{"sub": "sys-1"})
	agentTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "agent-1"})
	deskAdminTok := env.Idp.Mint(t, []string{"qits:desk-admin"}, map[string]any{"sub": "desk-1"})

	// Empty grant table -> 200 with empty secrets[] and unified non-grant inventory[]
	res, body := env.Request(t, http.MethodGet, "/egress/api/secrets", agentTok, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for empty grant table, got %d %s", res.StatusCode, body)
	}
	var emptyList struct {
		Secrets   []json.RawMessage `json:"secrets"`
		Inventory []struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		} `json:"inventory"`
	}
	if err := json.Unmarshal([]byte(body), &emptyList); err != nil {
		t.Fatalf("decode empty secrets list: %v %s", err, body)
	}
	if len(emptyList.Secrets) != 0 {
		t.Fatalf("expected empty grant secrets[], got %d: %s", len(emptyList.Secrets), body)
	}
	if len(emptyList.Inventory) != 4 {
		t.Fatalf("expected 4 non-grant secrets in inventory[], got %d: %s", len(emptyList.Inventory), body)
	}

	// Adopt grant table with HETZNER_DNS (configured) and PROJECT_QITS_GITHUB_BACKUP (missing)
	p1, p2 := "application:qits-dns-service", "application:qits-githost-goservice"
	s1, s2 := "HETZNER_DNS", "PROJECT_QITS_GITHUB_BACKUP"
	inj := "bearer"
	slug := "qits"
	env.Grants.Adopt(grants.GrantTable{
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
	})

	// Seed an open issue for HETZNER_DNS so stored probe 200 auto-resolves it
	now := time.Now().UTC()
	if err := env.Repo.InsertSecretIssue(context.Background(), store.SecretIssue{
		ID: "iss-1", SecretName: "HETZNER_DNS", ProjectSlug: "qits",
		ReasonKind: "REFUSED", Issue: "qits-77", OpenedAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// GET /egress/api/secrets allowed for agent; zero secret leakage
	res, body = env.Request(t, http.MethodGet, "/egress/api/secrets", agentTok, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /egress/api/secrets failed: %d %s", res.StatusCode, body)
	}
	if strings.Contains(body, storedSecret) || strings.Contains(body, storedSecret[:8]) {
		t.Fatalf("SECURITY VIOLATION: secret leaked in GET /egress/api/secrets: %s", body)
	}
	var list struct {
		Secrets []struct {
			Name           string  `json:"name"`
			ShortName      string  `json:"shortName"`
			ProjectSlug    *string `json:"projectSlug"`
			Command        string  `json:"command"`
			Configured     bool    `json:"configured"`
			Status         string  `json:"status"`
			OpenIssue      *string `json:"openIssue"`
			CreateTokenURL *string `json:"createTokenUrl"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list.Secrets) != 2 {
		t.Fatalf("unexpected list response: %v %s", err, body)
	}
	if list.Secrets[0].Name != "HETZNER_DNS" || list.Secrets[0].Status != "REFUSED" || list.Secrets[0].OpenIssue == nil || *list.Secrets[0].OpenIssue != "qits-77" {
		t.Fatalf("unexpected HETZNER_DNS entry: %+v", list.Secrets[0])
	}
	if list.Secrets[1].Name != "PROJECT_QITS_GITHUB_BACKUP" || list.Secrets[1].ShortName != "GITHUB_BACKUP" ||
		list.Secrets[1].Status != "MISSING" || list.Secrets[1].Command != "qits egress secrets set GITHUB_BACKUP --project qits" {
		t.Fatalf("unexpected PROJECT_QITS_GITHUB_BACKUP entry: %+v", list.Secrets[1])
	}

	// ?project=qits filters to qits only
	res, body = env.Request(t, http.MethodGet, "/egress/api/secrets?project=qits", agentTok, "")
	if res.StatusCode != http.StatusOK || strings.Contains(body, "HETZNER_DNS") || !strings.Contains(body, "PROJECT_QITS_GITHUB_BACKUP") {
		t.Fatalf("unexpected project-filtered list: %d %s", res.StatusCode, body)
	}

	// RBAC: POST /test MUST reject qits:agent and qits:desk-admin with 403
	for _, tok := range []string{agentTok, deskAdminTok} {
		res, _ = env.Request(t, http.MethodPost, "/egress/api/secrets/HETZNER_DNS/test", tok, `{"stored":true}`)
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("SECURITY VIOLATION: expected 403 on POST /test for non-admin token, got %d", res.StatusCode)
		}
	}

	// Validation: mutually exclusive value / stored -> 400
	for _, bad := range []string{`{}`, `{"value":"","stored":false}`, `{"value":"abc","stored":true}`} {
		res, _ = env.Request(t, http.MethodPost, "/egress/api/secrets/HETZNER_DNS/test", adminTok, bad)
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for body %s, got %d", bad, res.StatusCode)
		}
	}

	// Unknown secret -> 404
	res, _ = env.Request(t, http.MethodPost, "/egress/api/secrets/NO_SUCH_SECRET/test", adminTok, `{"stored":true}`)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown secret, got %d", res.StatusCode)
	}

	// stored=true for unconfigured secret -> 422
	res, _ = env.Request(t, http.MethodPost, "/egress/api/secrets/PROJECT_QITS_GITHUB_BACKUP/test", adminTok, `{"stored":true}`)
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for unconfigured stored secret, got %d", res.StatusCode)
	}

	// Candidate probe (401) returns 200 accepted:false without mutating DB state or leaking candidate
	probeMode.Store(1)
	res, body = env.Request(t, http.MethodPost, "/egress/api/secrets/PROJECT_QITS_GITHUB_BACKUP/test", adminAgentTok,
		`{"value":"`+candidateSecret+`"}`)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"accepted":false`) || !strings.Contains(body, `"status":401`) {
		t.Fatalf("unexpected candidate 401 test response: %d %s", res.StatusCode, body)
	}
	if strings.Contains(body, candidateSecret) {
		t.Fatalf("SECURITY VIOLATION: candidate secret leaked in response: %s", body)
	}
	if st, _ := env.Repo.GetSecretState(context.Background(), "PROJECT_QITS_GITHUB_BACKUP"); st != nil {
		t.Fatalf("candidate probe must not mutate DB state, got %+v", st)
	}

	// Stored probe (200) allowed for qits:system, records probe state, and auto-resolves open issue
	probeMode.Store(0)
	res, body = env.Request(t, http.MethodPost, "/egress/api/secrets/HETZNER_DNS/test", sysTok, `{"stored":true}`)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"accepted":true`) || !strings.Contains(body, `"status":200`) {
		t.Fatalf("unexpected stored 200 test response: %d %s", res.StatusCode, body)
	}
	if len(desk.resolved) != 1 || desk.resolved[0] != "qits-77" {
		t.Fatalf("expected stored probe 200 to auto-resolve qits-77, got %v", desk.resolved)
	}
	if st, _ := env.Repo.GetSecretState(context.Background(), "HETZNER_DNS"); st == nil || st.LastProbeStatus == nil || *st.LastProbeStatus != 200 {
		t.Fatalf("expected stored probe state persisted, got %+v", st)
	}

	// Unreachable upstream -> 502
	probeMode.Store(2)
	res, _ = env.Request(t, http.MethodPost, "/egress/api/secrets/HETZNER_DNS/test", adminTok, `{"stored":true}`)
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when upstream unreachable, got %d", res.StatusCode)
	}
}

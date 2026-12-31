package contracts_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/secrets"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

const (
	stateGrantTableHeld   = "a grant table is held"
	stateNoGrantTableHeld = "no grant table is held"
	stateClaudeHeld       = "a claude credential is held"
	stateNoClaudeHeld     = "no claude credential is held"
	stateAgyHeld          = "an agy credential is held"
	stateNoAgyHeld        = "no agy credential is held"
	stateSecretsTracked   = "egress secrets are tracked"
	contractGrantVersion  = int64(1764061200000)
	contractGrantVersionS = "1764061200000"
)

type stateResult struct {
	params map[string]any
}

type states struct {
	t   *testing.T
	env *testkit.Env
}

func (s *states) reset() {
	ctx := context.Background()
	if err := s.env.Repo.ClearGrantTable(ctx); err != nil {
		s.t.Fatal(err)
	}
	s.env.Grants.Clear()
	if err := s.env.Repo.ClearClaudeCredential(ctx); err != nil {
		s.t.Fatal(err)
	}
	s.env.ClaudeCreds.Clear()
	s.env.ClaudeQuotas.Clear()
	s.env.ClaudeQuotas.SetTransport(nil)
	if err := s.env.Repo.ClearAgyCredential(ctx); err != nil {
		s.t.Fatal(err)
	}
	s.env.AgyCreds.Clear()
	s.env.AgyClientCreds.Set("", "")
	if err := s.env.Repo.ClearSecretStates(ctx); err != nil {
		s.t.Fatal(err)
	}
	if err := s.env.Repo.ClearSecretIssues(ctx); err != nil {
		s.t.Fatal(err)
	}
	s.env.Secrets.SetSecrets(proxy.NewSecretStore(nil))
	s.env.Secrets.Prober().SetTransport(nil)
}

func (s *states) adminAuth() string {
	tok := s.env.Idp.Mint(s.t, []string{"qits:admin"}, map[string]any{
		"sub": "contract-admin",
	})
	return "Bearer " + tok
}

func (s *states) publisherAuth() string {
	tok := s.env.Idp.Mint(s.t, []string{"qits:system", "clients/dev-qits-deployments"}, map[string]any{
		"sub": "dev-qits-deployments",
	})
	return "Bearer " + tok
}

func (s *states) writerAuth() string {
	tok := s.env.Idp.Mint(s.t, []string{"qits:system", "clients/dev-qits-workspaces"}, map[string]any{
		"sub": "dev-qits-workspaces",
	})
	return "Bearer " + tok
}

func (s *states) seedGrantTable() {
	p := "application:qits-edge"
	app := "qits-edge"
	env := "dev"
	ver := "2026.1201.101010"
	sec := "HETZNER_DNS"
	inj := "bearer"
	table := grants.GrantTable{
		Version: contractGrantVersion,
		Routes: []grants.Route{{
			Principal:       &p,
			Application:     &app,
			Environment:     &env,
			DeployedVersion: &ver,
			Name:            "hetzner",
			Target:          "https://api.hetzner.cloud",
			Secret:          &sec,
			Inject:          &inj,
			Methods:         []string{"DELETE", "GET", "POST", "PUT"},
		}},
		Refused: []grants.Refused{},
	}
	raw, err := json.Marshal(table)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := s.env.Repo.StoreGrantTable(context.Background(), contractGrantVersion, raw, "application:qits-deployments"); err != nil {
		s.t.Fatal(err)
	}
	s.env.Grants.Adopt(table)
}

func (s *states) seedClaudeCredential() {
	sub := "max"
	tier := "default_claude_max_20x"
	exp := time.Date(2030, 12, 1, 12, 0, 0, 0, time.UTC)
	refExp := time.Date(2031, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := s.env.Repo.ReplaceClaudeCredential(context.Background(), store.ClaudeLogin{
		AccessToken:      "contract-held-access-token",
		RefreshToken:     "contract-held-refresh-token",
		ExpiresAt:        exp,
		RefreshExpiresAt: &refExp,
		Scopes:           "user:inference user:profile user:sessions:claude_code",
		SubscriptionType: &sub,
		RateLimitTier:    &tier,
		Source:           "hand-over contract-target-runner",
	}); err != nil {
		s.t.Fatal(err)
	}
	if err := s.env.ClaudeCreds.Reload(context.Background()); err != nil {
		s.t.Fatal(err)
	}
	obs := time.Date(2030, 12, 1, 12, 0, 0, 0, time.UTC)
	reset5h := time.Date(2030, 12, 1, 17, 0, 0, 0, time.UTC)
	reset7d := time.Date(2030, 12, 8, 12, 0, 0, 0, time.UTC)
	s.env.ClaudeQuotas.Seed(
		claude.QuotaLimit{Window: claude.QuotaWindowFiveHour, UsedPercent: 37, ResetsAt: &reset5h, ObservedAt: obs},
		claude.QuotaLimit{Window: claude.QuotaWindowWeekly, UsedPercent: 98, ResetsAt: &reset7d, ObservedAt: obs},
	)
}

func (s *states) seedAgyCredential() {
	authMethod := "consumer"
	email := "agent@example.test"
	exp := time.Date(2030, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := s.env.Repo.ReplaceAgyCredential(context.Background(), store.AgyLogin{
		AccessToken:  "contract-held-agy-access-token",
		RefreshToken: "contract-held-agy-refresh-token",
		ExpiresAt:    exp,
		AuthMethod:   &authMethod,
		IDTokenEmail: &email,
		Source:       "hand-over contract-target-runner",
	}); err != nil {
		s.t.Fatal(err)
	}
	if err := s.env.AgyCreds.Reload(context.Background()); err != nil {
		s.t.Fatal(err)
	}
}

type contractProbeRT func(*http.Request) (*http.Response, error)

func (fn contractProbeRT) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func (s *states) seedTrackedSecrets() {
	ctx := context.Background()
	pDNS := "application:qits-dns-service"
	appDNS := "qits-dns-service"
	pGit := "application:qits-githost-goservice"
	appGit := "qits-githost-goservice"
	env := "dev"
	ver := "2026.1201.101010"
	secHetzner := "HETZNER_DNS"
	secBackup := "PROJECT_QITS_GITHUB_BACKUP"
	injBearer := "bearer"
	slugQits := "qits"
	probeHetzner := "/v1/zones?per_page=1"
	provHetzner := "hetzner"
	descHetzner := "DNS records and ACME TLS certificates via Hetzner Cloud API"
	urlHetzner := "https://console.hetzner.cloud/"
	provGitHub := "github"
	ownerGitHub := "QuicklyIterateTheSoftware"
	nameGitHub := "qits-backup-QuicklyIterateTheSoftware"
	descGitHub := "qits-egress backup git push and archive twin rename for project qits"
	expDays := int32(365)

	table := grants.GrantTable{
		Version: contractGrantVersion,
		Routes: []grants.Route{
			{
				Principal:       &pDNS,
				Application:     &appDNS,
				Environment:     &env,
				DeployedVersion: &ver,
				Name:            "hetzner",
				Target:          "https://api.hetzner.cloud",
				Secret:          &secHetzner,
				Inject:          &injBearer,
				Methods:         []string{"DELETE", "GET", "POST", "PUT"},
				Probe:           &probeHetzner,
				Token: &grants.TokenMetadata{
					Provider:    &provHetzner,
					Description: &descHetzner,
					URL:         &urlHetzner,
				},
			},
			{
				Principal:       &pGit,
				Application:     &appGit,
				Environment:     &env,
				DeployedVersion: &ver,
				Name:            "project-qits-backup-api",
				Target:          "https://api.github.com/repos/QuicklyIterateTheSoftware",
				Secret:          &secBackup,
				Inject:          &injBearer,
				Methods:         []string{"GET", "PATCH"},
				ProjectSlug:     &slugQits,
				Token: &grants.TokenMetadata{
					Provider:    &provGitHub,
					Owner:       &ownerGitHub,
					Name:        &nameGitHub,
					Description: &descGitHub,
					ExpiresIn:   &expDays,
					Permissions: []string{"administration:write", "contents:write"},
				},
			},
		},
		Refused: []grants.Refused{},
	}
	raw, err := json.Marshal(table)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := s.env.Repo.StoreGrantTable(ctx, contractGrantVersion, raw, "application:qits-deployments"); err != nil {
		s.t.Fatal(err)
	}
	s.env.Grants.Adopt(table)

	s.env.Secrets.SetSecrets(proxy.NewSecretStore(map[string]string{
		secHetzner: "contract-hetzner-token",
		secBackup:  "contract-github-backup-token",
	}))
	s.env.Secrets.Prober().SetTransport(contractProbeRT(func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		if r.URL.Host == "api.github.com" {
			h.Set("GitHub-Authentication-Token-Expiration", "2030-12-01 00:00:00 UTC")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     h,
			Body:       http.NoBody,
		}, nil
	}))

	tOK := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	tFirst401 := time.Date(2026, 12, 28, 11, 0, 0, 0, time.UTC)
	tLast401 := time.Date(2026, 12, 28, 11, 10, 0, 0, time.UTC)
	probeOK := int32(200)
	if err := s.env.Repo.UpsertSecretStateFull(ctx, store.SecretState{
		SecretName:      secHetzner,
		Configured:      true,
		Consecutive401:  0,
		LastAcceptedAt:  &tOK,
		LastProbeAt:     &tOK,
		LastProbeStatus: &probeOK,
		UpdatedAt:       tOK,
	}); err != nil {
		s.t.Fatal(err)
	}
	if err := s.env.Repo.UpsertSecretStateFull(ctx, store.SecretState{
		SecretName:     secBackup,
		Configured:     true,
		Consecutive401: 3,
		First401At:     &tFirst401,
		Last401At:      &tLast401,
		UpdatedAt:      tLast401,
	}); err != nil {
		s.t.Fatal(err)
	}
	if err := s.env.Repo.InsertSecretIssue(ctx, store.SecretIssue{
		ID:          "00000000-0000-4000-8000-000000000042",
		SecretName:  secBackup,
		ProjectSlug: "qits",
		ReasonKind:  secrets.ReasonRefused,
		Issue:       "qits-42",
		OpenedAt:    tLast401,
	}); err != nil {
		s.t.Fatal(err)
	}

	// Seed held harness OAuth logins and configured AGY OAuth client credentials so
	// inventory[] exercises all 3 SecretProvider kinds while secrets[] stays grant-only.
	s.seedClaudeCredential()
	s.seedAgyCredential()
	s.env.AgyClientCreds.Set("contract-agy-client-id", "contract-agy-client-secret")
}

func (s *states) handlers() map[string]func() stateResult {
	return map[string]func() stateResult{
		stateGrantTableHeld: func() stateResult {
			s.seedGrantTable()
			return stateResult{params: map[string]any{
				"authorization": s.publisherAuth(),
				"version":       contractGrantVersionS,
			}}
		},
		stateNoGrantTableHeld: func() stateResult {
			return stateResult{params: map[string]any{
				"authorization": s.publisherAuth(),
				"version":       contractGrantVersionS,
			}}
		},
		stateClaudeHeld: func() stateResult {
			s.seedClaudeCredential()
			return stateResult{params: map[string]any{
				"authorization": s.writerAuth(),
			}}
		},
		stateNoClaudeHeld: func() stateResult {
			return stateResult{params: map[string]any{
				"authorization": s.writerAuth(),
			}}
		},
		stateAgyHeld: func() stateResult {
			s.seedAgyCredential()
			return stateResult{params: map[string]any{
				"authorization": s.writerAuth(),
			}}
		},
		stateNoAgyHeld: func() stateResult {
			return stateResult{params: map[string]any{
				"authorization": s.writerAuth(),
			}}
		},
		stateSecretsTracked: func() stateResult {
			s.seedTrackedSecrets()
			return stateResult{params: map[string]any{
				"authorization": s.adminAuth(),
			}}
		},
	}
}

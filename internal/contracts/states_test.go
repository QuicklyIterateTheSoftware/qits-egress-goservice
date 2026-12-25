package contracts_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

const (
	stateGrantTableHeld    = "a grant table is held"
	stateNoGrantTableHeld  = "no grant table is held"
	stateClaudeHeld        = "a claude credential is held"
	stateNoClaudeHeld      = "no claude credential is held"
	stateAgyHeld           = "an agy credential is held"
	stateNoAgyHeld         = "no agy credential is held"
	contractGrantVersion   = int64(1764061200000)
	contractGrantVersionS  = "1764061200000"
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
	if err := s.env.Repo.ClearAgyCredential(ctx); err != nil {
		s.t.Fatal(err)
	}
	s.env.AgyCreds.Clear()
}

func (s *states) publisherAuth() string {
	tok := s.env.Idp.Mint(s.t, []string{"qits:system", "clients/dev-qits-deployments"}, map[string]any{
		"sub": "dev-qits-deployments",
	})
	return "Bearer " + tok
}

func (s *states) runnerAuth() string {
	tok := s.env.Idp.Mint(s.t, []string{"qits:target-runner"}, map[string]any{
		"sub": "contract-target-runner",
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
				"authorization": s.runnerAuth(),
			}}
		},
		stateNoClaudeHeld: func() stateResult {
			return stateResult{params: map[string]any{
				"authorization": s.runnerAuth(),
			}}
		},
		stateAgyHeld: func() stateResult {
			s.seedAgyCredential()
			return stateResult{params: map[string]any{
				"authorization": s.runnerAuth(),
			}}
		},
		stateNoAgyHeld: func() stateResult {
			return stateResult{params: map[string]any{
				"authorization": s.runnerAuth(),
			}}
		},
	}
}

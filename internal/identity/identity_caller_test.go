package identity_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/auth"
)

func callerNormalizer(idpURL string) *auth.Normalizer {
	return &auth.Normalizer{
		Validator: &auth.Validator{IdpURL: idpURL, Client: &http.Client{Timeout: 2 * time.Second}},
		Client: &auth.ClientCredentials{
			TokenURL:     idpURL + "/token",
			ClientID:     "dev-qits-egress-goservice",
			ClientSecret: "test-secret",
		},
		IdpURL:      idpURL,
		Domain:      "example.test",
		HTTPClient:  &http.Client{Timeout: 2 * time.Second},
		RetryWindow: 10 * time.Millisecond,
	}
}

func TestCallerIdentityIdentify(t *testing.T) {
	idp := testkit.NewIdp(t)
	ids := identity.NewCallerIdentity(callerNormalizer(idp.URL), "dev")

	agentJWT := idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "tok-x", "agent": "developer", "project": "qits"})
	appJWT := idp.Mint(t, []string{"qits:system", "clients/dev-qits-dns"}, map[string]any{"sub": "dev-qits-dns"})
	idp.RegisterOpaque("qits_tok_live", agentJWT)
	foreign := testkit.NewIdp(t).Mint(t, []string{"qits:agent"}, map[string]any{"sub": "x"})

	cases := []struct {
		name          string
		authorization string
		admitted      bool
		status        int
		reason        string
		principal     string
		project       string
	}{
		{"no header", "", false, http.StatusUnauthorized, "no-credentials", "", ""},
		{"too short", "Bear", false, http.StatusUnauthorized, "no-credentials", "", ""},
		{"basic scheme", "Basic dXNlcjpwdw==", false, http.StatusUnauthorized, "no-credentials", "", ""},
		{"bearer with nothing", "Bearer    ", false, http.StatusUnauthorized, "no-credentials", "", ""},
		{"an agent jwt", "Bearer " + agentJWT, true, http.StatusOK, "", "agent:developer", "qits"},
		{"scheme is case-insensitive", "  bEaReR   " + appJWT + "  ", true, http.StatusOK, "", "application:qits-dns", ""},
		{"a live opaque token", "Bearer qits_tok_live", true, http.StatusOK, "", "agent:developer", "qits"},
		{"a deleted opaque token", "Bearer qits_tok_deleted", false, http.StatusUnauthorized, "bad-credentials", "", ""},
		{"garbage", "Bearer not-a-jwt", false, http.StatusUnauthorized, "bad-credentials", "", ""},
		{"signed by someone else", "Bearer " + foreign, false, http.StatusUnauthorized, "bad-credentials", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := ids.Identify(context.Background(), tc.authorization)
			if v.Admitted != tc.admitted || v.Status != tc.status || v.Reason != tc.reason {
				t.Fatalf("got %+v", v)
			}
			if tc.admitted {
				if v.Principal.String() != tc.principal || v.Principal.Project() != tc.project {
					t.Fatalf("principal %s project %q", v.Principal, v.Principal.Project())
				}
			} else if v.Message == "" {
				t.Fatal("a refusal carries a message")
			}
		})
	}
}

func TestCallerIdentityUnreachableIdp(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL + "/idp"
	srv.Close()
	idp := testkit.NewIdp(t)
	tok := idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "x"})

	ids := identity.NewCallerIdentity(callerNormalizer(base), "dev")
	for _, authz := range []string{"Bearer " + tok, "Bearer qits_tok_anything"} {
		v := ids.Identify(context.Background(), authz)
		if v.Admitted || v.Status != http.StatusServiceUnavailable || v.Reason != "idp-unreachable" ||
			v.Message != "the identity provider cannot be reached" {
			t.Fatalf("%s: got %+v", authz[:12], v)
		}
	}
}

package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

// TestRoles holds the callers docs/openapi.yml names to the running service,
// behind its ingress gate. Every token is of one client that is both the grant
// table publisher and the credential writer, so a refusal is for the role alone.
// That no other service may use these doors is tested in internal/api.
func TestRoles(t *testing.T) {
	const publisher = "dev-qits-deployments"
	env := testkit.Start(t, testkit.Options{CredentialWriter: publisher})
	s := &states{t: t, env: env}
	contracts.CheckRoles(t, contracts.RolesOptions{
		Golden: contracts.GoldenOptions{BaseURL: env.URL, Setup: s.setUp},
		Authorization: func(t *testing.T, roles ...string) string {
			groups := append([]string{"clients/" + publisher}, roles...)
			return "Bearer " + env.Idp.Mint(t, groups, map[string]any{"sub": publisher})
		},
	})
}

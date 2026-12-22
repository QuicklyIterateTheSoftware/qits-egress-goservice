package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

// TestRoles holds the callers docs/openapi.yml names to the running service,
// behind its ingress gate. Every token is the grant table publisher's, so a
// refusal is for the role alone. That no other service may read or push the
// table is tested in internal/api.
func TestRoles(t *testing.T) {
	env, s, _ := start(t)
	const publisher = "dev-qits-deployments"
	contracts.CheckRoles(t, contracts.RolesOptions{
		Golden: contracts.GoldenOptions{BaseURL: env.URL, Setup: s.setUp},
		Authorization: func(t *testing.T, roles ...string) string {
			groups := append([]string{"clients/" + publisher}, roles...)
			return "Bearer " + env.Idp.Mint(t, groups, map[string]any{"sub": publisher})
		},
	})
}

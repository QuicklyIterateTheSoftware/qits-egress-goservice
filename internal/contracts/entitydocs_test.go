package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-integrations-golib/entitydocs"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

var entityDocs = entitydocs.Options{
	Units:   []entitydocs.Unit{{Name: "egress", Schema: "migrations"}},
	OpenAPI: contracts.OpenAPIFile,
	Tables: map[string]entitydocs.Marking{
		"egress_grant_table":       entitydocs.Domain("putGrantTable", "getGrantTable"),
		"egress_claude_credential": entitydocs.Domain("putClaudeCredential", "getClaudeCredential", "listEgressSecrets"),
		"egress_agy_credential":    entitydocs.Domain("putAgyCredential", "getAgyCredential", "listEgressSecrets"),
		"egress_secret_state":      entitydocs.Domain("listEgressSecrets", "testEgressSecret"),
		"egress_secret_issue":      entitydocs.Domain("listEgressSecrets"),
	},
}

func TestEntityDiagram(t *testing.T) {
	o := entityDocs
	o.DSN = pgtest.DSN(t)
	entitydocs.CheckDiagrams(t, o)
}

func TestEntityExposure(t *testing.T) {
	o := entityDocs
	o.DSN = pgtest.DSN(t)
	entitydocs.CheckExposure(t, o)
}

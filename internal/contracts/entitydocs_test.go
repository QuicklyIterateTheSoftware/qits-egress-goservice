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
		"egress_voice_media_session": entitydocs.Technical(
			"ephemeral cross-replica WebRTC media routing state bound to active signaling WebSockets",
		).NotBackedUp(
			"ephemeral per-call routing rows deleted on signaling close and expired by TTL",
		),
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

package migrations_test

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-egress-goservice/migrations"
)

func TestMain(m *testing.M) { testkit.Main(m) }

// HealthTest.theGrantTableIsMigrated, and Apply is idempotent.
func TestApplyMigratesTheSchemaOnce(t *testing.T) {
	ctx := context.Background()
	pool := testkit.Database(t) // already applied every migration once

	files, err := fs.Glob(migrations.FS, "V*__*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("embedded migrations: %v %v", files, err)
	}
	n, err := migrations.Apply(ctx, pool)
	if err != nil || n != 0 {
		t.Fatalf("a second Apply applies nothing: n=%d err=%v", n, err)
	}

	for table, want := range map[string]string{
		"egress_grant_table": "id,version,body,received_at,received_from",
		"egress_claude_credential": "id,access_token,refresh_token,expires_at,refresh_expires_at,scopes," +
			"subscription_type,rate_limit_tier,source,updated_at,last_refresh_at,last_refresh_error",
		"egress_secret_state": "secret_name,value_sha256,configured,consecutive_401," +
			"first_401_at,last_401_at,last_accepted_at,expires_at,last_probe_at,last_probe_status,updated_at",
		"egress_secret_issue":        "id,secret_name,project_slug,reason_kind,issue,opened_at,resolved_at,resolution",
		"egress_voice_media_session": "id,ice_ufrag,principal,udp_target,tcp_target,expires_at,created_at",
	} {
		rows, err := pool.Query(ctx,
			`select column_name from information_schema.columns
			 where table_schema = current_schema() and table_name = $1 order by ordinal_position`, table)
		if err != nil {
			t.Fatal(err)
		}
		var cols []string
		for rows.Next() {
			var c string
			if err := rows.Scan(&c); err != nil {
				t.Fatal(err)
			}
			cols = append(cols, c)
		}
		rows.Close()
		if got := strings.Join(cols, ","); got != want {
			t.Errorf("%s columns = %s, want %s", table, got, want)
		}
	}

	// The credential table holds a single row (id = 1).
	if _, err := pool.Exec(ctx, `insert into egress_claude_credential
		(id, access_token, refresh_token, expires_at, scopes, source, updated_at)
		values (2, 'a', 'r', now(), '', 's', now())`); err == nil {
		t.Fatal("a second credential row must be refused")
	}
}

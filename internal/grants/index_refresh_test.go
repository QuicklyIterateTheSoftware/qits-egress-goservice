package grants_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

// refreshLogSink forwards each log message to a channel so a test can wait for a
// background refresh without sleeping.
type refreshLogSink struct{ msgs chan string }

func (s refreshLogSink) Enabled(context.Context, slog.Level) bool { return true }
func (s refreshLogSink) Handle(_ context.Context, r slog.Record) error {
	select {
	case s.msgs <- r.Message:
	default:
	}
	return nil
}
func (s refreshLogSink) WithAttrs([]slog.Attr) slog.Handler { return s }
func (s refreshLogSink) WithGroup(string) slog.Handler      { return s }

func refreshAwaitLog(t *testing.T, msgs <-chan string, want string) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case m := <-msgs:
			if strings.Contains(m, want) {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for log %q", want)
		}
	}
}

type refreshApp string

func (a refreshApp) Kind() string      { return "application" }
func (a refreshApp) Project() string   { return "" }
func (a refreshApp) AllProjects() bool { return false }
func (a refreshApp) String() string    { return "application:" + string(a) }

const refreshOldTable = `{"version":40,"routes":[{"application":"qits-edge","environment":"dev",` +
	`"deployedVersion":"2026.1201.101010","name":"hetzner","target":"https://api.hetzner.cloud",` +
	`"secret":"HETZNER_DNS","inject":"bearer","methods":["GET"]}],` +
	`"refused":[{"application":"qits-ci","deployedVersion":"1","reason":"bad"}]}`

// GrantTableDoorTest.aTableWithoutPrincipalsStillLoadsAndIsServedWithThem (the replica that
// did not take the push loads it from the store), plus the refresh's version handling.
func TestIndexRefreshLoadsTheStoredTable(t *testing.T) {
	ctx := context.Background()
	repo := store.NewRepository(testkit.Database(t))
	msgs := make(chan string, 64)
	idx := grants.NewIndex(grants.Options{Repo: repo, Log: slog.New(refreshLogSink{msgs})})
	var adopted []int64
	idx.OnAdopted(func(tbl *grants.Table) { adopted = append(adopted, tbl.Version) })

	// Nothing stored: nothing held.
	if err := idx.Refresh(ctx); err != nil || idx.Current() != nil {
		t.Fatalf("empty store: err=%v current=%v", err, idx.Current())
	}

	if _, err := repo.StoreGrantTable(ctx, 41, []byte(strings.Replace(refreshOldTable, `"version":40`, `"version":41`, 1)), "application:qits-deployments"); err != nil {
		t.Fatal(err)
	}
	if err := idx.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	cur := idx.Current()
	if cur == nil || cur.Version != 41 {
		t.Fatalf("the stored version is adopted: %+v", cur)
	}
	if r := cur.Route(refreshApp("qits-edge"), "hetzner"); r == nil || r.Name != "hetzner" || r.Host != "api.hetzner.cloud" {
		t.Fatalf("a table without principals is indexed under its applications: %+v", r)
	}

	// Same version: no recompile, no notification.
	if err := idx.Refresh(ctx); err != nil || idx.Current() != cur {
		t.Fatalf("an unchanged version keeps the table: err=%v", err)
	}
	if len(adopted) != 1 || adopted[0] != 41 {
		t.Fatalf("observers saw %v, want [41]", adopted)
	}

	// The row vanishes: the in-memory table is cleared, with a warning.
	if err := repo.ClearGrantTable(ctx); err != nil {
		t.Fatal(err)
	}
	if err := idx.Refresh(ctx); err != nil || idx.Current() != nil {
		t.Fatalf("a vanished table clears the index: err=%v current=%v", err, idx.Current())
	}
	refreshAwaitLog(t, msgs, "grant table vanished from database")
}

func TestIndexRefreshReportsACorruptOrUnreadableTable(t *testing.T) {
	ctx := context.Background()
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	idx := grants.NewIndex(grants.Options{Repo: repo})

	// Valid jsonb, but not a grant table.
	if _, err := repo.StoreGrantTable(ctx, 5, []byte(`{"routes":"not a list"}`), "application:qits-deployments"); err != nil {
		t.Fatal(err)
	}
	err := idx.Refresh(ctx)
	if err == nil || !strings.Contains(err.Error(), "corrupt stored grant table") {
		t.Fatalf("a corrupt table is an error, got %v", err)
	}
	if idx.Current() != nil {
		t.Fatal("a corrupt table is not adopted")
	}

	if _, err := pool.Exec(ctx, "drop table egress_grant_table"); err != nil {
		t.Fatal(err)
	}
	if err := idx.Refresh(ctx); err == nil {
		t.Fatal("an unreadable store is an error")
	}
}

func TestIndexRunPollsUntilCancelled(t *testing.T) {
	ctx := context.Background()
	repo := store.NewRepository(testkit.Database(t))
	idx := grants.NewIndex(grants.Options{Repo: repo, RefreshEvery: 5 * time.Millisecond})
	versions := make(chan int64, 16)
	idx.OnAdopted(func(tbl *grants.Table) { versions <- tbl.Version })

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { idx.Run(runCtx); close(done) }()

	if _, err := repo.StoreGrantTable(ctx, 10, []byte(`{"version":10,"routes":[],"refused":[]}`), "application:qits-deployments"); err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-versions:
		if v != 10 {
			t.Fatalf("adopted version %d, want 10", v)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run never adopted the stored table")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestIndexRunLogsFailedRefreshesAndKeepsPolling(t *testing.T) {
	ctx := context.Background()
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	if _, err := pool.Exec(ctx, "drop table egress_grant_table"); err != nil {
		t.Fatal(err)
	}
	msgs := make(chan string, 64)
	idx := grants.NewIndex(grants.Options{Repo: repo, RefreshEvery: 5 * time.Millisecond, Log: slog.New(refreshLogSink{msgs})})

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { idx.Run(runCtx); close(done) }()
	refreshAwaitLog(t, msgs, "initial grant table refresh failed")
	refreshAwaitLog(t, msgs, "grant table refresh failed")
	cancel()
	<-done
}

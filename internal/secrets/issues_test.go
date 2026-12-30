package secrets_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/peers"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/secrets"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

type recordedIssue struct {
	project     string
	title       string
	description string
	qualifiedID string
}

type recordedComment struct {
	qualifiedID string
	body        string
}

type recordedResolve struct {
	qualifiedID string
	reason      string
}

type fakeDesk struct {
	mu       sync.Mutex
	seq      int
	open     map[string]peers.OpenIssue
	created  []recordedIssue
	comments []recordedComment
	resolved []recordedResolve
	delay    time.Duration
}

func (f *fakeDesk) ListOpenIssues(_ context.Context) ([]peers.OpenIssue, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]peers.OpenIssue, 0, len(f.open))
	for _, iss := range f.open {
		out = append(out, iss)
	}
	return out, nil
}

func (f *fakeDesk) CreateIssue(_ context.Context, project, title, description string) (string, error) {
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	qid := fmt.Sprintf("%s-%d", project, f.seq)
	if f.open == nil {
		f.open = make(map[string]peers.OpenIssue)
	}
	f.open[qid] = peers.OpenIssue{
		QualifiedID: qid,
		ProjectSlug: project,
		Title:       title,
	}
	f.created = append(f.created, recordedIssue{project: project, title: title, description: description, qualifiedID: qid})
	return qid, nil
}

func (f *fakeDesk) Comment(_ context.Context, qualifiedID, text string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.comments = append(f.comments, recordedComment{qualifiedID: qualifiedID, body: text})
	return true, nil
}

func (f *fakeDesk) Resolve(_ context.Context, qualifiedID, reason string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.open, qualifiedID)
	f.resolved = append(f.resolved, recordedResolve{qualifiedID: qualifiedID, reason: reason})
	return true, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestFormatIssueDescriptionHard280Limit(t *testing.T) {
	id := secrets.SecretIdentity{
		Name:        "PROJECT_QITS_GITHUB_BACKUP",
		ShortName:   "GITHUB_BACKUP",
		ProjectSlug: "qits",
		SettingKey:  "QITS_EGRESS_SECRET_PROJECT_QITS_GITHUB_BACKUP",
		Command:     "qits egress secrets set GITHUB_BACKUP --project qits",
	}
	pageLink := secrets.SecretsPageLink(id.Name)
	wantLink := "[Egress secrets](/system/egress/secrets#PROJECT_QITS_GITHUB_BACKUP)"
	if pageLink != wantLink {
		t.Fatalf("unexpected pageLink: got %q want %q", pageLink, wantLink)
	}
	longImpact := strings.Repeat("automated git backup push and archive repository twin rename ", 8)

	desc := secrets.FormatIssueDescription(id, secrets.ReasonRefused, longImpact, pageLink, nil, time.Now().UTC())
	if n := utf8.RuneCountInString(desc); n > secrets.MaxIssueDescriptionRunes {
		t.Fatalf("description exceeded 280 runes (%d): %q", n, desc)
	}
	for _, must := range []string{id.Name, "qits", id.Command, wantLink} {
		if !strings.Contains(desc, must) {
			t.Fatalf("description missing required substring %q: %q", must, desc)
		}
	}
	if strings.HasSuffix(desc, ".") {
		t.Fatalf("page link should not end with trailing punctuation: %q", desc)
	}

	// Extreme secret name must stay <= 280 runes and never chop inside the Markdown link.
	hugeName := "PROJECT_QITS_" + strings.Repeat("X", 240)
	hugeID := secrets.SecretIdentity{
		Name:        hugeName,
		ShortName:   strings.Repeat("X", 240),
		ProjectSlug: "qits",
		Command:     "qits egress secrets set " + strings.Repeat("X", 240) + " --project qits",
	}
	hugeDesc := secrets.FormatIssueDescription(hugeID, secrets.ReasonRefused, longImpact, secrets.SecretsPageLink(hugeName), nil, time.Now().UTC())
	if n := utf8.RuneCountInString(hugeDesc); n > secrets.MaxIssueDescriptionRunes {
		t.Fatalf("huge description exceeded 280 runes (%d): %q", n, hugeDesc)
	}
	if strings.Contains(hugeDesc, "[Egress secrets](") && !strings.Contains(hugeDesc, secrets.SecretsPageLink(hugeName)) {
		t.Fatalf("huge description chopped mid-link: %q", hugeDesc)
	}
}

func TestIssueLifecycleThresholdsExpiryAutoResolveAndZeroLeak(t *testing.T) {
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	ctx := context.Background()

	const (
		rawBackupSecret  = "ghp_BackupSecretValueShouldNeverAppear12345"
		rawHetznerSecret = "hz_HetznerSecretValueShouldNeverAppear99999"
	)

	clock := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return clock }

	grantIdx := grants.NewIndex(grants.Options{
		Repo:           repo,
		PlatformOrigin: "https://{label}.qits.example.test",
	})
	secBackup := "PROJECT_QITS_GITHUB_BACKUP"
	secHetzner := "HETZNER_DNS"
	grantIdx.Adopt(grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{
			{
				Principal:   strPtr("application:qits-githost-goservice"),
				Name:        "project-1-backup-api",
				Target:      "https://api.github.com/repos/QuicklyIterateTheSoftware",
				Secret:      &secBackup,
				Inject:      strPtr("bearer"),
				Methods:     []string{"GET", "PATCH"},
				ProjectSlug: strPtr("qits"),
				Token: &grants.TokenMetadata{
					Provider:    strPtr("github"),
					Owner:       strPtr("QuicklyIterateTheSoftware"),
					Description: strPtr("GitHub backup push and archive rename"),
					ExpiresIn:   i32Ptr(365),
					Permissions: []string{"contents:write", "administration:write"},
				},
			},
			{
				Principal: strPtr("application:qits-dns-service"),
				Name:      "hetzner",
				Target:    "https://api.hetzner.cloud",
				Secret:    &secHetzner,
				Inject:    strPtr("bearer"),
				Methods:   []string{"GET", "POST"},
			},
		},
	})

	ss := proxy.NewSecretStore(map[string]string{
		secBackup:  rawBackupSecret,
		secHetzner: rawHetznerSecret,
	})
	backupHash, _ := ss.SHA256Hex(secBackup)
	hetznerHash, _ := ss.SHA256Hex(secHetzner)

	desk := &fakeDesk{}
	probeStatus := http.StatusUnauthorized
	prober := secrets.NewProber(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		if probeStatus == http.StatusOK && r.URL.Host == "api.github.com" {
			h.Set("GitHub-Authentication-Token-Expiration", "2027-12-01 00:00:00 UTC")
		}
		return &http.Response{
			StatusCode: probeStatus,
			Header:     h,
			Body:       http.NoBody,
		}, nil
	}))

	mgr := secrets.NewManager(secrets.ManagerOptions{
		Repo:                   repo,
		Grants:                 grantIdx,
		Secrets:                ss,
		Prober:                 prober,
		Desk:                   desk,
		Domain:                 "example.test",
		DefaultProject:         "qits",
		IssuesEnabled:          true,
		RefusedThreshold:       3,
		ConfirmWindow:          5 * time.Minute,
		ExpiryWarning:          168 * time.Hour,
		OpenIssueProbeInterval: 15 * time.Minute,
		Now:                    nowFn,
	})
	mgr.SyncTable(ctx, grantIdx.Current())

	// 403 alone NEVER files an issue
	mgr.Observer().ObserveSecretResponse(secBackup, "api.github.com", 403, "")
	mgr.Observer().ObserveSecretResponse(secBackup, "api.github.com", 403, "")
	mgr.Observer().ObserveSecretResponse(secBackup, "api.github.com", 403, "")
	if err := mgr.Observer().Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(desk.created) != 0 {
		t.Fatalf("403 must never file an issue, got %+v", desk.created)
	}

	// 2 rapid 401s (< 5m) do NOT file yet
	mgr.Observer().ObserveSecretResponse(secBackup, "api.github.com", 401, "")
	clock = clock.Add(time.Minute)
	mgr.Observer().ObserveSecretResponse(secBackup, "api.github.com", 401, "")
	_ = mgr.Observer().Flush(ctx)
	_ = mgr.Sweep(ctx)
	if len(desk.created) != 0 {
		t.Fatalf("2 rapid 401s must not file yet, got %+v", desk.created)
	}

	// 3rd 401 files exactly ONE issue + first comment with prefilled GitHub link
	clock = clock.Add(time.Minute)
	mgr.Observer().ObserveSecretResponse(secBackup, "api.github.com", 401, "")
	_ = mgr.Observer().Flush(ctx)
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(desk.created) != 1 {
		t.Fatalf("expected 1 issue filed, got %d", len(desk.created))
	}
	iss := desk.created[0]
	if iss.project != "qits" || utf8.RuneCountInString(iss.description) > 280 {
		t.Fatalf("unexpected issue: %+v", iss)
	}
	if !strings.Contains(iss.description, "qits egress secrets set GITHUB_BACKUP --project qits") ||
		!strings.Contains(iss.description, "[Egress secrets](/system/egress/secrets#PROJECT_QITS_GITHUB_BACKUP)") {
		t.Fatalf("description missing command or link: %q", iss.description)
	}
	if len(desk.comments) != 1 || !strings.Contains(desk.comments[0].body, "personal-access-tokens/new") ||
		!strings.Contains(desk.comments[0].body, "**All repositories**") ||
		!strings.Contains(desk.comments[0].body, "[Egress secrets](/system/egress/secrets#PROJECT_QITS_GITHUB_BACKUP)") {
		t.Fatalf("unexpected first comment: %+v", desk.comments)
	}

	// Zero secret leakage check on issue & comment
	for _, forbidden := range []string{rawBackupSecret, rawBackupSecret[:10], backupHash, rawHetznerSecret, hetznerHash} {
		if strings.Contains(iss.title+iss.description+desk.comments[0].body, forbidden) {
			t.Fatalf("SECURITY VIOLATION: leaked %q in issue/comment", forbidden)
		}
	}

	// Second sweep does NOT file a duplicate issue
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(desk.created) != 1 {
		t.Fatalf("expected still 1 open issue, got %d", len(desk.created))
	}

	// 2xx acceptance auto-resolves the open issue naming host, status, and UTC time
	clock = clock.Add(2 * time.Minute)
	mgr.Observer().ObserveSecretResponse(secBackup, "api.github.com", 200, "2027-12-01 00:00:00 UTC")
	_ = mgr.Observer().Flush(ctx)
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(desk.resolved) != 1 || desk.resolved[0].qualifiedID != iss.qualifiedID ||
		!strings.Contains(desk.resolved[0].reason, "api.github.com") ||
		!strings.Contains(desk.resolved[0].reason, "HTTP 200") {
		t.Fatalf("expected auto-resolve on 200, got %+v", desk.resolved)
	}

	// Sustained 2x 401 over >= 5m files an issue for HETZNER_DNS
	mgr.Observer().ObserveSecretResponse(secHetzner, "api.hetzner.cloud", 401, "")
	_ = mgr.Observer().Flush(ctx)
	clock = clock.Add(6 * time.Minute)
	mgr.Observer().ObserveSecretResponse(secHetzner, "api.hetzner.cloud", 401, "")
	_ = mgr.Observer().Flush(ctx)
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(desk.created) != 2 || !strings.Contains(desk.created[1].description, "qits egress secrets set HETZNER_DNS") {
		t.Fatalf("expected sustained 2x 401 to file HETZNER_DNS issue, got %+v", desk.created)
	}

	// Rotation detected via SHA-256 clears 401 streak and immediately probes + auto-resolves
	probeStatus = http.StatusOK
	clock = clock.Add(time.Minute)
	mgr.SetSecrets(proxy.NewSecretStore(map[string]string{
		secBackup:  rawBackupSecret,
		secHetzner: "hz_RotatedNewSecretValue",
	}))
	mgr.SyncTable(ctx, grantIdx.Current())
	if len(desk.resolved) != 2 || desk.resolved[1].qualifiedID != desk.created[1].qualifiedID {
		t.Fatalf("expected rotation probe to auto-resolve HETZNER_DNS issue, got %+v", desk.resolved)
	}

	// Expiring token within warning window (168h) files an EXPIRING issue
	clock = clock.Add(time.Minute)
	soonExp := clock.Add(48 * time.Hour).UTC().Format("2006-01-02 15:04:05 UTC")
	mgr.Observer().ObserveSecretResponse(secBackup, "api.github.com", 200, soonExp)
	_ = mgr.Observer().Flush(ctx)
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(desk.created) != 3 || !strings.Contains(desk.created[2].title, "expires") {
		t.Fatalf("expected EXPIRING issue, got %+v", desk.created)
	}

	// Another 200 while STILL expiring does NOT prematurely resolve the EXPIRING issue
	clock = clock.Add(time.Minute)
	mgr.Observer().ObserveSecretResponse(secBackup, "api.github.com", 200, soonExp)
	_ = mgr.Observer().Flush(ctx)
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(desk.resolved) != 2 {
		t.Fatalf("EXPIRING issue must stay open while still within warning window, resolved=%+v", desk.resolved)
	}

	// Route removal from adopted grant table auto-resolves the remaining open issue
	clock = clock.Add(time.Minute)
	grantIdx.Adopt(grants.GrantTable{
		Version: 2,
		Routes: []grants.Route{
			{
				Principal: strPtr("application:qits-dns-service"),
				Name:      "hetzner",
				Target:    "https://api.hetzner.cloud",
				Secret:    &secHetzner,
				Inject:    strPtr("bearer"),
				Methods:   []string{"GET"},
			},
		},
	})
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(desk.resolved) != 3 || !strings.Contains(desk.resolved[2].reason, "No route") {
		t.Fatalf("expected route-removal auto-resolve, got %+v", desk.resolved)
	}
}

func TestTwoReplicasAdvisoryLockSingleOpenIssue(t *testing.T) {
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	ctx := context.Background()

	grantIdx := grants.NewIndex(grants.Options{Repo: repo, PlatformOrigin: "https://{label}.qits.example.test"})
	sec := "HETZNER_DNS"
	grantIdx.Adopt(grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{{
			Principal: strPtr("application:qits-dns"),
			Name:      "hetzner",
			Target:    "https://api.hetzner.cloud",
			Secret:    &sec,
			Inject:    strPtr("bearer"),
			Methods:   []string{"GET"},
		}},
	})
	ss := proxy.NewSecretStore(map[string]string{sec: "secret-val"})
	desk := &fakeDesk{delay: 80 * time.Millisecond}

	makeMgr := func() *secrets.Manager {
		return secrets.NewManager(secrets.ManagerOptions{
			Repo:          repo,
			Grants:        grantIdx,
			Secrets:       ss,
			Prober:        secrets.NewProber(nil),
			Desk:          desk,
			Domain:        "example.test",
			IssuesEnabled: true,
		})
	}
	m1, m2 := makeMgr(), makeMgr()
	m1.SyncTable(ctx, grantIdx.Current())

	now := time.Now().UTC()
	if err := repo.RecordSecret401(ctx, sec, 3, now.Add(-time.Minute), now); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = m1.Sweep(ctx) }()
	go func() { defer wg.Done(); _ = m2.Sweep(ctx) }()
	wg.Wait()

	if len(desk.created) != 1 {
		t.Fatalf("two replicas sweeping concurrently must file exactly 1 issue, got %d", len(desk.created))
	}

	// Partial unique index also prevents a second open issue row at the DB level.
	err := repo.InsertSecretIssue(ctx, store.SecretIssue{
		ID:          "dup-id",
		SecretName:  sec,
		ProjectSlug: "qits",
		ReasonKind:  secrets.ReasonRefused,
		Issue:       "qits-999",
		OpenedAt:    now,
	})
	if err == nil {
		t.Fatal("expected partial unique index to reject second open issue for same secret")
	}
}

func TestLostCommitAdoptsOpenIssueWithoutDuplicateAndIsolatesSecrets(t *testing.T) {
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	ctx := context.Background()

	clock := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	grantIdx := grants.NewIndex(grants.Options{Repo: repo, PlatformOrigin: "https://{label}.qits.example.test"})
	secA := "HETZNER_DNS"
	secB := "PROJECT_QITS_GITHUB_BACKUP"
	grantIdx.Adopt(grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{
			{
				Principal: strPtr("application:qits-dns-service"),
				Name:      "hetzner",
				Target:    "https://api.hetzner.cloud",
				Secret:    &secA,
				Inject:    strPtr("bearer"),
				Methods:   []string{"GET"},
			},
			{
				Principal:   strPtr("application:qits-githost-goservice"),
				Name:        "backup",
				Target:      "https://api.github.com/repos/QuicklyIterateTheSoftware",
				Secret:      &secB,
				Inject:      strPtr("bearer"),
				Methods:     []string{"GET"},
				ProjectSlug: strPtr("qits"),
				Token: &grants.TokenMetadata{
					Provider:    strPtr("github"),
					Owner:       strPtr("QuicklyIterateTheSoftware"),
					Permissions: []string{"contents:write"},
				},
			},
		},
	})
	ss := proxy.NewSecretStore(map[string]string{secA: "hz-val", secB: "gh-val"})
	desk := &fakeDesk{}
	mgr := secrets.NewManager(secrets.ManagerOptions{
		Repo:          repo,
		Grants:        grantIdx,
		Secrets:       ss,
		Prober:        secrets.NewProber(nil),
		Desk:          desk,
		Domain:        "example.test",
		IssuesEnabled: true,
		Now:           func() time.Time { return clock },
	})
	mgr.SyncTable(ctx, grantIdx.Current())

	// Trigger REFUSED on both secrets.
	if err := repo.RecordSecret401(ctx, secA, 3, clock.Add(-time.Minute), clock); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordSecret401(ctx, secB, 3, clock.Add(-time.Minute), clock); err != nil {
		t.Fatal(err)
	}

	// Simulate a lost commit ONLY for secA using a DEFERRABLE INITIALLY DEFERRED constraint trigger:
	// InsertSecretIssue succeeds inside the tx, then COMMIT fails and rolls back secA's row.
	// secB runs in its own independent transaction and must STILL succeed in the same Sweep!
	_, err := pool.Exec(ctx, `
		CREATE OR REPLACE FUNCTION fail_sec_a_commit() RETURNS trigger AS $$
		BEGIN
			IF NEW.secret_name = 'HETZNER_DNS' THEN
				RAISE EXCEPTION 'simulated lost commit for HETZNER_DNS';
			END IF;
			RETURN NULL;
		END;
		$$ LANGUAGE plpgsql;
		CREATE CONSTRAINT TRIGGER trg_fail_sec_a_commit
		AFTER INSERT ON egress_secret_issue
		DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW EXECUTE FUNCTION fail_sec_a_commit();
	`)
	if err != nil {
		t.Fatalf("failed installing deferred trigger: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS trg_fail_sec_a_commit ON egress_secret_issue; DROP FUNCTION IF EXISTS fail_sec_a_commit();`)
	})

	// Sweep 1: secA creates qits-1 in qits-projects, COMMIT fails (so no DB row and NO comment!),
	// while secB commits qits-2 and posts its comment in its own isolated transaction.
	if err := mgr.Sweep(ctx); err == nil {
		t.Fatal("expected Sweep 1 to report lost-commit error for HETZNER_DNS")
	}

	var secACreated, secBCreated int
	var secAQID, secBQID string
	for _, c := range desk.created {
		if strings.Contains(c.title, secA) {
			secACreated++
			secAQID = c.qualifiedID
		}
		if strings.Contains(c.title, secB) {
			secBCreated++
			secBQID = c.qualifiedID
		}
	}
	if secACreated != 1 || secBCreated != 1 {
		t.Fatalf("expected 1 CreateIssue each after Sweep 1, got secA=%d secB=%d (%+v)", secACreated, secBCreated, desk.created)
	}
	if rowA, err := repo.GetOpenSecretIssue(ctx, secA); err != nil || rowA != nil {
		t.Fatalf("expected no persisted row for secA after lost commit, got row=%+v err=%v", rowA, err)
	}
	if rowB, err := repo.GetOpenSecretIssue(ctx, secB); err != nil || rowB == nil || rowB.Issue != secBQID {
		t.Fatalf("expected secB to commit in its own isolated tx, got row=%+v err=%v", rowB, err)
	}
	// Comment MUST NOT have been posted for secA because its commit failed; secB's comment WAS posted.
	for _, cm := range desk.comments {
		if cm.qualifiedID == secAQID {
			t.Fatalf("comment must not be posted before egress_secret_issue commit succeeds: %+v", desk.comments)
		}
	}
	if len(desk.comments) != 1 || desk.comments[0].qualifiedID != secBQID {
		t.Fatalf("expected 1 comment for secB only after Sweep 1, got %+v", desk.comments)
	}

	// Remove the simulated commit failure and run Sweep 2:
	// Sweep 2 must find secA's open issue by title in qits-projects, adopt secAQID without calling
	// CreateIssue a second time, commit the DB row, and post secA's prefilled-link comment.
	if _, err := pool.Exec(ctx, `DROP TRIGGER trg_fail_sec_a_commit ON egress_secret_issue; DROP FUNCTION fail_sec_a_commit();`); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatalf("Sweep 2 failed: %v", err)
	}

	if len(desk.created) != 2 {
		t.Fatalf("CreateIssue must NOT be called a second time after lost commit; total created=%d (%+v)", len(desk.created), desk.created)
	}
	rowA, err := repo.GetOpenSecretIssue(ctx, secA)
	if err != nil || rowA == nil || rowA.Issue != secAQID {
		t.Fatalf("expected Sweep 2 to adopt %s into DB, got row=%+v err=%v", secAQID, rowA, err)
	}
	if len(desk.comments) != 2 || desk.comments[1].qualifiedID != secAQID {
		t.Fatalf("expected secA comment posted after adoption commit, got %+v", desk.comments)
	}

	// Sweep 3 is a complete no-op.
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatalf("Sweep 3 failed: %v", err)
	}
	if len(desk.created) != 2 || len(desk.comments) != 2 {
		t.Fatalf("Sweep 3 should be idempotent, created=%d comments=%d", len(desk.created), len(desk.comments))
	}
}

func TestRotationClearsStale401ProbeStatus(t *testing.T) {
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	ctx := context.Background()

	clock := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	grantIdx := grants.NewIndex(grants.Options{Repo: repo, PlatformOrigin: "https://{label}.qits.example.test"})
	sec := "HETZNER_DNS"
	grantIdx.Adopt(grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{{
			Principal: strPtr("application:qits-dns-service"),
			Name:      "hetzner",
			Target:    "https://api.hetzner.cloud",
			Secret:    &sec,
			Inject:    strPtr("bearer"),
			Methods:   []string{"GET"},
		}},
	})

	mgr := secrets.NewManager(secrets.ManagerOptions{
		Repo:    repo,
		Grants:  grantIdx,
		Secrets: proxy.NewSecretStore(map[string]string{sec: "old-secret-value"}),
		Prober:  secrets.NewProber(nil),
		Now:     func() time.Time { return clock },
	})
	mgr.SyncTable(ctx, grantIdx.Current())

	// Record a failing 401 probe -> status must be REFUSED.
	if err := repo.RecordSecretProbe(ctx, sec, clock, http.StatusUnauthorized, false, nil); err != nil {
		t.Fatal(err)
	}
	list, err := mgr.List(ctx, "")
	if err != nil || len(list) != 1 || list[0].Status != secrets.StatusRefused || list[0].LastProbeStatus == nil || *list[0].LastProbeStatus != 401 {
		t.Fatalf("expected REFUSED with lastProbeStatus=401 before rotation, got %+v err=%v", list, err)
	}

	// Rotate the secret (no open issue, so no immediate probe runs): stale 401 probe status must be cleared!
	clock = clock.Add(time.Minute)
	mgr.SetSecrets(proxy.NewSecretStore(map[string]string{sec: "rotated-new-secret-value"}))
	mgr.SyncTable(ctx, grantIdx.Current())

	list, err = mgr.List(ctx, "")
	if err != nil || len(list) != 1 {
		t.Fatalf("List after rotation failed: %+v err=%v", list, err)
	}
	if list[0].Status == secrets.StatusRefused {
		t.Fatalf("rotated secret must NOT stay REFUSED due to stale 401 probe status: %+v", list[0])
	}
	if list[0].LastProbeStatus != nil || list[0].LastProbeAt != nil {
		t.Fatalf("expected rotation to clear last_probe_status and last_probe_at, got status=%v at=%v", list[0].LastProbeStatus, list[0].LastProbeAt)
	}
}

func TestHealthyFlushesDoNotWakeSweep(t *testing.T) {
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var clockMu sync.Mutex
	clock := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}

	grantIdx := grants.NewIndex(grants.Options{Repo: repo, PlatformOrigin: "https://{label}.qits.example.test"})
	sec := "PROJECT_QITS_GITHUB_BACKUP"
	grantIdx.Adopt(grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{{
			Principal:   strPtr("application:qits-githost-goservice"),
			Name:        "backup",
			Target:      "https://api.github.com/repos/QuicklyIterateTheSoftware",
			Secret:      &sec,
			Inject:      strPtr("bearer"),
			Methods:     []string{"GET"},
			ProjectSlug: strPtr("qits"),
		}},
	})
	desk := &fakeDesk{}
	mgr := secrets.NewManager(secrets.ManagerOptions{
		Repo:          repo,
		Grants:        grantIdx,
		Secrets:       proxy.NewSecretStore(map[string]string{sec: "gh-val"}),
		Prober:        secrets.NewProber(nil),
		Desk:          desk,
		Domain:        "example.test",
		IssuesEnabled: true,
		SweepInterval: time.Hour,             // periodic timer won't fire during test
		FlushInterval: 15 * time.Millisecond, // let Observer.Run flush naturally
		ExpiryWarning: 168 * time.Hour,
		Now:           nowFn,
	})

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		mgr.Run(ctx)
	}()
	defer func() {
		cancel()
		<-runDone
	}()

	waitFor := func(cond func() bool, msg string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal(msg)
	}

	// Wait for startup SyncTable + initial sweep to settle.
	waitFor(func() bool { return mgr.SweepCount() >= 1 }, "expected initial startup sweep")
	time.Sleep(80 * time.Millisecond)
	baseline := mgr.SweepCount()

	// Multiple healthy 200 flushes (distant expiry > 7d, no open issue) MUST NOT wake sweep.
	distantExp := clock.Add(90 * 24 * time.Hour).UTC().Format("2006-01-02 15:04:05 UTC")
	var lastHealthyAt time.Time
	for i := 0; i < 5; i++ {
		clockMu.Lock()
		clock = clock.Add(time.Second)
		lastHealthyAt = clock
		clockMu.Unlock()
		mgr.Observer().ObserveSecretResponse(sec, "api.github.com", 200, distantExp)
		target := lastHealthyAt
		waitFor(func() bool {
			st, err := repo.GetSecretState(ctx, sec)
			return err == nil && st != nil && st.LastAcceptedAt != nil && !st.LastAcceptedAt.Before(target)
		}, "expected healthy 200 to flush to DB")
	}
	time.Sleep(100 * time.Millisecond)
	if got := mgr.SweepCount(); got != baseline {
		t.Fatalf("healthy 2xx flushes with no open issue must not wake sweep: baseline=%d got=%d", baseline, got)
	}

	// A 401 flush MUST wake sweep.
	clockMu.Lock()
	clock = clock.Add(time.Second)
	clockMu.Unlock()
	mgr.Observer().ObserveSecretResponse(sec, "api.github.com", 401, "")
	waitFor(func() bool { return mgr.SweepCount() > baseline }, "expected 401 flush to wake sweep")
	after401 := mgr.SweepCount()

	// A 200 flush entering the expiring window (< 7d) with no open issue MUST wake sweep and file EXPIRING.
	clockMu.Lock()
	clock = clock.Add(time.Second)
	soonExp := clock.Add(48 * time.Hour).UTC().Format("2006-01-02 15:04:05 UTC")
	clockMu.Unlock()
	mgr.Observer().ObserveSecretResponse(sec, "api.github.com", 200, soonExp)
	waitFor(func() bool {
		desk.mu.Lock()
		defer desk.mu.Unlock()
		return len(desk.created) == 1
	}, "expected expiring 200 flush to wake sweep and file EXPIRING issue")
	if mgr.SweepCount() <= after401 {
		t.Fatalf("expected sweep count to advance on expiring flush: after401=%d now=%d", after401, mgr.SweepCount())
	}

	// Subsequent 200 flushes while EXPIRING issue is already open and token is STILL expiring
	// must NOT spam sweeps.
	time.Sleep(80 * time.Millisecond)
	afterExp := mgr.SweepCount()
	for i := 0; i < 3; i++ {
		clockMu.Lock()
		clock = clock.Add(time.Second)
		lastHealthyAt = clock
		clockMu.Unlock()
		mgr.Observer().ObserveSecretResponse(sec, "api.github.com", 200, soonExp)
		target := lastHealthyAt
		waitFor(func() bool {
			st, err := repo.GetSecretState(ctx, sec)
			return err == nil && st != nil && st.LastAcceptedAt != nil && !st.LastAcceptedAt.Before(target)
		}, "expected still-expiring 200 to flush to DB")
	}
	time.Sleep(100 * time.Millisecond)
	if got := mgr.SweepCount(); got != afterExp {
		t.Fatalf("still-expiring 2xx flushes with open EXPIRING issue should not spam sweeps: baseline=%d got=%d", afterExp, got)
	}

	// A 200 flush with a fresh non-expiring token while EXPIRING issue is open MUST wake sweep and resolve it.
	clockMu.Lock()
	clock = clock.Add(time.Second)
	freshExp := clock.Add(180 * 24 * time.Hour).UTC().Format("2006-01-02 15:04:05 UTC")
	clockMu.Unlock()
	mgr.Observer().ObserveSecretResponse(sec, "api.github.com", 200, freshExp)
	waitFor(func() bool {
		desk.mu.Lock()
		defer desk.mu.Unlock()
		return len(desk.resolved) == 1
	}, "expected fresh-token 200 flush to wake sweep and resolve EXPIRING issue")
}

func TestRefusedTransitionToExpiringWhenAcceptedWithinWarningWindow(t *testing.T) {
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	ctx := context.Background()

	clock := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	grantIdx := grants.NewIndex(grants.Options{Repo: repo, PlatformOrigin: "https://{label}.qits.example.test"})
	sec := "PROJECT_QITS_GITHUB_BACKUP"
	grantIdx.Adopt(grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{{
			Principal:   strPtr("application:qits-githost-goservice"),
			Name:        "backup",
			Target:      "https://api.github.com/repos/QuicklyIterateTheSoftware",
			Secret:      &sec,
			Inject:      strPtr("bearer"),
			Methods:     []string{"GET"},
			ProjectSlug: strPtr("qits"),
			Token: &grants.TokenMetadata{
				Provider:    strPtr("github"),
				Owner:       strPtr("QuicklyIterateTheSoftware"),
				Permissions: []string{"contents:write"},
			},
		}},
	})
	desk := &fakeDesk{}
	prober := secrets.NewProber(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		h.Set("GitHub-Authentication-Token-Expiration", clock.Add(72*time.Hour).UTC().Format("2006-01-02 15:04:05 UTC"))
		return &http.Response{StatusCode: http.StatusOK, Header: h, Body: http.NoBody}, nil
	}))
	mgr := secrets.NewManager(secrets.ManagerOptions{
		Repo:          repo,
		Grants:        grantIdx,
		Secrets:       proxy.NewSecretStore(map[string]string{sec: "gh-val"}),
		Prober:        prober,
		Desk:          desk,
		Domain:        "example.test",
		IssuesEnabled: true,
		ExpiryWarning: 168 * time.Hour,
		Now:           func() time.Time { return clock },
	})
	mgr.SyncTable(ctx, grantIdx.Current())

	// 1. Trigger REFUSED and file a REFUSED issue.
	for i := 0; i < 3; i++ {
		mgr.Observer().ObserveSecretResponse(sec, "api.github.com", 401, "")
	}
	if err := mgr.Observer().Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(desk.created) != 1 || !strings.Contains(desk.created[0].title, "refused") {
		t.Fatalf("expected 1 REFUSED issue, got %+v", desk.created)
	}
	refusedQID := desk.created[0].qualifiedID

	// 2. Secret is accepted again (200) with expiry within 7 days (48h).
	clock = clock.Add(5 * time.Minute)
	soonExp := clock.Add(48 * time.Hour).UTC().Format("2006-01-02 15:04:05 UTC")
	mgr.Observer().ObserveSecretResponse(sec, "api.github.com", 200, soonExp)
	if err := mgr.Observer().Flush(ctx); err != nil {
		t.Fatal(err)
	}

	// Even before Sweep runs, computeStatus MUST report EXPIRING (not REFUSED).
	list, err := mgr.List(ctx, "")
	if err != nil || len(list) != 1 || list[0].Status != secrets.StatusExpiring {
		t.Fatalf("expected status EXPIRING immediately after 200 with <7d expiry, got %+v err=%v", list, err)
	}

	// 3. Sweep resolves the REFUSED issue and opens exactly one EXPIRING issue (zero duplicate open issues).
	if err := mgr.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if len(desk.resolved) != 1 || desk.resolved[0].qualifiedID != refusedQID {
		t.Fatalf("expected REFUSED issue %s to be resolved, got %+v", refusedQID, desk.resolved)
	}
	if len(desk.created) != 2 || !strings.Contains(desk.created[1].title, "expires") {
		t.Fatalf("expected EXPIRING issue opened after REFUSED resolved, got %+v", desk.created)
	}
	expiringQID := desk.created[1].qualifiedID

	openIss, err := repo.GetOpenSecretIssue(ctx, sec)
	if err != nil || openIss == nil || openIss.Issue != expiringQID || openIss.ReasonKind != secrets.ReasonExpiring {
		t.Fatalf("expected single open EXPIRING issue %s in DB, got %+v err=%v", expiringQID, openIss, err)
	}
	list, err = mgr.List(ctx, "")
	if err != nil || len(list) != 1 || list[0].Status != secrets.StatusExpiring || list[0].OpenIssue == nil || *list[0].OpenIssue != expiringQID {
		t.Fatalf("expected List to show EXPIRING with %s, got %+v err=%v", expiringQID, list, err)
	}

	// 4. Verify the same REFUSED -> EXPIRING transition via TestStored (passing probe with <7d expiry).
	// First resolve the EXPIRING issue with a long-lived token, then refuse again, then probe with 72h expiry.
	clock = clock.Add(5 * time.Minute)
	mgr.Observer().ObserveSecretResponse(sec, "api.github.com", 200, clock.Add(300*24*time.Hour).UTC().Format("2006-01-02 15:04:05 UTC"))
	_ = mgr.Observer().Flush(ctx)
	_ = mgr.Sweep(ctx)
	if len(desk.resolved) != 2 {
		t.Fatalf("expected EXPIRING issue resolved by long-lived token, got %+v", desk.resolved)
	}

	clock = clock.Add(5 * time.Minute)
	for i := 0; i < 3; i++ {
		mgr.Observer().ObserveSecretResponse(sec, "api.github.com", 401, "")
	}
	_ = mgr.Observer().Flush(ctx)
	_ = mgr.Sweep(ctx)
	if len(desk.created) != 3 || !strings.Contains(desk.created[2].title, "refused") {
		t.Fatalf("expected second REFUSED issue, got %+v", desk.created)
	}
	secondRefusedQID := desk.created[2].qualifiedID

	clock = clock.Add(5 * time.Minute)
	if _, err := mgr.TestStored(ctx, sec); err != nil {
		t.Fatal(err)
	}
	if len(desk.resolved) != 3 || desk.resolved[2].qualifiedID != secondRefusedQID {
		t.Fatalf("expected TestStored passing probe to resolve REFUSED issue %s, got %+v", secondRefusedQID, desk.resolved)
	}
	if len(desk.created) != 4 || !strings.Contains(desk.created[3].title, "expires") {
		t.Fatalf("expected TestStored passing probe with <7d expiry to open EXPIRING issue, got %+v", desk.created)
	}
	list, err = mgr.List(ctx, "")
	if err != nil || len(list) != 1 || list[0].Status != secrets.StatusExpiring {
		t.Fatalf("expected status EXPIRING after passing probe with <7d expiry, got %+v err=%v", list, err)
	}
}

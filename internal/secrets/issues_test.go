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
	created  []recordedIssue
	comments []recordedComment
	resolved []recordedResolve
	delay    time.Duration
}

func (f *fakeDesk) CreateIssue(_ context.Context, project, title, description string) (string, error) {
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	qid := fmt.Sprintf("%s-%d", project, f.seq)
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
	pageURL := secrets.SecretsPageURL("wohlben.eu", id.Name)
	longImpact := strings.Repeat("automated git backup push and archive repository twin rename ", 8)

	desc := secrets.FormatIssueDescription(id, secrets.ReasonRefused, longImpact, pageURL, nil, time.Now().UTC())
	if n := utf8.RuneCountInString(desc); n > secrets.MaxIssueDescriptionRunes {
		t.Fatalf("description exceeded 280 runes (%d): %q", n, desc)
	}
	for _, must := range []string{id.Name, "qits", id.Command, pageURL} {
		if !strings.Contains(desc, must) {
			t.Fatalf("description missing required substring %q: %q", must, desc)
		}
	}
	if strings.HasSuffix(desc, ".") {
		t.Fatalf("page URL should not end with trailing punctuation: %q", desc)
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
		!strings.Contains(iss.description, "https://qits.example.test/system/egress/secrets#PROJECT_QITS_GITHUB_BACKUP") {
		t.Fatalf("description missing command or link: %q", iss.description)
	}
	if len(desk.comments) != 1 || !strings.Contains(desk.comments[0].body, "personal-access-tokens/new") ||
		!strings.Contains(desk.comments[0].body, "**All repositories**") {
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

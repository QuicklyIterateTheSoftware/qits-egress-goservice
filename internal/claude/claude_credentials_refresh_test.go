package claude_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

const (
	refresherOldAccess  = "sk-ant-oat01-old-access"
	refresherOldRefresh = "sk-ant-ort01-old-refresh"
	refresherNewAccess  = "sk-ant-oat01-rotated-access"
	refresherNewRefresh = "sk-ant-ort01-rotated-refresh"
	refresherClientID   = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
)

// refresherEndpoint is a fake Claude OAuth token endpoint counting calls.
type refresherEndpoint struct {
	srv    *httptest.Server
	calls  atomic.Int32
	answer atomic.Int32
	mu     sync.Mutex
	bodies []map[string]string
	// refreshExpiresIn is answered as refresh_token_expires_in unless nil. Set before the first call.
	refreshExpiresIn any
}

func newRefresherEndpoint(t *testing.T) *refresherEndpoint {
	t.Helper()
	e := &refresherEndpoint{}
	e.answer.Store(http.StatusOK)
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		var body map[string]string
		_ = json.Unmarshal(raw, &body)
		e.mu.Lock()
		e.bodies = append(e.bodies, body)
		e.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if status := int(e.answer.Load()); status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"error":"invalid_grant","echo":"`+refresherOldRefresh+`"}`)
			return
		}
		answer := map[string]any{
			"token_type":    "Bearer",
			"access_token":  refresherNewAccess,
			"refresh_token": refresherNewRefresh,
			"expires_in":    28800,
			"scope":         "user:inference user:profile",
		}
		if e.refreshExpiresIn != nil {
			answer["refresh_token_expires_in"] = e.refreshExpiresIn
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

// refresherLog captures slog output.
type refresherLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *refresherLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *refresherLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func refresherReplica(repo *store.Repository, url string, log *refresherLog) *claude.Credentials {
	var logger *slog.Logger
	if log != nil {
		logger = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return claude.NewCredentials(claude.Options{
		Repo:          repo,
		Endpoint:      &claude.TokenEndpoint{URL: url + "/v1/oauth/token", ClientID: refresherClientID, Timeout: 5 * time.Second},
		RefreshMargin: 60 * time.Minute,
		Log:           logger,
	})
}

func refresherHold(t *testing.T, repo *store.Repository, expiresAt time.Time) {
	t.Helper()
	if err := repo.ReplaceClaudeCredential(context.Background(), store.ClaudeLogin{
		AccessToken:  refresherOldAccess,
		RefreshToken: refresherOldRefresh,
		ExpiresAt:    expiresAt,
		Scopes:       "user:inference",
		Source:       "hand-over t",
	}); err != nil {
		t.Fatal(err)
	}
}

func refresherHeld(t *testing.T, repo *store.Repository) *store.ClaudeCredential {
	t.Helper()
	held, err := repo.HeldClaudeCredential(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if held == nil {
		t.Fatal("nothing held")
	}
	return held
}

// Ports ClaudeRefresherTest.twoReplicasRacingMakeOneCallAndBothSeeTheRotatedPair.
func TestRefresherTwoReplicasRacingMakeOneCall(t *testing.T) {
	repo := store.NewRepository(testkit.Database(t))
	ep := newRefresherEndpoint(t)
	refresherHold(t, repo, time.Now().Add(10*time.Minute))

	first := refresherReplica(repo, ep.srv.URL, nil)
	second := refresherReplica(repo, ep.srv.URL, nil)
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([]store.RefreshResult, 2)
	for i, r := range []*claude.Credentials{first, second} {
		wg.Add(1)
		go func(i int, r *claude.Credentials) {
			defer wg.Done()
			<-start
			res, err := r.RefreshIfDue(context.Background())
			if err != nil {
				t.Error(err)
			}
			results[i] = res
		}(i, r)
	}
	close(start)
	wg.Wait()

	if n := ep.calls.Load(); n != 1 {
		t.Fatalf("token endpoint called %d times, want exactly 1", n)
	}
	got := map[store.RefreshResult]bool{results[0]: true, results[1]: true}
	if !got[store.RefreshRotated] || !got[store.RefreshNotDue] {
		t.Fatalf("one rotated, the other found it no longer due: %v", results)
	}
	held := refresherHeld(t, repo)
	if held.AccessToken != refresherNewAccess || held.RefreshToken != refresherNewRefresh {
		t.Fatalf("rotated pair not stored: %v", held)
	}
	if held.Scopes != "user:inference user:profile" || held.LastRefreshAt == nil || held.LastRefreshError != nil {
		t.Fatalf("unexpected held: %+v", held)
	}
	if !held.ExpiresAt.After(time.Now().Add(7 * time.Hour)) {
		t.Fatalf("expiresAt %v, want now + 8 h", held.ExpiresAt)
	}
	ep.mu.Lock()
	sent := ep.bodies[0]
	ep.mu.Unlock()
	if sent["grant_type"] != "refresh_token" || sent["refresh_token"] != refresherOldRefresh || sent["client_id"] != refresherClientID {
		t.Fatalf("unexpected request body: %v", sent)
	}
	// The replica that rotated holds the new pair in memory already.
	for _, r := range []*claude.Credentials{first, second} {
		if err := r.Reload(context.Background()); err != nil {
			t.Fatal(err)
		}
		if c := r.Current(); c == nil || c.AccessToken != refresherNewAccess || c.RefreshToken != refresherNewRefresh || !r.Usable() {
			t.Fatalf("replica does not see the rotated pair: %+v", c)
		}
	}
}

// Ports ClaudeRefresherTest.aLoginWithMoreThanTheMarginLeftIsNotRefreshed and nothingHeldCallsNothing.
func TestRefresherNotDueAndNotHeldCallNothing(t *testing.T) {
	repo := store.NewRepository(testkit.Database(t))
	ep := newRefresherEndpoint(t)
	c := refresherReplica(repo, ep.srv.URL, nil)

	res, err := c.RefreshIfDue(context.Background())
	if err != nil || res != store.RefreshNotHeld {
		t.Fatalf("nothing held: %v %v", res, err)
	}
	refresherHold(t, repo, time.Now().Add(5*time.Hour))
	res, err = c.RefreshIfDue(context.Background())
	if err != nil || res != store.RefreshNotDue {
		t.Fatalf("comfortable login: %v %v", res, err)
	}
	if n := ep.calls.Load(); n != 0 {
		t.Fatalf("token endpoint called %d times", n)
	}
	if held := refresherHeld(t, repo); held.AccessToken != refresherOldAccess {
		t.Fatalf("held changed: %v", held)
	}
}

// Ports ClaudeRefresherTest.aRefusalIsRecordedWithoutTheBody and
// ClaudeCredentialDoorTest.aHeldLoginExpiredWhoseRefreshFailedIsHeldButNotUsable.
func TestRefresherRefusalIsRecordedWithoutTheBody(t *testing.T) {
	repo := store.NewRepository(testkit.Database(t))
	ep := newRefresherEndpoint(t)
	log := &refresherLog{}
	c := refresherReplica(repo, ep.srv.URL, log)
	refresherHold(t, repo, time.Now().Add(-time.Hour))
	if err := c.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !c.Usable() {
		t.Fatal("expired, but no refresh tried yet: usable")
	}

	ep.answer.Store(http.StatusBadRequest)
	res, err := c.RefreshIfDue(context.Background())
	if err != nil || res != store.RefreshFailed {
		t.Fatalf("got %v %v", res, err)
	}
	held := refresherHeld(t, repo)
	if held.LastRefreshError == nil || *held.LastRefreshError != "the token endpoint answered 400" {
		t.Fatalf("lastRefreshError %v", held.LastRefreshError)
	}
	if held.AccessToken != refresherOldAccess || held.RefreshToken != refresherOldRefresh {
		t.Fatal("the held pair stays")
	}
	if c.Usable() {
		t.Fatal("expired and the refresh failed: not usable")
	}
	if cur := c.Current(); cur == nil || cur.LastRefreshError == nil || cur.UsableAt(time.Now()) {
		t.Fatalf("in-memory copy not reloaded: %+v", cur)
	}
	out := log.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "the token endpoint answered 400") {
		t.Fatalf("expected a WARN naming the reason, got %q", out)
	}
	for _, leak := range []string{refresherOldRefresh, refresherOldAccess, "invalid_grant"} {
		if strings.Contains(out, leak) {
			t.Fatalf("log leaked %q: %s", leak, out)
		}
	}

	// A successful refresh makes it usable again.
	ep.answer.Store(http.StatusOK)
	res, err = c.RefreshIfDue(context.Background())
	if err != nil || res != store.RefreshRotated || !c.Usable() {
		t.Fatalf("got %v %v usable=%v", res, err, c.Usable())
	}
	if cur := c.Current(); cur.AccessToken != refresherNewAccess || cur.LastRefreshError != nil {
		t.Fatalf("unexpected current: %+v", cur)
	}
	if !strings.Contains(log.String(), "the claude credential is refreshed") {
		t.Fatalf("expected an INFO line, got %q", log.String())
	}
	if strings.Contains(log.String(), refresherNewAccess) || strings.Contains(log.String(), refresherNewRefresh) {
		t.Fatal("log leaked the rotated pair")
	}
}

func TestRefresherStoresAndLogsTheRefreshExpiry(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	before := now.Add(5 * 24 * time.Hour)
	moved := now.Add(30 * 24 * time.Hour)
	cases := []struct {
		name     string
		held     *time.Time
		answer   any
		want     *time.Time
		wantLine string
	}{
		{"present moves the date", &before, 30 * 24 * 3600, &moved, "refreshExpiryAnswered=true refreshExpiresAt=2027-01-20T10:00:00Z"},
		{"present sets a missing date", nil, 30 * 24 * 3600, &moved, "refreshExpiryAnswered=true refreshExpiresAt=2027-01-20T10:00:00Z"},
		{"absent keeps the date", &before, nil, &before, "refreshExpiryAnswered=false refreshExpiresAt=2026-12-26T10:00:00Z"},
		{"zero keeps the date", &before, 0, &before, "refreshExpiryAnswered=false refreshExpiresAt=2026-12-26T10:00:00Z"},
		{"a wrong type keeps the date", &before, "2592000", &before, "refreshExpiryAnswered=false refreshExpiresAt=2026-12-26T10:00:00Z"},
		{"absent and none held", nil, nil, nil, `refreshExpiryAnswered=false refreshExpiresAt=""`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			repo := store.NewRepository(testkit.Database(t))
			ep := newRefresherEndpoint(t)
			ep.refreshExpiresIn = tc.answer
			log := &refresherLog{}
			c := claude.NewCredentials(claude.Options{
				Repo:     repo,
				Endpoint: &claude.TokenEndpoint{URL: ep.srv.URL, ClientID: refresherClientID},
				Now:      func() time.Time { return now },
				Log:      slog.New(slog.NewTextHandler(log, nil)),
			})
			if err := repo.ReplaceClaudeCredential(ctx, store.ClaudeLogin{
				AccessToken: refresherOldAccess, RefreshToken: refresherOldRefresh,
				ExpiresAt: now.Add(10 * time.Minute), RefreshExpiresAt: tc.held, Source: "t",
			}); err != nil {
				t.Fatal(err)
			}
			if res, err := c.RefreshIfDue(ctx); err != nil || res != store.RefreshRotated {
				t.Fatalf("got %v %v", res, err)
			}
			held := refresherHeld(t, repo)
			if held.AccessToken != refresherNewAccess || held.RefreshToken != refresherNewRefresh {
				t.Fatal("rotated pair not stored")
			}
			got := held.RefreshExpiresAt
			if (got == nil) != (tc.want == nil) || got != nil && !got.Equal(*tc.want) {
				t.Fatalf("stored refreshExpiresAt %v, want %v", got, tc.want)
			}
			out := log.String()
			if !strings.Contains(out, `msg="the claude credential is refreshed" `+tc.wantLine+"\n") {
				t.Fatalf("log %q, want %q", out, tc.wantLine)
			}
			for _, leak := range []string{refresherOldAccess, refresherOldRefresh, refresherNewAccess, refresherNewRefresh} {
				if strings.Contains(out, leak) {
					t.Fatal("log leaked a token")
				}
			}
		})
	}
}

// Ports ClaudeRefresherTest.anUnreachableEndpointIsAFixedReason.
func TestRefresherUnreachableEndpointIsAFixedReason(t *testing.T) {
	repo := store.NewRepository(testkit.Database(t))
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL
	srv.Close()
	c := refresherReplica(repo, base, &refresherLog{})
	refresherHold(t, repo, time.Now().Add(10*time.Minute))
	res, err := c.RefreshIfDue(context.Background())
	if err != nil || res != store.RefreshFailed {
		t.Fatalf("got %v %v", res, err)
	}
	held := refresherHeld(t, repo)
	if held.LastRefreshError == nil || !strings.HasPrefix(*held.LastRefreshError, "the token endpoint cannot be reached") {
		t.Fatalf("lastRefreshError %v", held.LastRefreshError)
	}
	if !c.Usable() {
		t.Fatal("not yet expired: still usable although the refresh failed")
	}
}

func TestCredentialsReloadAndClear(t *testing.T) {
	repo := store.NewRepository(testkit.Database(t))
	c := refresherReplica(repo, "http://unused", nil)
	ctx := context.Background()

	if err := c.Reload(ctx); err != nil || c.Current() != nil || c.Usable() {
		t.Fatalf("nothing held: %v %+v", err, c.Current())
	}
	exp := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Microsecond)
	refresherHold(t, repo, exp)
	if err := c.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	cur := c.Current()
	if cur == nil || cur.AccessToken != refresherOldAccess || cur.RefreshToken != refresherOldRefresh ||
		cur.Scopes != "user:inference" || !cur.ExpiresAt.Equal(exp) || cur.LastRefreshError != nil || !c.Usable() {
		t.Fatalf("unexpected held copy: %+v", cur)
	}
	c.Clear()
	if c.Current() != nil || c.Usable() {
		t.Fatal("Clear must drop the in-memory copy")
	}
	if err := c.Reload(ctx); err != nil || c.Current() == nil {
		t.Fatalf("reload after Clear: %v", err)
	}
	if err := repo.ClearClaudeCredential(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Reload(ctx); err != nil || c.Current() != nil {
		t.Fatalf("a deleted row must clear the copy: %v %+v", err, c.Current())
	}
}

func TestCredentialsWithoutRepoOrEndpoint(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.FixedZone("x", 3600))
	c := claude.NewCredentials(claude.Options{Now: func() time.Time { return now }})
	if c.RefreshMargin() != 60*time.Minute {
		t.Fatalf("default margin %v", c.RefreshMargin())
	}
	if got := c.Now(); !got.Equal(now) || got.Location() != time.UTC {
		t.Fatalf("Now %v", got)
	}
	if err := c.Reload(context.Background()); err != nil || c.Current() != nil {
		t.Fatal("no repo: nothing to load")
	}
	if res, err := c.RefreshIfDue(context.Background()); err != nil || res != store.RefreshNotHeld {
		t.Fatalf("no repo: %v %v", res, err)
	}
	repo := store.NewRepository(testkit.Database(t))
	noEndpoint := claude.NewCredentials(claude.Options{Repo: repo, RefreshMargin: 5 * time.Minute})
	if noEndpoint.RefreshMargin() != 5*time.Minute {
		t.Fatalf("margin %v", noEndpoint.RefreshMargin())
	}
	if res, err := noEndpoint.RefreshIfDue(context.Background()); err != nil || res != store.RefreshNotHeld {
		t.Fatalf("no endpoint: %v %v", res, err)
	}
	var nilHeld *claude.Held
	if nilHeld.UsableAt(now) {
		t.Fatal("no login is not usable")
	}
}

func TestCredentialsRefreshUnstored(t *testing.T) {
	ep := newRefresherEndpoint(t)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	c := claude.NewCredentials(claude.Options{
		Endpoint: &claude.TokenEndpoint{URL: ep.srv.URL, ClientID: refresherClientID},
		Now:      func() time.Time { return now },
	})
	out := c.RefreshUnstored(context.Background(), "hand-over-refresh")
	if !out.Rotation.Succeeded() || out.Rotation.AccessToken != refresherNewAccess || !out.Rotation.ExpiresAt.Equal(now.Add(8*time.Hour)) {
		t.Fatalf("unexpected: %+v", out)
	}
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if ep.bodies[0]["refresh_token"] != "hand-over-refresh" {
		t.Fatalf("sent %v", ep.bodies[0])
	}
}

// refresherBrokenRepo is a repository whose credential table is gone, so every read fails.
func refresherBrokenRepo(t *testing.T) *store.Repository {
	t.Helper()
	pool := testkit.Database(t)
	if _, err := pool.Exec(context.Background(), "drop table egress_claude_credential"); err != nil {
		t.Fatal(err)
	}
	return store.NewRepository(pool)
}

func TestCredentialsDatabaseErrors(t *testing.T) {
	repo := refresherBrokenRepo(t)
	c := refresherReplica(repo, "http://unused", nil)
	if err := c.Reload(context.Background()); err == nil {
		t.Fatal("expected a reload error")
	}
	if _, err := c.RefreshIfDue(context.Background()); err == nil {
		t.Fatal("expected a refresh error")
	}
}

func refresherEventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		<-tick.C
	}
}

func TestCredentialsRunRereadsAndRefreshes(t *testing.T) {
	repo := store.NewRepository(testkit.Database(t))
	ep := newRefresherEndpoint(t)
	c := claude.NewCredentials(claude.Options{
		Repo:         repo,
		Endpoint:     &claude.TokenEndpoint{URL: ep.srv.URL, ClientID: refresherClientID},
		RefreshCheck: 5 * time.Millisecond,
		RereadEvery:  5 * time.Millisecond,
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx) }()

	// A login stored by another replica becomes visible through the reread loop, and
	// being due, the refresh loop rotates it.
	refresherHold(t, repo, time.Now().Add(10*time.Minute))
	refresherEventually(t, "the refresh loop to rotate the login", func() bool {
		cur := c.Current()
		return cur != nil && cur.AccessToken == refresherNewAccess
	})
	if n := ep.calls.Load(); n != 1 {
		t.Fatalf("token endpoint called %d times, want 1", n)
	}
	cancel()
	<-done
}

func TestCredentialsRunLogsLoopFailures(t *testing.T) {
	log := &refresherLog{}
	c := claude.NewCredentials(claude.Options{
		Repo:         refresherBrokenRepo(t),
		Endpoint:     &claude.TokenEndpoint{URL: "http://unused"},
		RefreshCheck: 5 * time.Millisecond,
		RereadEvery:  5 * time.Millisecond,
		Log:          slog.New(slog.NewTextHandler(log, nil)),
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx) }()
	for _, line := range []string{
		"initial claude credential load failed",
		"claude credential reread failed",
		"claude credential refresh check failed",
	} {
		refresherEventually(t, line, func() bool { return strings.Contains(log.String(), line) })
	}
	cancel()
	<-done
}

func TestCredentialsRenewed(t *testing.T) {
	ctx := context.Background()
	repo := store.NewRepository(testkit.Database(t))
	log := &refresherLog{}
	c := refresherReplica(repo, "http://unused", log)
	refresherHold(t, repo, time.Now().Add(8*time.Hour))
	if err := c.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if h := c.Renewed(ctx, refresherOldAccess); h != nil {
		t.Fatal("an unchanged token is not renewed")
	}
	if err := repo.ReplaceClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken: refresherNewAccess, RefreshToken: refresherNewRefresh, ExpiresAt: time.Now().Add(8 * time.Hour), Source: "t",
	}); err != nil {
		t.Fatal(err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if h := c.Renewed(gone, refresherOldAccess); h != nil && h.AccessToken != refresherNewAccess {
		t.Fatal("a caller that left got another login")
	}
	if h := c.Renewed(ctx, refresherOldAccess); h == nil || h.AccessToken != refresherNewAccess || c.Current() != h {
		t.Fatal("the new login is returned and held")
	}
	if err := repo.ClearClaudeCredential(ctx); err != nil {
		t.Fatal(err)
	}
	if h := c.Renewed(ctx, refresherNewAccess); h != nil || c.Current() != nil {
		t.Fatal("a deleted login is not renewed")
	}
	if h := claude.NewCredentials(claude.Options{}).Renewed(ctx, "x"); h != nil {
		t.Fatal("no repo: nothing to renew")
	}

	broken := refresherReplica(refresherBrokenRepo(t), "http://unused", log)
	if h := broken.Renewed(ctx, refresherOldAccess); h != nil {
		t.Fatal("a failed reread renews nothing")
	}
	out := log.String()
	if !strings.Contains(out, "claude credential reread after a 401 failed") {
		t.Fatalf("no warning: %q", out)
	}
	for _, leak := range []string{refresherOldAccess, refresherNewAccess, refresherOldRefresh, refresherNewRefresh} {
		if strings.Contains(out, leak) {
			t.Fatal("log leaked a token")
		}
	}
}

func TestCredentialsUpgradeScopesSingleFlightAndRefusal(t *testing.T) {
	ctx := context.Background()

	t.Run("concurrent upgrade makes one call and persists merged scopes", func(t *testing.T) {
		repo := store.NewRepository(testkit.Database(t))
		var calls atomic.Int32
		var gotScope atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			raw, _ := io.ReadAll(r.Body)
			var body map[string]string
			_ = json.Unmarshal(raw, &body)
			gotScope.Store(body["scope"])
			time.Sleep(30 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token_type":    "Bearer",
				"access_token":  refresherNewAccess,
				"refresh_token": refresherNewRefresh,
				"expires_in":    28800,
				"scope":         body["scope"],
			})
		}))
		t.Cleanup(srv.Close)

		refresherHold(t, repo, time.Now().Add(8*time.Hour))
		log := &refresherLog{}
		first := refresherReplica(repo, srv.URL, log)
		second := refresherReplica(repo, srv.URL, nil)
		if err := first.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		if err := second.Reload(ctx); err != nil {
			t.Fatal(err)
		}

		var wg sync.WaitGroup
		start := make(chan struct{})
		results := make([]*claude.Held, 3)
		for i, r := range []*claude.Credentials{first, first, second} {
			wg.Add(1)
			go func(idx int, c *claude.Credentials) {
				defer wg.Done()
				<-start
				results[idx] = c.UpgradeScopes(ctx, "user:voice")
			}(i, r)
		}
		close(start)
		wg.Wait()

		if n := calls.Load(); n != 1 {
			t.Fatalf("expected exactly 1 upstream refresh call across singleflight+rowlock, got %d", n)
		}
		if sc, _ := gotScope.Load().(string); sc != "user:inference user:voice" {
			t.Fatalf("upstream scope=%q, want %q", sc, "user:inference user:voice")
		}
		for i, h := range results {
			if h == nil || h.AccessToken != refresherNewAccess || h.Scopes != "user:inference user:voice" {
				t.Fatalf("caller %d got %+v", i, h)
			}
		}
		held := refresherHeld(t, repo)
		if held.Scopes != "user:inference user:voice" || held.AccessToken != refresherNewAccess || held.RefreshToken != refresherNewRefresh {
			t.Fatalf("persisted row mismatch: %+v", held)
		}
		for _, leak := range []string{refresherOldAccess, refresherOldRefresh, refresherNewAccess, refresherNewRefresh} {
			if strings.Contains(log.String(), leak) {
				t.Fatalf("log leaked token %q", leak)
			}
		}
	})

	t.Run("upstream refusal leaves held credential untouched and usable", func(t *testing.T) {
		repo := store.NewRepository(testkit.Database(t))
		ep := newRefresherEndpoint(t)
		ep.answer.Store(http.StatusBadRequest)
		log := &refresherLog{}
		c := refresherReplica(repo, ep.srv.URL, log)
		refresherHold(t, repo, time.Now().Add(8*time.Hour))
		if err := c.Reload(ctx); err != nil {
			t.Fatal(err)
		}

		res := c.UpgradeScopes(ctx, "user:voice")
		if res == nil || res.AccessToken != refresherOldAccess || res.Scopes != "user:inference" || res.LastRefreshError != nil {
			t.Fatalf("unexpected fallback held: %+v", res)
		}
		if !c.Usable() {
			t.Fatal("credential must remain usable after scope-upgrade refusal")
		}
		held := refresherHeld(t, repo)
		if held.AccessToken != refresherOldAccess || held.RefreshToken != refresherOldRefresh || held.LastRefreshError != nil || held.Scopes != "user:inference" {
			t.Fatalf("stored credential was mutated on refusal: %+v", held)
		}
		for _, leak := range []string{refresherOldAccess, refresherOldRefresh, "invalid_grant"} {
			if strings.Contains(log.String(), leak) {
				t.Fatalf("log leaked %q", leak)
			}
		}
	})
}

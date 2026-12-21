package tlsleaf

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

var mgrT0 = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

const mgrLife = 7 * 24 * time.Hour

// movingClock is a clock the test moves (LeafCertificatesTest.MovingClock).
type movingClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *movingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *movingClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.mu.Unlock()
}

type handReply struct {
	leaf *Leaf
	err  error
}

type handAsk struct {
	host  string
	reply chan handReply
}

// handIssuer records every issuance asked; the test answers each by hand
// (LeafCertificatesTest.HandIssuer).
type handIssuer struct {
	mu    sync.Mutex
	asks  []*handAsk
	asked chan *handAsk
}

func newHandIssuer() *handIssuer { return &handIssuer{asked: make(chan *handAsk, 64)} }

func (h *handIssuer) Issue(ctx context.Context, host string) (*Leaf, error) {
	a := &handAsk{host: host, reply: make(chan handReply, 1)}
	h.mu.Lock()
	h.asks = append(h.asks, a)
	h.mu.Unlock()
	h.asked <- a
	select {
	case r := <-a.reply:
		return r.leaf, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// take waits for the next issuance to be asked.
func (h *handIssuer) take(t *testing.T) *handAsk {
	t.Helper()
	select {
	case a := <-h.asked:
		return a
	case <-time.After(10 * time.Second):
		t.Fatal("no issuance asked")
		return nil
	}
}

// none asserts that nothing further was asked.
func (h *handIssuer) none(t *testing.T) {
	t.Helper()
	select {
	case a := <-h.asked:
		t.Fatalf("unexpected issuance for %s", a.host)
	default:
	}
}

// complete answers a and waits until the manager has recorded the outcome.
func complete(t *testing.T, m *Manager, a *handAsk, leaf *Leaf, err error) {
	t.Helper()
	m.mu.Lock()
	req := m.inFlight[a.host]
	m.mu.Unlock()
	if req == nil {
		t.Fatalf("%s is not in flight", a.host)
	}
	a.reply <- handReply{leaf: leaf, err: err}
	select {
	case <-req.done:
	case <-time.After(10 * time.Second):
		t.Fatalf("issuance of %s never finished", a.host)
	}
}

func handLeaf(host string, notBefore time.Time, serial string) *Leaf {
	return &Leaf{Host: host, Serial: serial, NotBefore: notBefore, NotAfter: notBefore.Add(mgrLife)}
}

func inFlightHosts(m *Manager) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for h := range m.inFlight {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func retryAt(m *Manager, host string) (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.failures[host]
	if f == nil {
		return time.Time{}, false
	}
	return f.retryAt, true
}

type mgrFixture struct {
	clock  *movingClock
	issuer *handIssuer
	m      *Manager
	logs   *logCapture
}

func newMgrFixture(t *testing.T, opts ManagerOptions) *mgrFixture {
	t.Helper()
	f := &mgrFixture{clock: &movingClock{now: mgrT0}, issuer: newHandIssuer(), logs: newLogCapture()}
	opts.Issuer = f.issuer
	opts.Now = f.clock.Now
	opts.Log = f.logs.logger()
	if opts.RenewFraction == 0 {
		opts.RenewFraction = 2.0 / 3.0
	}
	f.m = NewManager(opts)
	return f
}

// issueAndComplete wants host, lets a tick ask for it and answers with a leaf from now.
func (f *mgrFixture) issueAndComplete(t *testing.T, host, serial string) *Leaf {
	t.Helper()
	f.m.Want([]string{host})
	f.m.Tick(context.Background())
	leaf := handLeaf(host, f.clock.Now(), serial)
	complete(t, f.m, f.issuer.take(t), leaf, nil)
	return leaf
}

func TestNewManagerDefaults(t *testing.T) {
	m := NewManager(ManagerOptions{RenewFraction: 1.5})
	if m.renewFraction != 0.6667 || m.concurrency != 4 || m.backoffMin != 30*time.Second ||
		m.backoffMax != 10*time.Minute || m.inlineTimeout != 10*time.Second || m.checkInterval != 5*time.Second ||
		m.now == nil || m.log == nil {
		t.Fatalf("defaults not applied: %+v", m)
	}
}

// LeafCertificatesTest.atMostFourAreIssuedAtOnce
func TestManagerAtMostFourAreIssuedAtOnce(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	ctx := context.Background()
	f.m.Want([]string{"a.example.org", "b.example.org", "c.example.org", "d.example.org", "e.example.org", "f.example.org", " ", "A.example.org"})
	f.m.Tick(ctx)
	var asks []*handAsk
	for i := 0; i < 4; i++ {
		asks = append(asks, f.issuer.take(t))
	}
	if got := len(inFlightHosts(f.m)); got != 4 {
		t.Fatalf("in flight = %d, want 4", got)
	}

	f.m.Tick(ctx)
	f.issuer.none(t) // a tick starts nothing while four are in flight

	complete(t, f.m, asks[0], handLeaf(asks[0].host, mgrT0, "1"), nil)
	f.m.Tick(ctx)
	asks = append(asks, f.issuer.take(t)) // a finished one makes room for the next

	complete(t, f.m, asks[1], nil, &IssueError{Status: 503, Reason: "down"})
	f.m.Tick(ctx)
	asks = append(asks, f.issuer.take(t)) // so does a failed one

	seen := map[string]bool{}
	for _, a := range asks {
		if seen[a.host] {
			t.Fatalf("%s asked twice", a.host)
		}
		seen[a.host] = true
	}
	if len(seen) != 6 {
		t.Fatalf("hosts asked = %v", seen)
	}
	f.m.Tick(ctx)
	f.issuer.none(t)
}

// LeafCertificatesTest.aHostWithAValidLeafIsNotIssuedAgain
func TestManagerHostWithAValidLeafIsNotIssuedAgain(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	f.issueAndComplete(t, "api.example.org", "1")
	f.m.Want([]string{"api.example.org"})
	f.m.Tick(context.Background())
	f.issuer.none(t)
	if got := f.m.LeafFor("API.example.org"); got == nil || got.Serial != "1" {
		t.Fatalf("LeafFor = %v", got)
	}
}

// LeafCertificatesTest.aLeafIsRenewedAtTwoThirdsOfItsLife
func TestManagerRenewsAtTwoThirdsOfLife(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	first := f.issueAndComplete(t, "api.example.org", "1")
	renewAt := first.RenewAt(2.0 / 3.0)

	f.clock.Set(renewAt.Add(-time.Second))
	f.m.Tick(context.Background())
	f.issuer.none(t) // not before two thirds

	f.clock.Set(renewAt)
	f.m.Tick(context.Background())
	a := f.issuer.take(t) // renewed at two thirds
	second := handLeaf("api.example.org", renewAt, "2")
	complete(t, f.m, a, second, nil)
	if f.m.LeafFor("api.example.org") != second {
		t.Fatal("the renewed leaf is not served")
	}
}

// LeafCertificatesTest.aFailedRenewalKeepsServingTheOldLeafUntilItExpires, and the failure log line.
func TestManagerFailedRenewalKeepsServingTheOldLeaf(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	first := f.issueAndComplete(t, "api.example.org", "1")
	issued := f.logs.next(t, "egress leaf issued")
	if issued.Attrs["host"] != "api.example.org" || issued.Attrs["serial"] != "1" {
		t.Fatalf("issued log = %+v", issued)
	}

	f.clock.Set(first.RenewAt(2.0 / 3.0))
	f.m.Tick(context.Background())
	complete(t, f.m, f.issuer.take(t), nil, &IssueError{Status: 503, Reason: "unavailable\nagain"})

	if f.m.LeafFor("api.example.org") != first {
		t.Fatal("the old leaf is not served after a failed renewal")
	}
	warn := f.logs.next(t, "egress leaf failed")
	want := map[string]string{"host": "api.example.org", "status": "503", "reason": "unavailable again", "retryIn": "30s", "serving": "1"}
	for k, v := range want {
		if warn.Attrs[k] != v {
			t.Fatalf("warn %s = %q, want %q (%+v)", k, warn.Attrs[k], v, warn.Attrs)
		}
	}
	if warn.Level != slog.LevelWarn {
		t.Fatalf("level = %v", warn.Level)
	}

	f.clock.Set(first.NotAfter)
	if f.m.LeafFor("api.example.org") != nil {
		t.Fatal("a leaf is served past its notAfter")
	}
	if _, err := f.m.GetCertificate(nil); err == nil {
		t.Fatal("a nil hello got a certificate")
	}
}

// LeafCertificatesTest.failuresBackOffFromThirtySecondsToTenMinutes
func TestManagerFailuresBackOffFromThirtySecondsToTenMinutes(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	ctx := context.Background()
	f.m.Want([]string{"api.example.org"})
	f.m.Tick(ctx)
	var waits []time.Duration
	for failure := 1; failure <= 7; failure++ {
		a := f.issuer.take(t)
		complete(t, f.m, a, nil, &IssueError{Status: 503, Reason: "unavailable"})
		at, ok := retryAt(f.m, "api.example.org")
		if !ok {
			t.Fatal("no backoff recorded")
		}
		waits = append(waits, at.Sub(f.clock.Now()))

		f.clock.Set(at.Add(-time.Second))
		f.m.Tick(ctx)
		f.issuer.none(t) // nothing before the backoff ends
		f.clock.Set(at)
		f.m.Tick(ctx)
	}
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 10 * time.Minute, 10 * time.Minute}
	for i := range want {
		if waits[i] != want[i] {
			t.Fatalf("waits = %v, want %v", waits, want)
		}
	}
	complete(t, f.m, f.issuer.take(t), handLeaf("api.example.org", f.clock.Now(), "1"), nil)
	if _, ok := retryAt(f.m, "api.example.org"); ok {
		t.Fatal("a success did not clear the backoff")
	}
}

func TestManagerBackoffCapsAtTheMaximum(t *testing.T) {
	m := NewManager(ManagerOptions{BackoffMin: 7 * time.Minute, BackoffMax: 10 * time.Minute})
	for n, want := range map[int]time.Duration{0: 7 * time.Minute, 1: 7 * time.Minute, 2: 10 * time.Minute, 9: 10 * time.Minute} {
		if got := m.backoffFor(n); got != want {
			t.Fatalf("backoffFor(%d) = %v, want %v", n, got, want)
		}
	}
	m = NewManager(ManagerOptions{BackoffMin: 7 * time.Minute, BackoffMax: 4 * time.Minute})
	if got := m.backoffFor(2); got != 4*time.Minute {
		t.Fatalf("backoffFor above the cap = %v", got)
	}
}

// LeafCertificatesTest.anExpiredLeafIsDroppedAndAWantedHostIssuedAgain
func TestManagerExpiredLeafIsDroppedAndIssuedAgain(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	first := f.issueAndComplete(t, "api.example.org", "1")
	f.clock.Set(first.RenewAt(2.0 / 3.0))
	f.m.Tick(context.Background())
	complete(t, f.m, f.issuer.take(t), nil, errors.New("unavailable"))
	f.clock.Set(first.NotAfter)
	f.m.Tick(context.Background())
	f.m.mu.Lock()
	_, held := f.m.leaves["api.example.org"]
	f.m.mu.Unlock()
	if held {
		t.Fatal("the expired leaf was not evicted")
	}
	if a := f.issuer.take(t); a.host != "api.example.org" {
		t.Fatalf("asked %s", a.host)
	}
}

// LeafCertificatesTest.aHostNoLongerWantedIsNotRenewed
func TestManagerHostNoLongerWantedIsNotRenewed(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	first := f.issueAndComplete(t, "api.example.org", "1")
	f.m.Want(nil)
	f.clock.Set(first.RenewAt(2.0 / 3.0))
	f.m.Tick(context.Background())
	f.issuer.none(t)
	if f.m.LeafFor("api.example.org") != first {
		t.Fatal("the leaf is not kept until it expires")
	}
}

func TestManagerWantDropsTheQueueAndBackoffOfUnwantedHosts(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{Concurrency: 1})
	ctx := context.Background()
	f.m.Want([]string{"a.example.org"})
	f.m.Tick(ctx)
	complete(t, f.m, f.issuer.take(t), nil, errors.New("down"))
	if _, ok := retryAt(f.m, "a.example.org"); !ok {
		t.Fatal("no backoff")
	}

	f.m.Want([]string{"b.example.org", "c.example.org", "d.example.org"})
	if _, ok := retryAt(f.m, "a.example.org"); ok {
		t.Fatal("an unwanted host kept its backoff")
	}
	f.m.Tick(ctx)
	first := f.issuer.take(t)
	f.m.mu.Lock()
	queued := append([]string(nil), f.m.queued...)
	f.m.mu.Unlock()
	if len(queued) != 2 {
		t.Fatalf("queued = %v", queued)
	}
	keep := queued[0]
	f.m.Want([]string{first.host, keep})
	f.m.mu.Lock()
	queued = append([]string(nil), f.m.queued...)
	_, stillIn := f.m.inQueue[keep]
	inQueue := len(f.m.inQueue)
	f.m.mu.Unlock()
	if len(queued) != 1 || queued[0] != keep || !stillIn || inQueue != 1 {
		t.Fatalf("queued = %v, inQueue = %d", queued, inQueue)
	}

	// A tick leaves a queued host queued and an in-flight host in flight.
	f.m.Tick(ctx)
	f.issuer.none(t)
	complete(t, f.m, first, handLeaf(first.host, mgrT0, "1"), nil)
	f.m.Tick(ctx)
	if a := f.issuer.take(t); a.host != keep {
		t.Fatalf("asked %s, want %s", a.host, keep)
	}
}

// LeafCertificatesTest.issueNowAnswersTheHeldLeaf
func TestManagerIssueNowAnswersTheHeldLeaf(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	first := f.issueAndComplete(t, "api.example.org", "1")
	got, err := f.m.IssueNow(context.Background(), " API.example.org")
	if err != nil || got != first {
		t.Fatalf("IssueNow = %v, %v", got, err)
	}
	f.issuer.none(t)
}

// LeafCertificatesTest.issueNowIssuesAtOnceOutsideTheQueue
func TestManagerIssueNowIssuesAtOnceOutsideTheQueue(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	f.m.Want([]string{"a.example.org", "b.example.org", "c.example.org", "d.example.org"})
	f.m.Tick(context.Background())
	for i := 0; i < 4; i++ {
		f.issuer.take(t)
	}
	type result struct {
		leaf *Leaf
		err  error
	}
	done := make(chan result, 1)
	go func() {
		l, err := f.m.IssueNow(context.Background(), "new.example.org")
		done <- result{l, err}
	}()
	a := f.issuer.take(t)
	if a.host != "new.example.org" {
		t.Fatalf("asked %s: queued behind the four", a.host)
	}
	leaf := handLeaf("new.example.org", mgrT0, "9")
	a.reply <- handReply{leaf: leaf}
	r := <-done
	if r.err != nil || r.leaf != leaf || f.m.LeafFor("new.example.org") != leaf {
		t.Fatalf("IssueNow = %v, %v", r.leaf, r.err)
	}
}

// LeafCertificatesTest.issueNowJoinsAnIssuanceInFlight
func TestManagerIssueNowJoinsAnIssuanceInFlight(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	f.m.Want([]string{"api.example.org"})
	f.m.Tick(context.Background())
	a := f.issuer.take(t)
	done := make(chan *Leaf, 1)
	go func() {
		l, _ := f.m.IssueNow(context.Background(), "api.example.org")
		done <- l
	}()
	leaf := handLeaf("api.example.org", mgrT0, "1")
	complete(t, f.m, a, leaf, nil)
	if got := <-done; got != leaf {
		t.Fatalf("IssueNow = %v", got)
	}
	f.issuer.none(t) // one issuance, shared
}

func TestManagerIssueNowTakesAQueuedHostOutOfTheQueue(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{Concurrency: 1})
	f.m.Want([]string{"a.example.org", "b.example.org"})
	f.m.Tick(context.Background())
	first := f.issuer.take(t)
	queued := "a.example.org"
	if first.host == queued {
		queued = "b.example.org"
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.m.IssueNow(context.Background(), queued)
		done <- err
	}()
	a := f.issuer.take(t)
	if a.host != queued {
		t.Fatalf("asked %s", a.host)
	}
	f.m.mu.Lock()
	n := len(f.m.queued)
	f.m.mu.Unlock()
	if n != 0 {
		t.Fatal("the inline host is still queued")
	}
	a.reply <- handReply{leaf: handLeaf(queued, mgrT0, "2")}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// LeafCertificatesTest.issueNowTimesOut
func TestManagerIssueNowTimesOutAndTheIssuanceCarriesOn(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{InlineTimeout: 50 * time.Millisecond})
	_, err := f.m.IssueNow(context.Background(), "slow.example.org")
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
	leaf := handLeaf("slow.example.org", mgrT0, "1")
	complete(t, f.m, f.issuer.take(t), leaf, nil)
	if f.m.LeafFor("slow.example.org") != leaf {
		t.Fatal("the late leaf was not kept")
	}
}

func TestManagerIssueNowHonoursTheCallersContext(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := f.m.IssueNow(ctx, "api.example.org")
		done <- err
	}()
	a := f.issuer.take(t)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	complete(t, f.m, a, handLeaf(a.host, mgrT0, "1"), nil)
}

// LeafCertificatesTest.anInlineFailureFailsTheCallerAndBacksOff
func TestManagerInlineFailureFailsTheCallerAndBacksOff(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{})
	done := make(chan error, 1)
	go func() {
		_, err := f.m.IssueNow(context.Background(), "api.example.org")
		done <- err
	}()
	a := f.issuer.take(t)
	a.reply <- handReply{err: &IssueError{Status: 503, Reason: "unavailable"}}
	err := <-done
	var ie *IssueError
	if !errors.As(err, &ie) || ie.Status != 503 {
		t.Fatalf("err = %v", err)
	}
	at, ok := retryAt(f.m, "api.example.org")
	if !ok || !at.Equal(mgrT0.Add(30*time.Second)) {
		t.Fatalf("retryAt = %v, %v", at, ok)
	}
}

func TestManagerWithoutAnIssuer(t *testing.T) {
	m := NewManager(ManagerOptions{})
	m.Want([]string{"api.example.org"})
	m.Tick(context.Background())
	if len(m.inFlight) != 0 || len(m.queued) != 0 {
		t.Fatal("a manager without an issuer queued work")
	}
	if _, err := m.IssueNow(context.Background(), "api.example.org"); err == nil || !strings.Contains(err.Error(), "no leaf issuer") {
		t.Fatalf("err = %v", err)
	}
}

func TestManagerFailureLogReasons(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status string
		reason string
	}{
		{"plain error", errors.New("dial: refused"), "-", "dial: refused"},
		{"issue error without status", &IssueError{Reason: "no token"}, "-", "no token"},
		{"long reason", errors.New(strings.Repeat("r", 250)), "-", strings.Repeat("r", 200)},
		{"neither leaf nor error", nil, "-", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMgrFixture(t, ManagerOptions{})
			f.m.Want([]string{"api.example.org"})
			f.m.Tick(context.Background())
			complete(t, f.m, f.issuer.take(t), nil, tc.err)
			rec := f.logs.next(t, "egress leaf failed")
			if rec.Attrs["status"] != tc.status || rec.Attrs["reason"] != tc.reason || rec.Attrs["serving"] != "-" {
				t.Fatalf("log = %+v", rec.Attrs)
			}
		})
	}
}

func TestManagerRunTicksUntilCancelled(t *testing.T) {
	f := newMgrFixture(t, ManagerOptions{CheckInterval: 5 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		f.m.Run(ctx)
		close(stopped)
	}()
	// The first tick runs at once with nothing wanted; a later one picks up the wanted host.
	f.m.Want([]string{"api.example.org"})
	a := f.issuer.take(t)
	if a.host != "api.example.org" {
		t.Fatalf("asked %s", a.host)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestFormatInt(t *testing.T) {
	for v, want := range map[int]string{0: "0", 7: "7", 503: "503", 1234567: "1234567"} {
		if got := formatInt(v); got != want {
			t.Fatalf("formatInt(%d) = %q", v, got)
		}
	}
}

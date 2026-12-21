package tlsleaf

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
)

const scHost = "api.hetzner.cloud"

// fakeAnchorsDoor stands in for GET /certificates/api/anchors.
type fakeAnchorsDoor struct {
	srv *httptest.Server

	mu      sync.Mutex
	status  int
	body    string
	auths   []string
	accepts []string
	hits    chan struct{}
	count   atomic.Int32
}

func newFakeAnchorsDoor(t *testing.T, version string, anchors ...AnchorInfo) *fakeAnchorsDoor {
	t.Helper()
	f := &fakeAnchorsDoor{hits: make(chan struct{}, 1024)}
	f.publish(version, anchors...)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.auths = append(f.auths, r.Header.Get("Authorization"))
		f.accepts = append(f.accepts, r.Method+" "+r.URL.Path+" "+r.Header.Get("Accept"))
		status, body := f.status, f.body
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
		f.count.Add(1)
		select {
		case f.hits <- struct{}{}:
		default:
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAnchorsDoor) publish(version string, anchors ...AnchorInfo) {
	raw, _ := json.Marshal(AnchorsJSON{Version: version, Anchors: anchors})
	f.answer(http.StatusOK, string(raw))
}

func (f *fakeAnchorsDoor) answer(status int, body string) {
	f.mu.Lock()
	f.status, f.body = status, body
	f.mu.Unlock()
}

func (f *fakeAnchorsDoor) url() string { return f.srv.URL + "/certificates/" }

// waitHits waits until the door has answered at least n times in total.
func (f *fakeAnchorsDoor) waitHits(t *testing.T, n int32) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for f.count.Load() < n {
		select {
		case <-f.hits:
		case <-deadline:
			t.Fatalf("anchors door answered %d times, want %d", f.count.Load(), n)
		}
	}
}

// fakeInterception stands in for the plain proxy listener: it answers CONNECT and then
// terminates TLS with the configured certificate, answering HEAD /v1/ with 502.
type fakeInterception struct {
	ln net.Listener

	mu            sync.Mutex
	connectStatus int
	connectRaw    string
	cert          tls.Certificate
	hangUp        bool
	connects      []string
	proxyAuths    []string
	heads         []string
}

func newFakeInterception(t *testing.T, cert tls.Certificate) *fakeInterception {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeInterception{ln: ln, connectStatus: http.StatusOK, cert: cert}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeInterception) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeInterception) set(fn func(f *fakeInterception)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

func (f *fakeInterception) seen() (connects, auths, heads []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.connects...), append([]string(nil), f.proxyAuths...), append([]string(nil), f.heads...)
}

func (f *fakeInterception) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	f.mu.Lock()
	f.connects = append(f.connects, req.Method+" "+req.Host)
	f.proxyAuths = append(f.proxyAuths, req.Header.Get("Proxy-Authorization"))
	status, raw, cert, hangUp := f.connectStatus, f.connectRaw, f.cert, f.hangUp
	f.mu.Unlock()
	if raw != "" {
		_, _ = io.WriteString(c, raw)
		return
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n", status, http.StatusText(status))
		return
	}
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err := tc.Handshake(); err != nil {
		return
	}
	if hangUp {
		return
	}
	head, err := http.ReadRequest(bufio.NewReader(tc))
	if err != nil {
		return
	}
	f.mu.Lock()
	f.heads = append(f.heads, head.Method+" "+head.URL.Path+" "+head.Host)
	f.mu.Unlock()
	_, _ = io.WriteString(tc, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

func scTarget(port int) *grants.CompiledRoute {
	return &grants.CompiledRoute{
		Principal: "application:qits-egress", Name: "tls-self-check", SSL: true, Host: scHost, Port: port,
		Methods: map[string]struct{}{"CONNECT": {}},
	}
}

type scFixture struct {
	ca      *testCA
	anchors *fakeAnchorsDoor
	proxy   *fakeInterception
	serving tls.Certificate
	logs    *logCapture
}

func newSCFixture(t *testing.T) *scFixture {
	t.Helper()
	ca := newTestCA(t, "qits platform CA dev 2026-11")
	serving := ca.tlsCert(t, []string{scHost}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, true)
	return &scFixture{
		ca:      ca,
		anchors: newFakeAnchorsDoor(t, "v1", AnchorInfo{SHA256: strings.ToUpper(ca.digest()), Subject: "CN=qits platform CA dev 2026-11, O=qits"}),
		proxy:   newFakeInterception(t, serving),
		serving: serving,
		logs:    newLogCapture(),
	}
}

func (f *scFixture) opts() SelfCheckOptions {
	return SelfCheckOptions{
		CertificatesURL: f.anchors.url(),
		Tokens:          staticTokens{tok: "egress-own-token"},
		ProxyPort:       f.proxy.port,
		ApplicationName: "qits-egress",
		Timeout:         5 * time.Second,
		Log:             f.logs.logger(),
	}
}

// TlsSelfCheckTest.theAnchorsFetchCarriesTheBearer and theAnchorsAnswerIsReadForItsDigestsAndSubjects
func TestFetchAnchorsJSONCarriesTheBearerAndReadsTheAnswer(t *testing.T) {
	door := newFakeAnchorsDoor(t, "31a1", AnchorInfo{SHA256: "AC7B", Subject: "CN=qits platform CA dev 2026-11, O=qits"})
	got, err := FetchAnchorsJSON(context.Background(), nil, door.url(), staticTokens{tok: "egress-own-token"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != "31a1" || len(got.Anchors) != 1 || got.Anchors[0].SHA256 != "AC7B" ||
		got.Anchors[0].Subject != "CN=qits platform CA dev 2026-11, O=qits" {
		t.Fatalf("anchors = %+v", got)
	}
	if door.auths[0] != "Bearer egress-own-token" || door.accepts[0] != "GET /certificates/api/anchors application/json" {
		t.Fatalf("request = %q %q", door.auths[0], door.accepts[0])
	}

	// Without a usable token the call still goes out, with no Authorization.
	for _, tokens := range []TokenSource{nil, staticTokens{err: errors.New("none")}, staticTokens{}} {
		if _, err := FetchAnchorsJSON(context.Background(), http.DefaultClient, door.url(), tokens); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range door.auths[1:] {
		if a != "" {
			t.Fatalf("authorization sent without a token: %q", a)
		}
	}
}

func TestFetchAnchorsJSONFailures(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"not 200", http.StatusServiceUnavailable, `{}`, "answered 503"},
		{"not json", http.StatusOK, `nope`, "invalid character"},
		{"no anchors", http.StatusOK, `{"version":"v1","anchors":[]}`, "no anchors published"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			door := newFakeAnchorsDoor(t, "v1")
			door.answer(tc.status, tc.body)
			_, err := FetchAnchorsJSON(context.Background(), nil, door.url(), nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := FetchAnchorsJSON(context.Background(), nil, "http://bad\x7fhost", nil); err == nil {
		t.Fatal("a bad URL fetched")
	}
	door := newFakeAnchorsDoor(t, "v1")
	door.srv.Close()
	if _, err := FetchAnchorsJSON(context.Background(), nil, door.url(), nil); err == nil {
		t.Fatal("a closed door answered")
	}
}

func TestSelfCheckProbeOnceProvesTheInterception(t *testing.T) {
	f := newSCFixture(t)
	s := NewSelfCheck(f.opts())
	serial, issuer, status, err := s.ProbeOnce(context.Background(), scTarget(-1))
	if err != nil {
		t.Fatal(err)
	}
	if want := f.serving.Leaf.SerialNumber.Text(16); serial != want {
		t.Fatalf("serial = %q, want %q", serial, want)
	}
	if issuer != "CN=qits platform CA dev 2026-11, O=qits" || status != http.StatusBadGateway {
		t.Fatalf("issuer = %q, status = %d", issuer, status)
	}
	connects, auths, heads := f.proxy.seen()
	if connects[0] != "CONNECT api.hetzner.cloud:443" || auths[0] != "Bearer egress-own-token" {
		t.Fatalf("CONNECT = %v / %v", connects, auths)
	}
	if heads[0] != "HEAD /v1/ api.hetzner.cloud" {
		t.Fatalf("HEAD = %v", heads)
	}

	// An explicit port is named in the Host header.
	if _, _, _, err := s.ProbeOnce(context.Background(), scTarget(8443)); err != nil {
		t.Fatal(err)
	}
	connects, _, heads = f.proxy.seen()
	if connects[1] != "CONNECT api.hetzner.cloud:8443" || heads[1] != "HEAD /v1/ api.hetzner.cloud:8443" {
		t.Fatalf("CONNECT = %v, HEAD = %v", connects, heads)
	}
}

func TestSelfCheckProbeOnceFailures(t *testing.T) {
	cases := []struct {
		name       string
		arrange    func(t *testing.T, f *scFixture, o *SelfCheckOptions)
		want       string
		wantStatus int
		wantSerial bool
	}{
		{
			name:    "anchors unavailable",
			arrange: func(_ *testing.T, f *scFixture, _ *SelfCheckOptions) { f.anchors.answer(500, "") },
			want:    "answered 500",
		},
		{
			name:    "no token source",
			arrange: func(_ *testing.T, _ *scFixture, o *SelfCheckOptions) { o.Tokens = nil },
			want:    "no token source",
		},
		{
			name: "token error",
			arrange: func(_ *testing.T, _ *scFixture, o *SelfCheckOptions) {
				o.Tokens = staticTokens{err: errors.New("no client token")}
			},
			want: "no client token",
		},
		{
			name:    "listener not open",
			arrange: func(_ *testing.T, _ *scFixture, o *SelfCheckOptions) { o.ProxyPort = func() int { return 0 } },
			want:    "proxy listener not open",
		},
		{
			name: "listener gone",
			arrange: func(t *testing.T, _ *scFixture, o *SelfCheckOptions) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port := ln.Addr().(*net.TCPAddr).Port
				_ = ln.Close()
				o.ProxyPort = func() int { return port }
			},
			want: "refused",
		},
		{
			name: "CONNECT refused",
			arrange: func(_ *testing.T, f *scFixture, _ *SelfCheckOptions) {
				f.proxy.set(func(p *fakeInterception) { p.connectStatus = http.StatusForbidden })
			},
			want:       "CONNECT answered 403",
			wantStatus: http.StatusForbidden,
		},
		{
			name: "CONNECT answer unreadable",
			arrange: func(_ *testing.T, f *scFixture, _ *SelfCheckOptions) {
				f.proxy.set(func(p *fakeInterception) { p.connectRaw = "garbage\r\n\r\n" })
			},
			want: "malformed HTTP",
		},
		{
			name: "chain without the anchor",
			arrange: func(t *testing.T, f *scFixture, _ *SelfCheckOptions) {
				c := f.ca.tlsCert(t, []string{scHost}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false)
				f.proxy.set(func(p *fakeInterception) { p.cert = c })
			},
			want: "no published platform anchor",
		},
		{
			name: "anchor not published",
			arrange: func(_ *testing.T, f *scFixture, _ *SelfCheckOptions) {
				f.anchors.publish("v2", AnchorInfo{SHA256: "ab12", Subject: "CN=other"})
			},
			want: "no published platform anchor",
		},
		{
			name: "leaf for another host",
			arrange: func(t *testing.T, f *scFixture, _ *SelfCheckOptions) {
				c := f.ca.tlsCert(t, []string{"other.example.org"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, true)
				f.proxy.set(func(p *fakeInterception) { p.cert = c })
			},
			want: "not api.hetzner.cloud",
		},
		{
			name: "leaf without serverAuth",
			arrange: func(t *testing.T, f *scFixture, _ *SelfCheckOptions) {
				c := f.ca.tlsCert(t, []string{scHost}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, true)
				f.proxy.set(func(p *fakeInterception) { p.cert = c })
			},
			want: "usage",
		},
		{
			name: "hang-up after the handshake",
			arrange: func(_ *testing.T, f *scFixture, _ *SelfCheckOptions) {
				f.proxy.set(func(p *fakeInterception) { p.hangUp = true })
			},
			want:       "", // EOF or a reset, depending on timing
			wantSerial: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSCFixture(t)
			o := f.opts()
			tc.arrange(t, f, &o)
			serial, issuer, status, err := NewSelfCheck(o).ProbeOnce(context.Background(), scTarget(-1))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if status != tc.wantStatus {
				t.Fatalf("status = %d, want %d", status, tc.wantStatus)
			}
			if tc.wantSerial && (serial == "" || issuer == "") {
				t.Fatalf("serial %q / issuer %q not reported", serial, issuer)
			}
		})
	}
}

func TestNewSelfCheckDefaults(t *testing.T) {
	s := NewSelfCheck(SelfCheckOptions{})
	o := s.opts
	if o.Timeout != 10*time.Second || o.AnchorsInterval != 10*time.Minute || o.BackoffMin != 30*time.Second ||
		o.BackoffMax != 10*time.Minute || o.Log == nil {
		t.Fatalf("defaults = %+v", o)
	}
}

func scGrants(t *testing.T, version int64, withRoute bool) *grants.Index {
	t.Helper()
	idx := grants.NewIndex(grants.Options{Log: slog.New(slog.DiscardHandler)})
	scAdopt(idx, version, withRoute)
	return idx
}

func scAdopt(idx *grants.Index, version int64, withRoute bool) {
	egress, edge := "application:qits-egress", "application:qits-edge"
	secret, inject := "HETZNER_DNS", "bearer"
	routes := []grants.Route{
		{Principal: &edge, Name: "tls-self-check", Target: "https://other.example", Secret: &secret, Inject: &inject, Methods: []string{"CONNECT"}},
	}
	if withRoute {
		routes = append(routes, grants.Route{Principal: &egress, Name: "tls-self-check", Target: "https://" + scHost, Secret: &secret, Inject: &inject, Methods: []string{"CONNECT", "HEAD"}})
	}
	idx.Adopt(grants.GrantTable{Version: version, Routes: routes})
}

// scLeaves is a manager that already holds a leaf for the target host.
func scLeaves(t *testing.T) *Manager {
	t.Helper()
	m := NewManager(ManagerOptions{})
	m.leaves[scHost] = &Leaf{Host: scHost, Serial: "1", NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	return m
}

func runSelfCheck(t *testing.T, s *SelfCheck) (cancel func()) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(done)
	}()
	var once sync.Once
	cancel = func() {
		once.Do(func() {
			stop()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("SelfCheck.Run did not return after cancel")
			}
		})
	}
	t.Cleanup(cancel)
	return cancel
}

// TlsSelfCheckTest.theFirstTableWithTheRouteRunsTheCheckOnceAndLogsOk and movedAnchorsCheckAgain
func TestSelfCheckRunChecksOnceAndAgainWhenTheAnchorsMove(t *testing.T) {
	f := newSCFixture(t)
	o := f.opts()
	o.Grants = scGrants(t, 1, true)
	o.Leaves = scLeaves(t)
	o.AnchorsInterval = 5 * time.Millisecond
	runSelfCheck(t, NewSelfCheck(o))

	ok := f.logs.next(t, "egress tls self-check ok")
	want := map[string]string{
		"host": scHost, "leafSerial": f.serving.Leaf.SerialNumber.Text(16),
		"issuer": "CN=qits platform CA dev 2026-11, O=qits", "status": "502",
	}
	for k, v := range want {
		if ok.Attrs[k] != v {
			t.Fatalf("ok %s = %q, want %q", k, ok.Attrs[k], v)
		}
	}

	// The same target and anchors version: later ticks only look at the anchors.
	f.anchors.waitHits(t, f.anchors.count.Load()+3)
	if connects, _, _ := f.proxy.seen(); len(connects) != 1 {
		t.Fatalf("checked %d times with nothing moved", len(connects))
	}

	// A new anchors version: checked again.
	f.anchors.publish("v2", AnchorInfo{SHA256: f.ca.digest(), Subject: "CN=next"})
	ok = f.logs.next(t, "egress tls self-check ok")
	if ok.Attrs["issuer"] != "CN=next" {
		t.Fatalf("second check issuer = %q", ok.Attrs["issuer"])
	}
	for _, r := range f.logs.all() {
		if strings.Contains(r.Msg, "failed") {
			t.Fatalf("unexpected failure: %+v", r)
		}
	}
}

// TlsSelfCheckTest.aFailureIsAWarnAndRetriesWithABackoff, triggered by an adopted table.
func TestSelfCheckRunFailureIsAWarnAndRetriesWithABackoff(t *testing.T) {
	f := newSCFixture(t)
	f.proxy.set(func(p *fakeInterception) { p.connectStatus = http.StatusForbidden })
	o := f.opts()
	idx := scGrants(t, 1, true)
	o.Grants = idx
	o.AnchorsInterval = time.Hour
	o.BackoffMin = 10 * time.Millisecond
	o.BackoffMax = 25 * time.Millisecond
	runSelfCheck(t, NewSelfCheck(o))

	// Adopt tables until the check has noticed one (Run registers its observer asynchronously).
	var rec logRecord
	deadline := time.Now().Add(10 * time.Second)
	for v := int64(2); rec.Msg == ""; v++ {
		if time.Now().After(deadline) {
			t.Fatal("no self-check after adopting tables")
		}
		scAdopt(idx, v, true)
		select {
		case rec = <-f.logs.ch:
		case <-time.After(5 * time.Millisecond):
		}
	}
	if !strings.Contains(rec.Msg, "failed") || rec.Attrs["host"] != scHost || rec.Attrs["reason"] != "CONNECT answered 403" {
		t.Fatalf("first record = %+v", rec)
	}
	allowed := map[string]bool{"10ms": true, "20ms": true, "25ms": true}
	if !allowed[rec.Attrs["retryIn"]] {
		t.Fatalf("retryIn = %q", rec.Attrs["retryIn"])
	}
	// The backoff doubles and is capped.
	for {
		r := f.logs.next(t, "egress tls self-check failed")
		if !allowed[r.Attrs["retryIn"]] {
			t.Fatalf("retryIn = %q", r.Attrs["retryIn"])
		}
		if r.Attrs["retryIn"] == "25ms" {
			break
		}
	}
	// A good check ends the retries.
	f.proxy.set(func(p *fakeInterception) { p.connectStatus = http.StatusOK })
	f.logs.next(t, "egress tls self-check ok")
}

// TlsSelfCheckTest.aTableWithoutTheRouteStopsIt and theTargetIsTheRouteGrantedToThisApplicationWithConnect
func TestSelfCheckRunNeedsTheRouteGrantedToThisApplication(t *testing.T) {
	cases := map[string]func(o *SelfCheckOptions){
		"no grant index":       func(o *SelfCheckOptions) { o.Grants = nil },
		"no route":             func(o *SelfCheckOptions) { o.Grants = scGrants(t, 1, false) },
		"another application":  func(o *SelfCheckOptions) { o.Grants = scGrants(t, 1, true); o.ApplicationName = "qits-other" },
		"no table adopted yet": func(o *SelfCheckOptions) { o.Grants = grants.NewIndex(grants.Options{}) },
	}
	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSCFixture(t)
			o := f.opts()
			o.AnchorsInterval = time.Millisecond
			arrange(&o)
			cancel := runSelfCheck(t, NewSelfCheck(o))
			// An absence check: give the ticker a few dozen chances to (wrongly) probe.
			time.Sleep(30 * time.Millisecond)
			cancel()
			if connects, _, _ := f.proxy.seen(); len(connects) != 0 {
				t.Fatalf("probed without the route: %v", connects)
			}
			if n := f.anchors.count.Load(); n != 0 {
				t.Fatalf("anchors fetched %d times without the route", n)
			}
		})
	}
}

// TlsSelfCheckTest.itWaitsQuietlyForTheLeaf: no probe, and no failure, while the leaf is missing.
func TestSelfCheckRunWaitsQuietlyForTheLeaf(t *testing.T) {
	f := newSCFixture(t)
	asked := make(chan struct{}, 64)
	o := f.opts()
	o.Grants = scGrants(t, 1, true)
	o.Leaves = NewManager(ManagerOptions{Now: func() time.Time {
		select {
		case asked <- struct{}{}:
		default:
		}
		return time.Now()
	}})
	// Only an expired leaf is held, so LeafFor consults the clock and answers nil.
	o.Leaves.leaves[scHost] = &Leaf{Host: scHost, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}
	o.AnchorsInterval = time.Millisecond
	cancel := runSelfCheck(t, NewSelfCheck(o))
	select {
	case <-asked:
	case <-time.After(10 * time.Second):
		t.Fatal("the self-check never looked for the leaf")
	}
	cancel()
	if connects, _, _ := f.proxy.seen(); len(connects) != 0 {
		t.Fatalf("probed before the leaf was held: %v", connects)
	}
	for _, r := range f.logs.all() {
		if strings.Contains(r.Msg, "failed") {
			t.Fatalf("waiting logged a failure: %+v", r)
		}
	}
}

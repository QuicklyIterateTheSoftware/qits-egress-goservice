package tlsleaf

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeTLSProxy stands in for the 8082 mTLS listener: it requires a client certificate from the
// platform CA and answers the self-check path.
type fakeTLSProxy struct {
	srv *httptest.Server

	mu       sync.Mutex
	status   int
	body     string
	hangUp   bool
	requests []string
	clients  []string
	hits     atomic.Int32
}

func newFakeTLSProxy(t *testing.T, ca *testCA) *fakeTLSProxy {
	t.Helper()
	f := &fakeTLSProxy{status: http.StatusForbidden, body: `{"error":"no route","principal":"application:qits-egress"}`}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path+" "+r.Host+" "+r.Header.Get("Accept"))
		if len(r.TLS.PeerCertificates) > 0 {
			f.clients = append(f.clients, r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		status, body, hangUp := f.status, f.body, f.hangUp
		f.mu.Unlock()
		if hangUp {
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = c.Close()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	f.srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{ca.tlsCert(t, []string{"dev-qits-egress"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, true)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	f.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeTLSProxy) port() int { return f.srv.Listener.Addr().(*net.TCPAddr).Port }

func (f *fakeTLSProxy) set(fn func(*fakeTLSProxy)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

type pscFixture struct {
	ca       *testCA
	proxy    *fakeTLSProxy
	workload tls.Certificate
	logs     *logCapture
}

func newPSCFixture(t *testing.T) *pscFixture {
	t.Helper()
	ca := newTestCA(t, "qits platform CA dev 2026-11")
	return &pscFixture{
		ca:       ca,
		proxy:    newFakeTLSProxy(t, ca),
		workload: ca.tlsCert(t, []string{"qits-egress"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, true),
		logs:     newLogCapture(),
	}
}

func (f *pscFixture) opts() ProxySelfCheckOptions {
	return ProxySelfCheckOptions{
		Environment:     "dev",
		ApplicationName: "qits-egress",
		GetWorkloadCert: func() *tls.Certificate { c := f.workload; return &c },
		GetAnchorsPEM:   func() []byte { return []byte(f.ca.pem()) },
		Timeout:         5 * time.Second,
		Log:             f.logs.logger(),
	}
}

func TestProxySelfCheckProbeOnceNamesThisApplication(t *testing.T) {
	f := newPSCFixture(t)
	principal, serverSerial, clientSerial, err := NewProxySelfCheck(f.opts()).ProbeOnce(context.Background(), f.proxy.port())
	if err != nil {
		t.Fatal(err)
	}
	if principal != "application:qits-egress" {
		t.Fatalf("principal = %q", principal)
	}
	if clientSerial != f.workload.Leaf.SerialNumber.Text(16) || serverSerial == "" || serverSerial == clientSerial {
		t.Fatalf("serials server=%q client=%q", serverSerial, clientSerial)
	}
	f.proxy.mu.Lock()
	defer f.proxy.mu.Unlock()
	want := "GET /tls-proxy-self-check/ dev-qits-egress:" + itoa(f.proxy.port()) + " application/json"
	if len(f.proxy.requests) != 1 || f.proxy.requests[0] != want {
		t.Fatalf("requests = %v, want %q", f.proxy.requests, want)
	}
	if len(f.proxy.clients) != 1 || f.proxy.clients[0] != "qits-egress" {
		t.Fatalf("client certificate = %v", f.proxy.clients)
	}
}

func itoa(v int) string { return formatInt(v) }

func TestProxySelfCheckProbeOnceWithoutAParsedLeafReportsNoClientSerial(t *testing.T) {
	f := newPSCFixture(t)
	o := f.opts()
	o.GetWorkloadCert = func() *tls.Certificate { c := f.workload; c.Leaf = nil; return &c }
	_, _, clientSerial, err := NewProxySelfCheck(o).ProbeOnce(context.Background(), f.proxy.port())
	if err != nil || clientSerial != "" {
		t.Fatalf("clientSerial = %q, err = %v", clientSerial, err)
	}
}

func TestProxySelfCheckProbeOnceFailures(t *testing.T) {
	cases := []struct {
		name          string
		arrange       func(t *testing.T, f *pscFixture, o *ProxySelfCheckOptions) int
		want          string
		wantPrincipal string
	}{
		{
			name: "no workload certificate",
			arrange: func(_ *testing.T, f *pscFixture, o *ProxySelfCheckOptions) int {
				o.GetWorkloadCert = func() *tls.Certificate { return nil }
				return f.proxy.port()
			},
			want: "no workload certificate held",
		},
		{
			name: "no anchors",
			arrange: func(_ *testing.T, f *pscFixture, o *ProxySelfCheckOptions) int {
				o.GetAnchorsPEM = func() []byte { return nil }
				return f.proxy.port()
			},
			want: "no platform anchors held",
		},
		{
			name: "anchors that are not PEM",
			arrange: func(_ *testing.T, f *pscFixture, o *ProxySelfCheckOptions) int {
				o.GetAnchorsPEM = func() []byte { return []byte("not pem") }
				return f.proxy.port()
			},
			want: "no platform anchors held",
		},
		{
			name: "listener gone",
			arrange: func(t *testing.T, _ *pscFixture, _ *ProxySelfCheckOptions) int {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port := ln.Addr().(*net.TCPAddr).Port
				_ = ln.Close()
				return port
			},
			want: "refused",
		},
		{
			name: "server not chained to the anchors",
			arrange: func(t *testing.T, f *pscFixture, o *ProxySelfCheckOptions) int {
				other := newTestCA(t, "another CA")
				o.GetAnchorsPEM = func() []byte { return []byte(other.pem()) }
				return f.proxy.port()
			},
			want: "certificate signed by unknown authority",
		},
		{
			name: "not refused",
			arrange: func(_ *testing.T, f *pscFixture, _ *ProxySelfCheckOptions) int {
				f.proxy.set(func(p *fakeTLSProxy) { p.status = http.StatusOK })
				return f.proxy.port()
			},
			want: "expected 403, got 200",
		},
		{
			name: "refusal that is not JSON",
			arrange: func(_ *testing.T, f *pscFixture, _ *ProxySelfCheckOptions) int {
				f.proxy.set(func(p *fakeTLSProxy) { p.body = "forbidden" })
				return f.proxy.port()
			},
			want: "invalid character",
		},
		{
			name: "another principal",
			arrange: func(_ *testing.T, f *pscFixture, _ *ProxySelfCheckOptions) int {
				f.proxy.set(func(p *fakeTLSProxy) { p.body = `{"principal":"anonymous"}` })
				return f.proxy.port()
			},
			want:          "expected principal application:qits-egress, got anonymous",
			wantPrincipal: "anonymous",
		},
		{
			name: "hang-up before the answer",
			arrange: func(_ *testing.T, f *pscFixture, _ *ProxySelfCheckOptions) int {
				f.proxy.set(func(p *fakeTLSProxy) { p.hangUp = true })
				return f.proxy.port()
			},
			want: "", // EOF or a reset, depending on timing
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPSCFixture(t)
			o := f.opts()
			port := tc.arrange(t, f, &o)
			principal, _, _, err := NewProxySelfCheck(o).ProbeOnce(context.Background(), port)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if principal != tc.wantPrincipal {
				t.Fatalf("principal = %q, want %q", principal, tc.wantPrincipal)
			}
		})
	}
}

func TestNewProxySelfCheckDefaults(t *testing.T) {
	o := NewProxySelfCheck(ProxySelfCheckOptions{}).opts
	if o.Interval != time.Hour || o.Retry != time.Minute || o.Timeout != 10*time.Second || o.Log == nil {
		t.Fatalf("defaults = %+v", o)
	}
}

func runProxySelfCheck(t *testing.T, s *ProxySelfCheck, port int) (cancel func()) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Run(ctx, port)
		close(done)
	}()
	var once sync.Once
	cancel = func() {
		once.Do(func() {
			stop()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("ProxySelfCheck.Run did not return after cancel")
			}
		})
	}
	t.Cleanup(cancel)
	return cancel
}

func TestProxySelfCheckRunLogsOkAndProbesAgainEachInterval(t *testing.T) {
	f := newPSCFixture(t)
	o := f.opts()
	o.Interval = 5 * time.Millisecond
	o.Retry = time.Hour
	cancel := runProxySelfCheck(t, NewProxySelfCheck(o), f.proxy.port())
	first := f.logs.next(t, "egress tls-proxy self-check ok")
	if first.Attrs["principal"] != "application:qits-egress" || first.Attrs["clientSerial"] != f.workload.Leaf.SerialNumber.Text(16) {
		t.Fatalf("ok = %+v", first.Attrs)
	}
	f.logs.next(t, "egress tls-proxy self-check ok") // again after the interval
	cancel()
	if f.proxy.hits.Load() < 2 {
		t.Fatalf("probed %d times", f.proxy.hits.Load())
	}
}

func TestProxySelfCheckRunRetriesAFailure(t *testing.T) {
	f := newPSCFixture(t)
	f.proxy.set(func(p *fakeTLSProxy) { p.status = http.StatusOK })
	o := f.opts()
	o.Interval = time.Hour
	o.Retry = 5 * time.Millisecond
	runProxySelfCheck(t, NewProxySelfCheck(o), f.proxy.port())
	warn := f.logs.next(t, "egress tls-proxy self-check failed")
	if warn.Attrs["reason"] != "expected 403, got 200" || warn.Attrs["retryIn"] != "5ms" {
		t.Fatalf("warn = %+v", warn.Attrs)
	}
	// The retry comes after Retry, not Interval, and a healthy listener then logs ok.
	f.proxy.set(func(p *fakeTLSProxy) { p.status = http.StatusForbidden })
	f.logs.next(t, "egress tls-proxy self-check ok")
}

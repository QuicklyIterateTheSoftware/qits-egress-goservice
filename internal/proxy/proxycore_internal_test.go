package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// coreHijacker is a ResponseWriter whose Hijack hands out conn or fails with err.
type coreHijacker struct {
	*httptest.ResponseRecorder
	conn net.Conn
	err  error
}

func (h *coreHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h.err != nil {
		return nil, nil, h.err
	}
	return h.conn, bufio.NewReadWriter(bufio.NewReader(h.conn), bufio.NewWriter(h.conn)), nil
}

func coreCall(w http.ResponseWriter, settled *[]int) (*callContext, *InFlight) {
	f := &InFlight{}
	ex := f.Open(func(s int) { *settled = append(*settled, s) })
	return &callContext{w: w, exchange: ex, audit: NewAuditLine(slog.New(slog.NewTextHandler(io.Discard, nil)), "CONNECT", "-")}, f
}

// coreAssertClosed reads from the peer of a closed pipe end and expects EOF.
func coreAssertClosed(t *testing.T, peer net.Conn, what string) {
	t.Helper()
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("%s was not closed: %v", what, err)
	}
}

// ConnectTunnelHangUpTest: a tunnel whose takeover fails, or whose caller has hung up, leaks
// nothing — the upstream socket closes, the interception entry is released and the exchange settles.
func TestCoreHijackAndSpliceConnectFailuresLeakNothing(t *testing.T) {
	t.Run("takeover-unsupported", func(t *testing.T) {
		up, upPeer := net.Pipe()
		var settled []int
		rec := httptest.NewRecorder()
		call, f := coreCall(rec, &settled)
		released := 0
		hijackAndSpliceConnect(call, up, func() { released++ })
		coreAssertClosed(t, upPeer, "upstream")
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "the tunnel cannot be opened") {
			t.Fatalf("answer %d %s", rec.Code, rec.Body.String())
		}
		if released != 1 || len(settled) != 1 || settled[0] != http.StatusBadGateway || f.Count() != 0 {
			t.Fatalf("released=%d settled=%v inFlight=%d", released, settled, f.Count())
		}
	})

	t.Run("takeover-throws", func(t *testing.T) {
		for _, withRelease := range []bool{true, false} {
			up, upPeer := net.Pipe()
			var settled []int
			call, f := coreCall(&coreHijacker{ResponseRecorder: httptest.NewRecorder(), err: errors.New("httpDecoder")}, &settled)
			released := 0
			var onRelease func()
			if withRelease {
				onRelease = func() { released++ }
			}
			hijackAndSpliceConnect(call, up, onRelease)
			coreAssertClosed(t, upPeer, "upstream")
			if (withRelease && released != 1) || len(settled) != 1 || settled[0] != http.StatusBadGateway || f.Count() != 0 {
				t.Fatalf("released=%d settled=%v inFlight=%d", released, settled, f.Count())
			}
		}
	})

	t.Run("caller-hung-up", func(t *testing.T) {
		up, upPeer := net.Pipe()
		client, clientPeer := net.Pipe()
		_ = clientPeer.Close() // the caller is gone before the 200 can be written
		var settled []int
		call, f := coreCall(&coreHijacker{ResponseRecorder: httptest.NewRecorder(), conn: client}, &settled)
		released := 0
		hijackAndSpliceConnect(call, up, func() { released++ })
		coreAssertClosed(t, upPeer, "upstream")
		if released != 1 || len(settled) != 1 || settled[0] != http.StatusOK || f.Count() != 0 {
			t.Fatalf("released=%d settled=%v inFlight=%d", released, settled, f.Count())
		}
	})

	t.Run("no-release-hooks", func(t *testing.T) {
		up, upPeer := net.Pipe()
		var settled []int
		call, _ := coreCall(httptest.NewRecorder(), &settled)
		hijackAndSpliceConnect(call, up, nil)
		coreAssertClosed(t, upPeer, "upstream")

		up2, upPeer2 := net.Pipe()
		client, clientPeer := net.Pipe()
		_ = clientPeer.Close()
		call2, _ := coreCall(&coreHijacker{ResponseRecorder: httptest.NewRecorder(), conn: client}, &settled)
		hijackAndSpliceConnect(call2, up2, nil)
		coreAssertClosed(t, upPeer2, "upstream")
		if len(settled) != 2 || settled[0] != http.StatusBadGateway || settled[1] != http.StatusOK {
			t.Fatalf("settled=%v", settled)
		}
	})
}

func TestCoreCloseUnanswered(t *testing.T) {
	rec := httptest.NewRecorder()
	closeUnanswered(rec)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Connection") != "close" {
		t.Fatalf("a writer that cannot be taken over gets 503 Connection: close, got %d %v", rec.Code, rec.Header())
	}

	failing := &coreHijacker{ResponseRecorder: httptest.NewRecorder(), err: errors.New("gone")}
	closeUnanswered(failing)
	if failing.Code != http.StatusServiceUnavailable {
		t.Fatalf("a failed takeover falls back to 503, got %d", failing.Code)
	}

	conn, peer := net.Pipe()
	taken := &coreHijacker{ResponseRecorder: httptest.NewRecorder(), conn: conn}
	closeUnanswered(taken)
	coreAssertClosed(t, peer, "the caller's connection")
	if taken.Body.Len() != 0 {
		t.Fatalf("a taken-over connection is closed unanswered, wrote %q", taken.Body.String())
	}
}

func TestCoreDrainAndWriteJSONWithoutRequest(t *testing.T) {
	rec := httptest.NewRecorder()
	drainAndWriteJSON(rec, nil, http.StatusTeapot, map[string]any{"error": "x"})
	if rec.Code != http.StatusTeapot || rec.Body.String() != `{"error":"x"}` || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("got %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
}

func TestCoreRequestRawTargetAndCarriesBody(t *testing.T) {
	if got := requestRawTarget(&http.Request{RequestURI: "http://a.example/x"}); got != "http://a.example/x" {
		t.Errorf("absolute RequestURI: %q", got)
	}
	built := &http.Request{RequestURI: "/x", URL: &url.URL{Scheme: "https", Host: "b.example", Path: "/y"}}
	if got := requestRawTarget(built); got != "https://b.example/y" {
		t.Errorf("URL with a scheme: %q", got)
	}
	if got := requestRawTarget(&http.Request{RequestURI: "/z", URL: &url.URL{Path: "/z"}}); got != "/z" {
		t.Errorf("origin-form: %q", got)
	}
	if got := requestRawTarget(&http.Request{RequestURI: "/n"}); got != "/n" {
		t.Errorf("no URL: %q", got)
	}

	for _, c := range []struct {
		method string
		status int
		want   bool
	}{
		{http.MethodHead, 200, false},
		{http.MethodGet, 101, false},
		{http.MethodGet, 204, false},
		{http.MethodGet, 304, false},
		{http.MethodGet, 200, true},
		{http.MethodPost, 404, true},
	} {
		if carriesBody(c.method, c.status) != c.want {
			t.Errorf("carriesBody(%s, %d) != %v", c.method, c.status, c.want)
		}
	}
}

func TestCoreDrainingListenerClosesNewConnections(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &InFlight{}
	f.draining.Store(true)
	ln := &drainingListener{Listener: raw, inFlight: f}
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- c
		_, err = ln.Accept()
		acceptErr <- err
	}()

	refused, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer refused.Close()
	_ = refused.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := refused.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection arriving while draining must be closed")
	}

	f.draining.Store(false)
	kept, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()
	select {
	case c := <-accepted:
		c.Close()
	case err := <-acceptErr:
		t.Fatalf("accept failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("a connection outside the drain was not accepted")
	}
	raw.Close()
	select {
	case err := <-acceptErr:
		if err == nil {
			t.Fatal("accept on a closed listener must fail")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("accept did not return after close")
	}
}

func TestCoreNewFillsDefaults(t *testing.T) {
	p := New(Options{})
	if p.opts.Log == nil || p.opts.AuditLogger != p.opts.Log || p.opts.Forwards == nil || p.opts.TLSProxyCheck != 5*time.Second {
		t.Fatalf("defaults not applied: %+v", p.opts)
	}
	if p.InFlight() == nil || p.ProxyPort() != 0 || p.InterceptionPort() != 0 || p.TLSProxyPort() != 0 {
		t.Fatal("a proxy that never started holds no ports")
	}
	p.Close() // closing a proxy that never started is harmless
}

func TestCoreStartRefusesBadListeners(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, c := range map[string]struct {
		interception, proxyAddr, want string
	}{
		"unparsable":     {"no-port", "127.0.0.1:0", "invalid interception address"},
		"not-loopback":   {"0.0.0.0:0", "127.0.0.1:0", "loopback only"},
		"hostname":       {"localhost:0", "127.0.0.1:0", "loopback only"},
		"bad-port":       {"127.0.0.1:99999", "127.0.0.1:0", "listen interception"},
		"bad-proxy-port": {"127.0.0.1:0", "127.0.0.1:99999", "listen proxy"},
	} {
		p := New(Options{InterceptionAddr: c.interception, ProxyAddr: c.proxyAddr, Log: quiet})
		err := p.Start(context.Background())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: expected %q, got %v", name, c.want, err)
		}
		p.Close()
	}
}

// coreCert signs a certificate for tests in this package (testkit cannot be imported here).
func coreCert(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, ca bool, eku []x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "core-" + serial.Text(16)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  eku,
	}
	if ca {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// TlsProxyListenerTest.aCertificateFromAnotherCaIsRefused / anInterceptionLeafIsRefusedAsAClientCertificate,
// at the verifier: platform anchors only, client EKU required, intermediates honoured.
func TestCoreVerifyClientCertAnchorsOnly(t *testing.T) {
	root, rootKey := coreCert(t, nil, nil, true, nil)
	inter, interKey := coreCert(t, root, rootKey, true, nil)
	client, _ := coreCert(t, inter, interKey, false, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	serverOnly, _ := coreCert(t, root, rootKey, false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	stranger, strangerKey := coreCert(t, nil, nil, true, nil)
	foreign, _ := coreCert(t, stranger, strangerKey, false, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	anchors := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})

	if err := verifyClientCertAnchorsOnly(nil, anchors); err != nil {
		t.Fatalf("no certificate is no verdict: %v", err)
	}
	if err := verifyClientCertAnchorsOnly([]*x509.Certificate{client, inter}, anchors); err != nil {
		t.Fatalf("a client certificate chained through an intermediate must verify: %v", err)
	}
	if err := verifyClientCertAnchorsOnly([]*x509.Certificate{client}, anchors); err == nil {
		t.Fatal("without its intermediate the chain cannot be built")
	}
	if err := verifyClientCertAnchorsOnly([]*x509.Certificate{serverOnly}, anchors); err == nil {
		t.Fatal("a serverAuth-only leaf is no client certificate")
	}
	if err := verifyClientCertAnchorsOnly([]*x509.Certificate{foreign}, anchors); err == nil {
		t.Fatal("a certificate from another CA must be refused")
	}
	for _, none := range [][]byte{nil, []byte("not pem")} {
		if err := verifyClientCertAnchorsOnly([]*x509.Certificate{client, inter}, none); err == nil ||
			!strings.Contains(err.Error(), "no platform anchors") {
			t.Fatalf("without anchors nothing verifies: %v", err)
		}
	}
}

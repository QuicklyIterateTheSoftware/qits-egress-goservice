package proxy

// White-box tests for serveWebSocketSplice and spliceConns. No Java test covered the splice
// itself beyond a handshake (ClaudeHostsTest.aWebSocketHandshakeGetsTheSameSwap and
// EgressStreamingTest.aWebSocketEchoesThroughWithTheSecretInjectedOnTheHandshake), so these
// follow the doc comments: dial the upstream directly, send an HTTP/1.1 Upgrade with the
// rewritten headers, scrub the 101's headers (never frames) and splice both sockets until close.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// edgeSyncBuffer is a goroutine-safe audit sink.
type edgeSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *edgeSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *edgeSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// edgeSpliceHarness bundles the audit line and the tracked exchange one splice settles.
type edgeSpliceHarness struct {
	audit    *AuditLine
	auditOut *edgeSyncBuffer
	inflight *InFlight
	exchange *Exchange
	settled  chan int
}

func edgeNewSpliceHarness() *edgeSpliceHarness {
	h := &edgeSpliceHarness{auditOut: &edgeSyncBuffer{}, inflight: &InFlight{}, settled: make(chan int, 4)}
	h.audit = NewAuditLine(slog.New(slog.NewTextHandler(h.auditOut, nil)), http.MethodGet, "/ws")
	h.exchange = h.inflight.Open(func(status int) {
		h.audit.Write(status)
		h.settled <- status
	})
	return h
}

func (h *edgeSpliceHarness) awaitSettled(t *testing.T) int {
	t.Helper()
	select {
	case s := <-h.settled:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("the exchange was never settled")
		return 0
	}
}

// edgeUpstream is a raw TCP (optionally TLS) upstream that hands each accepted connection,
// with its parsed upgrade request, to answer.
type edgeUpstream struct {
	ln       net.Listener
	requests chan *http.Request
}

func edgeStartUpstream(t *testing.T, tlsCfg *tls.Config, answer func(c net.Conn, br *bufio.Reader, req *http.Request)) *edgeUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	u := &edgeUpstream{ln: ln, requests: make(chan *http.Request, 4)}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				u.requests <- req
				answer(c, br, req)
			}()
		}
	}()
	return u
}

func (u *edgeUpstream) port() int { return u.ln.Addr().(*net.TCPAddr).Port }

// edgeEcho answers 101 with the given extra header lines, then echoes every byte back.
func edgeEcho(extraHeaders string) func(net.Conn, *bufio.Reader, *http.Request) {
	return func(c net.Conn, br *bufio.Reader, _ *http.Request) {
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+extraHeaders+"\r\n")
		_, _ = io.Copy(c, br)
	}
}

// edgeServeSplice runs serveWebSocketSplice behind a real HTTP server, so the writer hijacks.
func edgeServeSplice(t *testing.T, opts func() wsSpliceOptions) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveWebSocketSplice(w, r, opts())
	}))
	t.Cleanup(srv.Close)
	return srv
}

// edgeUpgrade sends a raw upgrade request to srv and returns the connection and its reader.
func edgeUpgrade(t *testing.T, srv *httptest.Server, path string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	c, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: caller.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	return c, br, resp
}

func edgeErrorBody(t *testing.T, body io.Reader) string {
	t.Helper()
	var m map[string]any
	if err := json.NewDecoder(body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	s, _ := m["error"].(string)
	return s
}

func TestEdgeSpliceRewritesTheHandshakeScrubsThe101AndEchoes(t *testing.T) {
	const secret = "ws-secret-9f8e7d"
	up := edgeStartUpstream(t, nil, edgeEcho("Set-Cookie: upstream=session\r\nX-Echo: key="+secret+"\r\n"))
	h := edgeNewSpliceHarness()

	headers := http.Header{
		"Upgrade":               {"websocket"},
		"Sec-Websocket-Key":     {"dGhlIHNhbXBsZSBub25jZQ=="},
		"Sec-Websocket-Version": {"13"},
		"X-Api-Key":             {secret},
		"Host":                  {"must-not-be-repeated"},
		"Connection":            {"must-not-be-repeated"},
	}
	srv := edgeServeSplice(t, func() wsSpliceOptions {
		return wsSpliceOptions{
			Host: "127.0.0.1", Port: up.port(), Path: "/socket?x=1", Authority: "api.example.org",
			Headers: headers, DropCookies: true, Scrubber: NewScrubber(secret),
			Audit: h.audit, Exchange: h.exchange,
		}
	})

	c, br, resp := edgeUpgrade(t, srv, "/anything")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Set-Cookie"); got != "" {
		t.Fatalf("Set-Cookie must be dropped when injecting, got %q", got)
	}
	if got := resp.Header.Get("X-Echo"); got != "key=[redacted]" {
		t.Fatalf("101 headers must be scrubbed, got X-Echo %q", got)
	}

	req := <-up.requests
	if req.RequestURI != "/socket?x=1" {
		t.Fatalf("upstream saw path %q", req.RequestURI)
	}
	if req.Host != "api.example.org" {
		t.Fatalf("upstream saw Host %q", req.Host)
	}
	if got := req.Header.Values("Connection"); len(got) != 1 || got[0] != "Upgrade" {
		t.Fatalf("upstream saw Connection %q", got)
	}
	if got := req.Header.Get("X-Api-Key"); got != secret {
		t.Fatalf("injected header lost: %q", got)
	}
	if got := req.Header.Get("Upgrade"); got != "websocket" {
		t.Fatalf("Upgrade lost: %q", got)
	}

	// Frames are spliced byte-for-byte and never scrubbed.
	payload := "frame carrying " + secret
	if _, err := io.WriteString(c, payload); err != nil {
		t.Fatal(err)
	}
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(br, echoed); err != nil {
		t.Fatal(err)
	}
	if string(echoed) != payload {
		t.Fatalf("echo mismatch: %q", echoed)
	}

	_ = c.Close()
	if s := h.awaitSettled(t); s != http.StatusSwitchingProtocols {
		t.Fatalf("settled with %d", s)
	}
	if line := h.auditOut.String(); !strings.Contains(line, "status=101") || !strings.Contains(line, "reason=websocket") {
		t.Fatalf("audit line: %s", line)
	}
	if h.inflight.Count() != 0 {
		t.Fatalf("exchange still in flight: %d", h.inflight.Count())
	}
}

func TestEdgeSpliceKeepsCookiesWithoutInjectionAndDialsTLS(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsSrv.Close()
	srvCfg := &tls.Config{Certificates: tlsSrv.TLS.Certificates}
	up := edgeStartUpstream(t, srvCfg, edgeEcho("Set-Cookie: mine=kept\r\n"))
	h := edgeNewSpliceHarness()

	srv := edgeServeSplice(t, func() wsSpliceOptions {
		return wsSpliceOptions{
			Host: "127.0.0.1", Port: up.port(), SSL: true, Path: "/", Authority: "127.0.0.1",
			Headers:   http.Header{"Upgrade": {"websocket"}},
			TLSConfig: &tls.Config{RootCAs: tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs},
			Audit:     h.audit, Exchange: h.exchange,
		}
	})
	c, br, resp := edgeUpgrade(t, srv, "/")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 over TLS, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Set-Cookie"); got != "mine=kept" {
		t.Fatalf("Set-Cookie should pass when nothing was injected, got %q", got)
	}
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo over TLS: %q %v", got, err)
	}
	_ = c.Close()
	if s := h.awaitSettled(t); s != http.StatusSwitchingProtocols {
		t.Fatalf("settled with %d", s)
	}
}

func TestEdgeSpliceRefusals(t *testing.T) {
	// A closed port: nothing listens there any more.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	untrusted := httptest.NewUnstartedServer(http.NotFoundHandler())
	untrusted.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshake is expected
	untrusted.StartTLS()
	defer untrusted.Close()
	untrustedPort := untrusted.Listener.Addr().(*net.TCPAddr).Port

	hangUp := edgeStartUpstream(t, nil, func(c net.Conn, _ *bufio.Reader, _ *http.Request) { _ = c.Close() })
	forbidden := edgeStartUpstream(t, nil, func(c net.Conn, _ *bufio.Reader, _ *http.Request) {
		_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno")
	})

	cases := []struct {
		name   string
		port   int
		ssl    bool
		status int
	}{
		{"connection refused", closedPort, false, http.StatusBadGateway},
		{"tls not trusted by the default roots", untrustedPort, true, http.StatusBadGateway},
		{"upstream hangs up before answering", hangUp.port(), false, http.StatusBadGateway},
		{"upstream refuses the upgrade", forbidden.port(), false, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := edgeNewSpliceHarness()
			srv := edgeServeSplice(t, func() wsSpliceOptions {
				return wsSpliceOptions{
					Host: "127.0.0.1", Port: tc.port, SSL: tc.ssl, Path: "/", Authority: "x",
					Headers: http.Header{}, DialTimeout: 2 * time.Second, Audit: h.audit, Exchange: h.exchange,
				}
			})
			_, _, resp := edgeUpgrade(t, srv, "/")
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("expected %d, got %d", tc.status, resp.StatusCode)
			}
			if msg := edgeErrorBody(t, resp.Body); msg != "the WebSocket upgrade failed" {
				t.Fatalf("error body %q", msg)
			}
			if s := h.awaitSettled(t); s != tc.status {
				t.Fatalf("settled with %d", s)
			}
			if line := h.auditOut.String(); !strings.Contains(line, "reason=websocket") {
				t.Fatalf("audit line: %s", line)
			}
		})
	}
}

func TestEdgeSpliceExpiredRequestContextIs503(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	h := edgeNewSpliceHarness()
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	r := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	serveWebSocketSplice(rec, r, wsSpliceOptions{
		Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Path: "/", Authority: "x",
		Audit: h.audit, Exchange: h.exchange,
	})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for a dial past its deadline, got %d", rec.Code)
	}
	if s := h.awaitSettled(t); s != http.StatusServiceUnavailable {
		t.Fatalf("settled with %d", s)
	}
}

// edgeHijackWriter is a ResponseWriter whose Hijack is scripted.
type edgeHijackWriter struct {
	*httptest.ResponseRecorder
	hijack func() (net.Conn, *bufio.ReadWriter, error)
}

func (w *edgeHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) { return w.hijack() }

func TestEdgeSpliceCannotTakeOverTheClientSocket(t *testing.T) {
	up := edgeStartUpstream(t, nil, edgeEcho(""))
	newOpts := func(h *edgeSpliceHarness) wsSpliceOptions {
		return wsSpliceOptions{
			Host: "127.0.0.1", Port: up.port(), Path: "/", Authority: "x",
			Audit: h.audit, Exchange: h.exchange,
		}
	}

	t.Run("writer cannot hijack", func(t *testing.T) {
		h := edgeNewSpliceHarness()
		rec := httptest.NewRecorder()
		serveWebSocketSplice(rec, httptest.NewRequest(http.MethodGet, "/", nil), newOpts(h))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rec.Code)
		}
		if s := h.awaitSettled(t); s != http.StatusBadGateway {
			t.Fatalf("settled with %d", s)
		}
	})

	t.Run("hijack fails", func(t *testing.T) {
		h := edgeNewSpliceHarness()
		w := &edgeHijackWriter{ResponseRecorder: httptest.NewRecorder(), hijack: func() (net.Conn, *bufio.ReadWriter, error) {
			return nil, nil, errors.New("already hijacked")
		}}
		serveWebSocketSplice(w, httptest.NewRequest(http.MethodGet, "/", nil), newOpts(h))
		if s := h.awaitSettled(t); s != http.StatusBadGateway {
			t.Fatalf("settled with %d", s)
		}
	})

	t.Run("client gone before the 101", func(t *testing.T) {
		h := edgeNewSpliceHarness()
		mine, theirs := net.Pipe()
		_ = theirs.Close()
		w := &edgeHijackWriter{ResponseRecorder: httptest.NewRecorder(), hijack: func() (net.Conn, *bufio.ReadWriter, error) {
			return mine, bufio.NewReadWriter(bufio.NewReader(mine), bufio.NewWriter(mine)), nil
		}}
		serveWebSocketSplice(w, httptest.NewRequest(http.MethodGet, "/", nil), newOpts(h))
		if s := h.awaitSettled(t); s != http.StatusSwitchingProtocols {
			t.Fatalf("settled with %d", s)
		}
	})
}

func TestEdgeSpliceConnsCopiesBothWaysAndFinishesOnce(t *testing.T) {
	clientMine, clientPeer := net.Pipe()
	upMine, upPeer := net.Pipe()
	var calls int
	done := make(chan struct{})
	go func() {
		spliceConns(clientMine, nil, upMine, nil, func() { calls++ })
		close(done)
	}()

	go func() { _, _ = io.WriteString(clientPeer, "to-upstream") }()
	got := make([]byte, len("to-upstream"))
	if _, err := io.ReadFull(upPeer, got); err != nil || string(got) != "to-upstream" {
		t.Fatalf("client->upstream: %q %v", got, err)
	}
	go func() { _, _ = io.WriteString(upPeer, "to-client") }()
	got = make([]byte, len("to-client"))
	if _, err := io.ReadFull(clientPeer, got); err != nil || string(got) != "to-client" {
		t.Fatalf("upstream->client: %q %v", got, err)
	}

	// One side hanging up closes the other side's pipe too (net.Pipe has no half-close).
	_ = clientPeer.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("splice never finished")
	}
	if calls != 1 {
		t.Fatalf("onDone called %d times", calls)
	}
	if _, err := upPeer.Write([]byte("x")); err == nil {
		t.Fatal("upstream side should be closed after the splice")
	}
}

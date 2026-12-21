package proxy_test

// The forward door and the edges reached through the running proxy. Ported from the Java
// ForwardDoorTest, ForwardThroughGateTest, PassthroughTest and EgressStreamingTest (the
// WebSocket echo through a gateway route, the only Java test of the upgrade splice).

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

// edgeAuditCapture is a slog.Handler that hands every audit message to a channel.
type edgeAuditCapture struct{ lines chan string }

func edgeNewAuditCapture() *edgeAuditCapture { return &edgeAuditCapture{lines: make(chan string, 64)} }

func (c *edgeAuditCapture) Enabled(context.Context, slog.Level) bool { return true }
func (c *edgeAuditCapture) Handle(_ context.Context, r slog.Record) error {
	c.lines <- r.Message
	return nil
}
func (c *edgeAuditCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *edgeAuditCapture) WithGroup(string) slog.Handler      { return c }

func (c *edgeAuditCapture) await(t *testing.T) string {
	t.Helper()
	select {
	case l := <-c.lines:
		return l
	case <-time.After(5 * time.Second):
		t.Fatal("no audit line was written")
		return ""
	}
}

// edgeLoopback stands in for the 8081 listener: it hands every accepted connection over.
type edgeLoopback struct {
	ln    net.Listener
	conns chan net.Conn
}

func edgeStartLoopback(t *testing.T) *edgeLoopback {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &edgeLoopback{ln: ln, conns: make(chan net.Conn, 4)}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
			l.conns <- c
		}
	}()
	return l
}

func (l *edgeLoopback) port() int { return l.ln.Addr().(*net.TCPAddr).Port }

func (l *edgeLoopback) accepted(t *testing.T) net.Conn {
	t.Helper()
	select {
	case c := <-l.conns:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("the door never dialled the listener")
		return nil
	}
}

// edgeDoor builds a ForwardDoor on env's caller identity with its own registry, audit and listener.
func edgeDoor(t *testing.T, env *testkit.Env, port func() int, inflight *proxy.InFlight) (*httptest.Server, *proxy.ForwardedCallers, *edgeAuditCapture) {
	t.Helper()
	base, ok := env.Handler.ForwardDoor.(*proxy.ForwardDoor)
	if !ok {
		t.Fatalf("unexpected forward door %T", env.Handler.ForwardDoor)
	}
	capture := edgeNewAuditCapture()
	forwards := proxy.NewForwardedCallers()
	door := &proxy.ForwardDoor{
		Identity:    base.Identity,
		Forwards:    forwards,
		InFlight:    inflight,
		ProxyPort:   port,
		AuditLogger: slog.New(capture),
	}
	srv := httptest.NewServer(door)
	t.Cleanup(srv.Close)
	return srv, forwards, capture
}

// edgeRawUpgrade sends a hand-written upgrade to srv and returns the answer's head.
func edgeRawUpgrade(t *testing.T, srv *httptest.Server, authorization string, withKey bool) (*http.Response, net.Conn) {
	t.Helper()
	c, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	head := "GET /egress/api/forward HTTP/1.1\r\nHost: door.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
	if withKey {
		head += "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	}
	if authorization != "" {
		head += "Authorization: " + authorization + "\r\n"
	}
	_, _ = io.WriteString(c, head+"\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	return resp, c
}

func edgeProjectToken(t *testing.T, env *testkit.Env) string {
	return env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "project-qits", "project": "qits"})
}

func edgeAgentToken(t *testing.T, env *testkit.Env) string {
	return env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ag-1", "agent": "ag-1", "project": "qits"})
}

func edgeApplicationToken(t *testing.T, env *testkit.Env) string {
	return env.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-dns"}, map[string]any{"sub": "dev-qits-dns"})
}

func TestEdgeForwardDoorRefusals(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	token := edgeProjectToken(t, env)
	loop := edgeStartLoopback(t)
	srv, _, audit := edgeDoor(t, env, loop.port, nil)

	t.Run("an upgrade without a bearer is 401", func(t *testing.T) {
		resp, _ := edgeRawUpgrade(t, srv, "", true)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("got %d", resp.StatusCode)
		}
		if got := resp.Header.Get("WWW-Authenticate"); got != `Bearer realm="qits-egress"` {
			t.Fatalf("WWW-Authenticate %q", got)
		}
		line := audit.await(t)
		if !strings.HasPrefix(line, "egress decision=DENY principal=- ") || !strings.HasSuffix(line, " reason=no-credentials via=forward") {
			t.Fatalf("audit %q", line)
		}
	})

	t.Run("a bad bearer is 401", func(t *testing.T) {
		resp, _ := edgeRawUpgrade(t, srv, "Bearer not-a-jwt", true)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("got %d", resp.StatusCode)
		}
		if line := audit.await(t); !strings.Contains(line, " reason=bad-credentials ") {
			t.Fatalf("audit %q", line)
		}
	})

	t.Run("a request that is no upgrade is 400", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/egress/api/forward", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || body["error"] != "a websocket upgrade is required" {
			t.Fatalf("got %d %v", resp.StatusCode, body)
		}
		if line := audit.await(t); !strings.Contains(line, "principal=project:qits ") || !strings.Contains(line, " reason=not-an-upgrade ") {
			t.Fatalf("audit %q", line)
		}
	})

	t.Run("a malformed upgrade releases the forward", func(t *testing.T) {
		resp, _ := edgeRawUpgrade(t, srv, "Bearer "+token, false)
		if resp.StatusCode == http.StatusSwitchingProtocols {
			t.Fatal("an upgrade without a key must not switch protocols")
		}
		if line := audit.await(t); !strings.Contains(line, " status=400 ") || !strings.Contains(line, " reason=bad-upgrade ") {
			t.Fatalf("audit %q", line)
		}
		// The loopback connection the door opened is closed again.
		c := loop.accepted(t)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, err := c.Read(make([]byte, 1)); err == nil || n != 0 {
			t.Fatalf("the loopback connection should be closed, read %d %v", n, err)
		}
	})
}

func TestEdgeForwardDoorListenerUnreachableIs502(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	srv, _, audit := edgeDoor(t, env, func() int { return closed }, nil)

	resp, _ := edgeRawUpgrade(t, srv, "Bearer "+edgeProjectToken(t, env), true)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("got %d", resp.StatusCode)
	}
	if line := audit.await(t); !strings.Contains(line, " status=502 ") || !strings.Contains(line, " reason=listener-unreachable ") {
		t.Fatalf("audit %q", line)
	}
}

func TestEdgeForwardDoorABearerOpensTheUpgrade(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	token := edgeProjectToken(t, env)

	for _, tracked := range []bool{true, false} {
		t.Run(fmt.Sprintf("in-flight tracked=%v", tracked), func(t *testing.T) {
			loop := edgeStartLoopback(t)
			var inflight *proxy.InFlight
			if tracked {
				inflight = &proxy.InFlight{}
			}
			srv, forwards, audit := edgeDoor(t, env, loop.port, inflight)

			resp, client := edgeRawUpgrade(t, srv, "Bearer "+token, true)
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("got %d", resp.StatusCode)
			}
			if got := resp.Header.Get("Sec-WebSocket-Accept"); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
				t.Fatalf("Sec-WebSocket-Accept %q", got)
			}
			// The loopback connection carries the caller's attribution while it is open.
			upstream := loop.accepted(t)
			fwd := forwards.Of(upstream.RemoteAddr().String())
			if fwd == nil || fwd.Bearer != token || fwd.Verdict.Principal.String() != "project:qits" {
				t.Fatalf("forward attribution wrong (nil=%v)", fwd == nil)
			}

			// The caller hangs up while the listener stays silent and open: the door closes
			// the loopback socket fully (a close on either side closes the other), so the
			// listener's Read ends and the forward settles without the listener closing first.
			_ = client.Close()
			_ = upstream.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.Copy(io.Discard, upstream); err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					t.Fatalf("the loopback socket was not closed after the caller left: %v", err)
				}
			}
			line := audit.await(t)
			if !strings.HasPrefix(line, "egress decision=ALLOW principal=project:qits route=- method=GET") ||
				!strings.Contains(line, " status=101 ") || !strings.HasSuffix(line, " reason=forward via=forward") {
				t.Fatalf("audit %q", line)
			}
			if forwards.Of(upstream.RemoteAddr().String()) != nil {
				t.Fatal("the forward's port is not released")
			}
			if tracked {
				if left := inflight.Drain(5 * time.Second); left != 0 {
					t.Fatalf("the forward is still in flight: %d", left)
				}
			}
		})
	}
}

func TestEdgeForwardDoorSplicesFramesBothWays(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	loop := edgeStartLoopback(t)
	srv, _, audit := edgeDoor(t, env, loop.port, &proxy.InFlight{})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/egress/api/forward", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + edgeProjectToken(t, env)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	upstream := loop.accepted(t)

	// Two frames arrive on the loopback socket as one byte stream.
	if err := ws.Write(ctx, websocket.MessageBinary, []byte("hello ")); err != nil {
		t.Fatal(err)
	}
	if err := ws.Write(ctx, websocket.MessageText, []byte("listener")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("hello listener"))
	_ = upstream.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(upstream, got); err != nil || string(got) != "hello listener" {
		t.Fatalf("listener got %q %v", got, err)
	}

	// The listener's bytes come back as binary frames.
	if _, err := io.WriteString(upstream, "answer"); err != nil {
		t.Fatal(err)
	}
	typ, data, err := ws.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(data) != "answer" {
		t.Fatalf("client got %v %q %v", typ, data, err)
	}

	// The listener hanging up closes the forward normally.
	_ = upstream.Close()
	if _, _, err := ws.Read(ctx); websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Fatalf("expected a normal closure, got %v", err)
	}
	if line := audit.await(t); !strings.Contains(line, " status=101 ") {
		t.Fatalf("audit %q", line)
	}
}

// --- through the running proxy -------------------------------------------------------------------

// edgeEchoServer is a raw TCP echo standing in for a public TLS upstream.
func edgeEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// edgeForwardStream reads a forward's binary frames as one byte stream.
type edgeForwardStream struct {
	ctx context.Context
	ws  *websocket.Conn
	buf []byte
}

func (s *edgeForwardStream) Read(p []byte) (int, error) {
	for len(s.buf) == 0 {
		_, data, err := s.ws.Read(s.ctx)
		if err != nil {
			return 0, err
		}
		s.buf = data
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func edgeOpenForward(t *testing.T, ctx context.Context, env *testkit.Env, bearer string) (*websocket.Conn, *bufio.Reader) {
	t.Helper()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(env.URL, "http")+"/egress/api/forward", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + bearer}},
	})
	if err != nil {
		t.Fatalf("forward dial: %v", err)
	}
	t.Cleanup(func() { _ = ws.CloseNow() })
	return ws, bufio.NewReader(&edgeForwardStream{ctx: ctx, ws: ws})
}

func edgeBasic(token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+token))
}

func TestEdgeAForwardedConnectIsSplicedToAPublicUpstream(t *testing.T) {
	env := testkit.Start(t, testkit.Options{PassthroughNet: fakeNet{
		resolved: map[string][]netip.Addr{"public.passthrough.test": {netip.MustParseAddr("203.0.113.7")}},
		dialAddr: edgeEchoServer(t),
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, in := edgeOpenForward(t, ctx, env, edgeProjectToken(t, env))

	if err := ws.Write(ctx, websocket.MessageBinary, []byte("CONNECT public.passthrough.test:443 HTTP/1.1\r\nHost: public.passthrough.test:443\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(in, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT through the forward: %v %+v", err, resp)
	}
	if err := ws.Write(ctx, websocket.MessageBinary, []byte("through two splices\n")); err != nil {
		t.Fatal(err)
	}
	line, err := in.ReadString('\n')
	if err != nil || line != "through two splices\n" {
		t.Fatalf("echo %q %v", line, err)
	}
}

func TestEdgeAProxyAuthorizationOnTheForwardWins(t *testing.T) {
	var mu sync.Mutex
	received := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		received++
		mu.Unlock()
		_, _ = io.WriteString(w, "upstream answered")
	}))
	defer upstream.Close()

	env := testkit.Start(t, testkit.Options{AllowPlainHTTP: true, Secrets: map[string]string{"SUITE": "suite-secret-1"}})
	env.Grants.Adopt(grants.GrantTable{Version: 1, Routes: []grants.Route{{
		Principal: strPtr("application:qits-dns"),
		Name:      "suite",
		Target:    upstream.URL + "/base",
		Secret:    strPtr("SUITE"),
		Inject:    strPtr("header:X-Api-Key"),
		Methods:   []string{"GET"},
	}}})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, in := edgeOpenForward(t, ctx, env, edgeApplicationToken(t, env))
	target := upstream.URL + "/base/v1"

	// The forward is the application's; the request names a project, which holds no route and
	// whose passthrough refuses the port.
	send := func(proxyAuth string) (*http.Response, map[string]any) {
		t.Helper()
		head := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: %s\r\n\r\n", target, proxyAuth)
		if err := ws.Write(ctx, websocket.MessageBinary, []byte(head)); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(in, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		return resp, body
	}
	resp, body := send(edgeBasic(edgeProjectToken(t, env)))
	if resp.StatusCode != http.StatusForbidden || body["principal"] != "project:qits" || body["reason"] != "port" {
		t.Fatalf("got %d %v", resp.StatusCode, body)
	}
	// A bad one is a 407 on the same forward: it decides, the forward's caller does not.
	if resp, body := send(edgeBasic("not-a-jwt")); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("got %d %v", resp.StatusCode, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if received != 0 {
		t.Fatalf("nothing may reach the upstream, got %d", received)
	}
}

func TestEdgePassthroughEveryRefusalSaysWhy(t *testing.T) {
	env := testkit.Start(t, testkit.Options{PassthroughNet: fakeNet{resolved: map[string][]netip.Addr{
		"public.passthrough.test":   {netip.MustParseAddr("203.0.113.7")},
		"loopback.passthrough.test": {netip.MustParseAddr("127.0.0.1")},
		"ten.passthrough.test":      {netip.MustParseAddr("10.1.2.3")},
		"mixed.passthrough.test":    {netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("10.1.2.3")},
		"metadata.passthrough.test": {netip.MustParseAddr("169.254.169.254")},
	}}})
	env.Grants.Adopt(grants.GrantTable{Version: 1, Routes: []grants.Route{}, Refused: []grants.Refused{}})
	token := edgeProjectToken(t, env)
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", env.Proxy.ProxyPort())
	connect := func(authority string) string {
		return fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", authority, authority, edgeBasic(token))
	}
	get := func(u string) string {
		return fmt.Sprintf("GET %s HTTP/1.1\r\nHost: x\r\nProxy-Authorization: %s\r\nConnection: close\r\n\r\n", u, edgeBasic(token))
	}
	cases := []struct{ request, reason string }{
		{connect("public.passthrough.test:8443"), "port"},
		{get("http://public.passthrough.test:8080/x"), "port"},
		{connect("qits.example.test:443"), "platform-host"},
		{connect("idp.qits.example.test:443"), "platform-host"},
		{get("http://registry.qits.example.test/x"), "platform-host"},
		{connect("dev-qits-idp:443"), "single-label"},
		{get("http://dev-qits-projects/x"), "single-label"},
		{connect("loopback.passthrough.test:443"), "private-address"},
		{connect("ten.passthrough.test:443"), "private-address"},
		{get("http://ten.passthrough.test/x"), "private-address"},
		{connect("mixed.passthrough.test:443"), "private-address"},
		{connect("metadata.passthrough.test:443"), "private-address"},
		{connect("10.1.2.3:443"), "private-address"},
		{connect("127.0.0.1:443"), "private-address"},
		{connect("[::1]:443"), "private-address"},
	}
	for _, tc := range cases {
		what := strings.SplitN(tc.request, "\r\n", 2)[0]
		c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(c, tc.request)
		method := http.MethodGet
		if strings.HasPrefix(tc.request, "CONNECT") {
			method = http.MethodConnect
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
		if err != nil {
			c.Close()
			t.Fatalf("%s: %v", what, err)
		}
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		c.Close()
		if resp.StatusCode != http.StatusForbidden || body["error"] != "passthrough refused" ||
			body["reason"] != tc.reason || body["principal"] != "project:qits" {
			t.Errorf("%s: %d %v", what, resp.StatusCode, body)
		}
	}
}

func TestEdgeAWebSocketEchoesThroughAGatewayRouteWithTheSecretInjected(t *testing.T) {
	const secret = "suite-ws-secret-42"
	handshakes := make(chan http.Header, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handshakes <- r.Header.Clone()
		w.Header().Set("Set-Cookie", "upstream=session")
		w.Header().Set("X-Echo", "key="+secret)
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			typ, data, err := c.Read(context.Background())
			if err != nil {
				return
			}
			if err := c.Write(context.Background(), typ, data); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()

	env := testkit.Start(t, testkit.Options{AllowPlainHTTP: true, Secrets: map[string]string{"SUITE": secret}})
	env.Grants.Adopt(grants.GrantTable{Version: 1, Routes: []grants.Route{{
		Principal: strPtr("application:qits-dns"),
		Name:      "suite",
		Target:    upstream.URL + "/base",
		Secret:    strPtr("SUITE"),
		Inject:    strPtr("header:X-Api-Key"),
		Methods:   []string{"GET"},
	}}})
	token := edgeApplicationToken(t, env)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, fmt.Sprintf("ws://127.0.0.1:%d/suite/echo?x=1", env.Proxy.ProxyPort()), &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization":  {"Bearer " + token},
			"Cookie":         {"session=caller-cookie"},
			"X-Qits-Project": {"qits"},
		},
	})
	if err != nil {
		t.Fatalf("websocket through the gateway: %v", err)
	}
	defer ws.CloseNow()
	if got := resp.Header.Get("Set-Cookie"); got != "" {
		t.Fatalf("the upstream's cookie must stay behind when a secret is injected, got %q", got)
	}
	if got := resp.Header.Get("X-Echo"); got != "key=[redacted]" {
		t.Fatalf("the 101 must be scrubbed, X-Echo %q", got)
	}
	if err := ws.Write(ctx, websocket.MessageText, []byte("hello through the gateway")); err != nil {
		t.Fatal(err)
	}
	_, data, err := ws.Read(ctx)
	if err != nil || string(data) != "hello through the gateway" {
		t.Fatalf("echo %q %v", data, err)
	}

	hs := <-handshakes
	if hs.Get("X-Api-Key") != secret {
		t.Fatalf("the secret is injected on the handshake, got %q", hs.Get("X-Api-Key"))
	}
	for _, gone := range []string{"Authorization", "Cookie", "X-Qits-Project"} {
		if hs.Get(gone) != "" {
			t.Errorf("%s must stay behind, got %q", gone, hs.Get(gone))
		}
	}
	if !strings.EqualFold(hs.Get("Upgrade"), "websocket") {
		t.Fatalf("Upgrade %q", hs.Get("Upgrade"))
	}
	if n := env.Proxy.InFlight().Count(); n != 1 {
		t.Fatalf("the open socket is a call in flight, got %d", n)
	}
	_ = ws.Close(websocket.StatusNormalClosure, "")
	// Drain waits for the splice to settle; this test's proxy is not used afterwards.
	if left := env.Proxy.InFlight().Drain(5 * time.Second); left != 0 {
		t.Fatalf("the closed socket is still in flight: %d", left)
	}
}

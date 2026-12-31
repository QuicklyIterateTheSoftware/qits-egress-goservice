package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

// coreClaude wires the Claude hosts behind a test dialer: platform.claude.com reaches a TLS
// upstream, api.anthropic.com a server that speaks no TLS, and claude.ai/localhost are declined.
func coreClaude(t *testing.T, creds *claude.Credentials) (*coreRig, *coreUpstream) {
	t.Helper()
	up := coreNewUpstream(t, true, nil)
	plain := coreNewUpstream(t, false, nil)
	dialer := func(ctx context.Context, host string, _ int) (net.Conn, *tls.Config, bool) {
		addr := up.Listener.Addr().String()
		switch host {
		case "claude.ai", "localhost":
			return nil, nil, false
		case "api.anthropic.com":
			addr = plain.Listener.Addr().String()
		}
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, nil, false
		}
		return c, &tls.Config{InsecureSkipVerify: true}, true
	}
	rig := coreStart(t, coreRigOptions{
		claudeHosts:  []string{"platform.claude.com", "api.anthropic.com", "claude.ai", "localhost"},
		claudeCreds:  creds,
		claudeDialer: dialer,
	})
	return rig, up
}

// The Claude path without a held login: placeholders are refused, real refreshes and calls pass
// through with their bodies, and a dial that fails is a 502.
func TestCoreClaudeWithoutAHeldLogin(t *testing.T) {
	rig, up := coreClaude(t, nil)
	cred := coreBasic(rig.agentToken(t, "a1", "p1"))
	post := func(target, contentType, body string, extra ...string) coreAnswer {
		head := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: x\r\nProxy-Authorization: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n",
			target, cred, contentType, len(body))
		for i := 0; i+1 < len(extra); i += 2 {
			head += extra[i] + ": " + extra[i+1] + "\r\n"
		}
		return rig.raw(t, head+"Connection: close\r\n\r\n"+body)
	}

	placeholderRefresh := fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":"%s"}`, claude.Placeholder)
	a := post("https://platform.claude.com/v1/oauth/token", "application/json", placeholderRefresh)
	if a.status != 503 || a.json(t)["error"] != "no claude credential held" {
		t.Fatalf("placeholder refresh: %d %s", a.status, a.body)
	}
	if l := rig.auditLine(t); !strings.Contains(l, " route=claude ") || !strings.HasSuffix(l, " reason=no-claude-credential") {
		t.Fatalf("audit %q", l)
	}

	a = post("https://api.anthropic.com/v1/messages", "application/json", "{}", "Authorization", "Bearer "+claude.Placeholder)
	if a.status != 503 || a.json(t)["error"] != "no claude credential held" {
		t.Fatalf("placeholder call: %d %s", a.status, a.body)
	}
	rig.auditLine(t)

	// A refresh with the caller's own token is read, then passed on whole.
	ownRefresh := "grant_type=refresh_token&refresh_token=the-callers-own"
	a = post("https://platform.claude.com/v1/oauth/token?client=x", "application/x-www-form-urlencoded", ownRefresh)
	if a.status != 200 || a.body != "upstream answered" {
		t.Fatalf("own refresh: %d %s", a.status, a.body)
	}
	got := up.next(t)
	if got.body != ownRefresh || got.uri != "/v1/oauth/token?client=x" || got.host != "platform.claude.com" {
		t.Fatalf("upstream saw %s %s %q", got.host, got.uri, got.body)
	}
	if l := rig.auditLine(t); !strings.HasPrefix(l, "egress decision=ALLOW principal=agent:a1 route=claude method=POST target=platform.claude.com path=/v1/oauth/token status=200") {
		t.Fatalf("audit %q", l)
	}

	for _, host := range []string{"claude.ai", "api.anthropic.com"} {
		a = post("https://"+host+"/v1/messages", "application/json", "{}")
		if a.status != 502 || a.json(t)["error"] != "upstream unreachable" {
			t.Fatalf("%s: %d %s", host, a.status, a.body)
		}
		if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=upstream-unreachable") {
			t.Fatalf("%s: audit %q", host, l)
		}
	}
	up.assertUntouched(t)
}

// A refresh body that ends before its declared length is refused 400 rather than forwarded short.
func TestCoreClaudeRefreshBodyCannotBeRead(t *testing.T) {
	rig, up := coreClaude(t, nil)
	conn, err := net.Dial("tcp", rig.proxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "POST https://platform.claude.com/v1/oauth/token HTTP/1.1\r\nHost: platform.claude.com\r\n"+
		"Proxy-Authorization: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"short\":1}",
		coreBasic(rig.agentToken(t, "a1", "p1")))
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 400 || !strings.Contains(string(body), "the request body cannot be read") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=bad-body") {
		t.Fatalf("audit %q", l)
	}
	up.assertUntouched(t)
}

func coreClaudeUpgrade(rig *coreRig, cred string, extra ...string) string {
	return coreHead("GET", "https://localhost/ws?x=1", append([]string{
		"Proxy-Authorization", cred, "Upgrade", "websocket", "Connection", "Upgrade",
		"Sec-WebSocket-Version", "13", "Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==",
	}, extra...)...)
}

// A WebSocket to a Claude host is spliced; when its upstream cannot be dialled it is a 502.
func TestCoreClaudeWebSocketUpstreamUnreachable(t *testing.T) {
	rig, _ := coreClaude(t, nil)
	a := rig.raw(t, coreClaudeUpgrade(rig, coreBasic(rig.agentToken(t, "a1", "p1"))))
	if a.status != 502 || a.json(t)["error"] != "the WebSocket upgrade failed" {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if l := rig.auditLine(t); !strings.Contains(l, " route=claude ") || !strings.Contains(l, " path=/ws ") || !strings.Contains(l, " reason=websocket") {
		t.Fatalf("audit %q", l)
	}
}

// With a held login, a placeholder WebSocket handshake is let through (the login injected) rather
// than refused for want of a credential.
func TestCoreClaudeWebSocketWithAHeldLogin(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	repo := store.NewRepository(testkit.Database(t))
	creds := claude.NewCredentials(claude.Options{
		Repo:          repo,
		Endpoint:      &claude.TokenEndpoint{URL: "http://127.0.0.1:1/unused", ClientID: "c", Timeout: time.Second},
		RefreshCheck:  time.Hour,
		RefreshMargin: time.Minute,
		RereadEvery:   time.Hour,
		Log:           quiet,
	})
	if err := repo.ReplaceClaudeCredential(context.Background(), store.ClaudeLogin{
		AccessToken: "held-access", RefreshToken: "held-refresh", ExpiresAt: time.Now().Add(24 * time.Hour),
		Scopes: "user:inference", Source: "core test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := creds.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	rig, _ := coreClaude(t, creds)
	a := rig.raw(t, coreClaudeUpgrade(rig, coreBasic(rig.agentToken(t, "a1", "p1")), "Authorization", "Bearer "+claude.Placeholder))
	if a.status != 502 || a.json(t)["error"] != "the WebSocket upgrade failed" || strings.Contains(a.body, "held-access") {
		t.Fatalf("%d %s", a.status, a.body)
	}
	if l := rig.auditLine(t); !strings.Contains(l, "decision=ALLOW") || !strings.Contains(l, " reason=websocket") {
		t.Fatalf("audit %q", l)
	}
}

// Claude Code /voice dictation connects via CONNECT api.anthropic.com:443 to
// /api/ws/speech_to_text/voice_stream: egress must inject the held OAuth Bearer token in place
// of the placeholder, strip X-Qits-* headers, strip Set-Cookie and scrub leaked secrets from the
// 101 response headers, and splice binary PCM and JSON text frames bidirectionally.
func TestCoreClaudeVoiceStreamWebSocket(t *testing.T) {
	const (
		realAccess = "real-claude-voice-oauth-token"
		voicePath  = "/api/ws/speech_to_text/voice_stream"
		voiceQuery = "encoding=linear16&sample_rate=16000&channels=1&endpointing_ms=300&utterance_end_ms=1000&language=en&use_conversation_engine=true"
	)

	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	repo := store.NewRepository(testkit.Database(t))
	creds := claude.NewCredentials(claude.Options{
		Repo:          repo,
		Endpoint:      &claude.TokenEndpoint{URL: "http://127.0.0.1:1/unused", ClientID: "c", Timeout: time.Second},
		RefreshCheck:  time.Hour,
		RefreshMargin: time.Minute,
		RereadEvery:   time.Hour,
		Log:           quiet,
	})
	if err := repo.ReplaceClaudeCredential(context.Background(), store.ClaudeLogin{
		AccessToken: realAccess, RefreshToken: "held-voice-refresh", ExpiresAt: time.Now().Add(24 * time.Hour),
		Scopes: "user:inference", Source: "voice ws test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := creds.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	wantPCM := bytes.Repeat([]byte{0x10, 0x20, 0x30, 0x40}, 800) // 3200 bytes (100 ms at 16 kHz S16_LE mono)
	type upstreamSeen struct {
		uri     string
		headers http.Header
		pcm     []byte
		closeTx string
		err     error
	}
	seenCh := make(chan upstreamSeen, 1)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen := upstreamSeen{
			uri:     r.URL.RequestURI(),
			headers: r.Header.Clone(),
		}
		// Include a leaked secret and Set-Cookie in 101 headers to verify egress scrubbing.
		w.Header().Set("X-Debug-Echo", "leak="+realAccess)
		w.Header().Add("Set-Cookie", "anthropic_sid=sensitive")
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			seen.err = fmt.Errorf("accept: %w", err)
			seenCh <- seen
			return
		}
		defer c.CloseNow()

		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()

		typ, pcm, err := c.Read(ctx)
		if err != nil {
			seen.err = fmt.Errorf("read pcm: %w", err)
			seenCh <- seen
			return
		}
		if typ != websocket.MessageBinary {
			seen.err = fmt.Errorf("expected binary PCM frame, got %v", typ)
			seenCh <- seen
			return
		}
		seen.pcm = pcm

		if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"transcript","text":"hello voice"}`)); err != nil {
			seen.err = fmt.Errorf("write transcript: %w", err)
			seenCh <- seen
			return
		}

		typ, closeMsg, err := c.Read(ctx)
		if err != nil {
			seen.err = fmt.Errorf("read close stream: %w", err)
			seenCh <- seen
			return
		}
		if typ != websocket.MessageText {
			seen.err = fmt.Errorf("expected text CloseStream frame, got %v", typ)
			seenCh <- seen
			return
		}
		seen.closeTx = string(closeMsg)

		if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"final","text":"hello voice"}`)); err != nil {
			seen.err = fmt.Errorf("write final: %w", err)
			seenCh <- seen
			return
		}
		_ = c.Close(websocket.StatusNormalClosure, "done")
		seenCh <- seen
	}))
	defer upstream.Close()

	upAddr := upstream.Listener.Addr().String()
	rig := coreStart(t, coreRigOptions{
		claudeHosts: []string{"api.anthropic.com"},
		claudeCreds: creds,
		claudeDialer: func(ctx context.Context, host string, port int) (net.Conn, *tls.Config, bool) {
			if host != "api.anthropic.com" || port != 443 {
				return nil, nil, false
			}
			c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", upAddr)
			if err != nil {
				return nil, nil, false
			}
			return c, &tls.Config{InsecureSkipVerify: true}, true
		},
	})

	tok := rig.agentToken(t, "agent-voice", "p1")
	proxyURL := &url.URL{
		Scheme: "http",
		User:   url.UserPassword("qits", tok),
		Host:   rig.proxyAddr(),
	}
	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs:    rig.ca.Pool,
				NextProtos: []string{"http/1.1"},
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	reqHdr := http.Header{}
	reqHdr.Set("Authorization", "Bearer "+claude.Placeholder)
	reqHdr.Set("X-Qits-Internal", "must-be-stripped")

	wsURL := "wss://api.anthropic.com" + voicePath + "?" + voiceQuery
	wsConn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: reqHdr,
	})
	if err != nil {
		t.Fatalf("websocket.Dial through egress: %v", err)
	}
	defer wsConn.CloseNow()

	if resp == nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got resp=%v", resp)
	}
	if sc := resp.Header.Get("Set-Cookie"); sc != "" {
		t.Fatalf("expected Set-Cookie stripped from 101 response, got %q", sc)
	}
	if echo := resp.Header.Get("X-Debug-Echo"); strings.Contains(echo, realAccess) {
		t.Fatalf("expected real access token scrubbed from 101 header, got %q", echo)
	}

	// Send binary PCM chunk and expect JSON transcript response.
	if err := wsConn.Write(ctx, websocket.MessageBinary, wantPCM); err != nil {
		t.Fatalf("write binary PCM: %v", err)
	}
	typ, msg, err := wsConn.Read(ctx)
	if err != nil {
		t.Fatalf("read transcript: %v", err)
	}
	if typ != websocket.MessageText || string(msg) != `{"type":"transcript","text":"hello voice"}` {
		t.Fatalf("unexpected transcript frame: type=%v body=%q", typ, string(msg))
	}

	// Send CloseStream JSON text frame and expect final response.
	if err := wsConn.Write(ctx, websocket.MessageText, []byte(`{"type":"CloseStream"}`)); err != nil {
		t.Fatalf("write CloseStream: %v", err)
	}
	typ, finalMsg, err := wsConn.Read(ctx)
	if err != nil {
		t.Fatalf("read final: %v", err)
	}
	if typ != websocket.MessageText || string(finalMsg) != `{"type":"final","text":"hello voice"}` {
		t.Fatalf("unexpected final frame: type=%v body=%q", typ, string(finalMsg))
	}
	_ = wsConn.Close(websocket.StatusNormalClosure, "")

	select {
	case seen := <-seenCh:
		if seen.err != nil {
			t.Fatalf("upstream error: %v", seen.err)
		}
		if seen.uri != voicePath+"?"+voiceQuery {
			t.Fatalf("upstream URI=%q, want %q", seen.uri, voicePath+"?"+voiceQuery)
		}
		if got := seen.headers.Get("Authorization"); got != "Bearer "+realAccess {
			t.Fatalf("upstream Authorization=%q, want Bearer %s", got, realAccess)
		}
		if got := seen.headers.Get("X-Qits-Internal"); got != "" {
			t.Fatalf("expected upstream X-Qits-Internal stripped, got %q", got)
		}
		if !strings.EqualFold(seen.headers.Get("Upgrade"), "websocket") {
			t.Fatalf("expected Upgrade: websocket, got %q", seen.headers.Get("Upgrade"))
		}
		if !bytes.Equal(seen.pcm, wantPCM) {
			t.Fatalf("upstream PCM mismatch: got %d bytes, want %d bytes", len(seen.pcm), len(wantPCM))
		}
		if seen.closeTx != `{"type":"CloseStream"}` {
			t.Fatalf("upstream CloseStream=%q", seen.closeTx)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for upstream WebSocket handler")
	}

	wsAudit := rig.auditUntil(t, func(l string) bool {
		return strings.Contains(l, "path="+voicePath+" ")
	})
	for _, want := range []string{
		"decision=ALLOW",
		"principal=agent:agent-voice",
		"route=claude",
		"target=api.anthropic.com",
		"status=101",
		"reason=websocket",
		"tls=intercepted",
	} {
		if !strings.Contains(wsAudit, want) {
			t.Fatalf("voice WS audit line %q missing %q", wsAudit, want)
		}
	}
	if strings.Contains(wsAudit, realAccess) {
		t.Fatalf("voice WS audit line leaked access token: %q", wsAudit)
	}
}

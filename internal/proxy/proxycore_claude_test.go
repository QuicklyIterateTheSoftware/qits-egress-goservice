package proxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

// coreClaude wires the Claude hosts behind a test dialer: platform.claude.com reaches a TLS
// upstream, api.anthropic.com a server that speaks no TLS, claude.ai is declined, and localhost
// (port 443, where nothing listens) is dialled for real by the WebSocket path.
func coreClaude(t *testing.T, creds *claude.Credentials) (*coreRig, *coreUpstream) {
	t.Helper()
	up := coreNewUpstream(t, true, nil)
	plain := coreNewUpstream(t, false, nil)
	dialer := func(ctx context.Context, host string, _ int) (net.Conn, *tls.Config, bool) {
		addr := up.Listener.Addr().String()
		switch host {
		case "claude.ai":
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

package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func TestAbsoluteFormOpaqueTokenAndPassthrough(t *testing.T) {
	secret := "abs-secret-val"
	var gotAuth string
	secretUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("X-Api-Key")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok-" + secret))
	}))
	defer secretUpstream.Close()

	var passthroughAuth, passthroughCookie string
	pubUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		passthroughAuth = r.Header.Get("Authorization")
		passthroughCookie = r.Header.Get("Cookie")
		w.Header().Set("Set-Cookie", "keep-me=1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("public-ok"))
	}))
	defer pubUpstream.Close()

	env := testkit.Start(t, testkit.Options{
		Secrets:        map[string]string{"ABS_KEY": secret},
		AllowPlainHTTP: true,
		PassthroughNet: fakeNet{
			resolved: map[string][]netip.Addr{"pub.example.org": {netip.MustParseAddr("203.0.113.7")}},
			dialAddr: pubUpstream.Listener.Addr().String(),
		},
	})
	env.Grants.Adopt(grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{{
			Principal: strPtr("project:p1"),
			Name:      "abs",
			Target:    secretUpstream.URL,
			Secret:    strPtr("ABS_KEY"),
			Inject:    strPtr("header:X-Api-Key"),
			Methods:   []string{"GET"},
		}},
	})

	// Register an opaque qits_tok_ token in fake IdP
	minted := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ws-1", "project": "p1"})
	opaque := "qits_tok_test_opaque_12345"
	env.Idp.RegisterOpaque(opaque, minted)

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", env.Proxy.ProxyPort()))
	proxyClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	// 1. Absolute-form without Proxy-Authorization -> 407 Proxy Authentication Required
	req0, _ := http.NewRequest(http.MethodGet, secretUpstream.URL+"/check", nil)
	res0, err := proxyClient.Do(req0)
	if err != nil {
		t.Fatal(err)
	}
	res0.Body.Close()
	if res0.StatusCode != http.StatusProxyAuthRequired || !strings.Contains(res0.Header.Get("Proxy-Authenticate"), "qits-egress") {
		t.Fatalf("expected 407 with Proxy-Authenticate, got %d %v", res0.StatusCode, res0.Header)
	}

	// 2. Absolute-form with opaque qits_tok_ via Proxy-Authorization Basic user:token
	req1, _ := http.NewRequest(http.MethodGet, secretUpstream.URL+"/check", nil)
	req1.SetBasicAuth("ignored", opaque) // wait: Basic goes on Proxy-Authorization
	req1.Header.Del("Authorization")
	req1.Header.Set("Proxy-Authorization", "Bearer "+opaque)
	res1, err := proxyClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(res1.Body)
	res1.Body.Close()
	if res1.StatusCode != http.StatusOK || gotAuth != secret || strings.Contains(string(b1), secret) {
		t.Fatalf("absolute-form secret route failed: status=%d auth=%q body=%q", res1.StatusCode, gotAuth, string(b1))
	}

	// 3. Plain-HTTP passthrough preserves caller Authorization, Cookie, and Set-Cookie
	req2, _ := http.NewRequest(http.MethodGet, "http://pub.example.org/hello", nil)
	req2.Header.Set("Proxy-Authorization", "Bearer "+opaque)
	req2.Header.Set("Authorization", "Bearer caller-own-token")
	req2.Header.Set("Cookie", "caller=1")
	res2, err := proxyClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(res2.Body)
	res2.Body.Close()
	if res2.StatusCode != http.StatusOK || string(b2) != "public-ok" ||
		passthroughAuth != "Bearer caller-own-token" || passthroughCookie != "caller=1" ||
		res2.Header.Get("Set-Cookie") != "keep-me=1" {
		t.Fatalf("passthrough HTTP failed: status=%d body=%q auth=%q cookie=%q set-cookie=%q",
			res2.StatusCode, string(b2), passthroughAuth, passthroughCookie, res2.Header.Get("Set-Cookie"))
	}

	// 4. Passthrough CONNECT blind splice to checked public IP
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", env.Proxy.ProxyPort()), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT pub.example.org:443 HTTP/1.1\r\nHost: pub.example.org:443\r\nProxy-Authorization: Bearer %s\r\n\r\n", opaque)
	br := bufio.NewReader(conn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("passthrough CONNECT failed: err=%v resp=%+v", err, cResp)
	}
	// Send plain HTTP over the blind tunnel to our test server listening at dialAddr
	fmt.Fprintf(conn, "GET /blind HTTP/1.1\r\nHost: pub.example.org\r\nConnection: close\r\n\r\n")
	innerResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil || innerResp.StatusCode != http.StatusOK {
		t.Fatalf("blind tunnel inner request failed: err=%v resp=%+v", err, innerResp)
	}
	innerResp.Body.Close()
}

func TestAuditLineFormatAndDrain(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	a := proxy.NewAuditLine(log, "CONNECT", "-").
		Principal("agent:a1").
		Route("claude").
		Target("api.anthropic.com:443", "-").
		Allow().
		LeafSerial("deadbeef").
		Forwarded().
		Auth(&proxy.AuthAudit{How: "certificate", ClientSerial: "cafe"}).
		UpstreamAnswered()
	line := a.Write(200)
	if second := a.Write(500); second != "" {
		t.Fatalf("audit line must write at most once, got %q", second)
	}
	for _, want := range []string{
		"egress decision=ALLOW",
		"principal=agent:a1",
		"route=claude",
		"method=CONNECT",
		"target=api.anthropic.com:443",
		"status=200",
		"tls=intercepted",
		"leafSerial=deadbeef",
		"via=forward",
		"auth=certificate",
		"clientSerial=cafe",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("audit line missing %q: %s", want, line)
		}
	}

	var f proxy.InFlight
	ex := f.Open(func(int) {})
	if f.Count() != 1 {
		t.Fatalf("expected count 1, got %d", f.Count())
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		ex.Settle(200)
	}()
	if rem := f.Drain(2 * time.Second); rem != 0 || !f.Draining() || !f.Closed() {
		t.Fatalf("unexpected drain result: rem=%d draining=%v closed=%v", rem, f.Draining(), f.Closed())
	}
	if f.Open(func(int) {}) != nil {
		t.Fatal("Open after closed must return nil")
	}
}

func TestPassthroughBlockedForApplicationPrincipal(t *testing.T) {
	env := testkit.Start(t, testkit.Options{})
	env.Grants.Adopt(grants.GrantTable{Version: 1, Routes: []grants.Route{}, Refused: []grants.Refused{}})
	appTok := env.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-dns"}, map[string]any{"sub": "dev-qits-dns"})

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", env.Proxy.ProxyPort()), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Bearer %s\r\n\r\n", appTok)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), `"no grant"`) {
		t.Fatalf("expected 403 no grant for application CONNECT, got %d %s", resp.StatusCode, string(body))
	}
}

var _ = context.Background

package proxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/agy"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func TestAgyInterceptionRewritesPlaceholderAndSyntheticRefresh(t *testing.T) {
	heldAccess := "agy-real-access-xyz987"
	heldRefresh := "agy-real-refresh-abc654"

	// Fake upstream TLS server simulating daily-cloudcode-pa.googleapis.com
	var seenAuth string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "google=dropme")
		_, _ = fmt.Fprintf(w, `{"ok":true,"leaked":"%s"}`, heldAccess)
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	agyDialer := func(ctx context.Context, _ string, _ int) (net.Conn, *tls.Config, bool) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", upAddr)
		if err != nil {
			return nil, nil, false
		}
		return conn, &tls.Config{InsecureSkipVerify: true}, true
	}

	env := testkit.Start(t, testkit.Options{AgyDialer: agyDialer})
	if err := env.Repo.ReplaceAgyCredential(context.Background(), store.AgyLogin{
		AccessToken:  heldAccess,
		RefreshToken: heldRefresh,
		ExpiresAt:    time.Now().Add(time.Hour),
		Source:       "test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.AgyCreds.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	projTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "agent-1", "agent": "agent-1", "project": "qits"})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(env.CA.CertPEM)

	// 1. CONNECT daily-cloudcode-pa.googleapis.com:443 -> placeholder Bearer swapped for real access token,
	// Set-Cookie dropped, real access token scrubbed from body.
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", env.Proxy.ProxyPort()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com:443\r\nProxy-Authorization: Bearer %s\r\n\r\n", projTok)
	br := bufio.NewReader(conn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT daily-cloudcode-pa failed: err=%v resp=%v", err, cResp)
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: "daily-cloudcode-pa.googleapis.com", RootCAs: roots})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake failed: %v", err)
	}
	fmt.Fprintf(tlsConn, "POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}", agy.Placeholder)
	mResp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", mResp.StatusCode, string(mBody))
	}
	if seenAuth != "Bearer "+heldAccess {
		t.Fatalf("expected upstream Authorization %q, got %q", "Bearer "+heldAccess, seenAuth)
	}
	if mResp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("expected Set-Cookie dropped, got %q", mResp.Header.Get("Set-Cookie"))
	}
	if strings.Contains(string(mBody), heldAccess) {
		t.Fatalf("real access token leaked in response body: %s", string(mBody))
	}

	// 2. CONNECT oauth2.googleapis.com:443 -> synthetic placeholder refresh answered locally.
	conn2, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", env.Proxy.ProxyPort()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	fmt.Fprintf(conn2, "CONNECT oauth2.googleapis.com:443 HTTP/1.1\r\nHost: oauth2.googleapis.com:443\r\nProxy-Authorization: Bearer %s\r\n\r\n", projTok)
	br2 := bufio.NewReader(conn2)
	cResp2, err := http.ReadResponse(br2, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp2.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT oauth2.googleapis.com failed: err=%v resp=%v", err, cResp2)
	}
	tlsConn2 := tls.Client(conn2, &tls.Config{ServerName: "oauth2.googleapis.com", RootCAs: roots})
	if err := tlsConn2.Handshake(); err != nil {
		t.Fatalf("TLS handshake 2 failed: %v", err)
	}
	refreshBody := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {agy.Placeholder},
		"client_id":     {"any-client"},
		"client_secret": {"any-secret"},
	}.Encode()
	fmt.Fprintf(tlsConn2, "POST /token HTTP/1.1\r\nHost: oauth2.googleapis.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(refreshBody), refreshBody)
	rResp, err := http.ReadResponse(bufio.NewReader(tlsConn2), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	rBody, _ := io.ReadAll(rResp.Body)
	if rResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 synthetic refresh, got %d: %s", rResp.StatusCode, string(rBody))
	}
	var parsed map[string]any
	if err := json.Unmarshal(rBody, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["access_token"] != agy.Placeholder || parsed["token_type"] != "Bearer" {
		t.Fatalf("unexpected synthetic refresh body: %s", string(rBody))
	}
}

// Antigravity's Remote Control holds a long poll open on a host of its own.
func TestAgyRemoteControlStreamsWithTheHeldLogin(t *testing.T) {
	const heldAccess = "agy-real-access-xyz987"
	release := make(chan struct{})
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+heldAccess {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		for range 2 {
			<-release
			_, _ = io.WriteString(w, "chunk")
			w.(http.Flusher).Flush()
		}
	}))
	defer upstream.Close()
	defer close(release)
	env := testkit.Start(t, testkit.Options{AgyDialer: func(ctx context.Context, _ string, _ int) (net.Conn, *tls.Config, bool) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", strings.TrimPrefix(upstream.URL, "https://"))
		return conn, &tls.Config{InsecureSkipVerify: true}, err == nil
	}})
	if err := env.Repo.ReplaceAgyCredential(context.Background(), store.AgyLogin{
		AccessToken: heldAccess, RefreshToken: "agy-real-refresh-abc654", ExpiresAt: time.Now().Add(time.Hour), Source: "test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.AgyCreds.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	const host = "jetski-webchannel.googleapis.com"
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", env.Proxy.ProxyPort()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	token := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "agent-1", "agent": "agent-1", "project": "qits"})
	fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: Bearer %s\r\n\r\n", host, host, token)
	if resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(env.CA.CertPEM)
	tunnel := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: roots})
	fmt.Fprintf(tunnel, "GET /v1internal:connectInstanceV2?TYPE=xmlhttp HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n", host, agy.Placeholder)
	// The headers come while the upstream still holds the body, then each piece as it is written.
	resp, err := http.ReadResponse(bufio.NewReader(tunnel), &http.Request{Method: http.MethodGet})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%v %v", resp, err)
	}
	for range 2 {
		release <- struct{}{}
		piece := make([]byte, 5)
		if _, err := io.ReadFull(resp.Body, piece); err != nil || string(piece) != "chunk" {
			t.Fatalf("%q %v", piece, err)
		}
	}
}

package upstream

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUpstreamClientManagementAndProxy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/egress/api/claude-credential":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"held":true,"usable":true}`))
		case r.Method == http.MethodPut && r.URL.Path == "/egress/api/grant-table":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodConnect:
			hj := w.(http.Hijacker)
			c, _, _ := hj.Hijack()
			defer c.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nPING")
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK:" + r.Header.Get("Authorization")))
		}
	}))
	defer srv.Close()

	c := New(srv.URL, srv.URL)
	if !c.HasManagement() || !c.HasProxy() {
		t.Fatal("expected both management and proxy active")
	}
	if !c.JavaClaudeUsable(context.Background(), "Bearer tok") {
		t.Fatal("expected JavaClaudeUsable true")
	}
	status, err := c.MirrorGrantTable(context.Background(), "Bearer tok", []byte(`{"version":1}`))
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("MirrorGrantTable failed: status=%d err=%v", status, err)
	}
	conn, st, _, err := c.ProxyConnect(context.Background(), "api.anthropic.com:443", "tok")
	if err != nil || st != http.StatusOK {
		t.Fatalf("ProxyConnect failed: st=%d err=%v", st, err)
	}
	raw, _ := io.ReadAll(conn)
	conn.Close()
	if string(raw) != "PING" {
		t.Fatalf("expected PING, got %q", string(raw))
	}

	req, _ := http.NewRequest(http.MethodGet, "http://placeholder/hetzner/v1/zones", nil)
	resp, err := c.ForwardHTTP(context.Background(), req, "my-tok", true)
	if err != nil {
		t.Fatalf("ForwardHTTP failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "OK:Bearer my-tok") {
		t.Fatalf("unexpected ForwardHTTP body: %q", string(body))
	}

	disabled := New("", "")
	if disabled.HasManagement() || disabled.HasProxy() {
		t.Fatal("expected disabled client")
	}
}

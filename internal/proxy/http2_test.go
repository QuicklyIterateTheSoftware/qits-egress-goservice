package proxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func TestAgyInterceptedHTTP2BidiStreamAndGRPCTrailers(t *testing.T) {
	const (
		heldAccess  = "agy-real-access-h2-secret999"
		heldRefresh = "agy-real-refresh-h2-secret888"
		targetHost  = "aicode.googleapis.com"
	)

	var (
		seenProtoMajor int
		seenAuth       string
		seenTE         string
	)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProtoMajor = r.ProtoMajor
		seenAuth = r.Header.Get("Authorization")
		seenTE = r.Header.Get("TE")

		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		flusher.Flush()

		scanner := bufio.NewScanner(r.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if line == "chunk-2" {
				_, _ = fmt.Fprintf(w, "echo:%s:%s\n", line, heldAccess)
			} else {
				_, _ = fmt.Fprintf(w, "echo:%s\n", line)
			}
			flusher.Flush()
		}

		// gRPC status & message travel in HTTP/2 trailing HEADERS after the body ends.
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
		w.Header().Set(http.TrailerPrefix+"Grpc-Message", "done "+heldAccess)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	env := testkit.Start(t, testkit.Options{
		AgyDialer: func(ctx context.Context, _ string, _ int) (net.Conn, *tls.Config, bool) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", upAddr)
			if err != nil {
				return nil, nil, false
			}
			return conn, &tls.Config{InsecureSkipVerify: true}, true
		},
	})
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

	projTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{
		"sub":     "agent-1",
		"agent":   "agent-1",
		"project": "qits",
	})
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", env.Proxy.ProxyPort()))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(env.CA.CertPEM)

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			ProxyConnectHeader: http.Header{
				"Proxy-Authorization": {"Bearer " + projTok},
			},
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				RootCAs: roots,
			},
		},
	}
	defer client.CloseIdleConnections()

	pr, pw := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://"+targetHost+"/google.gca.aicode.v1main.RemoteAgentProxy/TranscribeAudio", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+agy.Placeholder)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	// Response headers must arrive before the client sends any request body bytes
	// (proves full-duplex HTTP/2 streaming without buffering or peeking req.Body).
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP/2 bidi request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.ProtoMajor != 2 {
		t.Fatalf("expected downstream HTTP/2, got %s", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200 OK, got %d: %s", resp.StatusCode, string(body))
	}

	br := bufio.NewReader(resp.Body)

	// Turn 1: send chunk-1 while stream remains open, read echo back before sending chunk-2.
	if _, err := io.WriteString(pw, "chunk-1\n"); err != nil {
		t.Fatalf("write chunk-1: %v", err)
	}
	line1, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read echo 1: %v", err)
	}
	if line1 != "echo:chunk-1\n" {
		t.Fatalf("unexpected echo 1: %q", line1)
	}

	// Turn 2: send chunk-2, verify held token in response is scrubbed.
	if _, err := io.WriteString(pw, "chunk-2\n"); err != nil {
		t.Fatalf("write chunk-2: %v", err)
	}
	line2, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read echo 2: %v", err)
	}
	if strings.Contains(line2, heldAccess) {
		t.Fatalf("access token leaked in bidi response: %q", line2)
	}
	if line2 != "echo:chunk-2:[redacted]\n" {
		t.Fatalf("unexpected scrubbed echo 2: %q", line2)
	}

	// Half-close request stream and read to EOF so trailers populate.
	if err := pw.Close(); err != nil {
		t.Fatalf("close request pipe: %v", err)
	}
	rest, err := io.ReadAll(br)
	if err != nil || len(rest) != 0 {
		t.Fatalf("expected clean EOF, got rest=%q err=%v", string(rest), err)
	}

	if seenProtoMajor != 2 {
		t.Fatalf("expected upstream HTTP/2, got HTTP/%d", seenProtoMajor)
	}
	if seenAuth != "Bearer "+heldAccess {
		t.Fatalf("expected upstream Authorization %q, got %q", "Bearer "+heldAccess, seenAuth)
	}
	if !strings.EqualFold(seenTE, "trailers") {
		t.Fatalf("expected upstream TE: trailers, got %q", seenTE)
	}
	if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
		t.Fatalf("expected Grpc-Status trailer \"0\", got %q (trailers=%v)", got, resp.Trailer)
	}
	msg := resp.Trailer.Get("Grpc-Message")
	if strings.Contains(msg, heldAccess) {
		t.Fatalf("access token leaked in trailer: %q", msg)
	}
	if msg != "done [redacted]" {
		t.Fatalf("expected scrubbed Grpc-Message trailer %q, got %q", "done [redacted]", msg)
	}
}

func TestAgyInterceptedHTTP2LiveVoiceHosts(t *testing.T) {
	cases := []struct {
		name string
		host string
		path string
	}{
		{
			name: "personal_aicode",
			host: "aicode.googleapis.com",
			path: "/google.gca.aicode.v1alpha.PredictionService/BidiGenerateContent",
		},
		{
			name: "workspace_businessaicode",
			host: "businessaicode.googleapis.com",
			path: "/google.cloud.businessaicode.v1beta.PredictionService/BidiGenerateContent",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const (
				heldAccess  = "agy-real-access-voice-secret777"
				heldRefresh = "agy-real-refresh-voice-secret666"
			)

			var (
				seenProtoMajor int
				seenAuth       string
				seenTE         string
				seenHost       string
				seenPath       string
			)
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seenProtoMajor = r.ProtoMajor
				seenAuth = r.Header.Get("Authorization")
				seenTE = r.Header.Get("TE")
				seenHost = r.Host
				seenPath = r.URL.Path

				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(http.StatusOK)
				flusher := w.(http.Flusher)
				flusher.Flush()

				scanner := bufio.NewScanner(r.Body)
				for scanner.Scan() {
					line := scanner.Text()
					if line == "audio-turn-2" {
						_, _ = fmt.Fprintf(w, "reply:%s:%s\n", line, heldAccess)
					} else {
						_, _ = fmt.Fprintf(w, "reply:%s\n", line)
					}
					flusher.Flush()
				}

				w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
				w.Header().Set(http.TrailerPrefix+"Grpc-Message", "ok "+heldAccess)
			}))
			upstream.EnableHTTP2 = true
			upstream.StartTLS()
			defer upstream.Close()
			upAddr := strings.TrimPrefix(upstream.URL, "https://")

			env := testkit.Start(t, testkit.Options{
				AgyDialer: func(ctx context.Context, _ string, _ int) (net.Conn, *tls.Config, bool) {
					conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", upAddr)
					if err != nil {
						return nil, nil, false
					}
					return conn, &tls.Config{InsecureSkipVerify: true}, true
				},
			})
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

			projTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{
				"sub":     "agent-voice-1",
				"agent":   "agent-voice-1",
				"project": "qits",
			})
			proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", env.Proxy.ProxyPort()))
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(env.CA.CertPEM)

			client := &http.Client{
				Transport: &http.Transport{
					Proxy: http.ProxyURL(proxyURL),
					ProxyConnectHeader: http.Header{
						"Proxy-Authorization": {"Bearer " + projTok},
					},
					ForceAttemptHTTP2: true,
					TLSClientConfig: &tls.Config{
						RootCAs: roots,
					},
				},
			}
			defer client.CloseIdleConnections()

			pr, pw := io.Pipe()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+tc.host+tc.path, pr)
			if err != nil {
				t.Fatal(err)
			}
			req.ContentLength = -1
			req.Header.Set("Authorization", "Bearer "+agy.Placeholder)
			req.Header.Set("Content-Type", "application/grpc")
			req.Header.Set("TE", "trailers")

			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("HTTP/2 live voice request failed: %v", err)
			}
			defer resp.Body.Close()

			if resp.ProtoMajor != 2 {
				t.Fatalf("expected downstream HTTP/2, got %s", resp.Proto)
			}
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("expected 200 OK, got %d: %s", resp.StatusCode, string(body))
			}

			br := bufio.NewReader(resp.Body)

			if _, err := io.WriteString(pw, "audio-turn-1\n"); err != nil {
				t.Fatalf("write audio-turn-1: %v", err)
			}
			line1, err := br.ReadString('\n')
			if err != nil || line1 != "reply:audio-turn-1\n" {
				t.Fatalf("turn 1: got %q err=%v", line1, err)
			}

			if _, err := io.WriteString(pw, "audio-turn-2\n"); err != nil {
				t.Fatalf("write audio-turn-2: %v", err)
			}
			line2, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read turn 2: %v", err)
			}
			if strings.Contains(line2, heldAccess) {
				t.Fatalf("access token leaked in live voice response: %q", line2)
			}
			if line2 != "reply:audio-turn-2:[redacted]\n" {
				t.Fatalf("unexpected scrubbed turn 2: %q", line2)
			}

			if err := pw.Close(); err != nil {
				t.Fatalf("close request pipe: %v", err)
			}
			rest, err := io.ReadAll(br)
			if err != nil || len(rest) != 0 {
				t.Fatalf("expected clean EOF, got rest=%q err=%v", string(rest), err)
			}

			if seenProtoMajor != 2 {
				t.Fatalf("expected upstream HTTP/2, got HTTP/%d", seenProtoMajor)
			}
			if seenAuth != "Bearer "+heldAccess {
				t.Fatalf("expected upstream Authorization %q, got %q", "Bearer "+heldAccess, seenAuth)
			}
			if !strings.EqualFold(seenTE, "trailers") {
				t.Fatalf("expected upstream TE: trailers, got %q", seenTE)
			}
			if seenHost != tc.host {
				t.Fatalf("expected upstream Host %q, got %q", tc.host, seenHost)
			}
			if seenPath != tc.path {
				t.Fatalf("expected upstream path %q, got %q", tc.path, seenPath)
			}
			if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
				t.Fatalf("expected Grpc-Status trailer \"0\", got %q", got)
			}
			msg := resp.Trailer.Get("Grpc-Message")
			if strings.Contains(msg, heldAccess) || msg != "ok [redacted]" {
				t.Fatalf("expected scrubbed Grpc-Message trailer %q, got %q", "ok [redacted]", msg)
			}
		})
	}
}

func TestAgyInterceptedHTTP2ErrorDoesNotBlockOnOpenStream(t *testing.T) {
	// Decline the upstream dial so serveAgy answers 502 via drainAndWriteJSON while the
	// client's HTTP/2 request body pipe is still open.
	env := testkit.Start(t, testkit.Options{
		AgyDialer: func(ctx context.Context, _ string, _ int) (net.Conn, *tls.Config, bool) {
			return nil, nil, false
		},
	})
	if err := env.Repo.ReplaceAgyCredential(context.Background(), store.AgyLogin{
		AccessToken:  "agy-real-access-errtest",
		RefreshToken: "agy-real-refresh-errtest",
		ExpiresAt:    time.Now().Add(time.Hour),
		Source:       "test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.AgyCreds.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	projTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{
		"sub":     "agent-1",
		"agent":   "agent-1",
		"project": "qits",
	})
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", env.Proxy.ProxyPort()))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(env.CA.CertPEM)

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			ProxyConnectHeader: http.Header{
				"Proxy-Authorization": {"Bearer " + projTok},
			},
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				RootCAs: roots,
			},
		},
	}
	defer client.CloseIdleConnections()

	pr, pw := io.Pipe()
	defer pw.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://aicode.googleapis.com/google.gca.aicode.v1main.RemoteAgentProxy/TranscribeAudio", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+agy.Placeholder)

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("expected 502 response without blocking on open pipe, got err: %v", err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2, got %s", resp.Proto)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", resp.StatusCode)
	}
}

func TestGrantedRouteHTTP2ThroughConnect(t *testing.T) {
	var (
		seenProtoMajor int
		seenAuth       string
		seenTE         string
	)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProtoMajor = r.ProtoMajor
		seenAuth = r.Header.Get("Authorization")
		seenTE = r.Header.Get("TE")
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "hello-h2")
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	_, tlsPort, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	env := testkit.Start(t, testkit.Options{
		UpstreamTLS: &tls.Config{InsecureSkipVerify: true},
		Secrets:     map[string]string{"GRPC_SECRET": "top-secret-token"},
	})
	env.Grants.Adopt(grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{{
			Principal: strPtr("project:p1"),
			Name:      "grpc-api",
			Target:    "https://localhost:" + tlsPort,
			Secret:    strPtr("GRPC_SECRET"),
			Inject:    strPtr("bearer"),
			Methods:   []string{"POST", "CONNECT"},
		}},
	})

	appTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{
		"sub":     "ws-1",
		"project": "p1",
	})
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", env.Proxy.ProxyPort()))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(env.CA.CertPEM)

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			ProxyConnectHeader: http.Header{
				"Proxy-Authorization": {"Bearer " + appTok},
			},
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				RootCAs: roots,
			},
		},
	}
	defer client.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost:"+tlsPort+"/pkg.Svc/Call", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("granted HTTP/2 request failed: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected downstream HTTP/2, got %s", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "hello-h2" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if seenProtoMajor != 2 {
		t.Fatalf("expected upstream HTTP/2, got HTTP/%d", seenProtoMajor)
	}
	if seenAuth != "Bearer top-secret-token" {
		t.Fatalf("expected injected secret, got %q", seenAuth)
	}
	if !strings.EqualFold(seenTE, "trailers") {
		t.Fatalf("expected upstream TE: trailers, got %q", seenTE)
	}
	if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
		t.Fatalf("expected Grpc-Status trailer \"0\", got %q", got)
	}
}

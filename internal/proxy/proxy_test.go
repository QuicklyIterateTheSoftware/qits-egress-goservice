package proxy_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func strPtr(s string) *string { return &s }

func TestScrubberAllFormsAndStreamingSplit(t *testing.T) {
	secret := "tok+with space/and=chars!"
	s := proxy.NewScrubber(secret)
	b64 := base64.RawStdEncoding.EncodeToString([]byte(secret))
	urlb64 := base64.RawURLEncoding.EncodeToString([]byte(secret))

	h := http.Header{
		"X-Echo":   []string{"raw=" + secret + " b64=" + b64 + " urlb64=" + urlb64},
		"Location": []string{"https://example.com/?t=" + url.QueryEscape(secret)},
	}
	s.ScrubHeaders(h)
	for k, vals := range h {
		for _, v := range vals {
			for _, leak := range []string{secret, b64, urlb64, url.QueryEscape(secret)} {
				if strings.Contains(v, leak) {
					t.Fatalf("header %s leaked %q: %s", k, leak, v)
				}
			}
			if !strings.Contains(v, "[redacted]") {
				t.Fatalf("expected [redacted] in header %s: %s", k, v)
			}
		}
	}

	// Stream 1 byte at a time across secret boundary
	win := s.NewWindow()
	input := "prefix " + secret + " middle " + b64 + " suffix"
	var out strings.Builder
	for i := 0; i < len(input); i++ {
		if chunk := win.Push([]byte{input[i]}); len(chunk) > 0 {
			out.Write(chunk)
		}
	}
	if tail := win.Finish(); len(tail) > 0 {
		out.Write(tail)
	}
	got := out.String()
	want := "prefix [redacted] middle [redacted] suffix"
	if got != want {
		t.Fatalf("streamed scrub mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestPassthroughSSRFBlocklist(t *testing.T) {
	blocked := []string{
		"0.0.0.0", "10.0.0.1", "100.64.0.1", "100.127.255.254", "127.0.0.1",
		"169.254.169.254", "172.16.0.1", "172.31.255.254", "192.168.1.1",
		"224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fc00::1", "fd12::1", "fe80::1", "fec0::1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:10.1.2.3", "::ffff:169.254.169.254",
		"64:ff9b::10.0.0.1", "::127.0.0.1",
	}
	for _, s := range blocked {
		if proxy.IsPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be blocked as non-public", s)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "203.0.113.7", "2606:4700:4700::1111"}
	for _, s := range allowed {
		if !proxy.IsPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be allowed as public", s)
		}
	}

	pt := proxy.NewPassthrough(true, []int{443}, []int{80}, "qits.example.test", fakeNet{
		resolved: map[string][]netip.Addr{
			"mixed.test": {netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("10.0.0.5")},
			"pub.test":   {netip.MustParseAddr("203.0.113.7")},
		},
	})
	if c := pt.Check(context.Background(), "pub.test", 8080, true); c.Admitted || c.Reason != "port" {
		t.Fatalf("expected port refusal, got %+v", c)
	}
	if c := pt.Check(context.Background(), "idp.qits.example.test", 443, true); c.Admitted || c.Reason != "platform-host" {
		t.Fatalf("expected platform-host refusal, got %+v", c)
	}
	if c := pt.Check(context.Background(), "localhost", 443, true); c.Admitted || c.Reason != "single-label" {
		t.Fatalf("expected single-label refusal, got %+v", c)
	}
	if c := pt.Check(context.Background(), "mixed.test", 443, true); c.Admitted || c.Reason != "private-address" {
		t.Fatalf("expected private-address refusal when ANY resolved IP is private, got %+v", c)
	}
	if c := pt.Check(context.Background(), "missing.test", 443, true); c.Admitted || c.Status != 502 || c.Reason != "unresolved" {
		t.Fatalf("expected 502 unresolved, got %+v", c)
	}
	if c := pt.Check(context.Background(), "pub.test", 443, true); !c.Admitted || c.Addr != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("expected admitted public IP, got %+v", c)
	}
}

type fakeNet struct {
	resolved map[string][]netip.Addr
	dialAddr string
}

func (f fakeNet) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	if addrs, ok := f.resolved[host]; ok {
		return addrs, nil
	}
	return nil, &net.DNSError{IsNotFound: true, Name: host}
}

func (f fakeNet) Dial(ctx context.Context, _ netip.Addr, _ int) (net.Conn, error) {
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", f.dialAddr)
}

func TestGatewaySecretInjectionScrubbingAndPlatformExchange(t *testing.T) {
	secretVal := "super-hetzner-secret-12345"
	var sawAuth, sawCookie, sawQits string
	var returnEncoded atomic.Bool
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		sawCookie = r.Header.Get("Cookie")
		sawQits = r.Header.Get("X-Qits-Caller")
		if returnEncoded.Load() {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("compressed"))
			return
		}
		w.Header().Set("Set-Cookie", "upstream_sess=abc")
		w.Header().Set("X-Leak", "echo-"+secretVal)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("body with " + secretVal))
	}))
	defer upstreamSrv.Close()

	var platAuth string
	platSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		platAuth = r.Header.Get("Authorization")
		w.Header().Set("Set-Cookie", "platform_sess=keep")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("platform-ok"))
	}))
	defer platSrv.Close()

	env := testkit.Start(t, testkit.Options{
		Secrets:        map[string]string{"HETZNER_DNS": secretVal},
		AllowPlainHTTP: true,
		PlatformOrigin: platSrv.URL,
	})
	env.Grants.Adopt(grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{
			{
				Principal: strPtr("application:qits-dns"),
				Name:      "hetzner",
				Target:    upstreamSrv.URL + "/v1",
				Secret:    strPtr("HETZNER_DNS"),
				Inject:    strPtr("bearer"),
				Methods:   []string{"GET"},
			},
			{
				Principal: strPtr("project:p1"),
				Name:      "projects",
				Target:    "platform:projects",
				Methods:   []string{"GET"},
			},
		},
	})

	dnsTok := env.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-dns"}, map[string]any{"sub": "dev-qits-dns"})
	proxyBase := fmt.Sprintf("http://127.0.0.1:%d", env.Proxy.ProxyPort())

	// Secret route: injects secret, strips caller creds/cookie/X-Qits-*, scrubs response, drops Set-Cookie
	req, _ := http.NewRequest(http.MethodGet, proxyBase+"/hetzner/zones", nil)
	req.Header.Set("Authorization", "Bearer "+dnsTok)
	req.Header.Set("Cookie", "caller=bad")
	req.Header.Set("X-Qits-Caller", "spoofed")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", res.StatusCode, string(raw))
	}
	if sawAuth != "Bearer "+secretVal || sawCookie != "" || sawQits != "" {
		t.Fatalf("outbound header violation: auth=%q cookie=%q x-qits=%q", sawAuth, sawCookie, sawQits)
	}
	if res.Header.Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie must be dropped on secret routes, got %q", res.Header.Get("Set-Cookie"))
	}
	if strings.Contains(string(raw), secretVal) || !strings.Contains(string(raw), "[redacted]") {
		t.Fatalf("body not scrubbed: %q", string(raw))
	}
	if strings.Contains(res.Header.Get("X-Leak"), secretVal) {
		t.Fatalf("header not scrubbed: %q", res.Header.Get("X-Leak"))
	}

	// Encoded response on secret route -> 502
	returnEncoded.Store(true)
	req2, _ := http.NewRequest(http.MethodGet, proxyBase+"/hetzner/zones", nil)
	req2.Header.Set("Authorization", "Bearer "+dnsTok)
	res2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	res2.Body.Close()
	if res2.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on Content-Encoding: gzip, got %d", res2.StatusCode)
	}
	returnEncoded.Store(false)

	// Dot-segment path -> 400
	req3, _ := http.NewRequest(http.MethodGet, proxyBase+"/hetzner/%2e%2e/secret", nil)
	req3.Header.Set("Authorization", "Bearer "+dnsTok)
	res3, _ := http.DefaultClient.Do(req3)
	res3.Body.Close()
	if res3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on dot segment, got %d", res3.StatusCode)
	}

	// Platform route: exchanges bearer once (cached on 2nd call) and preserves Set-Cookie
	projTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ws-1", "project": "p1"})
	for i := 0; i < 2; i++ {
		pr, _ := http.NewRequest(http.MethodGet, proxyBase+"/projects/api/list", nil)
		pr.Header.Set("Authorization", "Bearer "+projTok)
		pres, err := http.DefaultClient.Do(pr)
		if err != nil {
			t.Fatal(err)
		}
		pbody, _ := io.ReadAll(pres.Body)
		pres.Body.Close()
		if pres.StatusCode != http.StatusOK || string(pbody) != "platform-ok" || pres.Header.Get("Set-Cookie") != "platform_sess=keep" {
			t.Fatalf("unexpected platform response: %d %q cookie=%q", pres.StatusCode, string(pbody), pres.Header.Get("Set-Cookie"))
		}
		if !strings.HasPrefix(platAuth, "Bearer ") || platAuth == "Bearer "+projTok {
			t.Fatalf("expected exchanged bearer, got %q", platAuth)
		}
	}
	if env.Idp.ExchangeCalls() != 1 {
		t.Fatalf("expected cached token exchange (1 call), got %d", env.Idp.ExchangeCalls())
	}
}

func TestClaudeInterceptionPlaceholderRefreshAndScrubbing(t *testing.T) {
	heldAccess := "claude-real-access-xyz987"
	heldRefresh := "claude-real-refresh-abc654"

	// Fake upstream TLS server simulating api.anthropic.com & platform.claude.com
	var seenAuth string
	fakeAnthropic := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Set-Cookie", "anthropic=dropme")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("reply echoing " + heldAccess + " and " + heldRefresh))
	}))
	defer fakeAnthropic.Close()

	claudeDialer := func(ctx context.Context, _ string, _ int) (net.Conn, *tls.Config, bool) {
		addr := fakeAnthropic.Listener.Addr().String()
		c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, nil, false
		}
		return c, &tls.Config{InsecureSkipVerify: true}, true
	}

	env := testkit.Start(t, testkit.Options{ClaudeDialer: claudeDialer})
	if err := env.Repo.ReplaceClaudeCredential(context.Background(), store.ClaudeLogin{
		AccessToken:  heldAccess,
		RefreshToken: heldRefresh,
		ExpiresAt:    time.Now().Add(24 * time.Hour),
		Scopes:       "user:inference",
		Source:       "hand-over test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.ClaudeCreds.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	projTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ag-1", "agent": "ag-1", "project": "p1"})
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", env.Proxy.ProxyPort())

	// 1. CONNECT api.anthropic.com:443 -> intercepted with platform leaf
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\nProxy-Authorization: Bearer %s\r\n\r\n", projTok)
	br := bufio.NewReader(conn)
	cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: err=%v resp=%+v", err, cResp)
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: "api.anthropic.com",
		RootCAs:    env.CA.Pool,
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake against intercepted leaf failed: %v", err)
	}
	defer tlsConn.Close()

	// Placeholder bearer gets rewritten, both tokens scrubbed, Set-Cookie dropped
	fmt.Fprintf(tlsConn, "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer %s\r\nContent-Length: 2\r\n\r\n{}", claude.Placeholder)
	tbr := bufio.NewReader(tlsConn)
	mResp, err := http.ReadResponse(tbr, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", mResp.StatusCode, string(mBody))
	}
	if seenAuth != "Bearer "+heldAccess {
		t.Fatalf("expected rewritten access token, got %q", seenAuth)
	}
	if mResp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("expected Set-Cookie dropped when placeholder injected, got %q", mResp.Header.Get("Set-Cookie"))
	}
	if strings.Contains(string(mBody), heldAccess) || strings.Contains(string(mBody), heldRefresh) {
		t.Fatalf("Claude response leaked tokens: %q", string(mBody))
	}

	// Host header mismatch inside intercepted tunnel -> 421 Misdirected Request
	fmt.Fprintf(tlsConn, "GET /v1/models HTTP/1.1\r\nHost: evil.example.com\r\n\r\n")
	misResp, err := http.ReadResponse(tbr, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	misResp.Body.Close()
	if misResp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 misdirected, got %d", misResp.StatusCode)
	}

	// 2. CONNECT platform.claude.com:443 -> synthetic placeholder refresh answered locally
	conn2, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	fmt.Fprintf(conn2, "CONNECT platform.claude.com:443 HTTP/1.1\r\nHost: platform.claude.com:443\r\nProxy-Authorization: Bearer %s\r\n\r\n", projTok)
	cResp2, err := http.ReadResponse(bufio.NewReader(conn2), &http.Request{Method: http.MethodConnect})
	if err != nil || cResp2.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT platform.claude.com failed: %v", err)
	}
	tlsConn2 := tls.Client(conn2, &tls.Config{
		ServerName: "platform.claude.com",
		RootCAs:    env.CA.Pool,
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn2.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tlsConn2.Close()
	refreshBody := fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":"%s"}`, claude.Placeholder)
	fmt.Fprintf(tlsConn2, "POST /v1/oauth/token HTTP/1.1\r\nHost: platform.claude.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(refreshBody), refreshBody)
	rResp, err := http.ReadResponse(bufio.NewReader(tlsConn2), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	rBody, _ := io.ReadAll(rResp.Body)
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK || !strings.Contains(string(rBody), claude.Placeholder) || !strings.Contains(string(rBody), "user:inference") {
		t.Fatalf("expected synthetic refresh 200, got %d %s", rResp.StatusCode, string(rBody))
	}
}

func TestForwardDoorAndCutoverJavaProxyFallback(t *testing.T) {
	// Fake legacy Java qits-egress :8081 that handles CONNECT api.anthropic.com:443
	var javaSawBearer string
	javaProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			javaSawBearer = r.Header.Get("Proxy-Authorization")
			hj := w.(http.Hijacker)
			c, _, err := hj.Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			_, _ = io.WriteString(c, "HELLO_FROM_JAVA_EGRESS")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("JAVA_HTTP_FALLBACK"))
	}))
	defer javaProxy.Close()

	// Note: Go holds NO Claude credential and NO HETZNER_DNS secret -> both fall back cleanly to Java!
	env := testkit.Start(t, testkit.Options{
		JavaProxyOrigin: javaProxy.URL,
		AllowPlainHTTP:  true,
	})
	projTok := env.Idp.Mint(t, []string{"qits:agent"}, map[string]any{"sub": "ag-1", "project": "p1"})

	// Connect through /egress/api/forward WebSocket with projTok
	wsURL := "ws" + strings.TrimPrefix(env.URL, "http") + "/egress/api/forward"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + projTok}},
	})
	if err != nil {
		t.Fatalf("forward dial failed: %v", err)
	}
	defer ws.CloseNow()

	// Send CONNECT api.anthropic.com:443 WITHOUT Proxy-Authorization -> ForwardDoor attributes caller
	// AND Go tunnels CONNECT to Java :8081 passing Forward's bearer!
	if err := ws.Write(ctx, websocket.MessageBinary, []byte("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	for !strings.Contains(got.String(), "HELLO_FROM_JAVA_EGRESS") {
		_, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("read from forward ws failed (got %q): %v", got.String(), err)
		}
		got.Write(data)
	}
	if !strings.Contains(got.String(), "200 Connection Established") {
		t.Fatalf("expected 200 Connection Established, got %q", got.String())
	}
	if javaSawBearer != "Bearer "+projTok {
		t.Fatalf("expected Java to receive forwarded caller bearer, got %q", javaSawBearer)
	}
}

type staticWorkloadTLS struct {
	cert       *tls.Certificate
	anchorsPEM []byte
}

func (s *staticWorkloadTLS) CurrentCert() *tls.Certificate { return s.cert }
func (s *staticWorkloadTLS) PlatformAnchorsPEM() []byte    { return s.anchorsPEM }

func TestMTLS8082ClientCertificateAuth(t *testing.T) {
	ca := testkit.NewTestCA(t)
	signWorkload := func(dnsName string, uris []string) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		var parsed []*url.URL
		for _, u := range uris {
			pu, _ := url.Parse(u)
			parsed = append(parsed, pu)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(777),
			Subject:      pkix.Name{CommonName: dnsName},
			DNSNames:     []string{dnsName},
			URIs:         parsed,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
		cert, err := tls.X509KeyPair(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	srvCert := signWorkload("localhost", []string{"urn:qits:principal:application:qits-egress-goservice"})
	cliCert := signWorkload("dev-qits-dns", []string{"urn:qits:principal:application:qits-dns"})

	env := testkit.Start(t, testkit.Options{
		WorkloadTLS: &staticWorkloadTLS{cert: &srvCert, anchorsPEM: ca.CertPEM},
	})

	// Wait for 8082 to open
	var port int
	for i := 0; i < 40; i++ {
		if port = env.Proxy.TLSProxyPort(); port > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if port == 0 {
		t.Fatal("mTLS proxy listener 8082 did not open")
	}

	env.Grants.Adopt(grants.GrantTable{Version: 1, Routes: []grants.Route{}, Refused: []grants.Refused{}})

	// Call 8082 with workload client cert and NO bearer -> 403 naming principal application:qits-dns!
	cli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      ca.Pool,
				ServerName:   "localhost",
				Certificates: []tls.Certificate{cliCert},
			},
		},
	}
	res, err := cli.Get(fmt.Sprintf("https://127.0.0.1:%d/unknown/", port))
	if err != nil {
		t.Fatalf("mTLS request failed: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), `"principal":"application:qits-dns"`) {
		t.Fatalf("expected 403 with application:qits-dns, got %d %s", res.StatusCode, string(body))
	}

	// Client cert signed by a DIFFERENT CA must be rejected at TLS handshake
	otherCA := testkit.NewTestCA(t)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	otherDER, _ := x509.CreateCertificate(rand.Reader, otherTmpl, otherCA.Cert, &otherKey.PublicKey, otherCA.Key)
	otherKeyDER, _ := x509.MarshalPKCS8PrivateKey(otherKey)
	rogueCert, _ := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherKeyDER}),
	)
	rogueCli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      ca.Pool,
				ServerName:   "localhost",
				Certificates: []tls.Certificate{rogueCert},
			},
		},
	}
	if _, err := rogueCli.Get(fmt.Sprintf("https://127.0.0.1:%d/unknown/", port)); err == nil {
		t.Fatal("expected TLS handshake failure for client cert from untrusted CA")
	}
}

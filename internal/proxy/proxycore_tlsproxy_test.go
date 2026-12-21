package proxy_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

// coreSign issues a workload certificate from ca with the given URI SANs and key usages.
func coreSign(t *testing.T, ca *testkit.TestCA, dns string, uris []string, eku ...x509.ExtKeyUsage) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var parsed []*url.URL
	for _, u := range uris {
		pu, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, pu)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dns},
		DNSNames:     []string{dns},
		URIs:         parsed,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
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
	return cert, serial.Text(16)
}

const corePrincipalURI = "urn:qits:principal:"

// coreTLSProxy is TlsProxyListenerTest's fixture: 8082 opened with a workload certificate from
// anchor, and qits-edge holding "suite" plus an https route "tls" that grants CONNECT.
type coreTLSProxy struct {
	rig      *coreRig
	anchor   *testkit.TestCA
	work     *coreWorkload
	port     int
	up       *coreUpstream
	tlsUp    *coreUpstream
	tlsAuthy string
}

func coreStartTLSProxy(t *testing.T) *coreTLSProxy {
	t.Helper()
	anchor := testkit.NewTestCA(t)
	server, _ := coreSign(t, anchor, "localhost", []string{corePrincipalURI + "application:qits-egress-goservice"},
		x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
	work := &coreWorkload{anchors: anchor.CertPEM}
	up := coreNewUpstream(t, false, nil)
	tlsUp := coreNewUpstream(t, true, nil)
	rig := coreStart(t, coreRigOptions{
		secrets:     map[string]string{"SUITE_KEY": coreSecret},
		workload:    work,
		upstreamTLS: &tls.Config{InsecureSkipVerify: true},
	})
	rig.adopt(
		coreRoute("application:qits-edge", "suite", up.URL+"/base", "SUITE_KEY", "header:X-Api-Key"),
		coreRoute("application:qits-edge", "tls", "https://localhost:"+tlsUp.port(), "SUITE_KEY", "bearer", "CONNECT", "GET"),
	)

	// 8082 waits for a workload certificate; a callback registered before it opens hears the port.
	opened := make(chan int, 1)
	rig.p.OnTLSProxyOpen(func(port int) { opened <- port })
	if rig.p.TLSProxyPort() != 0 {
		t.Fatal("8082 must not open without a workload certificate")
	}
	work.set(&server)
	var port int
	select {
	case port = <-opened:
	case <-time.After(10 * time.Second):
		t.Fatal("8082 did not open once a certificate was held")
	}
	if port != rig.p.TLSProxyPort() {
		t.Fatalf("callback port %d, listener port %d", port, rig.p.TLSProxyPort())
	}
	// Registered after it opened, a callback is answered at once.
	late := 0
	rig.p.OnTLSProxyOpen(func(p int) { late = p })
	if late != port {
		t.Fatalf("a late callback must hear the port at once, got %d", late)
	}
	return &coreTLSProxy{rig: rig, anchor: anchor, work: work, port: port, up: up, tlsUp: tlsUp, tlsAuthy: "localhost:" + tlsUp.port()}
}

// call sends one request over a fresh TLS connection to 8082 presenting client (if any).
func (p *coreTLSProxy) call(t *testing.T, client *tls.Certificate, head string) (coreAnswer, error) {
	t.Helper()
	cfg := &tls.Config{RootCAs: p.anchor.Pool, ServerName: "localhost"}
	if client != nil {
		cfg.Certificates = []tls.Certificate{*client}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", p.port), cfg)
	if err != nil {
		return coreAnswer{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprint(conn, head); err != nil {
		return coreAnswer{}, err
	}
	br := bufio.NewReader(conn)
	if _, err := br.Peek(1); err != nil {
		return coreAnswer{}, err
	}
	return coreExchange(t, conn, br, ""), nil
}

func (p *coreTLSProxy) mustCall(t *testing.T, client *tls.Certificate, head string) coreAnswer {
	t.Helper()
	a, err := p.call(t, client, head)
	if err != nil {
		t.Fatalf("8082 call failed: %v", err)
	}
	return a
}

// TlsProxyListenerTest: a client certificate names the caller when no bearer is sent, a bearer
// decides when both are, and only certificates for clients from the platform anchors are taken.
func TestCoreTLSProxyListener(t *testing.T) {
	p := coreStartTLSProxy(t)
	rig := p.rig
	edge, edgeSerial := coreSign(t, p.anchor, "dev-qits-edge", []string{corePrincipalURI + "application:qits-edge"}, x509.ExtKeyUsageClientAuth)
	agentID := "6fe232fc-0000-4000-8000-000000000001"
	agent, _ := coreSign(t, p.anchor, "agent", []string{corePrincipalURI + "agent:" + agentID, "urn:qits:project:qits"}, x509.ExtKeyUsageClientAuth)

	t.Run("certificate-without-bearer", func(t *testing.T) {
		a := p.mustCall(t, &edge, coreHead("GET", "/suite/v1"))
		if a.status != 200 || a.body != "upstream answered" {
			t.Fatalf("%d %s", a.status, a.body)
		}
		if got := p.up.next(t); got.uri != "/base/v1" || got.header.Get("X-Api-Key") != coreSecret {
			t.Fatalf("upstream saw %s %v", got.uri, got.header)
		}
		line := rig.auditLine(t)
		if !strings.HasPrefix(line, "egress decision=ALLOW principal=application:qits-edge route=suite") ||
			!strings.HasSuffix(line, " reason=- auth=certificate clientSerial="+edgeSerial) {
			t.Fatalf("audit %q", line)
		}
	})

	t.Run("absolute-form-with-certificate", func(t *testing.T) {
		a := p.mustCall(t, &edge, coreHead("GET", p.up.URL+"/base/abs"))
		if a.status != 200 {
			t.Fatalf("%d %s", a.status, a.body)
		}
		if got := p.up.next(t); got.uri != "/base/abs" {
			t.Fatalf("uri %s", got.uri)
		}
		if l := rig.auditLine(t); !strings.Contains(l, " auth=certificate clientSerial=") {
			t.Fatalf("audit %q", l)
		}
	})

	t.Run("bearer-decides", func(t *testing.T) {
		a := p.mustCall(t, &agent, coreHead("GET", "/suite/v1", "Authorization", "Bearer "+rig.appToken(t, "qits-edge")))
		if a.status != 200 {
			t.Fatalf("%d %s", a.status, a.body)
		}
		p.up.next(t)
		if l := rig.auditLine(t); !strings.Contains(l, " principal=application:qits-edge ") || !strings.HasSuffix(l, " auth=bearer") {
			t.Fatalf("audit %q", l)
		}
		a = p.mustCall(t, &edge, coreHead("GET", "/suite/v1", "Authorization", "Bearer nonsense"))
		if a.status != 401 {
			t.Fatalf("a bad bearer beside a good certificate: %d %s", a.status, a.body)
		}
		if l := rig.auditLine(t); !strings.HasSuffix(l, " auth=bearer") {
			t.Fatalf("audit %q", l)
		}
	})

	t.Run("agent-certificate", func(t *testing.T) {
		a := p.mustCall(t, &agent, coreHead("GET", "/suite/v1"))
		if a.status != 403 || a.json(t)["principal"] != "agent:"+agentID {
			t.Fatalf("%d %s", a.status, a.body)
		}
		rig.auditLine(t)
	})

	t.Run("refused-certificates", func(t *testing.T) {
		leaf, _ := coreSign(t, p.anchor, "api.hetzner.cloud", nil, x509.ExtKeyUsageServerAuth)
		strangerCA := testkit.NewTestCA(t)
		stranger, _ := coreSign(t, strangerCA, "dev-qits-edge", []string{corePrincipalURI + "application:qits-edge"}, x509.ExtKeyUsageClientAuth)
		for name, c := range map[string]*tls.Certificate{"interception-leaf": &leaf, "another-ca": &stranger} {
			if a, err := p.call(t, c, coreHead("GET", "/suite/v1")); err == nil {
				t.Fatalf("%s: must be refused at the handshake, got %d", name, a.status)
			}
		}
		p.up.assertUntouched(t)
	})

	t.Run("two-principals", func(t *testing.T) {
		two, _ := coreSign(t, p.anchor, "two", []string{corePrincipalURI + "application:qits-edge", corePrincipalURI + "application:qits-idp"}, x509.ExtKeyUsageClientAuth)
		a := p.mustCall(t, &two, coreHead("GET", "/suite/v1"))
		if a.status != 401 {
			t.Fatalf("%d %s", a.status, a.body)
		}
		if l := rig.auditLine(t); !strings.Contains(l, " reason=certificate-no-principal ") || !strings.Contains(l, " auth=certificate clientSerial=") {
			t.Fatalf("audit %q", l)
		}
	})

	t.Run("neither", func(t *testing.T) {
		if a := p.mustCall(t, nil, coreHead("GET", "/suite/v1")); a.status != 401 {
			t.Fatalf("gateway %d", a.status)
		}
		if l := rig.auditLine(t); !strings.Contains(l, " reason=no-credentials ") || !strings.HasSuffix(l, " auth=certificate") {
			t.Fatalf("audit %q", l)
		}
		if a := p.mustCall(t, nil, coreHead("GET", p.up.URL+"/base/abs")); a.status != 407 {
			t.Fatalf("absolute %d", a.status)
		}
		rig.auditLine(t)
	})

	t.Run("8081-writes-no-auth-field", func(t *testing.T) {
		if a := rig.raw(t, coreHead("GET", "/suite/v1", "Authorization", "Bearer "+rig.appToken(t, "qits-edge"))); a.status != 200 {
			t.Fatalf("%d", a.status)
		}
		p.up.next(t)
		if l := rig.auditLine(t); !strings.HasSuffix(l, " reason=-") || strings.Contains(l, "auth=") {
			t.Fatalf("audit %q", l)
		}
	})

	t.Run("connect-carries-the-auth", func(t *testing.T) {
		cfg := &tls.Config{RootCAs: p.anchor.Pool, ServerName: "localhost"}
		conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p.port), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		tc, br := coreOpenTunnel(t, rig, conn, p.tlsAuthy, "Proxy-Authorization", "Bearer "+rig.appToken(t, "qits-edge"))
		a := coreExchange(t, tc, br, fmt.Sprintf("GET /inner HTTP/1.1\r\nHost: %s\r\n\r\n", p.tlsAuthy))
		if a.status != 200 {
			t.Fatalf("inner %d %s", a.status, a.body)
		}
		p.tlsUp.next(t)
		line := rig.auditUntil(t, func(l string) bool { return strings.Contains(l, " path=/inner ") })
		if !strings.Contains(line, " tls=intercepted") || !strings.HasSuffix(line, " auth=bearer") {
			t.Fatalf("inner audit %q", line)
		}
		tc.Close()
		rig.auditUntil(t, func(l string) bool { return strings.Contains(l, " method=CONNECT ") })
	})

	t.Run("certificate-withdrawn", func(t *testing.T) {
		held := p.work.CurrentCert()
		p.work.set(nil)
		defer p.work.set(held)
		if _, err := p.call(t, &edge, coreHead("GET", "/suite/v1")); err == nil {
			t.Fatal("without a workload certificate no handshake completes")
		}
	})
}

// The 8082 watcher keeps retrying while it cannot bind, and gives up once the proxy drains.
func TestCoreTLSProxyWatcherRetriesAndYieldsToTheDrain(t *testing.T) {
	anchor := testkit.NewTestCA(t)
	server, _ := coreSign(t, anchor, "localhost", nil, x509.ExtKeyUsageServerAuth)

	t.Run("bind-fails", func(t *testing.T) {
		work := &coreWorkload{cert: &server, anchors: anchor.CertPEM, calls: make(chan struct{}, 1)}
		rig := coreStart(t, coreRigOptions{workload: work, tlsProxyAddr: "127.0.0.1:99999", tlsCheck: time.Millisecond})
		for i := 0; i < 3; i++ {
			select {
			case <-work.calls:
			case <-time.After(10 * time.Second):
				t.Fatal("the watcher stopped retrying")
			}
		}
		if rig.p.TLSProxyPort() != 0 {
			t.Fatal("a listener that cannot bind holds no port")
		}
		rig.cancel()
	})

	t.Run("draining", func(t *testing.T) {
		work := &coreWorkload{anchors: anchor.CertPEM, calls: make(chan struct{}, 1)}
		rig := coreStart(t, coreRigOptions{workload: work, tlsCheck: time.Millisecond})
		for i := 0; i < 2; i++ {
			select {
			case <-work.calls:
			case <-time.After(10 * time.Second):
				t.Fatal("the watcher never asked for a certificate")
			}
		}
		rig.p.InFlight().Drain(0)
		work.set(&server)
		time.Sleep(50 * time.Millisecond) // many watcher ticks
		if rig.p.TLSProxyPort() != 0 {
			t.Fatal("8082 must never open once the proxy drains")
		}
	})
}

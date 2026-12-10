package tlsleaf

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"
)

type fakeIssuer struct {
	ca     *x509.Certificate
	caPEM  []byte
	caKey  *ecdsa.PrivateKey
	calls  atomic.Int32
	fail   atomic.Bool
	serial atomic.Int64
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	f := &fakeIssuer{
		ca:    c,
		caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		caKey: key,
	}
	f.serial.Store(10)
	return f
}

func (f *fakeIssuer) Issue(_ context.Context, host string) (*Leaf, error) {
	f.calls.Add(1)
	if f.fail.Load() {
		return nil, &IssueError{Status: 503, Reason: "no active anchor"}
	}
	key, _, err := GenerateCSR(host)
	if err != nil {
		return nil, err
	}
	ser := f.serial.Add(1)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(ser),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.ca, &key.PublicKey, f.caKey)
	if err != nil {
		return nil, err
	}
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(f.caPEM)
	return ParseAndCheck(host, key, chain, big.NewInt(ser).Text(16))
}

func TestManagerIssueNowAndSNISelection(t *testing.T) {
	issuer := newFakeIssuer(t)
	mgr := NewManager(ManagerOptions{
		Issuer:        issuer,
		InlineTimeout: 2 * time.Second,
		BackoffMin:    10 * time.Millisecond,
	})

	leaf, err := mgr.IssueNow(context.Background(), "api.anthropic.com")
	if err != nil || leaf == nil {
		t.Fatalf("IssueNow failed: %v", err)
	}
	// Cached hit should not re-issue
	leaf2, err := mgr.IssueNow(context.Background(), "api.anthropic.com")
	if err != nil || leaf2.Serial != leaf.Serial || issuer.calls.Load() != 1 {
		t.Fatalf("expected cached leaf reuse, calls=%d", issuer.calls.Load())
	}

	cert, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "API.ANTHROPIC.COM"})
	if err != nil || cert == nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}
	if _, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: ""}); err == nil {
		t.Fatal("expected error for empty SNI")
	}
	if _, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "unknown.example.com"}); err == nil {
		t.Fatal("expected error for unknown SNI")
	}

	issuer.fail.Store(true)
	if _, err := mgr.IssueNow(context.Background(), "failing.example.com"); err == nil {
		t.Fatal("expected IssueNow error when issuer fails")
	}
	var ie *IssueError
	if !errors.As(err, &ie) {
		t.Logf("error type: %T", err)
	}
}

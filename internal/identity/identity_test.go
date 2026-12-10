package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func TestFromClaims(t *testing.T) {
	app := FromClaims(map[string]any{
		"sub":     "dev-qits-dns",
		"groups":  []any{"qits:system", "clients/dev-qits-dns"},
		"project": "ignored-for-app",
	}, "dev")
	if app.String() != "application:qits-dns" || app.Application() != "qits-dns" || app.Project() != "" {
		t.Fatalf("unexpected application principal: %+v", app)
	}

	ag := FromClaims(map[string]any{
		"sub":     "agent-sub",
		"agent":   "ag-1",
		"project": "p-1",
	}, "dev")
	if ag.String() != "agent:ag-1" || ag.Project() != "p-1" || ag.Application() != "" {
		t.Fatalf("unexpected agent principal: %+v", ag)
	}

	proj := FromClaims(map[string]any{
		"sub":     "ws-sub",
		"project": "p-2",
	}, "dev")
	if proj.String() != "project:p-2" || proj.Project() != "p-2" {
		t.Fatalf("unexpected project principal: %+v", proj)
	}

	subj := FromClaims(map[string]any{
		"sub": "alice",
	}, "dev")
	if subj.String() != "subject:alice" || subj.Project() != "" {
		t.Fatalf("unexpected subject principal: %+v", subj)
	}
}

func makeClientCert(t *testing.T, uris []string, ekus []x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var parsed []*url.URL
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, u)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0xabc123),
		Subject:      pkix.Name{CommonName: "ignored-cn"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         parsed,
		ExtKeyUsage:  ekus,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestFromCertificate(t *testing.T) {
	good := makeClientCert(t, []string{"urn:qits:principal:application:qits-dns"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	id := IdentifyX509(good)
	if !id.Verdict.Admitted || id.Verdict.Principal.String() != "application:qits-dns" || id.Serial != "abc123" {
		t.Fatalf("unexpected cert identity: %+v", id)
	}

	ag := makeClientCert(t, []string{"urn:qits:principal:agent:a1", "urn:qits:project:p1"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	idAg := IdentifyX509(ag)
	if !idAg.Verdict.Admitted || idAg.Verdict.Principal.String() != "agent:a1" || idAg.Verdict.Principal.Project() != "p1" {
		t.Fatalf("unexpected agent cert identity: %+v", idAg)
	}

	noEKU := makeClientCert(t, []string{"urn:qits:principal:application:qits-dns"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if id := IdentifyX509(noEKU); id.Verdict.Admitted || id.Verdict.Reason != "certificate-no-principal" {
		t.Fatalf("expected refusal without clientAuth EKU, got %+v", id)
	}

	twoPrincipals := makeClientCert(t, []string{"urn:qits:principal:application:a", "urn:qits:principal:application:b"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if id := IdentifyX509(twoPrincipals); id.Verdict.Admitted {
		t.Fatalf("expected refusal for two principals, got %+v", id)
	}
}

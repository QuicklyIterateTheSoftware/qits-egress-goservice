package tlsleaf

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const doorHost = "api.example.org"

// fakeLeavesDoor stands in for qits-certificates' POST /api/leaves, signing the CSR it receives.
type fakeLeavesDoor struct {
	ca *testCA

	mu     sync.Mutex
	auths  []string
	paths  []string
	accept []string

	// answer, when set, replaces the signing answer.
	answer func(w http.ResponseWriter, csr string)
}

func newFakeLeavesDoor(t *testing.T) (*fakeLeavesDoor, *httptest.Server) {
	t.Helper()
	f := &fakeLeavesDoor{ca: newTestCA(t, "qits platform CA dev 2026-11")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.auths = append(f.auths, r.Header.Get("Authorization"))
		f.paths = append(f.paths, r.Method+" "+r.URL.Path)
		f.accept = append(f.accept, r.Header.Get("Accept")+"|"+r.Header.Get("Content-Type"))
		answer := f.answer
		f.mu.Unlock()
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(raw, &body)
		w.Header().Set("Content-Type", "application/json")
		if answer != nil {
			answer(w, body.CSR)
			return
		}
		leaf, err := f.ca.signCSR(body.CSR)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad csr"}`))
			return
		}
		leafPEM := certPEM(leaf)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(LeafResponse{
			Certificate: leafPEM,
			Chain:       leafPEM + f.ca.pem(),
			Serial:      "9511d4330c2fd906e10752af9919d45e",
			NotAfter:    leaf.NotAfter.UTC().Format(time.RFC3339),
			AnchorID:    "00000000-0000-4000-8000-000000000001",
		})
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeLeavesDoor) setAnswer(fn func(w http.ResponseWriter, csr string)) {
	f.mu.Lock()
	f.answer = fn
	f.mu.Unlock()
}

func (f *fakeLeavesDoor) seen() (auths, paths []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.auths...), append([]string(nil), f.paths...)
}

func newDoor(srv *httptest.Server, tokens TokenSource) *Door {
	return &Door{CertificatesURL: srv.URL + "/certificates/", Tokens: tokens, Timeout: 5 * time.Second}
}

// LeafDoorTest.theLeafNamesTheHostAndCertifiesTheKeyHeldInMemory
func TestDoorIssueNamesTheHostAndCertifiesTheKeyHeldInMemory(t *testing.T) {
	f, srv := newFakeLeavesDoor(t)
	leaf, err := newDoor(srv, staticTokens{tok: "suite-egress-token"}).Issue(context.Background(), "  API.Example.org ")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if leaf.Host != doorHost {
		t.Fatalf("host = %q, want %q", leaf.Host, doorHost)
	}
	if got := leaf.Cert.Leaf.DNSNames; len(got) != 1 || got[0] != doorHost {
		t.Fatalf("DNS names = %v", got)
	}
	if len(leaf.Cert.Certificate) != 2 {
		t.Fatalf("chain length = %d, want the leaf then the anchor", len(leaf.Cert.Certificate))
	}
	if string(leaf.Cert.Certificate[1]) != string(f.ca.der) {
		t.Fatal("second chain entry is not the anchor")
	}
	if err := leaf.Cert.Leaf.CheckSignatureFrom(f.ca.cert); err != nil {
		t.Fatalf("leaf not signed by the CA: %v", err)
	}
	key, ok := leaf.Cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("private key is %T, want EC", leaf.Cert.PrivateKey)
	}
	// The key in memory is the one the certificate certifies.
	digest := sha256.Sum256([]byte(doorHost))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(leaf.Cert.Leaf.PublicKey.(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("certificate does not certify the key held in memory")
	}
	if leaf.Serial != "9511d4330c2fd906e10752af9919d45e" {
		t.Fatalf("serial = %q", leaf.Serial)
	}
	if !leaf.NotAfter.Equal(leaf.Cert.Leaf.NotAfter) || !leaf.NotBefore.Equal(leaf.Cert.Leaf.NotBefore) {
		t.Fatal("validity not taken from the certificate")
	}
	s := leaf.String()
	if strings.Contains(strings.ToLower(s), "private") || !strings.Contains(s, "host=api.example.org") ||
		!strings.Contains(s, "serial=9511d4330c2fd906e10752af9919d45e") {
		t.Fatalf("String() = %q", s)
	}
}

// LeafDoorTest.theCallCarriesTheQitsBearerToTheLeavesDoor
func TestDoorCarriesTheQitsBearerToTheLeavesDoor(t *testing.T) {
	f, srv := newFakeLeavesDoor(t)
	if _, err := newDoor(srv, staticTokens{tok: "suite-egress-token"}).Issue(context.Background(), doorHost); err != nil {
		t.Fatal(err)
	}
	auths, paths := f.seen()
	if len(auths) != 1 || auths[0] != "Bearer suite-egress-token" {
		t.Fatalf("authorizations = %v", auths)
	}
	if len(paths) != 1 || paths[0] != "POST /certificates/api/leaves" {
		t.Fatalf("paths = %v", paths)
	}
	if f.accept[0] != "application/json|application/json" {
		t.Fatalf("accept|content-type = %q", f.accept[0])
	}
}

// LeafDoorTest.eachIssueIsANewKey
func TestDoorEachIssueIsANewKey(t *testing.T) {
	_, srv := newFakeLeavesDoor(t)
	door := newDoor(srv, staticTokens{tok: "t"})
	first, err := door.Issue(context.Background(), doorHost)
	if err != nil {
		t.Fatal(err)
	}
	second, err := door.Issue(context.Background(), doorHost)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := x509.MarshalPKIXPublicKey(first.Cert.Leaf.PublicKey)
	b, _ := x509.MarshalPKIXPublicKey(second.Cert.Leaf.PublicKey)
	if string(a) == string(b) {
		t.Fatal("a renewal reused a key")
	}
}

// LeafDoorTest.aRefusalFailsWithItsStatus, plus the reason sanitising.
func TestDoorRefusalFailsWithItsStatusAndReason(t *testing.T) {
	long := strings.Repeat("x", 120)
	cases := []struct {
		name   string
		status int
		body   string
		reason string
	}{
		{"named refusal", 403, `{"error":"not a leaf requester"}`, "not a leaf requester"},
		{"not json", 502, `<html>bad gateway</html>`, "refused"},
		{"empty error", 503, `{"error":"  "}`, "refused"},
		{"unsafe characters replaced", 400, `{"error":"bad <csr>\n"}`, "bad ?csr??"},
		{"truncated at 80", 400, `{"error":"` + long + `"}`, long[:80]},
		{"201 that is not json", 201, `not json`, "invalid JSON response"},
		{"201 without notAfter", 201, `{"certificate":"x"}`, "response missing certificate or notAfter"},
		{"201 without certificate", 201, `{"notAfter":"2026-12-01T00:00:00Z"}`, "response missing certificate or notAfter"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, srv := newFakeLeavesDoor(t)
			f.setAnswer(func(w http.ResponseWriter, _ string) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			_, err := newDoor(srv, staticTokens{tok: "t"}).Issue(context.Background(), doorHost)
			var ie *IssueError
			if !errors.As(err, &ie) {
				t.Fatalf("err = %v (%T), want *IssueError", err, err)
			}
			if ie.Status != tc.status || ie.Reason != tc.reason {
				t.Fatalf("got (%d, %q), want (%d, %q)", ie.Status, ie.Reason, tc.status, tc.reason)
			}
		})
	}
}

// LeafDoorTest.withoutABearerNothingIsAsked
func TestDoorWithoutABearerNothingIsAsked(t *testing.T) {
	cases := map[string]TokenSource{
		"no token source": nil,
		"token error":     staticTokens{err: errors.New("no client")},
		"blank token":     staticTokens{tok: "  "},
	}
	for name, tokens := range cases {
		t.Run(name, func(t *testing.T) {
			f, srv := newFakeLeavesDoor(t)
			_, err := newDoor(srv, tokens).Issue(context.Background(), doorHost)
			var ie *IssueError
			if !errors.As(err, &ie) || ie.Status != 0 || !strings.Contains(ie.Reason, "no qits client token") {
				t.Fatalf("err = %v", err)
			}
			if _, paths := f.seen(); len(paths) != 0 {
				t.Fatalf("a call without a bearer: %v", paths)
			}
		})
	}
}

// LeafDoorTest.aChainThatCertifiesAnotherKeyIsRefused
func TestDoorChainThatCertifiesAnotherKeyIsRefused(t *testing.T) {
	f, srv := newFakeLeavesDoor(t)
	_, theirs, err := GenerateCSR(doorHost)
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.ca.signCSR(theirs)
	if err != nil {
		t.Fatal(err)
	}
	f.setAnswer(func(w http.ResponseWriter, _ string) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(LeafResponse{
			Certificate: certPEM(other), Chain: certPEM(other), Serial: "a",
			NotAfter: other.NotAfter.Format(time.RFC3339), AnchorID: "x",
		})
	})
	_, err = newDoor(srv, staticTokens{tok: "t"}).Issue(context.Background(), doorHost)
	var ie *IssueError
	if !errors.As(err, &ie) || ie.Status != http.StatusCreated || !strings.Contains(ie.Reason, "does not match generated key") {
		t.Fatalf("err = %v", err)
	}
}

func TestDoorFallsBackToTheCertificateWhenNoChainIsGiven(t *testing.T) {
	f, srv := newFakeLeavesDoor(t)
	f.setAnswer(func(w http.ResponseWriter, csr string) {
		leaf, err := f.ca.signCSR(csr)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(LeafResponse{
			Certificate: certPEM(leaf), NotAfter: leaf.NotAfter.Format(time.RFC3339),
		})
	})
	leaf, err := newDoor(srv, staticTokens{tok: "t"}).Issue(context.Background(), doorHost)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.Cert.Certificate) != 1 {
		t.Fatalf("chain length = %d, want only the leaf", len(leaf.Cert.Certificate))
	}
	if leaf.Serial != "9511d4330c2fd906e10752af9919d45e" {
		t.Fatalf("serial not derived from the certificate: %q", leaf.Serial)
	}
}

func TestDoorTransportFailures(t *testing.T) {
	_, srv := newFakeLeavesDoor(t)
	url := srv.URL
	srv.Close()

	// The default client and timeout are used when none are configured.
	door := &Door{CertificatesURL: url, Tokens: staticTokens{tok: "t"}}
	_, err := door.PostCSR(context.Background(), "csr")
	var ie *IssueError
	if !errors.As(err, &ie) || ie.Status != 0 || ie.Reason == "" {
		t.Fatalf("closed server: err = %v", err)
	}
	if !strings.HasPrefix(ie.Error(), "leaf issuance failed: ") {
		t.Fatalf("Error() = %q", ie.Error())
	}

	bad := &Door{CertificatesURL: "http://bad\x7fhost", Tokens: staticTokens{tok: "t"}, Client: http.DefaultClient}
	if _, err := bad.PostCSR(context.Background(), "csr"); !errors.As(err, &ie) {
		t.Fatalf("bad URL: err = %v", err)
	}
}

func TestIssueErrorMessage(t *testing.T) {
	if got := (&IssueError{Status: 503, Reason: "no active anchor"}).Error(); got != "leaf issuance failed (503): no active anchor" {
		t.Fatalf("Error() = %q", got)
	}
	if got := (&IssueError{Reason: "down"}).Error(); got != "leaf issuance failed: down" {
		t.Fatalf("Error() = %q", got)
	}
}

// --- keys.go ------------------------------------------------------------------------------------

func TestGenerateCSRNamesTheHost(t *testing.T) {
	key, csrPEM, err := GenerateCSR(doorHost)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("not a PEM CSR: %q", csrPEM)
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	if csr.Subject.CommonName != doorHost || len(csr.DNSNames) != 1 || csr.DNSNames[0] != doorHost {
		t.Fatalf("CSR names %q / %v", csr.Subject.CommonName, csr.DNSNames)
	}
	if !key.PublicKey.Equal(csr.PublicKey) {
		t.Fatal("CSR does not carry the generated key")
	}
}

func TestParseAndCheckRefusals(t *testing.T) {
	ca := newTestCA(t, "ca")
	key, csr, err := GenerateCSR(doorHost)
	if err != nil {
		t.Fatal(err)
	}
	good, err := ca.signCSR(csr)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, otherCSR, _ := GenerateCSR("other.example.org")
	otherHost, _ := ca.signCSR(otherCSR)

	cases := []struct {
		name  string
		host  string
		key   *ecdsa.PrivateKey
		chain string
		want  string
	}{
		{"empty", doorHost, key, "", "empty certificate chain"},
		{"only other blocks", doorHost, key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})), "empty certificate chain"},
		{"garbage DER", doorHost, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})), "parse certificate"},
		{"another key", doorHost, otherKey, certPEM(good), "does not match generated key"},
		{"another host", doorHost, otherKey, certPEM(otherHost), "SAN does not include api.example.org"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseAndCheck(tc.host, tc.key, tc.chain, "")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}

	// A non-certificate block ahead of the chain is skipped; the SAN match ignores case.
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "COMMENT", Bytes: []byte("x")})) + certPEM(good) + ca.pem()
	leaf, err := ParseAndCheck("API.EXAMPLE.ORG", key, chain, "")
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Host != doorHost || len(leaf.Cert.Certificate) != 2 || leaf.Serial != good.SerialNumber.Text(16) {
		t.Fatalf("leaf = %v, chain %d", leaf, len(leaf.Cert.Certificate))
	}
}

func TestLeafValidityAndRenewal(t *testing.T) {
	t0 := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	life := 7 * 24 * time.Hour
	l := &Leaf{Host: doorHost, Serial: "1", NotBefore: t0, NotAfter: t0.Add(life)}

	var nilLeaf *Leaf
	if nilLeaf.ValidAt(t0) {
		t.Fatal("a nil leaf is valid")
	}
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{t0.Add(-time.Second), false},
		{t0, true},
		{t0.Add(life - time.Nanosecond), true},
		{t0.Add(life), false},
	} {
		if got := l.ValidAt(tc.at); got != tc.want {
			t.Fatalf("ValidAt(%v) = %v", tc.at, got)
		}
	}
	// LeafCertificatesTest.aLeafIsRenewedAtTwoThirdsOfItsLife: renewAt(2/3).
	if got, want := l.RenewAt(2.0/3.0), t0.Add(life*2/3); !got.Equal(want) {
		t.Fatalf("RenewAt = %v, want %v", got, want)
	}
	zero := &Leaf{NotBefore: t0, NotAfter: t0}
	if !zero.RenewAt(0.5).Equal(t0) {
		t.Fatal("a leaf with no life renews at once")
	}
}

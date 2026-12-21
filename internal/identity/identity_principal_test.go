package identity

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/url"
	"testing"
)

func principalClaims(sub string, groups ...string) map[string]any {
	g := make([]any, 0, len(groups))
	for _, s := range groups {
		g = append(g, s)
	}
	return map[string]any{"sub": sub, "groups": g}
}

func principalWith(c map[string]any, kv ...string) map[string]any {
	for i := 0; i+1 < len(kv); i += 2 {
		c[kv[i]] = kv[i+1]
	}
	return c
}

// Ports PrincipalTest: only a service's own client token, in this environment, is an application.
func TestPrincipalFromClaimsMapping(t *testing.T) {
	cases := []struct {
		name        string
		claims      map[string]any
		want        string
		application string
		project     string
	}{
		{"a service client is its application", principalClaims("dev-qits-edge", "clients/dev-qits-edge", "qits:system"), "application:qits-edge", "qits-edge", ""},
		{"no client group", principalClaims("dev-qits-edge", "qits:system"), "subject:dev-qits-edge", "", ""},
		{"no qits:system", principalClaims("dev-qits-edge", "clients/dev-qits-edge"), "subject:dev-qits-edge", "", ""},
		{"another environment", principalClaims("prod-qits-edge", "clients/prod-qits-edge", "qits:system"), "subject:prod-qits-edge", "", ""},
		{"empty suffix", principalClaims("dev-", "clients/dev-", "qits:system"), "subject:dev-", "", ""},
		{"an agent keeps its project", principalWith(principalClaims("tok-x", "qits:agent"), "agent", "developer", "project", "qits"), "agent:developer", "", "qits"},
		{"an agent without a project", principalWith(principalClaims("tok-x"), "agent", "developer"), "agent:developer", "", ""},
		{"a project", principalWith(principalClaims("tok-y"), "project", "qits"), "project:qits", "", "qits"},
		{"a person", principalClaims("person"), "subject:person", "", ""},
		{"nothing at all", map[string]any{}, "subject:-", "", ""},
		{"an application has no project", principalWith(principalClaims("dev-qits-edge", "clients/dev-qits-edge", "qits:system"), "project", "qits"), "application:qits-edge", "qits-edge", ""},
		{"blank agent falls through", principalWith(principalClaims("tok"), "agent", "  ", "project", " p "), "project:p", "", "p"},
		{"groups as []string", map[string]any{"sub": "dev-a", "groups": []string{"clients/dev-a", "qits:system"}}, "application:a", "a", ""},
		{"groups not a list", map[string]any{"sub": "dev-a", "groups": "clients/dev-a qits:system"}, "subject:dev-a", "", ""},
		{"groups null", map[string]any{"sub": "dev-a", "groups": nil}, "subject:dev-a", "", ""},
		{"non-string group entries ignored", map[string]any{"sub": "dev-a", "groups": []any{1, "clients/dev-a", true, "qits:system"}}, "application:a", "a", ""},
		{"non-string sub", map[string]any{"sub": 42}, "subject:-", "", ""},
		{"null agent", map[string]any{"sub": "s", "agent": nil}, "subject:s", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := FromClaims(tc.claims, "dev")
			if p.String() != tc.want || p.Application() != tc.application || p.Project() != tc.project {
				t.Fatalf("got %s app=%q project=%q, want %s app=%q project=%q",
					p, p.Application(), p.Project(), tc.want, tc.application, tc.project)
			}
		})
	}
	// Without an environment nothing is an application.
	if p := FromClaims(principalClaims("-a", "clients/-a", "qits:system"), ""); p.Kind() != "subject" {
		t.Fatalf("got %s", p)
	}
}

func TestNewPrincipal(t *testing.T) {
	cases := []struct {
		kind, name, project string
		wantProject         string
	}{
		{"application", "qits-edge", "qits", ""},
		{"subject", "person", "qits", ""},
		{"agent", "a-1", "qits", "qits"},
		{"project", "qits", "qits", "qits"},
	}
	for _, tc := range cases {
		p := NewPrincipal(tc.kind, tc.name, tc.project)
		if p.Kind() != tc.kind || p.Name() != tc.name || p.Project() != tc.wantProject {
			t.Fatalf("NewPrincipal(%q,%q,%q) = %+v", tc.kind, tc.name, tc.project, p)
		}
	}
}

func principalJWT(payload string) string {
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".sig"
}

func TestFromRawJWT(t *testing.T) {
	cases := []struct {
		name, raw, want string
	}{
		{"application", principalJWT(`{"sub":"dev-qits-dns","groups":["qits:system","clients/dev-qits-dns"]}`), "application:qits-dns"},
		{"agent", principalJWT(`{"sub":"x","agent":"ag","project":"p"}`), "agent:ag"},
		{"two segments", "a.b", "subject:-"},
		{"four segments", "a.b.c.d", "subject:-"},
		{"payload not base64url", "a.!!!.c", "subject:-"},
		{"payload not json", principalJWT(`not json`), "subject:-"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FromRawJWT(tc.raw, "dev").String(); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func principalCert(uris []string, ekus ...x509.ExtKeyUsage) *x509.Certificate {
	var parsed []*url.URL
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			panic(err)
		}
		parsed = append(parsed, u)
	}
	return &x509.Certificate{SerialNumber: big.NewInt(0xABCDEF), URIs: parsed, ExtKeyUsage: ekus}
}

// Ports ClientCertificatesTest plus the WorkloadPrincipal.fromCertificate rules.
func TestFromCertificateRules(t *testing.T) {
	const (
		pr = "urn:qits:principal:"
		pj = "urn:qits:project:"
	)
	client := x509.ExtKeyUsageClientAuth
	cases := []struct {
		name    string
		cert    *x509.Certificate
		want    string // "" means refused
		project string
	}{
		{"application", principalCert([]string{pr + "application:qits-edge"}, client), "application:qits-edge", ""},
		{"agent keeps its project", principalCert([]string{pr + "agent:a-1", pj + "qits"}, client), "agent:a-1", "qits"},
		{"agent without project", principalCert([]string{pr + "agent:a-1"}, client), "agent:a-1", ""},
		{"project", principalCert([]string{pr + "project:qits"}, client), "project:qits", "qits"},
		{"project with its own project SAN", principalCert([]string{pj + "qits", pr + "project:qits"}, client), "project:qits", "qits"},
		{"subject", principalCert([]string{pr + "subject:person"}, client), "subject:person", ""},
		{"other URIs are ignored", principalCert([]string{"spiffe://x/y", pr + "subject:person"}, client), "subject:person", ""},
		{"clientAuth among other EKUs", principalCert([]string{pr + "subject:p"}, x509.ExtKeyUsageServerAuth, client), "subject:p", ""},
		{"serverAuth only", principalCert([]string{pr + "application:qits-edge"}, x509.ExtKeyUsageServerAuth), "", ""},
		{"no EKU", principalCert([]string{pr + "application:qits-edge"}), "", ""},
		{"no principal (CN or DNS decide nothing)", principalCert(nil, client), "", ""},
		{"two principals", principalCert([]string{pr + "application:a", pr + "application:b"}, client), "", ""},
		{"two projects", principalCert([]string{pr + "agent:a", pj + "p1", pj + "p2"}, client), "", ""},
		{"empty project", principalCert([]string{pr + "agent:a", pj + " "}, client), "", ""},
		{"no name separator", principalCert([]string{pr + "application"}, client), "", ""},
		{"blank name", principalCert([]string{pr + "application:"}, client), "", ""},
		{"unknown kind", principalCert([]string{pr + "robot:r2"}, client), "", ""},
		{"application with a project", principalCert([]string{pr + "application:a", pj + "p"}, client), "", ""},
		{"subject with a project", principalCert([]string{pr + "subject:s", pj + "p"}, client), "", ""},
		{"project naming another project", principalCert([]string{pr + "project:a", pj + "b"}, client), "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := FromCertificate(tc.cert)
			if tc.want == "" {
				if ok {
					t.Fatalf("expected refusal, got %s", p)
				}
				id := IdentifyX509(tc.cert)
				if id.Verdict.Admitted || id.Verdict.Status != http.StatusUnauthorized ||
					id.Verdict.Reason != "certificate-no-principal" || id.Serial != "abcdef" {
					t.Fatalf("unexpected refusal identity: %+v", id)
				}
				return
			}
			if !ok || p.String() != tc.want || p.Project() != tc.project {
				t.Fatalf("got %s (ok=%v, project=%q), want %s project=%q", p, ok, p.Project(), tc.want, tc.project)
			}
			id := IdentifyX509(tc.cert)
			if !id.Verdict.Admitted || id.Verdict.Status != http.StatusOK || id.Verdict.Principal != p || id.Serial != "abcdef" {
				t.Fatalf("unexpected admitted identity: %+v", id)
			}
		})
	}

	// A nil URI entry is skipped.
	withNil := principalCert([]string{pr + "subject:s"}, client)
	withNil.URIs = append([]*url.URL{nil}, withNil.URIs...)
	if p, ok := FromCertificate(withNil); !ok || p.String() != "subject:s" {
		t.Fatalf("nil URI: %s %v", p, ok)
	}
	if _, ok := FromCertificate(nil); ok {
		t.Fatal("a nil certificate names no one")
	}
}

// Ports ClientCertificatesTest.noSessionIsNoCredential.
func TestIdentifyCertificateWithoutACertificate(t *testing.T) {
	for name, state := range map[string]*tls.ConnectionState{
		"no session":      nil,
		"no peer certs":   {},
		"empty peer list": {PeerCertificates: []*x509.Certificate{}},
	} {
		id := IdentifyCertificate(state)
		if id.Verdict.Admitted || id.Verdict.Status != http.StatusUnauthorized || id.Verdict.Reason != "no-credentials" || id.Serial != "" {
			t.Fatalf("%s: unexpected %+v", name, id)
		}
	}
	if id := IdentifyX509(nil); id.Verdict.Admitted || id.Verdict.Reason != "no-credentials" || id.Serial != "" {
		t.Fatalf("nil leaf: unexpected %+v", id)
	}
	leaf := principalCert([]string{"urn:qits:principal:application:qits-edge"}, x509.ExtKeyUsageClientAuth)
	other := principalCert([]string{"urn:qits:principal:subject:x"}, x509.ExtKeyUsageClientAuth)
	id := IdentifyCertificate(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, other}})
	if !id.Verdict.Admitted || id.Verdict.Principal.String() != "application:qits-edge" || id.Serial != "abcdef" {
		t.Fatalf("the leaf decides: %+v", id)
	}
}

func TestVerdictBuildersAndFingerprint(t *testing.T) {
	p := NewPrincipal("agent", "a", "p")
	if v := Admit(p); !v.Admitted || v.Status != http.StatusOK || v.Principal != p || v.Reason != "" {
		t.Fatalf("Admit: %+v", v)
	}
	if v := Refuse(http.StatusForbidden, "r", "m"); v.Admitted || v.Status != http.StatusForbidden || v.Reason != "r" || v.Message != "m" {
		t.Fatalf("Refuse: %+v", v)
	}
	fp := Fingerprint("secret-token")
	if fp == Fingerprint("secret-token2") || fp != Fingerprint("secret-token") || len(fp) != 43 {
		t.Fatalf("fingerprint %q", fp)
	}
	for _, c := range fp {
		if c == '=' || c == '+' || c == '/' {
			t.Fatalf("fingerprint not unpadded base64url: %q", fp)
		}
	}
}

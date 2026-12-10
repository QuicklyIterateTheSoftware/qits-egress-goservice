package identity

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"strings"

	"qits.wohlben.eu/qits-integrations-golib/auth"
)

// Verdict is the outcome of identifying a proxy caller.
type Verdict struct {
	Admitted  bool
	Principal Principal
	Status    int
	Reason    string
	Message   string
}

// Admit builds an admitted Verdict for p.
func Admit(p Principal) Verdict {
	return Verdict{Admitted: true, Principal: p, Status: http.StatusOK}
}

// Refuse builds a refused Verdict.
func Refuse(status int, reason, message string) Verdict {
	return Verdict{Admitted: false, Status: status, Reason: reason, Message: message}
}

// Fingerprint returns an unpadded base64url SHA-256 hash of a raw token so tokens
// are never stored as map keys or logged.
func Fingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// CallerIdentity authenticates proxy callers via auth.Normalizer (RS256 JWT offline
// against JWKS + opaque qits_tok_ introspection with LRU caching).
type CallerIdentity struct {
	normalizer  *auth.Normalizer
	environment string
}

// NewCallerIdentity constructs a CallerIdentity backed by normalizer.
func NewCallerIdentity(normalizer *auth.Normalizer, environment string) *CallerIdentity {
	return &CallerIdentity{normalizer: normalizer, environment: environment}
}

// Identify evaluates an Authorization header ("Bearer <jwt|qits_tok_>").
// Never returns an error; maps every failure to an exact Verdict.
func (c *CallerIdentity) Identify(ctx context.Context, authorization string) Verdict {
	trimmed := strings.TrimSpace(authorization)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "bearer ") {
		return Refuse(http.StatusUnauthorized, "no-credentials", "a bearer token is required")
	}
	presented := strings.TrimSpace(trimmed[7:])
	if presented == "" {
		return Refuse(http.StatusUnauthorized, "no-credentials", "a bearer token is required")
	}
	jwtStr, _, err := c.normalizer.Check(ctx, "Bearer "+presented)
	if err != nil {
		if auth.IsRefusal(err) {
			return Refuse(http.StatusUnauthorized, "bad-credentials", err.Error())
		}
		return Refuse(http.StatusServiceUnavailable, "idp-unreachable", "the identity provider cannot be reached")
	}
	return Admit(FromRawJWT(jwtStr, c.environment))
}

// CertIdentity is the outcome of identifying an 8082 mTLS connection from its peer certificate.
type CertIdentity struct {
	Verdict Verdict
	Serial  string // lowercase hex serial if a peer cert was presented, else ""
}

// IdentifyCertificate extracts the workload principal from a TLS ConnectionState's peer certificate.
func IdentifyCertificate(state *tls.ConnectionState) CertIdentity {
	if state == nil || len(state.PeerCertificates) == 0 {
		return CertIdentity{
			Verdict: Refuse(http.StatusUnauthorized, "no-credentials", "a bearer token or a client certificate is required"),
		}
	}
	return IdentifyX509(state.PeerCertificates[0])
}

// IdentifyX509 extracts the workload principal from a verified client leaf certificate.
func IdentifyX509(leaf *x509.Certificate) CertIdentity {
	if leaf == nil {
		return CertIdentity{
			Verdict: Refuse(http.StatusUnauthorized, "no-credentials", "a bearer token or a client certificate is required"),
		}
	}
	serial := strings.ToLower(leaf.SerialNumber.Text(16))
	p, ok := FromCertificate(leaf)
	if !ok {
		return CertIdentity{
			Verdict: Refuse(http.StatusUnauthorized, "certificate-no-principal", "the client certificate names no workload principal"),
			Serial:  serial,
		}
	}
	return CertIdentity{
		Verdict: Admit(p),
		Serial:  serial,
	}
}

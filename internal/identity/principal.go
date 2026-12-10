// Package identity resolves proxy callers (JWT, opaque qits_tok_, mTLS client
// certificates) into workload principals and performs RFC 8693 platform token exchanges.
package identity

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
)

// Principal is an authenticated egress caller, matching Java's WorkloadPrincipal.
type Principal struct {
	kind    string // "application", "agent", "project", "subject"
	name    string
	project string // always "" for application and subject
}

// NewPrincipal constructs a Principal.
func NewPrincipal(kind, name, project string) Principal {
	if kind == "application" || kind == "subject" {
		project = ""
	}
	return Principal{kind: kind, name: name, project: project}
}

func (p Principal) Kind() string    { return p.kind }
func (p Principal) Name() string    { return p.name }
func (p Principal) Project() string { return p.project }

// Application returns the application name if kind == "application", else "".
func (p Principal) Application() string {
	if p.kind == "application" {
		return p.name
	}
	return ""
}

// String formats as "<kind>:<name>".
func (p Principal) String() string { return p.kind + ":" + p.name }

// FromRawJWT decodes the payload of an already-verified JWT and maps its claims to a Principal.
func FromRawJWT(rawJWT, environment string) Principal {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return Principal{kind: "subject", name: "-"}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{kind: "subject", name: "-"}
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Principal{kind: "subject", name: "-"}
	}
	return FromClaims(claims, environment)
}

// FromClaims implements qits-auth-core WorkloadPrincipal.fromClaims:
//  1. sub starts with "<env>-" (non-empty suffix) AND groups contains "clients/<sub>" AND "qits:system"
//     -> application:<suffix> (project always "")
//  2. else if agent claim non-blank -> agent:<agent> (with optional project claim)
//  3. else if project claim non-blank -> project:<project> (with project = <project>)
//  4. else -> subject:<sub or "-">
func FromClaims(claims map[string]any, environment string) Principal {
	sub := strClaim(claims, "sub")
	groups := strSliceClaim(claims, "groups")

	prefix := environment + "-"
	if environment != "" && strings.HasPrefix(sub, prefix) && len(sub) > len(prefix) {
		if contains(groups, "clients/"+sub) && contains(groups, "qits:system") {
			return Principal{kind: "application", name: sub[len(prefix):]}
		}
	}
	if agent := strClaim(claims, "agent"); agent != "" {
		return Principal{kind: "agent", name: agent, project: strClaim(claims, "project")}
	}
	if proj := strClaim(claims, "project"); proj != "" {
		return Principal{kind: "project", name: proj, project: proj}
	}
	if sub == "" {
		sub = "-"
	}
	return Principal{kind: "subject", name: sub}
}

const (
	principalURIPrefix = "urn:qits:principal:"
	projectURIPrefix   = "urn:qits:project:"
)

// FromCertificate implements qits-auth-core WorkloadPrincipal.fromCertificate:
//   - Requires EKU ExtKeyUsageClientAuth (if EKU extension present, or strictly required).
//   - Requires exactly one urn:qits:principal:<kind>:<name> URI SAN with valid kind.
//   - Allows at most one urn:qits:project:<id> URI SAN (attached to agent, or must match project).
//   - Ignores CN and DNS SANs.
func FromCertificate(cert *x509.Certificate) (Principal, bool) {
	if cert == nil {
		return Principal{}, false
	}
	hasClientAuth := false
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
			break
		}
	}
	if !hasClientAuth {
		return Principal{}, false
	}

	var principals []*url.URL
	var projects []string
	for _, u := range cert.URIs {
		if u == nil {
			continue
		}
		raw := u.String()
		switch {
		case strings.HasPrefix(raw, principalURIPrefix):
			principals = append(principals, u)
		case strings.HasPrefix(raw, projectURIPrefix):
			id := strings.TrimSpace(strings.TrimPrefix(raw, projectURIPrefix))
			if id == "" {
				return Principal{}, false
			}
			projects = append(projects, id)
		}
	}
	if len(principals) != 1 || len(projects) > 1 {
		return Principal{}, false
	}
	rest := strings.TrimPrefix(principals[0].String(), principalURIPrefix)
	kind, name, ok := strings.Cut(rest, ":")
	if !ok || strings.TrimSpace(name) == "" {
		return Principal{}, false
	}
	var proj string
	if len(projects) == 1 {
		proj = projects[0]
	}
	switch kind {
	case "application":
		if proj != "" {
			return Principal{}, false
		}
		return Principal{kind: "application", name: name}, true
	case "agent":
		return Principal{kind: "agent", name: name, project: proj}, true
	case "project":
		if proj != "" && proj != name {
			return Principal{}, false
		}
		return Principal{kind: "project", name: name, project: name}, true
	case "subject":
		if proj != "" {
			return Principal{}, false
		}
		return Principal{kind: "subject", name: name}, true
	default:
		return Principal{}, false
	}
}

func strClaim(claims map[string]any, key string) string {
	v, ok := claims[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func strSliceClaim(claims map[string]any, key string) []string {
	v, ok := claims[key]
	if !ok || v == nil {
		return nil
	}
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func contains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

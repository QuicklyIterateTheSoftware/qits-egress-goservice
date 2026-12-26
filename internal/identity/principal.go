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
	// allProjects marks an agent whose token names no project: it serves every project.
	allProjects bool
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

// AllProjects reports an agent that is bound to no project and has the grants of all of them.
func (p Principal) AllProjects() bool { return p.allProjects }

// ServesProject reports a caller with a project, or an agent of all projects: the callers that
// get the pass-through and the model logins.
func (p Principal) ServesProject() bool { return p.project != "" || p.allProjects }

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
//
// An agent of all projects (agentOfAllProjects) is marked so. It is agent:<agent>, else
// agent:<agent_id>, else subject:<sub>.
func FromClaims(claims map[string]any, environment string) Principal {
	sub := strClaim(claims, "sub")
	groups := strSliceClaim(claims, "groups")

	prefix := environment + "-"
	if environment != "" && strings.HasPrefix(sub, prefix) && len(sub) > len(prefix) {
		if contains(groups, "clients/"+sub) && contains(groups, "qits:system") {
			return Principal{kind: "application", name: sub[len(prefix):]}
		}
	}
	all := agentOfAllProjects(claims, groups)
	if agent := strClaim(claims, "agent"); agent != "" {
		return Principal{kind: "agent", name: agent, project: strClaim(claims, "project"), allProjects: all}
	}
	if id := strClaim(claims, "agent_id"); all && id != "" {
		return Principal{kind: "agent", name: id, allProjects: true}
	}
	if proj := strClaim(claims, "project"); proj != "" {
		return Principal{kind: "project", name: proj, project: proj}
	}
	if sub == "" {
		sub = "-"
	}
	return Principal{kind: "subject", name: sub, allProjects: all}
}

// agentKinds are the context_kinds of the tokens of agents, workspaces and the delivery desk.
var agentKinds = []string{
	"workspace", "workspace-admin", "project-agent", "named-agent", "refinement", "desk-session", "desk-delivery",
}

// agentOfAllProjects reports a token of an agent, a workspace or the desk that has no project
// claim: absent, null or blank. A claim of another type is a claim. A token whose agent and
// agent_id differ is no agent's.
func agentOfAllProjects(claims map[string]any, groups []string) bool {
	if project, ok := textClaim(claims, "project"); !ok || project != "" {
		return false
	}
	if !contains(groups, "qits:agent") || contains(groups, "qits:admin") || contains(groups, "qits:system") {
		return false
	}
	agent, ok := textClaim(claims, "agent")
	id, idOK := textClaim(claims, "agent_id")
	if !ok || !idOK || agent != "" && id != "" && !strings.EqualFold(agent, id) {
		return false
	}
	kind, _ := claims["context_kind"].(string)
	return contains(agentKinds, kind)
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
	s, _ := textClaim(claims, key)
	return s
}

// textClaim is a claim's trimmed text, "" when it is absent or null. ok is false for another type.
func textClaim(claims map[string]any, key string) (text string, ok bool) {
	v := claims[key]
	if v == nil {
		return "", true
	}
	s, ok := v.(string)
	return strings.TrimSpace(s), ok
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

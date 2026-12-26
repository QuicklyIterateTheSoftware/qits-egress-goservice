package proxy

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"qits.wohlben.eu/qits-egress-goservice/internal/agy"
	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
)

const (
	agyRefreshHost    = "oauth2.googleapis.com"
	agyRefreshPath    = "/token"
	agyRefreshMaxBody = 64 * 1024
)

// AgyHosts matches the configured Google Antigravity API hosts for principals that serve a project.
type AgyHosts struct {
	hosts map[string]struct{}
	list  []string
}

// NewAgyHosts builds an AgyHosts matcher from hostnames.
func NewAgyHosts(hosts []string) *AgyHosts {
	m := make(map[string]struct{}, len(hosts))
	var list []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, ok := m[h]; !ok {
			m[h] = struct{}{}
			list = append(list, h)
		}
	}
	sort.Strings(list)
	return &AgyHosts{hosts: m, list: list}
}

// Hosts returns the sorted list of configured AGY hosts.
func (a *AgyHosts) Hosts() []string {
	if a == nil {
		return nil
	}
	return append([]string(nil), a.list...)
}

// Serves reports whether principal (one that serves a project, never an application) reaching host:port
// is handled by the AGY interception path (port 443 only).
func (a *AgyHosts) Serves(principal identity.Principal, host string, port int) bool {
	if a == nil || port != 443 || principal.Application() != "" || !principal.ServesProject() {
		return false
	}
	_, ok := a.hosts[strings.ToLower(strings.TrimSpace(host))]
	return ok
}

// IsAgyRefreshEndpoint reports whether method/host/path targets oauth2.googleapis.com/token.
func IsAgyRefreshEndpoint(method, host, path string) bool {
	return method == http.MethodPost &&
		strings.EqualFold(host, agyRefreshHost) &&
		path == agyRefreshPath
}

// SyntheticAgyRefreshJSON builds the 200 OK JSON body answered locally for placeholder refreshes.
func SyntheticAgyRefreshJSON() []byte {
	out, _ := json.Marshal(map[string]any{
		"token_type":   "Bearer",
		"access_token": agy.Placeholder,
		"expires_in":   3600,
	})
	return out
}

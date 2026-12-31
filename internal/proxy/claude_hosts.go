package proxy

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
)

const (
	claudeRefreshHost    = "platform.claude.com"
	claudeRefreshPath    = "/v1/oauth/token"
	claudeRefreshMaxBody = 64 * 1024
)

// ClaudeHosts matches the configured Claude API hosts for principals that serve a project.
type ClaudeHosts struct {
	hosts map[string]struct{}
	list  []string
}

// NewClaudeHosts builds a ClaudeHosts matcher from hostnames.
func NewClaudeHosts(hosts []string) *ClaudeHosts {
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
	return &ClaudeHosts{hosts: m, list: list}
}

// Hosts returns the sorted list of configured Claude hosts.
func (c *ClaudeHosts) Hosts() []string {
	if c == nil {
		return nil
	}
	return append([]string(nil), c.list...)
}

// Serves reports whether principal (one that serves a project, never an application) reaching host:port
// is handled by the Claude interception path (port 443 only).
func (c *ClaudeHosts) Serves(principal identity.Principal, host string, port int) bool {
	if c == nil || port != 443 || principal.Application() != "" || !principal.ServesProject() {
		return false
	}
	_, ok := c.hosts[strings.ToLower(strings.TrimSpace(host))]
	return ok
}

// IsPlaceholderAuth reports whether Authorization is "Bearer qits-egress-placeholder".
func IsPlaceholderAuth(authHeader string) bool {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "bearer ") {
		return false
	}
	return strings.TrimSpace(trimmed[7:]) == claude.Placeholder
}

// IsClaudeRefreshEndpoint reports whether method/host/path targets platform.claude.com/v1/oauth/token.
func IsClaudeRefreshEndpoint(method, host, path string) bool {
	return method == http.MethodPost &&
		strings.EqualFold(host, claudeRefreshHost) &&
		path == claudeRefreshPath
}

// IsPlaceholderRefreshBody checks whether body (JSON or form-urlencoded) carries
// refresh_token=qits-egress-placeholder.
func IsPlaceholderRefreshBody(contentType string, body []byte) bool {
	ok, _ := ParsePlaceholderRefresh(contentType, body)
	return ok
}

// ParsePlaceholderRefresh checks whether body (JSON or form-urlencoded) carries
// refresh_token=qits-egress-placeholder and returns any requested scope string.
func ParsePlaceholderRefresh(contentType string, body []byte) (bool, string) {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return false, ""
	}
	if strings.HasPrefix(text, "{") || strings.Contains(strings.ToLower(contentType), "json") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(text), &obj); err != nil {
			return false, ""
		}
		s, ok := obj["refresh_token"].(string)
		if !ok || s != claude.Placeholder {
			return false, ""
		}
		scope, _ := obj["scope"].(string)
		return true, strings.TrimSpace(scope)
	}
	isPlaceholder := false
	var scope string
	for _, pair := range strings.Split(text, "&") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		dk, err1 := url.QueryUnescape(k)
		dv, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			continue
		}
		switch dk {
		case "refresh_token":
			if dv == claude.Placeholder {
				isPlaceholder = true
			}
		case "scope":
			scope = strings.TrimSpace(dv)
		}
	}
	if !isPlaceholder {
		return false, ""
	}
	return true, scope
}

// SyntheticClaudeRefreshJSON builds the 200 OK JSON body answered locally for placeholder refreshes.
func SyntheticClaudeRefreshJSON(scopes string) []byte {
	out, _ := json.Marshal(map[string]any{
		"token_type":    "Bearer",
		"access_token":  claude.Placeholder,
		"refresh_token": claude.Placeholder,
		"expires_in":    31536000,
		"scope":         scopes,
	})
	return out
}

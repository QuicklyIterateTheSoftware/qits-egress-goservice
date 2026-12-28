// Package secrets observes egress secret responses, probes adopted targets safely,
// builds prefilled token creation metadata, and manages automated issue filing & resolution (qits-5777).
package secrets

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
)

const (
	// DefaultGitHubNote reminds operators that GitHub's fine-grained PAT URL cannot preselect "All repositories".
	DefaultGitHubNote = "Choose All repositories on GitHub (GitHub cannot preselect it)."
	hetznerConsoleURL = "https://console.hetzner.cloud/"
)

var (
	githubOwnerSegRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
	permLevelRank    = map[string]int{"read": 1, "write": 2, "admin": 3}
)

// SecretIdentity holds the derived naming, setting key, and CLI command for an egress secret.
type SecretIdentity struct {
	Name        string
	ShortName   string
	ProjectSlug string
	SettingKey  string
	Command     string
}

// ResolveIdentity derives shortName, projectSlug, settingKey, and the single-statement CLI command
// from a secret name and its adopted grant routes.
func ResolveIdentity(secretName string, routes []*grants.CompiledRoute) SecretIdentity {
	projectSlug := ""
	for _, r := range routes {
		if r.ProjectSlug != "" {
			projectSlug = r.ProjectSlug
			break
		}
	}
	shortName := secretName
	command := fmt.Sprintf("qits egress secrets set %s", secretName)
	if projectSlug != "" {
		prefix := "PROJECT_" + upperSnake(projectSlug) + "_"
		if strings.HasPrefix(secretName, prefix) && len(secretName) > len(prefix) {
			shortName = strings.TrimPrefix(secretName, prefix)
			command = fmt.Sprintf("qits egress secrets set %s --project %s", shortName, projectSlug)
		}
	}
	return SecretIdentity{
		Name:        secretName,
		ShortName:   shortName,
		ProjectSlug: projectSlug,
		SettingKey:  "QITS_EGRESS_SECRET_" + secretName,
		Command:     command,
	}
}

func upperSnake(slug string) string {
	return strings.ToUpper(strings.ReplaceAll(slug, "-", "_"))
}

// TokenInfo is the merged token-creation metadata across all routes sharing a secret.
type TokenInfo struct {
	Provider        string
	Owner           string
	Name            string
	Description     string
	ExpiresIn       int
	Permissions     []string
	CreateTokenURL  string
	CreateTokenNote string
}

// MergeTokenMetadata merges optional token metadata across routes sharing secretName,
// inferring provider and GitHub owner when omitted, unioning permissions with admin > write > read,
// and constructing the prefilled creation URL when applicable.
func MergeTokenMetadata(id SecretIdentity, routes []*grants.CompiledRoute) TokenInfo {
	var (
		provider    string
		owner       string
		name        string
		description string
		expiresIn   int
		explicitURL string
		note        string
		perms       = map[string]string{}
	)

	for _, r := range routes {
		if r.Token == nil {
			continue
		}
		tm := r.Token
		if provider == "" && tm.Provider != nil {
			provider = strings.ToLower(strings.TrimSpace(*tm.Provider))
		}
		if owner == "" && tm.Owner != nil {
			owner = strings.TrimSpace(*tm.Owner)
		}
		if name == "" && tm.Name != nil {
			name = strings.TrimSpace(*tm.Name)
		}
		if description == "" && tm.Description != nil {
			description = strings.TrimSpace(*tm.Description)
		}
		if expiresIn == 0 && tm.ExpiresIn != nil && *tm.ExpiresIn > 0 {
			expiresIn = int(*tm.ExpiresIn)
		}
		if explicitURL == "" && tm.URL != nil {
			explicitURL = strings.TrimSpace(*tm.URL)
		}
		if note == "" && tm.Note != nil {
			note = strings.TrimSpace(*tm.Note)
		}
		for _, raw := range tm.Permissions {
			k, lvl, ok := strings.Cut(strings.TrimSpace(raw), ":")
			if !ok {
				continue
			}
			k = strings.ToLower(strings.TrimSpace(k))
			lvl = strings.ToLower(strings.TrimSpace(lvl))
			rank := permLevelRank[lvl]
			if k == "" || rank == 0 {
				continue
			}
			if prev, exists := perms[k]; !exists || rank > permLevelRank[prev] {
				perms[k] = lvl
			}
		}
	}

	if provider == "" {
		provider = inferProvider(routes)
	}
	if owner == "" && provider == "github" {
		owner = inferGitHubOwner(routes)
	}

	permList := make([]string, 0, len(perms))
	permKeys := make([]string, 0, len(perms))
	for k := range perms {
		permKeys = append(permKeys, k)
	}
	sort.Strings(permKeys)
	for _, k := range permKeys {
		permList = append(permList, k+":"+perms[k])
	}

	createURL := explicitURL
	if createURL == "" {
		switch provider {
		case "github":
			if owner != "" {
				q := url.Values{}
				tokName := name
				if tokName == "" {
					tokName = defaultGitHubTokenName(id, owner)
				}
				if tokName != "" {
					q.Set("name", tokName)
				}
				tokDesc := description
				if tokDesc == "" {
					tokDesc = defaultGitHubTokenDescription(id)
				}
				if tokDesc != "" {
					q.Set("description", tokDesc)
				}
				q.Set("target_name", owner)
				exp := expiresIn
				if exp <= 0 {
					exp = 365
				}
				q.Set("expires_in", strconv.Itoa(exp))
				for _, k := range permKeys {
					q.Set(k, perms[k])
				}
				createURL = "https://github.com/settings/personal-access-tokens/new?" + q.Encode()
			}
		case "hetzner":
			createURL = hetznerConsoleURL
		}
	}

	if note == "" && provider == "github" && (owner != "" || createURL != "") {
		note = DefaultGitHubNote
	}

	return TokenInfo{
		Provider:        provider,
		Owner:           owner,
		Name:            name,
		Description:     description,
		ExpiresIn:       expiresIn,
		Permissions:     permList,
		CreateTokenURL:  createURL,
		CreateTokenNote: note,
	}
}

func inferProvider(routes []*grants.CompiledRoute) string {
	for _, r := range routes {
		h := strings.ToLower(r.Host)
		if h == "github.com" || h == "api.github.com" {
			return "github"
		}
	}
	for _, r := range routes {
		if strings.EqualFold(r.Host, "api.hetzner.cloud") {
			return "hetzner"
		}
	}
	return ""
}

func inferGitHubOwner(routes []*grants.CompiledRoute) string {
	for _, r := range routes {
		h := strings.ToLower(r.Host)
		segs := splitPath(r.BasePath)
		switch h {
		case "github.com":
			if len(segs) >= 1 && githubOwnerSegRe.MatchString(segs[0]) {
				return segs[0]
			}
		case "api.github.com":
			if len(segs) >= 2 && segs[0] == "repos" && githubOwnerSegRe.MatchString(segs[1]) {
				return segs[1]
			}
		}
	}
	return ""
}

func splitPath(p string) []string {
	var out []string
	for _, seg := range strings.Split(p, "/") {
		seg = strings.TrimSpace(seg)
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

func defaultGitHubTokenName(id SecretIdentity, owner string) string {
	if strings.EqualFold(id.ShortName, "GITHUB_BACKUP") {
		return "qits-backup-" + owner
	}
	slug := strings.ToLower(strings.ReplaceAll(id.ShortName, "_", "-"))
	return "qits-" + slug + "-" + owner
}

func defaultGitHubTokenDescription(id SecretIdentity) string {
	if id.ProjectSlug != "" {
		return fmt.Sprintf("qits-egress %s for project %s", id.ShortName, id.ProjectSlug)
	}
	return fmt.Sprintf("qits-egress %s", id.Name)
}

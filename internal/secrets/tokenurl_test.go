package secrets

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
)

func strPtr(s string) *string { return &s }
func i32Ptr(v int32) *int32   { return &v }

func TestResolveIdentity(t *testing.T) {
	// Application-level secret (no projectSlug)
	id := ResolveIdentity("HETZNER_DNS", []*grants.CompiledRoute{
		{Name: "hetzner", Host: "api.hetzner.cloud", Secret: "HETZNER_DNS"},
	})
	if id.ShortName != "HETZNER_DNS" || id.ProjectSlug != "" || id.SettingKey != "QITS_EGRESS_SECRET_HETZNER_DNS" ||
		id.Command != "qits egress secrets set HETZNER_DNS" {
		t.Fatalf("unexpected app identity: %+v", id)
	}

	// Project-scoped secret with hyphenated slug
	id2 := ResolveIdentity("PROJECT_MY_APP_GITHUB_BACKUP", []*grants.CompiledRoute{
		{Name: "project-1-backup-git", Host: "github.com", Secret: "PROJECT_MY_APP_GITHUB_BACKUP", ProjectSlug: "my-app"},
	})
	if id2.ShortName != "GITHUB_BACKUP" || id2.ProjectSlug != "my-app" ||
		id2.SettingKey != "QITS_EGRESS_SECRET_PROJECT_MY_APP_GITHUB_BACKUP" ||
		id2.Command != "qits egress secrets set GITHUB_BACKUP --project my-app" {
		t.Fatalf("unexpected project identity: %+v", id2)
	}
}

func TestMergeTokenMetadataPermissionsAndGitHubPrefill(t *testing.T) {
	r1 := &grants.CompiledRoute{
		Name:        "backup-git",
		Host:        "github.com",
		BasePath:    "/QuicklyIterateTheSoftware",
		Secret:      "PROJECT_QITS_GITHUB_BACKUP",
		ProjectSlug: "qits",
		Token: &grants.TokenMetadata{
			Permissions: []string{"contents:read", "metadata:read"},
		},
	}
	r2 := &grants.CompiledRoute{
		Name:        "backup-api",
		Host:        "api.github.com",
		BasePath:    "/repos/QuicklyIterateTheSoftware",
		Secret:      "PROJECT_QITS_GITHUB_BACKUP",
		ProjectSlug: "qits",
		Token: &grants.TokenMetadata{
			Description: strPtr("qits-egress backup git push and archive twin rename for project qits"),
			ExpiresIn:   i32Ptr(365),
			Permissions: []string{"contents:write", "administration:admin", "administration:write"},
		},
	}

	id := ResolveIdentity("PROJECT_QITS_GITHUB_BACKUP", []*grants.CompiledRoute{r1, r2})
	info := MergeTokenMetadata(id, []*grants.CompiledRoute{r1, r2})

	if info.Provider != "github" {
		t.Fatalf("provider = %q, want github", info.Provider)
	}
	if info.Owner != "QuicklyIterateTheSoftware" {
		t.Fatalf("owner = %q, want QuicklyIterateTheSoftware", info.Owner)
	}
	wantPerms := []string{"administration:admin", "contents:write", "metadata:read"}
	if !reflect.DeepEqual(info.Permissions, wantPerms) {
		t.Fatalf("permissions = %v, want %v", info.Permissions, wantPerms)
	}
	if info.CreateTokenNote != DefaultGitHubNote {
		t.Fatalf("note = %q, want %q", info.CreateTokenNote, DefaultGitHubNote)
	}
	parsed, err := url.Parse(info.CreateTokenURL)
	if err != nil {
		t.Fatalf("invalid createTokenUrl %q: %v", info.CreateTokenURL, err)
	}
	if parsed.Host != "github.com" || parsed.Path != "/settings/personal-access-tokens/new" {
		t.Fatalf("unexpected url base: %s", info.CreateTokenURL)
	}
	q := parsed.Query()
	if q.Get("target_name") != "QuicklyIterateTheSoftware" || q.Get("contents") != "write" ||
		q.Get("administration") != "admin" || q.Get("metadata") != "read" ||
		q.Get("expires_in") != "365" || q.Get("name") != "qits-backup-QuicklyIterateTheSoftware" {
		t.Fatalf("unexpected query params: %v", q)
	}
}

func TestMergeTokenMetadataHetznerAndExplicitURL(t *testing.T) {
	r := &grants.CompiledRoute{
		Name:   "hetzner",
		Host:   "api.hetzner.cloud",
		Secret: "HETZNER_DNS",
	}
	id := ResolveIdentity("HETZNER_DNS", []*grants.CompiledRoute{r})
	info := MergeTokenMetadata(id, []*grants.CompiledRoute{r})
	if info.Provider != "hetzner" || info.CreateTokenURL != "https://console.hetzner.cloud/" || info.CreateTokenNote != "" {
		t.Fatalf("unexpected hetzner metadata: %+v", info)
	}

	rCustom := &grants.CompiledRoute{
		Name:   "custom",
		Host:   "api.example.com",
		Secret: "CUSTOM_KEY",
		Token: &grants.TokenMetadata{
			Provider: strPtr("other"),
			URL:      strPtr("https://portal.example.com/tokens"),
			Note:     strPtr("Pick read-only scope."),
		},
	}
	id2 := ResolveIdentity("CUSTOM_KEY", []*grants.CompiledRoute{rCustom})
	info2 := MergeTokenMetadata(id2, []*grants.CompiledRoute{rCustom})
	if info2.CreateTokenURL != "https://portal.example.com/tokens" || !strings.Contains(info2.CreateTokenNote, "read-only") {
		t.Fatalf("unexpected custom metadata: %+v", info2)
	}
}

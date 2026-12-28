package secrets

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
)

func TestResolveProbePlanPriorityAndValidation(t *testing.T) {
	// 1. Explicit probe path wins over built-in defaults
	plan, err := ResolveProbePlan([]*grants.CompiledRoute{
		{
			SSL: true, Host: "api.github.com", Port: -1,
			InjectHeader: "Authorization", InjectPrefix: "Bearer ",
			Probe: "/user",
		},
	})
	if err != nil || plan.Method != http.MethodGet || plan.URL != "https://api.github.com/user" {
		t.Fatalf("unexpected explicit probe plan: %+v err=%v", plan, err)
	}

	// 2. Invalid probe path (SSRF / path traversal) is ignored in favor of safe default
	for _, bad := range []string{"https://evil.test/steal", "//evil.test/steal", "/../etc/passwd", "relative/path"} {
		plan, err := ResolveProbePlan([]*grants.CompiledRoute{
			{
				SSL: true, Host: "api.github.com", Port: -1,
				InjectHeader: "Authorization", InjectPrefix: "Bearer ",
				Probe: bad,
			},
		})
		if err != nil || plan.URL != "https://api.github.com/rate_limit" {
			t.Fatalf("bad probe %q was not rejected: plan=%+v err=%v", bad, plan, err)
		}
	}

	// 3. Built-in default picks api.github.com + bearer over github.com + basic
	plan, err = ResolveProbePlan([]*grants.CompiledRoute{
		{
			SSL: true, Host: "github.com", Port: -1, BasePath: "/Org",
			InjectHeader: "Authorization", InjectPrefix: "Basic ", InjectBasicUser: "x-access-token",
		},
		{
			SSL: true, Host: "api.github.com", Port: -1, BasePath: "/repos/Org",
			InjectHeader: "Authorization", InjectPrefix: "Bearer ",
		},
	})
	if err != nil || plan.Method != http.MethodGet || plan.URL != "https://api.github.com/rate_limit" {
		t.Fatalf("expected api.github.com /rate_limit default, got %+v err=%v", plan, err)
	}

	// 4. Built-in default for api.hetzner.cloud + bearer
	plan, err = ResolveProbePlan([]*grants.CompiledRoute{
		{
			SSL: true, Host: "api.hetzner.cloud", Port: -1,
			InjectHeader: "Authorization", InjectPrefix: "Bearer ",
		},
	})
	if err != nil || plan.Method != http.MethodGet || plan.URL != "https://api.hetzner.cloud/v1/zones?per_page=1" {
		t.Fatalf("expected hetzner default, got %+v err=%v", plan, err)
	}

	// 5. Fallback HEAD <target>
	plan, err = ResolveProbePlan([]*grants.CompiledRoute{
		{
			SSL: true, Host: "api.custom.test", Port: 8443, BasePath: "/v2",
			InjectHeader: "X-Api-Key", InjectPrefix: "",
		},
	})
	if err != nil || plan.Method != http.MethodHead || plan.URL != "https://api.custom.test:8443/v2" {
		t.Fatalf("expected HEAD fallback, got %+v err=%v", plan, err)
	}

	// 6. Platform routes or broken routes return ErrNoProbeRoute
	if _, err := ResolveProbePlan([]*grants.CompiledRoute{{Platform: "projects", Host: "projects.qits.test"}}); err != ErrNoProbeRoute {
		t.Fatalf("expected ErrNoProbeRoute for platform route, got %v", err)
	}
}

func TestProberBlocksRedirectsCapsBodyAndScrubsSecrets(t *testing.T) {
	const rawSecret = "ghp_SuperSecretTokenValue1234567890"
	var redirectFollowed atomic.Bool

	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectFollowed.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	var mode atomic.Int32
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0: // 302 redirect must NOT be followed
			http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusFound)
		case 1: // 401 echoing raw, base64, and URL-encoded secret + > 64 KiB body
			w.WriteHeader(http.StatusUnauthorized)
			b64 := base64.RawStdEncoding.EncodeToString([]byte(rawSecret))
			_, _ = w.Write([]byte("rejected " + rawSecret + " b64=" + b64 + " " + strings.Repeat("x", 100*1024)))
		case 2: // 200 with GitHub token expiration
			w.Header().Set("GitHub-Authentication-Token-Expiration", "2027-06-15 12:30:00 UTC")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"resources":{}}`))
		}
	}))
	defer upSrv.Close()

	u, _ := url.Parse(upSrv.URL)
	route := grants.Compile(grants.Route{
		Name:   "test",
		Target: upSrv.URL,
		Secret: strPtr("TEST_SEC"),
		Inject: strPtr("bearer"),
		Probe:  strPtr("/check"),
	}, "https://{label}.qits.test", true)
	if route.Problem != "" {
		t.Fatalf("unexpected route problem: %s", route.Problem)
	}

	prober := NewProber(upSrv.Client().Transport)

	// Case 0: redirect blocked
	mode.Store(0)
	res, err := prober.Probe(context.Background(), []*grants.CompiledRoute{route}, rawSecret)
	if err != nil {
		t.Fatalf("redirect probe returned error: %v", err)
	}
	if redirectFollowed.Load() {
		t.Fatal("SECURITY VIOLATION: prober followed a redirect!")
	}
	if res.Accepted || res.Status != http.StatusFound || !strings.Contains(res.Detail, "redirect refused") {
		t.Fatalf("unexpected redirect result: %+v", res)
	}

	// Case 1: 401 with echoed secret is scrubbed completely
	mode.Store(1)
	res, err = prober.Probe(context.Background(), []*grants.CompiledRoute{route}, rawSecret)
	if err != nil {
		t.Fatalf("401 probe returned error: %v", err)
	}
	if res.Accepted || res.Status != http.StatusUnauthorized {
		t.Fatalf("unexpected 401 result: %+v", res)
	}
	b64 := base64.RawStdEncoding.EncodeToString([]byte(rawSecret))
	if strings.Contains(res.Detail, rawSecret) || strings.Contains(res.Detail, b64) || strings.Contains(res.Detail, "SuperSecret") {
		t.Fatalf("SECURITY VIOLATION: secret leaked in probe detail: %q", res.Detail)
	}
	if !strings.Contains(res.Detail, "[redacted]") {
		t.Fatalf("expected [redacted] in scrubbed detail, got %q", res.Detail)
	}

	// Case 2: 200 accepted + expiry parsed
	mode.Store(2)
	res, err = prober.Probe(context.Background(), []*grants.CompiledRoute{route}, rawSecret)
	if err != nil {
		t.Fatalf("200 probe returned error: %v", err)
	}
	wantExp := time.Date(2027, 6, 15, 12, 30, 0, 0, time.UTC)
	if !res.Accepted || res.Status != http.StatusOK || res.Target != upSrv.URL+"/check" || res.TargetHost != u.Hostname() ||
		res.ExpiresAt == nil || !res.ExpiresAt.Equal(wantExp) {
		t.Fatalf("unexpected 200 result: %+v", res)
	}
}

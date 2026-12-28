package proxy_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func TestProxyObservesSecretResponsesWithoutBlocking(t *testing.T) {
	var mode atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.WriteHeader(http.StatusUnauthorized)
		case 1:
			w.WriteHeader(http.StatusForbidden)
		default:
			w.Header().Set("GitHub-Authentication-Token-Expiration", "2027-08-20 00:00:00 UTC")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer up.Close()

	env := testkit.Start(t, testkit.Options{
		AllowPlainHTTP: true,
		Secrets:        map[string]string{"GH_API": "ghp_real_secret_value"},
	})
	env.Grants.Adopt(grants.GrantTable{
		Version: 1,
		Routes: []grants.Route{{
			Principal: strPtr("application:qits-app"),
			Name:      "gh",
			Target:    up.URL,
			Secret:    strPtr("GH_API"),
			Inject:    strPtr("bearer"),
			Methods:   []string{"GET"},
		}},
	})

	tok := env.Idp.Mint(t, []string{"qits:system", "clients/dev-qits-app"}, map[string]any{"sub": "dev-qits-app"})
	callGateway := func(wantStatus int) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/gh/repos", env.Proxy.ProxyPort()), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != wantStatus {
			t.Fatalf("gateway status = %d, want %d", resp.StatusCode, wantStatus)
		}
	}

	// 401 recorded
	mode.Store(0)
	callGateway(http.StatusUnauthorized)
	// 403 neutral
	mode.Store(1)
	callGateway(http.StatusForbidden)
	if err := env.Secrets.Observer().Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, err := env.Repo.GetSecretState(context.Background(), "GH_API")
	if err != nil || st == nil || st.Consecutive401 != 1 {
		t.Fatalf("expected consecutive_401=1 after 401+403, got st=%+v err=%v", st, err)
	}

	// 200 clears 401 streak and records GitHub expiry header
	mode.Store(2)
	callGateway(http.StatusOK)
	if err := env.Secrets.Observer().Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, err = env.Repo.GetSecretState(context.Background(), "GH_API")
	wantExp := time.Date(2027, 8, 20, 0, 0, 0, 0, time.UTC)
	if err != nil || st == nil || st.Consecutive401 != 0 || st.LastAcceptedAt == nil || st.ExpiresAt == nil || !st.ExpiresAt.Equal(wantExp) {
		t.Fatalf("expected cleared streak and expiry=%v, got st=%+v err=%v", wantExp, st, err)
	}
}

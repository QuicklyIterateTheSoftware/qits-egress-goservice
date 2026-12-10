package ingress

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/auth"
)

func TestAmbiguousPaths(t *testing.T) {
	for _, bad := range []string{"/egress/api/../q/health", "/egress/%2e%2e/q/health", "/egress/api/%2f", `/egress/api\x`, "/egress/%5c"} {
		if !Ambiguous(bad) {
			t.Errorf("expected Ambiguous(%q) == true", bad)
		}
	}
	for _, good := range []string{"/egress/api/grant-table", "/egress/q/health/ready", "/egress/api/claude-credential"} {
		if Ambiguous(good) {
			t.Errorf("expected Ambiguous(%q) == false", good)
		}
	}
}

func TestWrapRejectsAmbiguousAndAllowsHealth(t *testing.T) {
	v := &auth.Validator{IdpURL: "http://127.0.0.1:1/idp"}
	h := Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), Options{
		Gate:   &auth.Normalizer{Validator: v, Domain: "example.test"},
		CORS:   true,
		Domain: "example.test",
	})

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/egress/q/health/ready", nil)
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected health 200, got %d", rr.Code)
	}

	rr2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/egress/api/%2e%2e/q/health/ready", nil)
	h.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusBadRequest {
		t.Fatalf("expected ambiguous path 400, got %d", rr2.Code)
	}

	rr3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/egress/api/grant-table", nil)
	h.ServeHTTP(rr3, req3)
	if rr3.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated API 401, got %d", rr3.Code)
	}
}

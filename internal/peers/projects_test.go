package peers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type staticToken string

func (s staticToken) Token(context.Context) (string, error) { return string(s), nil }

func TestProjectsClientLifecycle(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotQuery  string
		gotAuth   string
		gotBody   map[string]any
		status    int
		resp      string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotAuth = r.Header.Get("Authorization")
		gotBody = nil
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(resp))
	}))
	defer srv.Close()

	c := &ProjectsClient{
		BaseURL: srv.URL + "/projects",
		Tokens:  staticToken("sys-tok"),
		Client:  srv.Client(),
	}

	// ListOpenIssues -> 200 and 500
	status, resp = http.StatusOK, `{"entities":[{"qualifiedId":"qits-901","projectSlug":"qits","title":"Egress secret HETZNER_DNS refused"}]}`
	listed, err := c.ListOpenIssues(context.Background())
	if err != nil || len(listed) != 1 || listed[0].QualifiedID != "qits-901" || listed[0].ProjectSlug != "qits" || listed[0].Title != "Egress secret HETZNER_DNS refused" {
		t.Fatalf("ListOpenIssues 200 failed: listed=%+v err=%v", listed, err)
	}
	if gotMethod != http.MethodGet || gotPath != "/projects/api/work" || gotQuery != "archetype=ISSUE&status=OPEN" || gotAuth != "Bearer sys-tok" {
		t.Fatalf("unexpected ListOpenIssues request: method=%q path=%q query=%q auth=%q", gotMethod, gotPath, gotQuery, gotAuth)
	}
	status, resp = http.StatusInternalServerError, `{"error":"boom"}`
	if _, err := c.ListOpenIssues(context.Background()); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected 500 error from ListOpenIssues, got %v", err)
	}

	// CreateIssue -> 201
	status, resp = http.StatusCreated, `{"qualifiedId":"qits-901"}`
	qid, err := c.CreateIssue(context.Background(), "qits", "Secret refused", "desc")
	if err != nil || qid != "qits-901" {
		t.Fatalf("CreateIssue got (%q, %v), want (qits-901, nil)", qid, err)
	}
	if gotPath != "/projects/api/work" || gotAuth != "Bearer sys-tok" {
		t.Fatalf("unexpected request path=%q auth=%q", gotPath, gotAuth)
	}
	if gotBody["archetype"] != "ISSUE" || gotBody["project"] != "qits" {
		t.Fatalf("unexpected payload: %+v", gotBody)
	}

	// Comment -> 200 and 404
	status, resp = http.StatusOK, `{}`
	ok, err := c.Comment(context.Background(), "qits-901", "hello")
	if err != nil || !ok || gotPath != "/projects/api/work/qits-901/comments" || gotBody["body"] != "hello" {
		t.Fatalf("Comment 200 failed: ok=%v err=%v path=%q body=%+v", ok, err, gotPath, gotBody)
	}
	status, resp = http.StatusNotFound, `{"error":"not found"}`
	ok, err = c.Comment(context.Background(), "qits-901", "hello")
	if err != nil || ok {
		t.Fatalf("Comment 404 expected (false, nil), got (%v, %v)", ok, err)
	}

	// Resolve -> 200, 404, 409, 500
	status, resp = http.StatusOK, `{}`
	ok, err = c.Resolve(context.Background(), "qits-901", "accepted again")
	if err != nil || !ok || gotPath != "/projects/api/work/qits-901/status" || gotBody["target"] != "RESOLVED" || gotBody["reason"] != "accepted again" {
		t.Fatalf("Resolve 200 failed: ok=%v err=%v path=%q body=%+v", ok, err, gotPath, gotBody)
	}
	for _, code := range []int{http.StatusNotFound, http.StatusConflict} {
		status, resp = code, `{}`
		ok, err = c.Resolve(context.Background(), "qits-901", "reason")
		if err != nil || ok {
			t.Fatalf("Resolve %d expected (false, nil), got (%v, %v)", code, ok, err)
		}
	}
	status, resp = http.StatusInternalServerError, `{"error":"boom"}`
	if _, err := c.Resolve(context.Background(), "qits-901", "reason"); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected 500 error, got %v", err)
	}

	// Empty base URL fails cleanly
	if _, err := (&ProjectsClient{}).ListOpenIssues(context.Background()); err == nil {
		t.Fatal("expected error for empty BaseURL in ListOpenIssues")
	}
	if _, err := (&ProjectsClient{}).CreateIssue(context.Background(), "qits", "t", "d"); err == nil {
		t.Fatal("expected error for empty BaseURL")
	}
}

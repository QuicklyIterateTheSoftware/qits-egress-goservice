// Package peers holds HTTP clients for sibling platform services called by qits-egress-goservice.
package peers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TokenSource provides a qits:system bearer token for authenticating to sibling platform services.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// ProjectsClient files, lists, comments on, and resolves work ISSUEs in qits-projects-goservice.
type ProjectsClient struct {
	// BaseURL is the projects service prefix, e.g. "https://projects.qits.example.test/projects".
	BaseURL string
	Tokens  TokenSource
	Client  *http.Client
}

// OpenIssue is a summary of an open ISSUE returned by GET /projects/api/work?archetype=ISSUE&status=OPEN.
type OpenIssue struct {
	QualifiedID string `json:"qualifiedId"`
	ProjectSlug string `json:"projectSlug"`
	Title       string `json:"title"`
}

// ListOpenIssues returns all currently OPEN ISSUE work items across projects so callers can
// deduplicate by exact title before filing a new issue.
func (p *ProjectsClient) ListOpenIssues(ctx context.Context) ([]OpenIssue, error) {
	base := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if base == "" {
		return nil, fmt.Errorf("no address is configured for qits-projects")
	}
	target := base + "/api/work?archetype=ISSUE&status=OPEN"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if err := p.authorize(ctx, req); err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not GET %s: %w", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("qits-projects answered %d to GET /api/work: %s", resp.StatusCode, trimDetail(body))
	}
	var out struct {
		Entities []OpenIssue `json:"entities"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("qits-projects answered GET /api/work with invalid JSON: %w", err)
	}
	return out.Entities, nil
}

// CreateIssue files a new ISSUE work item and returns its qualifiedId.
func (p *ProjectsClient) CreateIssue(ctx context.Context, project, title, description string) (string, error) {
	return p.CreateIssueWithRelated(ctx, project, title, description, "")
}

// CreateIssueWithRelated files a new ISSUE work item with an optional relatedTo qualifiedId.
func (p *ProjectsClient) CreateIssueWithRelated(ctx context.Context, project, title, description, relatedTo string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if base == "" {
		return "", fmt.Errorf("no address is configured for qits-projects")
	}
	payload := map[string]any{
		"archetype":   "ISSUE",
		"project":     project,
		"title":       title,
		"description": description,
	}
	if relatedTo != "" {
		payload["relatedTo"] = relatedTo
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	target := base + "/api/work"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	if err := p.authorize(ctx, req); err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("could not POST %s: %w", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("qits-projects answered %d to POST /api/work: %s", resp.StatusCode, trimDetail(body))
	}
	var out struct {
		QualifiedID string `json:"qualifiedId"`
	}
	if err := json.Unmarshal(body, &out); err != nil || strings.TrimSpace(out.QualifiedID) == "" {
		return "", fmt.Errorf("qits-projects answered POST /api/work without qualifiedId")
	}
	return strings.TrimSpace(out.QualifiedID), nil
}

// Comment posts a Markdown comment on qualifiedID. Returns (false, nil) on 404.
func (p *ProjectsClient) Comment(ctx context.Context, qualifiedID, text string) (bool, error) {
	base := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if base == "" {
		return false, fmt.Errorf("no address is configured for qits-projects")
	}
	raw, err := json.Marshal(map[string]string{"body": text})
	if err != nil {
		return false, err
	}
	path := "/api/work/" + url.PathEscape(qualifiedID) + "/comments"
	target := base + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return false, err
	}
	if err := p.authorize(ctx, req); err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return false, fmt.Errorf("could not POST %s: %w", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("qits-projects answered %d to POST %s: %s", resp.StatusCode, path, trimDetail(body))
	}
	return true, nil
}

// Resolve transitions qualifiedID to RESOLVED with reason. Returns (false, nil) on 404 or 409.
func (p *ProjectsClient) Resolve(ctx context.Context, qualifiedID, reason string) (bool, error) {
	base := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if base == "" {
		return false, fmt.Errorf("no address is configured for qits-projects")
	}
	raw, err := json.Marshal(map[string]string{
		"target": "RESOLVED",
		"reason": reason,
	})
	if err != nil {
		return false, err
	}
	path := "/api/work/" + url.PathEscape(qualifiedID) + "/status"
	target := base + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return false, err
	}
	if err := p.authorize(ctx, req); err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return false, fmt.Errorf("could not POST %s: %w", target, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("qits-projects answered %d to POST %s: %s", resp.StatusCode, path, trimDetail(body))
	}
	return true, nil
}

func (p *ProjectsClient) authorize(ctx context.Context, req *http.Request) error {
	if p.Tokens == nil {
		return nil
	}
	tok, err := p.Tokens.Token(ctx)
	if err != nil {
		return fmt.Errorf("could not acquire qits:system token for qits-projects: %w", err)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return nil
}

func (p *ProjectsClient) httpClient() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func trimDetail(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

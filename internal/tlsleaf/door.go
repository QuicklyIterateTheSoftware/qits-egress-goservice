package tlsleaf

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// TokenSource provides the service's bearer token for qits-certificates.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// Issuer issues a per-host leaf certificate from a CSR.
type Issuer interface {
	Issue(ctx context.Context, host string) (*Leaf, error)
}

// IssueError captures a failed leaf issuance with an optional HTTP status.
type IssueError struct {
	Status int
	Reason string
}

func (e *IssueError) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("leaf issuance failed (%d): %s", e.Status, e.Reason)
	}
	return "leaf issuance failed: " + e.Reason
}

// Door calls POST <CertificatesURL>/api/leaves at qits-certificates.
type Door struct {
	CertificatesURL string
	Tokens          TokenSource
	Client          *http.Client
	Timeout         time.Duration
}

// LeafResponse is the JSON body returned by POST /certificates/api/leaves.
type LeafResponse struct {
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
	Serial      string `json:"serial"`
	NotAfter    string `json:"notAfter"`
	AnchorID    string `json:"anchorId"`
}

// PostCSR posts a PEM CSR to POST <CertificatesURL>/api/leaves and parses the 201 JSON answer.
func (d *Door) PostCSR(ctx context.Context, csrPEM string) (*LeafResponse, error) {
	if d.Tokens == nil {
		return nil, &IssueError{Reason: "this process holds no qits client token to ask for a leaf with"}
	}
	tok, err := d.Tokens.Token(ctx)
	if err != nil || strings.TrimSpace(tok) == "" {
		return nil, &IssueError{Reason: "this process holds no qits client token to ask for a leaf with"}
	}

	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := d.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	body, _ := json.Marshal(map[string]string{"csr": csrPEM})
	endpoint := strings.TrimRight(d.CertificatesURL, "/") + "/api/leaves"
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, &IssueError{Reason: err.Error()}
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	res, err := client.Do(req)
	if err != nil {
		return nil, &IssueError{Reason: err.Error()}
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusCreated {
		reason := extractErrorReason(raw)
		return nil, &IssueError{Status: res.StatusCode, Reason: reason}
	}

	var answer LeafResponse
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, &IssueError{Status: res.StatusCode, Reason: "invalid JSON response"}
	}
	if strings.TrimSpace(answer.Certificate) == "" || strings.TrimSpace(answer.NotAfter) == "" {
		return nil, &IssueError{Status: res.StatusCode, Reason: "response missing certificate or notAfter"}
	}
	return &answer, nil
}

// Issue generates a fresh EC P-256 key and CSR for host, posts it to qits-certificates,
// and validates the returned certificate chain.
func (d *Door) Issue(ctx context.Context, host string) (*Leaf, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	key, csrPEM, err := GenerateCSR(host)
	if err != nil {
		return nil, &IssueError{Reason: err.Error()}
	}
	answer, err := d.PostCSR(ctx, csrPEM)
	if err != nil {
		return nil, err
	}
	pemText := answer.Chain
	if strings.TrimSpace(pemText) == "" {
		pemText = answer.Certificate
	}
	leaf, err := ParseAndCheck(host, key, pemText, answer.Serial)
	if err != nil {
		return nil, &IssueError{Status: http.StatusCreated, Reason: err.Error()}
	}
	return leaf, nil
}

func extractErrorReason(raw []byte) string {
	var parsed struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || strings.TrimSpace(parsed.Error) == "" {
		return "refused"
	}
	var b strings.Builder
	for _, r := range parsed.Error {
		if b.Len() >= 80 {
			break
		}
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
			r == ' ' || r == '.' || r == '_' || r == ':' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	if b.Len() == 0 {
		return "refused"
	}
	return b.String()
}

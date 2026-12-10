// Package upstream implements the temporary cutover proxy in front of legacy
// Java qits-egress-service (qits-3709).
//
// While Java qits-egress still holds QITS_EGRESS_SECRET_* values or the active
// Claude OAuth credential, qits-egress-goservice forwards only the calls it
// cannot yet serve locally to Java qits-egress (:8080 management / :8081 proxy).
// Once secrets and the Claude credential move to Go and Java is retired, this
// package is removed.
package upstream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to the legacy Java qits-egress-service during cutover.
type Client struct {
	managementOrigin string // e.g. http://dev-qits-egress:8080 ("" disables)
	proxyOrigin      string // e.g. http://dev-qits-egress:8081 ("" disables)
	httpClient       *http.Client
	dialer           *net.Dialer
}

// New creates a cutover proxy client. Empty origins disable their respective side.
func New(managementOrigin, proxyOrigin string) *Client {
	return &Client{
		managementOrigin: strings.TrimRight(strings.TrimSpace(managementOrigin), "/"),
		proxyOrigin:      strings.TrimRight(strings.TrimSpace(proxyOrigin), "/"),
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		dialer: &net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		},
	}
}

// HasManagement reports whether management fallback/mirroring to Java :8080 is active.
func (c *Client) HasManagement() bool { return c != nil && c.managementOrigin != "" }

// HasProxy reports whether proxy fallback to Java :8081 is active.
func (c *Client) HasProxy() bool { return c != nil && c.proxyOrigin != "" }

// GetClaudeCredential proxies GET /egress/api/claude-credential to Java :8080.
// Returns the raw response status, body, and any transport error.
func (c *Client) GetClaudeCredential(ctx context.Context, authHeader string) (int, []byte, error) {
	if !c.HasManagement() {
		return 0, nil, errors.New("upstream management disabled")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.managementOrigin+"/egress/api/claude-credential", nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	res, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, body, err
}

// MirrorGrantTable forwards PUT /egress/api/grant-table to Java :8080 so Java stays in sync.
func (c *Client) MirrorGrantTable(ctx context.Context, authHeader string, body []byte) (int, error) {
	if !c.HasManagement() {
		return 0, errors.New("upstream management disabled")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.managementOrigin+"/egress/api/grant-table", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	res, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	return res.StatusCode, nil
}

// ProxyConnect opens a CONNECT tunnel through Java qits-egress :8081 using callerBearer.
// On 200 OK, returns the live raw TCP conn (with any buffered trailing bytes wrapped).
// On non-200 HTTP response from Java, returns status, response body, and a non-nil error.
func (c *Client) ProxyConnect(ctx context.Context, authority, callerBearer string) (net.Conn, int, []byte, error) {
	if !c.HasProxy() {
		return nil, 0, nil, errors.New("upstream proxy disabled")
	}
	addr, err := hostPortOf(c.proxyOrigin)
	if err != nil {
		return nil, 0, nil, err
	}
	conn, err := c.dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, 0, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", authority, authority)
	if callerBearer != "" {
		fmt.Fprintf(&b, "Proxy-Authorization: Bearer %s\r\n", callerBearer)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		conn.Close()
		return nil, 0, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, 0, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		conn.Close()
		return nil, resp.StatusCode, raw, fmt.Errorf("java proxy CONNECT answered %d", resp.StatusCode)
	}
	resp.Body.Close()
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, http.StatusOK, nil, nil
	}
	return conn, http.StatusOK, nil, nil
}

// ForwardHTTP forwards a gateway or absolute-form HTTP request to Java qits-egress :8081.
func (c *Client) ForwardHTTP(ctx context.Context, r *http.Request, callerBearer string, isGateway bool) (*http.Response, error) {
	if !c.HasProxy() {
		return nil, errors.New("upstream proxy disabled")
	}
	u, err := url.Parse(c.proxyOrigin)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DialContext: c.dialer.DialContext,
	}
	if !isGateway {
		transport.Proxy = http.ProxyURL(u)
	}
	out := r.Clone(ctx)
	out.RequestURI = ""
	if isGateway {
		out.URL.Scheme = u.Scheme
		out.URL.Host = u.Host
		out.Host = u.Host
		if callerBearer != "" {
			out.Header.Set("Authorization", "Bearer "+callerBearer)
		}
	} else {
		if callerBearer != "" {
			out.Header.Set("Proxy-Authorization", "Bearer "+callerBearer)
		}
	}
	return transport.RoundTrip(out)
}

// JavaClaudeUsable probes GET /egress/api/claude-credential on Java to inspect usable status.
func (c *Client) JavaClaudeUsable(ctx context.Context, authHeader string) bool {
	status, body, err := c.GetClaudeCredential(ctx, authHeader)
	if err != nil || status != http.StatusOK {
		return false
	}
	var parsed struct {
		Held   bool `json:"held"`
		Usable bool `json:"usable"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	return parsed.Held && parsed.Usable
}

func hostPortOf(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port), nil
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

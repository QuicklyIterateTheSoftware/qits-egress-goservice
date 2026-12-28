package secrets

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
)

const (
	probeTimeout      = 10 * time.Second
	probeMaxBodyBytes = 64 * 1024
)

// ErrNoProbeRoute is returned when no valid adopted grant route references the secret.
var ErrNoProbeRoute = errors.New("no valid adopted grant route references this secret")

// ProbePlan describes the exact HTTP probe derived strictly from an adopted GrantTable route.
type ProbePlan struct {
	Method          string
	URL             string
	TargetHost      string
	InjectHeader    string
	InjectPrefix    string
	InjectBasicUser string
}

// ProbeResult is the safe, scrubbed outcome of probing a target with a secret.
// Never contains any secret value, prefix, suffix, or hash.
type ProbeResult struct {
	Accepted   bool
	Status     int
	Target     string
	TargetHost string
	Detail     string
	ExpiresAt  *time.Time
}

// Prober probes upstream targets derived strictly from adopted GrantTable routes.
type Prober struct {
	mu        sync.RWMutex
	transport http.RoundTripper
	timeout   time.Duration
}

// NewProber constructs a safe target Prober.
func NewProber(transport http.RoundTripper) *Prober {
	return &Prober{
		transport: transport,
		timeout:   probeTimeout,
	}
}

// SetTransport replaces the underlying HTTP transport (for tests/contract states).
func (p *Prober) SetTransport(rt http.RoundTripper) {
	p.mu.Lock()
	p.transport = rt
	p.mu.Unlock()
}

// ResolveProbePlan derives a probe request strictly from the adopted routes sharing a secret:
//  1. Explicit validated route.Probe path if declared on any valid route;
//  2. Built-in safe defaults:
//     - api.github.com + bearer -> GET <scheme>://<authority>/rate_limit
//     - api.hetzner.cloud + bearer -> GET <scheme>://<authority>/v1/zones?per_page=1
//  3. Fallback HEAD <route.Target> with route.Inject.
func ResolveProbePlan(routes []*grants.CompiledRoute) (*ProbePlan, error) {
	var valid []*grants.CompiledRoute
	for _, r := range routes {
		if r == nil || r.IsPlatform() || r.Problem != "" || r.TargetProblem != "" || r.Host == "" {
			continue
		}
		valid = append(valid, r)
	}
	if len(valid) == 0 {
		return nil, ErrNoProbeRoute
	}

	// Tier 1: explicit validated probe path.
	for _, r := range valid {
		if r.Probe != "" && isValidProbePath(r.Probe) {
			return &ProbePlan{
				Method:          http.MethodGet,
				URL:             fmt.Sprintf("%s://%s%s", r.Scheme(), r.Authority(), r.Probe),
				TargetHost:      r.Host,
				InjectHeader:    r.InjectHeader,
				InjectPrefix:    r.InjectPrefix,
				InjectBasicUser: r.InjectBasicUser,
			}, nil
		}
	}

	// Tier 2: built-in safe defaults for known providers with bearer auth.
	for _, r := range valid {
		if !isBearer(r) {
			continue
		}
		switch strings.ToLower(r.Host) {
		case "api.github.com":
			return &ProbePlan{
				Method:       http.MethodGet,
				URL:          fmt.Sprintf("%s://%s/rate_limit", r.Scheme(), r.Authority()),
				TargetHost:   r.Host,
				InjectHeader: r.InjectHeader,
				InjectPrefix: r.InjectPrefix,
			}, nil
		case "api.hetzner.cloud":
			return &ProbePlan{
				Method:       http.MethodGet,
				URL:          fmt.Sprintf("%s://%s/v1/zones?per_page=1", r.Scheme(), r.Authority()),
				TargetHost:   r.Host,
				InjectHeader: r.InjectHeader,
				InjectPrefix: r.InjectPrefix,
			}, nil
		}
	}

	// Tier 3: fallback HEAD <route.Target> with route.Inject.
	r := valid[0]
	path := r.BasePath
	if path == "" {
		path = "/"
	}
	return &ProbePlan{
		Method:          http.MethodHead,
		URL:             fmt.Sprintf("%s://%s%s", r.Scheme(), r.Authority(), path),
		TargetHost:      r.Host,
		InjectHeader:    r.InjectHeader,
		InjectPrefix:    r.InjectPrefix,
		InjectBasicUser: r.InjectBasicUser,
	}, nil
}

func isBearer(r *grants.CompiledRoute) bool {
	return r.InjectHeader == "Authorization" && r.InjectPrefix == "Bearer " && r.InjectBasicUser == ""
}

func isValidProbePath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return false
	}
	if strings.ContainsAny(p, " \t\r\n") {
		return false
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return false
	}
	return proxy.SafePath(u.Path)
}

// Probe executes a safe, redirect-blocking, 10s-timeout, 64 KiB-capped probe against the
// target derived from routes, scrubbing any occurrence of secretValue from error details.
func (p *Prober) Probe(ctx context.Context, routes []*grants.CompiledRoute, secretValue string) (ProbeResult, error) {
	plan, err := ResolveProbePlan(routes)
	if err != nil {
		return ProbeResult{}, err
	}

	var injectVal string
	var scrubber *proxy.Scrubber
	if plan.InjectBasicUser != "" {
		encoded := base64.StdEncoding.EncodeToString([]byte(plan.InjectBasicUser + ":" + secretValue))
		injectVal = plan.InjectPrefix + encoded
		scrubber = proxy.NewScrubber(secretValue, encoded)
	} else {
		injectVal = plan.InjectPrefix + secretValue
		scrubber = proxy.NewScrubber(secretValue)
	}

	timeout := p.timeout
	if timeout <= 0 {
		timeout = probeTimeout
	}
	p.mu.RLock()
	rt := p.transport
	p.mu.RUnlock()

	client := &http.Client{
		Transport: rt,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, plan.Method, plan.URL, nil)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("could not build probe request: %s", scrubErr(scrubber, err))
	}
	req.Header.Set(plan.InjectHeader, injectVal)
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "qits-egress")

	resp, err := client.Do(req)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("upstream probe failed: %s", scrubErr(scrubber, err))
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, probeMaxBodyBytes))
	scrubbedBody := ""
	if len(body) > 0 {
		scrubbedBody = strings.Join(strings.Fields(scrubber.ScrubString(string(body))), " ")
		if len(scrubbedBody) > 160 {
			scrubbedBody = scrubbedBody[:160] + "…"
		}
	}

	accepted := resp.StatusCode >= 200 && resp.StatusCode <= 299
	var expiresAt *time.Time
	if accepted {
		if t, ok := ParseGitHubTokenExpiration(resp.Header.Get("GitHub-Authentication-Token-Expiration")); ok {
			expiresAt = &t
		}
	}

	detail := formatProbeDetail(resp.StatusCode, scrubbedBody)
	return ProbeResult{
		Accepted:   accepted,
		Status:     resp.StatusCode,
		Target:     plan.URL,
		TargetHost: plan.TargetHost,
		Detail:     detail,
		ExpiresAt:  expiresAt,
	}, nil
}

func formatProbeDetail(status int, scrubbedBody string) string {
	switch {
	case status >= 200 && status <= 299:
		return fmt.Sprintf("accepted (HTTP %d)", status)
	case status >= 300 && status <= 399:
		return fmt.Sprintf("redirect refused (HTTP %d)", status)
	case status == http.StatusUnauthorized:
		if scrubbedBody != "" {
			return fmt.Sprintf("refused (HTTP 401): %s", scrubbedBody)
		}
		return "refused (HTTP 401)"
	default:
		if scrubbedBody != "" {
			return fmt.Sprintf("upstream returned HTTP %d: %s", status, scrubbedBody)
		}
		return fmt.Sprintf("upstream returned HTTP %d", status)
	}
}

func scrubErr(s *proxy.Scrubber, err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if s != nil {
		msg = s.ScrubString(msg)
	}
	return msg
}

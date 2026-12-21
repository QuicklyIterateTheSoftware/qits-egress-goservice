package tlsleaf

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
)

// AnchorInfo is one entry returned by GET /certificates/api/anchors (Accept: application/json).
type AnchorInfo struct {
	SHA256  string `json:"sha256"`
	Subject string `json:"subject"`
}

// AnchorsJSON is the JSON response of GET /certificates/api/anchors.
type AnchorsJSON struct {
	Version string       `json:"version"`
	Anchors []AnchorInfo `json:"anchors"`
}

// FetchAnchorsJSON fetches GET <certificatesURL>/api/anchors as JSON with Accept: application/json.
func FetchAnchorsJSON(ctx context.Context, client *http.Client, certificatesURL string, tokens TokenSource) (*AnchorsJSON, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	endpoint := strings.TrimRight(certificatesURL, "/") + "/api/anchors"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if tokens != nil {
		if tok, err := tokens.Token(ctx); err == nil && tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /api/anchors answered %d", res.StatusCode)
	}
	var out AnchorsJSON
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if len(out.Anchors) == 0 {
		return nil, errors.New("no anchors published")
	}
	return &out, nil
}

// SelfCheckOptions configures SelfCheck (interception live proof).
type SelfCheckOptions struct {
	CertificatesURL string
	Tokens          TokenSource
	Client          *http.Client
	ProxyPort       func() int
	Grants          *grants.Index
	Leaves          *Manager
	ApplicationName string
	Timeout         time.Duration
	AnchorsInterval time.Duration
	BackoffMin      time.Duration
	BackoffMax      time.Duration
	Log             *slog.Logger
}

// SelfCheck periodically probes 127.0.0.1:<proxyPort> via CONNECT to prove TLS interception
// uses a leaf chained to a published platform anchor.
type SelfCheck struct {
	opts SelfCheckOptions
}

// NewSelfCheck creates a SelfCheck runner.
func NewSelfCheck(opts SelfCheckOptions) *SelfCheck {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.AnchorsInterval <= 0 {
		opts.AnchorsInterval = 10 * time.Minute
	}
	if opts.BackoffMin <= 0 {
		opts.BackoffMin = 30 * time.Second
	}
	if opts.BackoffMax <= 0 {
		opts.BackoffMax = 10 * time.Minute
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	return &SelfCheck{opts: opts}
}

// ProbeOnce runs one interception self-check against target.
func (s *SelfCheck) ProbeOnce(ctx context.Context, target *grants.CompiledRoute) (leafSerial, issuer string, status int, err error) {
	anchors, err := FetchAnchorsJSON(ctx, s.opts.Client, s.opts.CertificatesURL, s.opts.Tokens)
	if err != nil {
		return "", "", 0, err
	}
	if s.opts.Tokens == nil {
		return "", "", 0, errors.New("no token source")
	}
	tok, err := s.opts.Tokens.Token(ctx)
	if err != nil {
		return "", "", 0, err
	}
	port := s.opts.ProxyPort()
	if port <= 0 {
		return "", "", 0, errors.New("proxy listener not open")
	}
	dialer := &net.Dialer{Timeout: s.opts.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", "", 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.opts.Timeout))

	authority := fmt.Sprintf("%s:%d", target.Host, target.DialPort())
	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\n\r\n",
		authority, authority, tok)
	if _, err := io.WriteString(conn, connectReq); err != nil {
		return "", "", 0, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return "", "", 0, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", resp.StatusCode, fmt.Errorf("CONNECT answered %d", resp.StatusCode)
	}

	// Build anchor digest lookup
	byDigest := make(map[string]AnchorInfo, len(anchors.Anchors))
	for _, a := range anchors.Anchors {
		byDigest[strings.ToLower(strings.TrimSpace(a.SHA256))] = a
	}

	var matchedAnchor AnchorInfo
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         target.Host,
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: true, // Verified strictly against published anchors below (AnchorTrust)
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer certificate")
			}
			parsed := make([]*x509.Certificate, 0, len(rawCerts))
			var root *x509.Certificate
			for _, raw := range rawCerts {
				c, err := x509.ParseCertificate(raw)
				if err != nil {
					return err
				}
				parsed = append(parsed, c)
				sum := sha256.Sum256(raw)
				dig := hex.EncodeToString(sum[:])
				if info, ok := byDigest[dig]; ok && root == nil {
					root = c
					matchedAnchor = info
				}
			}
			if root == nil {
				return errors.New("peer chain contains no published platform anchor")
			}
			roots := x509.NewCertPool()
			roots.AddCert(root)
			inter := x509.NewCertPool()
			for _, c := range parsed[1:] {
				if c != root {
					inter.AddCert(c)
				}
			}
			_, err := parsed[0].Verify(x509.VerifyOptions{
				DNSName:       target.Host,
				Roots:         roots,
				Intermediates: inter,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", "", 0, err
	}
	defer tlsConn.Close()
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		leafSerial = strings.ToLower(state.PeerCertificates[0].SerialNumber.Text(16))
	}

	hostHeader := target.Host
	if target.DialPort() != 443 {
		hostHeader = authority
	}
	headReq := fmt.Sprintf("HEAD /v1/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", hostHeader)
	if _, err := io.WriteString(tlsConn, headReq); err != nil {
		return leafSerial, matchedAnchor.Subject, 0, err
	}
	tbr := bufio.NewReader(tlsConn)
	headResp, err := http.ReadResponse(tbr, &http.Request{Method: http.MethodHead})
	if err != nil {
		return leafSerial, matchedAnchor.Subject, 0, err
	}
	headResp.Body.Close()
	return leafSerial, matchedAnchor.Subject, headResp.StatusCode, nil
}

// Run monitors the grant table and anchors version and runs the self-check when due.
func (s *SelfCheck) Run(ctx context.Context) {
	trigger := make(chan struct{}, 1)
	if s.opts.Grants != nil {
		s.opts.Grants.OnAdopted(func(*grants.Table) {
			select {
			case trigger <- struct{}{}:
			default:
			}
		})
		// A table adopted before this subscription is never announced: check it now.
		if s.opts.Grants.Current() != nil {
			select {
			case trigger <- struct{}{}:
			default:
			}
		}
	}
	ticker := time.NewTicker(s.opts.AnchorsInterval)
	defer ticker.Stop()

	var lastTargetKey string
	var lastAnchorVer string
	failures := 0
	var retryCh <-chan time.Time

	runCheck := func(force bool) {
		if s.opts.Grants == nil {
			return
		}
		target := s.opts.Grants.Current().SelfCheckTarget(s.opts.ApplicationName)
		if target == nil {
			return
		}
		key := fmt.Sprintf("%s:%d", target.Host, target.DialPort())
		if !force && key == lastTargetKey {
			if anchors, err := FetchAnchorsJSON(ctx, s.opts.Client, s.opts.CertificatesURL, s.opts.Tokens); err == nil && anchors.Version == lastAnchorVer {
				return
			}
		}
		if s.opts.Leaves != nil {
			for i := 0; i < 24 && s.opts.Leaves.LeafFor(target.Host) == nil; i++ {
				select {
				case <-ctx.Done():
					return
				case <-time.After(5 * time.Second):
				}
			}
		}
		leafSerial, issuer, status, err := s.ProbeOnce(ctx, target)
		if err != nil {
			failures++
			backoff := s.opts.BackoffMin
			for i := 1; i < failures && backoff < s.opts.BackoffMax; i++ {
				backoff *= 2
				if backoff > s.opts.BackoffMax {
					backoff = s.opts.BackoffMax
				}
			}
			s.opts.Log.Warn("egress tls self-check failed",
				"host", target.Host, "reason", err.Error(), "retryIn", backoff.String())
			retryCh = time.After(backoff)
			return
		}
		failures = 0
		retryCh = nil
		lastTargetKey = key
		if anchors, err := FetchAnchorsJSON(ctx, s.opts.Client, s.opts.CertificatesURL, s.opts.Tokens); err == nil {
			lastAnchorVer = anchors.Version
		}
		s.opts.Log.Info("egress tls self-check ok",
			"host", target.Host, "leafSerial", leafSerial, "issuer", issuer, "status", status)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-trigger:
			runCheck(false)
		case <-ticker.C:
			runCheck(false)
		case <-retryCh:
			runCheck(true)
		}
	}
}

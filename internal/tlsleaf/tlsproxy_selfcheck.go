package tlsleaf

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// ProxySelfCheckOptions configures the 8082 mTLS listener self-check.
type ProxySelfCheckOptions struct {
	Environment     string
	ApplicationName string
	GetWorkloadCert func() *tls.Certificate
	GetAnchorsPEM   func() []byte
	Interval        time.Duration
	Retry           time.Duration
	Timeout         time.Duration
	Log             *slog.Logger
}

// ProxySelfCheck dials 127.0.0.1:<tlsProxyPort> with egress' own workload certificate
// and verifies 403 JSON naming application:<ApplicationName>.
type ProxySelfCheck struct {
	opts ProxySelfCheckOptions
}

// NewProxySelfCheck constructs a ProxySelfCheck.
func NewProxySelfCheck(opts ProxySelfCheckOptions) *ProxySelfCheck {
	if opts.Interval <= 0 {
		opts.Interval = time.Hour
	}
	if opts.Retry <= 0 {
		opts.Retry = time.Minute
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	return &ProxySelfCheck{opts: opts}
}

// ProbeOnce runs one mTLS proxy self-check against port.
func (s *ProxySelfCheck) ProbeOnce(ctx context.Context, port int) (principal, serverSerial, clientSerial string, err error) {
	cert := s.opts.GetWorkloadCert()
	if cert == nil {
		return "", "", "", errors.New("no workload certificate held")
	}
	anchorsPEM := s.opts.GetAnchorsPEM()
	roots := x509.NewCertPool()
	if len(anchorsPEM) == 0 || !roots.AppendCertsFromPEM(anchorsPEM) {
		return "", "", "", errors.New("no platform anchors held")
	}
	alias := s.opts.Environment + "-" + s.opts.ApplicationName
	dialer := &net.Dialer{Timeout: s.opts.Timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", "", "", err
	}
	_ = rawConn.SetDeadline(time.Now().Add(s.opts.Timeout))
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:   alias,
		RootCAs:      roots,
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{"http/1.1"},
	})
	defer tlsConn.Close()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", "", "", err
	}
	st := tlsConn.ConnectionState()
	if len(st.PeerCertificates) > 0 {
		serverSerial = strings.ToLower(st.PeerCertificates[0].SerialNumber.Text(16))
	}
	if cert.Leaf != nil {
		clientSerial = strings.ToLower(cert.Leaf.SerialNumber.Text(16))
	}

	req := fmt.Sprintf("GET /tls-proxy-self-check/ HTTP/1.1\r\nHost: %s:%d\r\nAccept: application/json\r\nConnection: close\r\n\r\n", alias, port)
	if _, err := io.WriteString(tlsConn, req); err != nil {
		return "", serverSerial, clientSerial, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return "", serverSerial, clientSerial, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusForbidden {
		return "", serverSerial, clientSerial, fmt.Errorf("expected 403, got %d", resp.StatusCode)
	}
	var parsed struct {
		Principal string `json:"principal"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", serverSerial, clientSerial, err
	}
	want := "application:" + s.opts.ApplicationName
	if parsed.Principal != want {
		return parsed.Principal, serverSerial, clientSerial, fmt.Errorf("expected principal %s, got %s", want, parsed.Principal)
	}
	return parsed.Principal, serverSerial, clientSerial, nil
}

// Run probes port immediately and then every Interval (or Retry on failure) until ctx is done.
func (s *ProxySelfCheck) Run(ctx context.Context, port int) {
	for {
		principal, serverSerial, clientSerial, err := s.ProbeOnce(ctx, port)
		wait := s.opts.Interval
		if err != nil {
			wait = s.opts.Retry
			s.opts.Log.Warn("egress tls-proxy self-check failed",
				"reason", err.Error(), "retryIn", wait.String())
		} else {
			s.opts.Log.Info("egress tls-proxy self-check ok",
				"principal", principal, "serverSerial", serverSerial, "clientSerial", clientSerial)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

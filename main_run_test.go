package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	"qits.wohlben.eu/qits-integrations-golib/trust"
)

// runTestUnreachable is an https URL nothing answers on: every background fetch fails fast.
const runTestUnreachable = "https://127.0.0.1:1"

// runTestEnv sets the deployer's environment for a run that needs nothing outside the test.
func runTestEnv(t *testing.T, dsn string) *testkit.Idp {
	t.Helper()
	idp := testkit.NewIdp(t)
	for k, v := range map[string]string{
		"QITS_DOMAIN":                              "example.test",
		"QITS_ENVIRONMENT":                         "dev",
		"QITS_RESOURCE_DB_URL":                     dsn,
		"QITS_RESOURCE_IDP_URL":                    idp.URL,
		"QITS_RESOURCE_IDP_CLIENT_ID":              "dev-qits-egress-goservice",
		"QITS_RESOURCE_IDP_CLIENT_SECRET":          "test-secret",
		"QITS_HTTP_ADDR":                           "127.0.0.1:0",
		"QITS_HTTPS_ADDR":                          "127.0.0.1:0",
		"QITS_EGRESS_PROXY_ADDR":                   "127.0.0.1:0",
		"QITS_EGRESS_TLS_ADDR":                     "127.0.0.1:0",
		"QITS_EGRESS_TLS_PROXY_ADDR":               "127.0.0.1:0",
		"QITS_INGRESS_TLS_ENABLED":                 "false",
		"QITS_WORKLOAD_CERTIFICATE_ENABLED":        "false",
		"QITS_EGRESS_TLS_SELF_CHECK_ENABLED":       "false",
		"QITS_EGRESS_TLS_PROXY_ENABLED":            "false",
		"QITS_EGRESS_TLS_PROXY_SELF_CHECK_ENABLED": "false",
		"QITS_EGRESS_SHUTDOWN_DELAY":               "0s",
		"QITS_EGRESS_SHUTDOWN_TIMEOUT":             "2s",
		"QITS_EGRESS_SHUTDOWN_LINGER":              "0s",
		"QITS_EGRESS_CERTIFICATES_URL":             runTestUnreachable + "/certificates",
		"QITS_EGRESS_PROJECTS_URL":                 runTestUnreachable + "/projects",
		"QITS_EGRESS_CLAUDE_TOKEN_URL":             "http://127.0.0.1:1/v1/oauth/token",
		"QITS_TRUST_ANCHORS_URL":                   runTestUnreachable + "/certificates/api/anchors",
		"QITS_WORKLOAD_CERTIFICATE_URL":            runTestUnreachable + "/certificates/api/workload-certificates",
		tlscert.EnvURL:                             runTestUnreachable + "/certificates/api/public-certificate",
		"QITS_TELEMETRY_ENDPOINT":                  "http://127.0.0.1:1/observability/api/otel",
		tlscert.EnvCertFile:                        "",
		tlscert.EnvKeyFile:                         "",
		tlscert.EnvServedHosts:                     "",
	} {
		t.Setenv(k, v)
	}
	return idp
}

type runTestAddrs struct{ plain, secure net.Addr }

// runTestStart runs the service until the test ends and returns its listeners' addresses.
func runTestStart(t *testing.T) runTestAddrs {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	addrs := make(chan runTestAddrs, 1)
	errs := make(chan error, 1)
	go func() {
		errs <- run(ctx, func(plain, secure net.Addr) { addrs <- runTestAddrs{plain, secure} })
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errs:
			if err != nil {
				t.Errorf("run returned an error on shutdown: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Error("run did not shut down")
		}
	})
	select {
	case a := <-addrs:
		return a
	case err := <-errs:
		errs <- err
		t.Fatalf("run exited early: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("run never listened")
	}
	return runTestAddrs{}
}

func runTestErr(t *testing.T) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := run(ctx, func(net.Addr, net.Addr) { t.Error("run must fail before it listens") })
	if err == nil {
		t.Fatal("run must fail")
	}
	return err
}

// runTestCertificate writes a served certificate and key the way the deployer hands them over.
func runTestCertificate(t *testing.T, host string) (certFile, keyFile string) {
	t.Helper()
	ca := testkit.NewTestCA(t)
	leaf, err := ca.Issue(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leaf.Cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Cert.Certificate[0]})
	if err := os.WriteFile(certFile, append(certPEM, ca.CertPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func runTestGet(t *testing.T, client *http.Client, url, host string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode
}

// DirectIngressTest with tls: wildcard: the management listener serves TLS from the handed-over
// certificate, health stays open on both ports, the gate refuses an anonymous API call on both,
// and a TLS request for another name is 421. Every optional background loop (workload
// certificate, TLS self-checks, the 8082 listener) is switched on.
func TestRunServesDirectIngressOverTLS(t *testing.T) {
	const host = "egress.qits.example.test"
	idp := runTestEnv(t, pgtest.DSN(t))
	certFile, keyFile := runTestCertificate(t, host)
	t.Setenv("QITS_INGRESS_TLS_ENABLED", "true")
	t.Setenv(tlscert.EnvCertFile, certFile)
	t.Setenv(tlscert.EnvKeyFile, keyFile)
	t.Setenv(tlscert.EnvServedHosts, host)
	t.Setenv("QITS_WORKLOAD_CERTIFICATE_ENABLED", "true")
	t.Setenv("QITS_EGRESS_TLS_SELF_CHECK_ENABLED", "true")
	t.Setenv("QITS_EGRESS_TLS_PROXY_ENABLED", "true")
	t.Setenv("QITS_EGRESS_TLS_PROXY_SELF_CHECK_ENABLED", "true")

	addrs := runTestStart(t)
	if addrs.secure == nil {
		t.Fatal("a handed-over certificate opens the TLS listener")
	}
	tlsClient := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: host}, //nolint:gosec // the test's own CA
		DisableKeepAlives: true,
	}}
	secure := "https://" + addrs.secure.String()
	plain := "http://" + addrs.plain.String()

	if got := runTestGet(t, tlsClient, secure+"/egress/q/health/live", host); got != http.StatusOK {
		t.Fatalf("TLS live: %d", got)
	}
	if got := runTestGet(t, tlsClient, secure+"/egress/q/health/ready", host); got != http.StatusOK {
		t.Fatalf("TLS ready (database and public certificate): %d", got)
	}
	if got := runTestGet(t, tlsClient, secure+"/egress/q/health/live", "registry.qits.example.test"); got != http.StatusMisdirectedRequest {
		t.Fatalf("a TLS request for another name: %d, want 421", got)
	}
	if got := runTestGet(t, http.DefaultClient, plain+"/egress/q/health/live", "registry.qits.example.test"); got != http.StatusOK {
		t.Fatalf("the plain port answers any name: %d", got)
	}
	for _, base := range []struct {
		client *http.Client
		url    string
	}{{tlsClient, secure}, {http.DefaultClient, plain}} {
		if got := runTestGet(t, base.client, base.url+"/egress/api/grant-table", host); got != http.StatusUnauthorized {
			t.Fatalf("%s: anonymous API call: %d", base.url, got)
		}
	}

	// The configured publisher (dev-qits-deployments-goservice) pushes over TLS, and the
	// adopted table's https hosts become wanted leaves.
	pub := idp.Mint(t, []string{"qits:system", "clients/dev-qits-deployments-goservice"},
		map[string]any{"sub": "dev-qits-deployments-goservice"})
	table := `{"version":7,"routes":[{"principal":"application:qits-dns","name":"hetzner",` +
		`"target":"https://api.hetzner.cloud","secret":"HETZNER_DNS","inject":"bearer","methods":["GET"]}],"refused":[]}`
	req, _ := http.NewRequest(http.MethodPut, secure+"/egress/api/grant-table", strings.NewReader(table))
	req.Host = host
	req.Header.Set("Authorization", "Bearer "+pub)
	req.Header.Set("Content-Type", "application/json")
	res, err := tlsClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("push over TLS: %d", res.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, secure+"/egress/api/grant-table", nil)
	req.Host = host
	req.Header.Set("Authorization", "Bearer "+pub)
	res, err = tlsClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"version":7`) {
		t.Fatalf("read back: %d %s", res.StatusCode, body)
	}

	// The configured credential writer (dev-qits-workspaces-goservice) may write both model
	// logins, the publisher neither.
	writer := idp.Mint(t, []string{"qits:system", "clients/dev-qits-workspaces-goservice"},
		map[string]any{"sub": "dev-qits-workspaces-goservice"})
	for _, path := range []string{"/egress/api/claude-credential", "/egress/api/agy-credential"} {
		for bearer, want := range map[string]int{pub: http.StatusForbidden, writer: http.StatusNoContent} {
			req, _ := http.NewRequest(http.MethodPut, secure+path+"?mode=replace",
				strings.NewReader(`{"accessToken":"test-access","refreshToken":"test-refresh","expiresAt":4102444800000}`))
			req.Host = host
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("Content-Type", "application/json")
			res, err := tlsClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != want {
				t.Errorf("PUT %s: %d, want %d", path, res.StatusCode, want)
			}
		}
	}
}

// NativeConfigResolutionTest.theSettingTurnsAllOfDirectIngressOff and
// withoutTheCertificateNothingOfDirectIngressIsOn: no TLS listener either way.
func TestRunWithoutDirectIngressOpensNoTLSListener(t *testing.T) {
	dsn := pgtest.DSN(t)
	for name, setup := range map[string]func(){
		"setting off": func() {
			certFile, keyFile := runTestCertificate(t, "egress.qits.example.test")
			t.Setenv("QITS_INGRESS_TLS_ENABLED", "false")
			t.Setenv(tlscert.EnvCertFile, certFile)
			t.Setenv(tlscert.EnvKeyFile, keyFile)
		},
		"no certificate files": func() {
			t.Setenv("QITS_INGRESS_TLS_ENABLED", "true")
		},
	} {
		t.Run(name, func(t *testing.T) {
			runTestEnv(t, dsn)
			setup()
			addrs := runTestStart(t)
			if addrs.secure != nil {
				t.Fatalf("a TLS listener at %v", addrs.secure)
			}
			if got := runTestGet(t, http.DefaultClient, "http://"+addrs.plain.String()+"/egress/q/health/ready", ""); got != http.StatusOK {
				t.Fatalf("ready: %d", got)
			}
		})
	}
}

func TestRunRefusesToStart(t *testing.T) {
	dsn := pgtest.DSN(t)
	certFile, _ := runTestCertificate(t, "egress.qits.example.test")
	cases := []struct {
		name  string
		setup func(t *testing.T)
		want  string
	}{
		{"missing configuration", func(t *testing.T) { t.Setenv("QITS_DOMAIN", "") }, "missing required environment variables"},
		{"half a certificate pair", func(t *testing.T) {
			t.Setenv("QITS_INGRESS_TLS_ENABLED", "true")
			t.Setenv(tlscert.EnvCertFile, certFile)
		}, "half a certificate pair"},
		{"unusable database URL", func(t *testing.T) { t.Setenv("QITS_RESOURCE_DB_URL", "mysql://localhost/egress") }, "jdbc:postgresql://"},
		{"proxy cannot start", func(t *testing.T) { t.Setenv("QITS_EGRESS_TLS_ADDR", "0.0.0.0:0") }, "loopback"},
		{"management port cannot bind", func(t *testing.T) { t.Setenv("QITS_HTTP_ADDR", "127.0.0.1:-1") }, "invalid port"},
		{"TLS port cannot bind", func(t *testing.T) {
			c, k := runTestCertificate(t, "egress.qits.example.test")
			t.Setenv("QITS_INGRESS_TLS_ENABLED", "true")
			t.Setenv(tlscert.EnvCertFile, c)
			t.Setenv(tlscert.EnvKeyFile, k)
			t.Setenv("QITS_HTTPS_ADDR", "127.0.0.1:-1")
		}, "invalid port"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			runTestEnv(t, dsn)
			c.setup(t)
			if err := runTestErr(t); !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not mention %q", err, c.want)
			}
		})
	}
}

// A schema whose tables are not the migrations' own makes the migration, and so the start, fail.
func TestRunFailsWhenTheSchemaCannotBeMigrated(t *testing.T) {
	dsn := pgtest.DSN(t)
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "run_conflict_" + hex.EncodeToString(b)
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "drop schema "+schema+" cascade")
		admin.Close()
	})
	for _, s := range []string{"create schema " + schema, "create table " + schema + ".egress_grant_table (x int)"} {
		if _, err := admin.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	runTestEnv(t, dsn+"&currentSchema="+schema)
	if err := runTestErr(t); !strings.Contains(err.Error(), "egress_grant_table") {
		t.Fatalf("migration error: %v", err)
	}
}

func TestWorkloadAdapter(t *testing.T) {
	var none workloadAdapter
	if none.CurrentCert() != nil || none.PlatformAnchorsPEM() != nil {
		t.Fatal("an adapter without workload or anchors holds nothing")
	}
	held := workloadAdapter{workload: &trust.Workload{}, anchors: trust.NewAnchors(runTestUnreachable, nil)}
	if held.CurrentCert() != nil {
		t.Fatal("a workload that never fetched holds no certificate")
	}
	if pem := held.PlatformAnchorsPEM(); len(pem) != 0 {
		t.Fatalf("anchors that never fetched hold no PEM: %q", pem)
	}
}

// runTestHandler records what reaches it and can fail or be disabled.
type runTestHandler struct {
	enabled bool
	fail    error
	out     *bytes.Buffer
	attrs   []slog.Attr
	group   string
}

func (h *runTestHandler) Enabled(context.Context, slog.Level) bool { return h.enabled }
func (h *runTestHandler) Handle(_ context.Context, r slog.Record) error {
	h.out.WriteString(h.group + r.Message)
	for _, a := range h.attrs {
		h.out.WriteString(" " + a.String())
	}
	h.out.WriteString("\n")
	return h.fail
}
func (h *runTestHandler) WithAttrs(as []slog.Attr) slog.Handler {
	c := *h
	c.attrs = append(append([]slog.Attr(nil), h.attrs...), as...)
	return &c
}
func (h *runTestHandler) WithGroup(name string) slog.Handler {
	c := *h
	c.group = h.group + name + "."
	return &c
}

func TestFanoutHandlerWritesEveryEnabledHandler(t *testing.T) {
	var a, b, off bytes.Buffer
	boom := errors.New("boom")
	f := fanoutHandler{handlers: []slog.Handler{
		&runTestHandler{enabled: true, out: &a},
		&runTestHandler{enabled: true, out: &b, fail: boom},
		&runTestHandler{enabled: false, out: &off},
	}}
	if !f.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("enabled when any handler is")
	}
	log := slog.New(f).WithGroup("g").With("k", "v")
	log.Info("hello")
	if a.String() != "g.hello k=v\n" || b.String() != "g.hello k=v\n" || off.Len() != 0 {
		t.Fatalf("a=%q b=%q off=%q", a.String(), b.String(), off.String())
	}
	if err := f.Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelInfo, "x", 0)); !errors.Is(err, boom) {
		t.Fatalf("a handler's error is returned: %v", err)
	}
	none := fanoutHandler{handlers: []slog.Handler{&runTestHandler{out: &off}}}
	if none.Enabled(context.Background(), slog.LevelError) {
		t.Fatal("disabled when every handler is")
	}
}

func TestNewLoggerWritesTextAndFansOutWhenExporting(t *testing.T) {
	var out bytes.Buffer
	newLogger("plain", false, &out).Info("only text", "k", 1)
	if !strings.Contains(out.String(), "msg=\"only text\" k=1") {
		t.Fatalf("text: %q", out.String())
	}
	out.Reset()
	l := newLogger("exported", true, &out)
	if _, ok := l.Handler().(fanoutHandler); !ok {
		t.Fatalf("an exporting logger fans out: %T", l.Handler())
	}
	l.Debug("below INFO")
	l.Info("to both")
	if strings.Contains(out.String(), "below INFO") || !strings.Contains(out.String(), "to both") {
		t.Fatalf("INFO and up reach stderr: %q", out.String())
	}
}

// main runs the service until SIGTERM and returns without exiting when it shut down cleanly.
// Its logs go to os.Stderr, which the test reads to learn when the signal handler is in place.
func TestMainStopsCleanlyOnSIGTERM(t *testing.T) {
	runTestEnv(t, pgtest.DSN(t))
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = saved })

	listening := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(r)
		seen := false
		for sc.Scan() {
			if !seen && strings.Contains(sc.Text(), "qits-egress-goservice listening") {
				seen = true
				close(listening)
			}
		}
	}()
	done := make(chan struct{})
	go func() {
		main()
		close(done)
	}()
	select {
	case <-listening:
	case <-done:
		t.Fatal("main returned before it listened")
	case <-time.After(20 * time.Second):
		t.Fatal("main never listened")
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("main did not stop on SIGTERM")
	}
	os.Stderr = saved
	w.Close()
}

package main

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestRunBootsAndServesHealth(t *testing.T) {
	dsn := pgtest.DSN(t)
	idp := testkit.NewIdp(t)

	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_ENVIRONMENT", "dev")
	t.Setenv("QITS_RESOURCE_DB_URL", dsn)
	t.Setenv("QITS_RESOURCE_IDP_URL", idp.URL)
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_ID", "dev-qits-egress-goservice")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_SECRET", "test-secret")
	t.Setenv("QITS_HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_EGRESS_PROXY_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_EGRESS_TLS_ADDR", "127.0.0.1:0")
	t.Setenv("QITS_INGRESS_TLS_ENABLED", "false")
	t.Setenv("QITS_WORKLOAD_CERTIFICATE_ENABLED", "false")
	t.Setenv("QITS_EGRESS_TLS_SELF_CHECK_ENABLED", "false")
	t.Setenv("QITS_EGRESS_TLS_PROXY_ENABLED", "false")
	t.Setenv("QITS_EGRESS_TLS_PROXY_SELF_CHECK_ENABLED", "false")
	t.Setenv("QITS_EGRESS_SHUTDOWN_DELAY", "0s")
	t.Setenv("QITS_EGRESS_SHUTDOWN_TIMEOUT", "2s")
	t.Setenv("QITS_EGRESS_SHUTDOWN_LINGER", "0s")
	t.Setenv("QITS_EGRESS_JAVA_ORIGIN", "off")
	t.Setenv("QITS_EGRESS_JAVA_PROXY_ORIGIN", "off")
	t.Setenv("QITS_TELEMETRY_ENDPOINT", "")

	ctx, cancel := context.WithCancel(context.Background())
	addrCh := make(chan net.Addr, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, func(plain, _ net.Addr) {
			addrCh <- plain
		})
	}()

	var addr net.Addr
	select {
	case addr = <-addrCh:
	case err := <-errCh:
		t.Fatalf("run exited early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for server to listen")
	}

	res, err := http.Get("http://" + addr.String() + "/egress/q/health/ready")
	if err != nil {
		t.Fatalf("health check failed: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected health 200, got %d", res.StatusCode)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("run returned error on shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown")
	}
}

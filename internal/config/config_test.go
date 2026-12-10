package config

import (
	"testing"
	"time"
)

func TestLoadDefaultsAndOverrides(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_RESOURCE_DB_URL", "jdbc:postgresql://localhost:5432/egress")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_ID", "dev-qits-egress-goservice")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_SECRET", "s3cr3t")
	t.Setenv("QITS_ENVIRONMENT", "dev")
	t.Setenv("QITS_EGRESS_JAVA_ORIGIN", "")
	t.Setenv("QITS_EGRESS_JAVA_PROXY_ORIGIN", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Addr != ":8080" || cfg.TLSAddr != ":443" || cfg.ProxyAddr != ":8081" || cfg.TLSProxyAddr != ":8082" {
		t.Fatalf("unexpected listen addrs: %+v", cfg)
	}
	if cfg.InterceptionAddr != "127.0.0.1:8443" {
		t.Fatalf("expected loopback interception addr, got %q", cfg.InterceptionAddr)
	}
	if cfg.GrantTablePublisher != "dev-qits-deployments" {
		t.Fatalf("unexpected publisher: %q", cfg.GrantTablePublisher)
	}
	if cfg.JavaManagementOrigin != "http://dev-qits-egress:8080" || cfg.JavaProxyOrigin != "http://dev-qits-egress:8081" {
		t.Fatalf("unexpected java cutover defaults: mgmt=%q proxy=%q", cfg.JavaManagementOrigin, cfg.JavaProxyOrigin)
	}
	if cfg.ShutdownDelay != 10*time.Second || cfg.ShutdownTimeout != 5*time.Minute || cfg.ShutdownLinger != 10*time.Second {
		t.Fatalf("unexpected shutdown defaults: %+v", cfg)
	}

	t.Setenv("QITS_EGRESS_JAVA_ORIGIN", "off")
	t.Setenv("QITS_EGRESS_JAVA_PROXY_ORIGIN", "OFF")
	t.Setenv("QITS_EGRESS_PASSTHROUGH_CONNECT_PORTS", "443,8443")
	cfg2, err := Load()
	if err != nil {
		t.Fatalf("Load override failed: %v", err)
	}
	if cfg2.JavaManagementOrigin != "" || cfg2.JavaProxyOrigin != "" {
		t.Fatalf("expected off to disable java origins, got %q / %q", cfg2.JavaManagementOrigin, cfg2.JavaProxyOrigin)
	}
	if len(cfg2.PassthroughConnectPorts) != 2 || cfg2.PassthroughConnectPorts[1] != 8443 {
		t.Fatalf("unexpected connect ports: %v", cfg2.PassthroughConnectPorts)
	}
}

func TestLoadMissingRequired(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "")
	t.Setenv("QITS_RESOURCE_DB_URL", "")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_ID", "")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_SECRET", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for missing required env vars")
	}
}

func TestLoadInvalidDurationAndPort(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_RESOURCE_DB_URL", "jdbc:postgresql://localhost:5432/egress")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_ID", "id")
	t.Setenv("QITS_RESOURCE_IDP_CLIENT_SECRET", "sec")
	t.Setenv("QITS_EGRESS_GRANTS_REFRESH", "notaduration")
	t.Setenv("QITS_EGRESS_PASSTHROUGH_HTTP_PORTS", "99999")
	if _, err := Load(); err == nil {
		t.Fatal("expected validation error")
	}
}

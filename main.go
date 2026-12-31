// Command qits-egress-goservice is the platform's egress gateway in Go,
// replacing the native Quarkus qits-egress-service (qits-3709).
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"qits.wohlben.eu/qits-egress-goservice/internal/agy"
	"qits.wohlben.eu/qits-egress-goservice/internal/api"
	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/config"
	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/identity"
	"qits.wohlben.eu/qits-egress-goservice/internal/ingress"
	"qits.wohlben.eu/qits-egress-goservice/internal/peers"
	"qits.wohlben.eu/qits-egress-goservice/internal/proxy"
	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
	"qits.wohlben.eu/qits-egress-goservice/internal/secrets"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/tlsleaf"
	"qits.wohlben.eu/qits-egress-goservice/migrations"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/telemetry"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	"qits.wohlben.eu/qits-integrations-golib/tlsserve"
	"qits.wohlben.eu/qits-integrations-golib/trust"
)

// Publisher names this service in its logs.
const Publisher = "qits-egress-goservice"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := run(ctx, nil)
	stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "qits-egress-goservice stopped: %v\n", err)
		os.Exit(1)
	}
}

type workloadAdapter struct {
	workload *trust.Workload
	anchors  *trust.Anchors
}

func (a *workloadAdapter) CurrentCert() *tls.Certificate {
	if a.workload == nil {
		return nil
	}
	return a.workload.Current()
}

func (a *workloadAdapter) PlatformAnchorsPEM() []byte {
	if a.anchors == nil {
		return nil
	}
	return a.anchors.PEM()
}

func run(ctx context.Context, listening func(plain, secure net.Addr)) (err error) {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	tokens, err := auth.FromEnv()
	if err != nil {
		return err
	}
	certificate, err := certificateFromEnv(cfg, tokens)
	if err != nil {
		return err
	}
	shutdownTelemetry, err := telemetry.Setup(ctx, telemetry.Options{Tokens: tokens})
	exporting := true
	switch {
	case errors.Is(err, telemetry.ErrNoEndpoint):
		shutdownTelemetry, exporting = func(context.Context) error { return nil }, false
	case err != nil:
		return err
	}
	defer shutdownTelemetry(context.Background())

	log := newLogger(Publisher, exporting, os.Stderr)
	auditLog := newLogger(proxy.AuditLoggerName, exporting, os.Stderr)
	tlsLog := newLogger("eu.wohlben.qits.egress.tls", exporting, os.Stderr)
	slog.SetDefault(log)
	defer func() {
		if err != nil {
			log.Error("qits-egress-goservice stopped", "error", err)
		}
	}()

	pool, err := db.OpenFromEnv(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	pool.Patience = cfg.DBRetryDeadline
	if _, err := migrations.Apply(ctx, pool); err != nil {
		return err
	}

	repo := store.NewRepository(pool)

	bgCtx, bgCancel := context.WithCancel(ctx)
	defer bgCancel()

	// Platform CA anchors & workload certificate (for 8082 mTLS listener and self-check).
	var anchors *trust.Anchors
	var workload *trust.Workload
	var wlAdapter proxy.WorkloadCertProvider
	if cfg.WorkloadCertEnabled {
		anchors = trust.NewAnchors(trust.AnchorsURL(), tokens)
		go anchors.Run(bgCtx, 0, 0)
		workload = &trust.Workload{
			URL:    trust.WorkloadURL(),
			Tokens: tokens,
		}
		go workload.Run(bgCtx)
		wlAdapter = &workloadAdapter{workload: workload, anchors: anchors}
	}

	grantIdx := grants.NewIndex(grants.Options{
		Repo:           repo,
		PlatformOrigin: cfg.PlatformOrigin,
		AllowPlainHTTP: cfg.AllowPlainHTTP,
		RefreshEvery:   cfg.GrantsRefresh,
		Log:            log,
	})

	secretRegistry := secretreg.NewRegistry()

	claudeHosts := proxy.NewClaudeHosts(cfg.ClaudeHosts)
	claudeEndpoint := &claude.TokenEndpoint{
		URL:      cfg.ClaudeTokenURL,
		ClientID: cfg.ClaudeClientID,
		Timeout:  cfg.ClaudeTimeout,
	}
	claudeCreds := claude.NewCredentials(claude.Options{
		Repo:          repo,
		Endpoint:      claudeEndpoint,
		RefreshCheck:  cfg.ClaudeRefreshCheck,
		RefreshMargin: cfg.ClaudeRefreshMargin,
		RereadEvery:   cfg.ClaudeReread,
		Log:           log,
	})
	claudeCredsHandle := secretreg.Register(
		secretRegistry,
		claudeCreds,
		claude.NewSecretProvider(claudeCreds, claudeHosts.Hosts(), cfg.SecretExpiryWarning),
	)
	claudeQuotas := claude.NewQuotaTracker(claude.QuotaOptions{
		Creds:   claudeCredsHandle,
		Timeout: cfg.ClaudeTimeout,
		Log:     log,
	})

	agyHosts := proxy.NewAgyHosts(cfg.AgyHosts)
	agyClientCreds := agy.NewClientCredentials(cfg.AgyClientID, cfg.AgyClientSecret)
	agyClientHandle := secretreg.Register(
		secretRegistry,
		agyClientCreds,
		agy.NewClientSecretProvider(agyClientCreds, cfg.ApplicationName, cfg.Environment),
	)
	agyEndpoint := &agy.TokenEndpoint{
		URL:         cfg.AgyTokenURL,
		Credentials: agyClientHandle,
		Timeout:     cfg.AgyTimeout,
	}
	agyCreds := agy.NewCredentials(agy.Options{
		Repo:          repo,
		Endpoint:      agyEndpoint,
		RefreshCheck:  cfg.AgyRefreshCheck,
		RefreshMargin: cfg.AgyRefreshMargin,
		RereadEvery:   cfg.AgyReread,
		Log:           log,
	})
	agyCredsHandle := secretreg.Register(
		secretRegistry,
		agyCreds,
		agy.NewSecretProvider(agyCreds, agyHosts.Hosts()),
	)

	leafDoor := &tlsleaf.Door{
		CertificatesURL: cfg.CertificatesURL,
		Tokens:          tokens,
		Timeout:         cfg.LeafTimeout,
	}
	leafMgr := tlsleaf.NewManager(tlsleaf.ManagerOptions{
		Issuer:        leafDoor,
		RenewFraction: cfg.LeafRenewFraction,
		Concurrency:   cfg.LeafConcurrency,
		BackoffMin:    cfg.LeafBackoffMin,
		BackoffMax:    cfg.LeafBackoffMax,
		InlineTimeout: cfg.LeafTimeout,
		CheckInterval: cfg.LeafCheckInterval,
		Log:           tlsLog,
	})
	updateWantedLeaves := func(tbl *grants.Table) {
		wanted := append([]string(nil), claudeHosts.Hosts()...)
		wanted = append(wanted, agyHosts.Hosts()...)
		if tbl != nil {
			wanted = append(wanted, tbl.HTTPSHosts()...)
		}
		leafMgr.Want(wanted)
	}
	updateWantedLeaves(nil)
	grantIdx.OnAdopted(updateWantedLeaves)

	validator := &auth.Validator{
		IdpURL:     cfg.IdpURL,
		Leeway:     cfg.ClockSkew,
		MinRefresh: cfg.JWKSRefreshCooldown,
	}
	normalizer := &auth.Normalizer{
		Validator: validator,
		Client:    tokens,
		IdpURL:    cfg.IdpURL,
		Domain:    cfg.Domain,
		TokenTTL:  cfg.TokenCacheTTL,
		CacheSize: 4096,
		Log:       log,
	}
	callerID := identity.NewCallerIdentity(normalizer, cfg.Environment)
	platformBearers := identity.NewPlatformBearers(identity.PlatformBearersOptions{
		IdpURL:       cfg.IdpURL,
		ClientID:     cfg.IdpClientID,
		ClientSecret: cfg.IdpClientSecret,
		Timeout:      cfg.IdpTimeout,
	})

	forwards := proxy.NewForwardedCallers()
	voiceMediaHub := &proxy.VoiceMediaHub{
		Repo:      repo,
		MediaPort: cfg.VoiceMediaPort,
	}
	secretStore := proxy.LoadSecretsFromEnv()
	projectsClient := &peers.ProjectsClient{
		BaseURL: cfg.ProjectsURL,
		Tokens:  tokens,
	}
	secretMgr := secrets.NewManager(secrets.ManagerOptions{
		Repo:                   repo,
		Grants:                 grantIdx,
		Secrets:                secretStore,
		Prober:                 secrets.NewProber(nil),
		Desk:                   projectsClient,
		Domain:                 cfg.Domain,
		DefaultProject:         cfg.SecretIssuesProject,
		IssuesEnabled:          cfg.SecretIssuesEnabled,
		RefusedThreshold:       cfg.SecretRefusedThreshold,
		ConfirmWindow:          cfg.SecretIssueConfirm,
		ExpiryWarning:          cfg.SecretExpiryWarning,
		SweepInterval:          cfg.SecretIssuesSweep,
		OpenIssueProbeInterval: cfg.SecretOpenIssueProbe,
		Log:                    log,
	})
	secretsHandle := secretreg.Register(secretRegistry, secretStore, secretMgr)
	grantIdx.OnAdopted(func(tbl *grants.Table) {
		go secretMgr.SyncTable(bgCtx, tbl)
	})

	passthrough := proxy.NewPassthrough(
		cfg.PassthroughEnabled,
		cfg.PassthroughConnectPorts,
		cfg.PassthroughHTTPPorts,
		cfg.PassthroughPlatformDom,
		nil,
	).WithPublicIngress(cfg.PassthroughPublicDom, cfg.PassthroughPublicPorts)

	egressProxy := proxy.New(proxy.Options{
		Grants:           grantIdx,
		Identity:         callerID,
		PlatformBearers:  platformBearers,
		Secrets:          secretsHandle,
		SecretObserver:   secretMgr.Observer(),
		Leaves:           leafMgr,
		ClaudeHosts:      claudeHosts,
		ClaudeCreds:      claudeCredsHandle,
		ClaudeQuotas:     claudeQuotas,
		AgyHosts:         agyHosts,
		AgyCreds:         agyCredsHandle,
		Passthrough:      passthrough,
		Forwards:         forwards,
		VoiceMedia:       voiceMediaHub,
		ProxyAddr:        cfg.ProxyAddr,
		InterceptionAddr: cfg.InterceptionAddr,
		TLSProxyEnabled:  cfg.TLSProxyEnabled,
		TLSProxyAddr:     cfg.TLSProxyAddr,
		TLSProxyCheck:    cfg.TLSProxyOpenCheck,
		WorkloadTLS:      wlAdapter,
		AuditLogger:      auditLog,
		Log:              log,
	})
	if err := egressProxy.Start(bgCtx); err != nil {
		return err
	}

	// Background sync loops (never gate readiness)
	go grantIdx.Run(bgCtx)
	go claudeCreds.Run(bgCtx)
	go agyCreds.Run(bgCtx)
	go leafMgr.Run(bgCtx)
	go secretMgr.Run(bgCtx)

	if cfg.TLSSelfCheckEnabled {
		sc := tlsleaf.NewSelfCheck(tlsleaf.SelfCheckOptions{
			CertificatesURL: cfg.CertificatesURL,
			Tokens:          tokens,
			ProxyPort:       egressProxy.ProxyPort,
			Grants:          grantIdx,
			Leaves:          leafMgr,
			ApplicationName: cfg.ApplicationName,
			Timeout:         cfg.LeafTimeout,
			AnchorsInterval: cfg.TLSSelfCheckAnchorsEvery,
			BackoffMin:      cfg.LeafBackoffMin,
			BackoffMax:      cfg.LeafBackoffMax,
			Log:             tlsLog,
		})
		go sc.Run(bgCtx)
	}
	if cfg.TLSProxySelfCheck && wlAdapter != nil {
		psc := tlsleaf.NewProxySelfCheck(tlsleaf.ProxySelfCheckOptions{
			Environment:     cfg.Environment,
			ApplicationName: cfg.ApplicationName,
			GetWorkloadCert: wlAdapter.CurrentCert,
			GetAnchorsPEM:   wlAdapter.PlatformAnchorsPEM,
			Interval:        cfg.TLSProxySelfInterval,
			Retry:           cfg.TLSProxySelfRetry,
			Timeout:         cfg.LeafTimeout,
			Log:             tlsLog,
		})
		egressProxy.OnTLSProxyOpen(func(port int) {
			go psc.Run(bgCtx, port)
		})
	}

	forwardDoor := &proxy.ForwardDoor{
		Identity:    callerID,
		Forwards:    forwards,
		InFlight:    egressProxy.InFlight(),
		ProxyPort:   egressProxy.ProxyPort,
		AuditLogger: auditLog,
	}
	voiceMediaDoor := &proxy.VoiceMediaDoor{
		Identity:    callerID,
		Hub:         voiceMediaHub,
		InFlight:    egressProxy.InFlight(),
		AuditLogger: auditLog,
		Log:         log,
	}

	var probes health.Registry
	probes.AddReadiness("database", pool.Ping)
	if certificate != nil {
		probes.AddReadiness("public-certificate", func(context.Context) error {
			if !certificate.Ready() {
				return errors.New("no public certificate yet")
			}
			return nil
		})
	}

	appHandler := api.New(api.Handler{
		Repo:             repo,
		Grants:           grantIdx,
		ClaudeCreds:      claudeCreds,
		ClaudeQuotas:     claudeQuotas,
		AgyCreds:         agyCreds,
		Secrets:          secretMgr,
		SecretRegistry:   secretRegistry,
		ForwardDoor:      forwardDoor,
		VoiceMediaDoor:   voiceMediaDoor,
		Validator:        validator,
		Probes:           &probes,
		Publisher:        cfg.GrantTablePublisher,
		CredentialWriter: cfg.CredentialWriter,
		Environment:      cfg.Environment,
		Log:              log,
	})
	handler := ingress.Wrap(appHandler, ingress.Options{
		Gate:   normalizer,
		CORS:   cfg.IngressCORS,
		Domain: cfg.Domain,
	})

	plain, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		egressProxy.Close()
		return err
	}
	sd := cfg.ShutdownDelay
	if sd <= 0 {
		sd = -1
	}
	opts := tlsserve.Options{
		PlainListener: plain,
		Log:           log,
		Linger:        cfg.ShutdownLinger,
		ShutdownDelay: sd,
	}
	var secure net.Addr
	if certificate != nil {
		tl, err := net.Listen("tcp", cfg.TLSAddr)
		if err != nil {
			plain.Close()
			egressProxy.Close()
			return err
		}
		opts.Source, opts.TLSListener, secure = certificate, tl, tl.Addr()
	}
	log.Info("qits-egress-goservice listening",
		"addr", plain.Addr().String(),
		"tls", secure != nil,
		"proxyPort", egressProxy.ProxyPort(),
		"interceptionPort", egressProxy.InterceptionPort(),
	)
	if listening != nil {
		listening(plain.Addr(), secure)
	}

	// Serve management listener until ctx is canceled, then drain proxy listeners gracefully.
	serveErr := tlsserve.Serve(ctx, handler, opts)
	egressProxy.Drain(0, cfg.ShutdownTimeout, cfg.ShutdownLinger)
	return serveErr
}

func certificateFromEnv(cfg config.Config, tokens tlscert.TokenSource) (*tlscert.Holder, error) {
	if !cfg.IngressTLS {
		return nil, nil
	}
	if strings.TrimSpace(os.Getenv(tlscert.EnvCertFile)) == "" && strings.TrimSpace(os.Getenv(tlscert.EnvKeyFile)) == "" {
		return nil, nil
	}
	return tlscert.New(tlscert.Options{Tokens: tokens})
}

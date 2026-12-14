// Package main is the entry point for the OCIDex server.
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"go.opentelemetry.io/otel/metric"

	"github.com/pfenerty/ocidex/db"
	"github.com/pfenerty/ocidex/internal/api"
	"github.com/pfenerty/ocidex/internal/audit"
	"github.com/pfenerty/ocidex/internal/auth"
	"github.com/pfenerty/ocidex/internal/config"
	"github.com/pfenerty/ocidex/internal/dbaudit"
	"github.com/pfenerty/ocidex/internal/enrichment"
	"github.com/pfenerty/ocidex/internal/enrichment/ocivalidate"
	"github.com/pfenerty/ocidex/internal/event"
	"github.com/pfenerty/ocidex/internal/extension"
	"github.com/pfenerty/ocidex/internal/metrics"
	natspkg "github.com/pfenerty/ocidex/internal/nats"
	"github.com/pfenerty/ocidex/internal/repository"
	"github.com/pfenerty/ocidex/internal/scanner"
	"github.com/pfenerty/ocidex/internal/secretbox"
	"github.com/pfenerty/ocidex/internal/service"
	"github.com/pfenerty/ocidex/internal/tracing"
	"github.com/pfenerty/ocidex/internal/version"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--version", "-version", "version":
			fmt.Printf("ocidex %s\n", version.String())
			return
		case "migrate":
			if err := runMigrate(os.Args[2:]); err != nil {
				slog.Error("migrate failed", "err", err)
				os.Exit(1)
			}
			return
		}
	}
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// logStartup records the configuration an operator most needs to see at boot.
func logStartup(cfg *config.Config) {
	slog.Info("starting ocidex",
		"port", cfg.Port,
		"environment", cfg.Environment,
		"log_level", cfg.LogLevel,
	)
	if cfg.SecretBox == nil {
		slog.Warn("DATA_ENCRYPTION_KEYS is not set: registry credentials are stored in plaintext (ADR-051)")
	}
}

func run() error {
	// Load configuration.
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	// Initialize structured logging.
	slog.SetDefault(slog.New(tracing.LogHandler(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: cfg.SlogLevel(),
	}))))
	logStartup(cfg)
	config.WarnDeprecated()

	ctx := context.Background()

	providers, err := buildIdentityProviders(ctx, cfg)
	if err != nil {
		return err
	}

	pool, bgPool, err := setupDatabase(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	defer bgPool.Close()

	natsClient, err := setupNATSClient(cfg)
	if err != nil {
		return err
	}
	if natsClient != nil {
		defer natsClient.Close()
	}

	logger := slog.Default()
	bus := event.NewBus(logger)
	reg := extension.NewManager(bus, logger)

	svcs := newServices(cfg, pool, bgPool, bus, providers)

	setupOptionalExts(cfg, reg, natsClient, logger)

	scanSubmitter := setupScannerExt(cfg, pool, bus, reg, natsClient, logger, svcs.jobs)
	adhocWalks := scanner.NewAdhocWalks(adhocWalkConcurrency, adhocWalkTimeout, logger)
	reg.Register(adhocWalks)
	// Its own coordinator, so a burst of cluster snapshots can't hold up a
	// registry scan someone just clicked, or the reverse.
	clusterIngests := scanner.NewAdhocWalks(clusterIngestConcurrency, clusterIngestTimeout, logger).Named("cluster-ingests")
	reg.Register(clusterIngests)
	setupEnrichmentSubmitter(cfg, reg, natsClient, logger)

	if err := reg.InitAll(); err != nil {
		return fmt.Errorf("initializing extensions: %w", err)
	}

	tracerProvider, stopTracing := tracing.Start(ctx, "ocidex-api")
	defer stopTracing()
	meterProvider, stopMetrics := setupMetrics(ctx, cfg, pool, bgPool, natsClient, svcs.registries, svcs.clusters)
	defer stopMetrics()

	handler := newAPIHandler(cfg, pool, scanSubmitter, svcs).
		WithMeterProvider(meterProvider).
		WithTracerProvider(tracerProvider).
		WithAdhocWalks(adhocWalks).
		WithClusterIngests(clusterIngests)
	router := api.NewRouter(handler, cfg.CORSAllowedOrigins, cfg.FrontendURL, cfg.APIBaseURL)

	extCtx, extCancel := context.WithCancel(context.Background())
	defer extCancel()
	if err := reg.StartAll(extCtx); err != nil {
		return fmt.Errorf("starting extensions: %w", err)
	}

	startBackgroundJobs(extCtx, backgroundDeps{
		cfg: cfg, pool: pool, bgPool: bgPool, bus: bus, natsClient: natsClient,
		scans: scanSubmitter, svcs: svcs, meters: meterProvider, logger: logger,
	})

	return serveAndShutdown(cfg, router, extCancel, reg)
}

// apiServices are the services the API process builds once and shares
// between the HTTP handler and its background work.
type apiServices struct {
	sboms      service.SBOMService
	search     service.SearchService
	auth       service.AuthService
	registries service.RegistryService
	namespaces service.NamespaceService
	sources    service.SourceService
	jobs       service.JobService
	enrichJobs service.EnrichJobService
	watches    service.WatchService
	clusters   service.ClusterService
	approvals  service.ApprovalService
	activity   service.KeyActivityService
	quotas     service.QuotaService
}

func newServices(cfg *config.Config, pool, bgPool *pgxpool.Pool, bus *event.Bus, providers []auth.Provider) apiServices {
	registrySvc := service.NewRegistryService(pool, cfg.SecretBox)
	namespaceSvc := service.NewNamespaceService(pool)
	sourceSvc := service.NewSourceService(pool)
	insecureResolver := service.BuildInsecureHostLookup(registrySvc)
	var ociValidator service.DigestValidator
	if !cfg.DevSkipDigestValidation {
		ociValidator = ocivalidate.NewValidator(
			ocivalidate.WithInsecureResolver(insecureResolver),
			ocivalidate.WithEgress(cfg.EgressPolicy),
		)
	}
	sbomSvc := service.NewSBOMService(pool, bus, ociValidator)
	searchSvc := service.NewSearchService(pool, service.WithWarmDB(bgPool), service.WithFeatured(cfg.DiscoverFeatured))
	authSvc := service.NewAuthService(pool, cfg, bus, providers)
	jobSvc := service.NewJobService(pool, cfg.SecretBox)
	// The API enqueues and administers enrichment jobs but never claims one, so
	// the ClaimNext partition name is empty (see NewEnrichJobService).
	enrichJobSvc := service.NewEnrichJobService(pool, "")
	watchSvc := service.NewWatchService(pool)
	clusterSvc := service.NewClusterService(pool, cfg.SecretBox)
	return apiServices{
		sboms: sbomSvc, search: searchSvc, auth: authSvc, registries: registrySvc,
		namespaces: namespaceSvc, sources: sourceSvc, jobs: jobSvc, enrichJobs: enrichJobSvc,
		watches: watchSvc, clusters: clusterSvc,
		approvals: service.NewApprovalService(pool, bus),
		activity:  service.NewKeyActivityService(pool),
		quotas:    service.NewQuotaService(pool),
	}
}

// newAPIHandler builds the HTTP handler from the shared services. Each service
// backs every view of it the handler declares (internal/api/deps.go).
func newAPIHandler(cfg *config.Config, pool *pgxpool.Pool, scans api.ScanSubmitter, svcs apiServices) *api.Handler {
	return api.NewHandler(api.Deps{
		SBOMs:            svcs.sboms,
		SBOMQueries:      svcs.search,
		Components:       svcs.search,
		Artifacts:        svcs.search,
		ArtifactInsights: svcs.search,
		Insights:         svcs.search,
		Authenticator:    svcs.auth,
		Logins:           svcs.auth,
		Accounts:         svcs.auth,
		Registries:       svcs.registries,
		Namespaces:       svcs.namespaces,
		Sources:          svcs.sources,
		Jobs:             svcs.jobs,
		EnrichJobs:       svcs.enrichJobs,
		Watches:          svcs.watches,
		Clusters:         svcs.clusters,
		ClusterAgents:    svcs.clusters,
		ClusterInventory: svcs.clusters,
		DB:               pool,
		Scans:            scans,
		Config:           cfg,
		Approvals:        svcs.approvals,
		KeyActivity:      svcs.activity,
		Quotas:           svcs.quotas,
	})
}

// serveAndShutdown serves the API until a shutdown signal, then stops the
// background work (cancelling its context and stopping the extensions) before
// draining in-flight requests.
func serveAndShutdown(cfg *config.Config, router http.Handler, stopBackground context.CancelFunc, reg *extension.Manager) error {
	srv := &http.Server{
		Addr:    fmt.Sprintf(":%d", cfg.Port),
		Handler: router,
		// WriteTimeout must exceed the chi request timeout in api.NewRouter:
		// if it doesn't, a slow handler has its connection dropped before the
		// middleware can turn the deadline into a response the client renders.
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 45 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	if err := serveAndWait(srv); err != nil {
		return err
	}

	stopBackground()
	if err := reg.StopAll(); err != nil {
		slog.Error("extension shutdown error", "err", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("server shutdown: %w", err)
	}
	slog.Info("server stopped")
	return nil
}

// backgroundDeps is what the API process's background work needs.
type backgroundDeps struct {
	cfg        *config.Config
	pool       *pgxpool.Pool
	bgPool     *pgxpool.Pool
	bus        *event.Bus
	natsClient *natspkg.Client
	scans      api.ScanSubmitter
	svcs       apiServices
	meters     metric.MeterProvider
	logger     *slog.Logger
}

// startBackgroundJobs starts the API process's long-running background work
// under ctx, which shutdown cancels: the leader-elected registry poller,
// provenance reverifier and retention sweep, then the per-replica session
// cleaner, stats warmer and rollup refresher.
func startBackgroundJobs(ctx context.Context, d backgroundDeps) {
	if d.cfg.ScannerEnabled && d.cfg.RegistryPollerEnabled && d.scans != nil {
		walker := setupRegistryWalker(d.cfg, d.natsClient, d.scans, d.svcs.sboms, d.svcs.registries, d.logger)
		poller := scanner.NewPoller(d.svcs.registries, walker, d.logger)
		pollerKey := service.LockKey(service.PollerLockName)
		go service.LeaderElect(ctx, d.pool, pollerKey, poller.Run)
		slog.Info("registry poller election started", "lock_key", pollerKey)
	} else {
		warnUnpolledRegistries(ctx, d.svcs.registries)
	}

	if d.cfg.ProvenanceReverifierEnabled {
		reverifier := enrichment.NewReverifier(repository.New(d.pool), d.cfg.ProvenanceRecheckInterval, d.logger)
		reverifierKey := service.LockKey(service.ReverifierLockName)
		go service.LeaderElect(ctx, d.pool, reverifierKey, reverifier.Run)
		slog.Info("provenance reverifier election started", "lock_key", reverifierKey, "interval", d.cfg.ProvenanceRecheckInterval)
	} else {
		slog.Info("provenance reverifier disabled")
	}

	startRetention(ctx, d.cfg, d.pool, d.bgPool, d.bus, d.meters, d.logger)

	go runSessionCleaner(ctx, d.svcs.auth)

	// The dashboard aggregates take longer than any request timeout allows, so
	// they are computed out-of-band and served from cache. Per-process cache,
	// so this runs on every replica rather than behind leader election. It gets
	// its own search service on the small background pool so a warm pass can
	// never occupy connections the request path needs.
	statsWarmer := service.NewStatsWarmer(d.svcs.search, service.StatsWarmInterval, d.logger).
		WithMetrics(d.meters)
	go statsWarmer.Run(ctx)
	slog.Info("dashboard stats warmer started", "interval", service.StatsWarmInterval)

	// The list pages read precomputed rollups rather than aggregating the
	// component table per request. Unlike the stats cache these are shared
	// database state, so every replica runs the refresher and an advisory lock
	// inside the pass decides which one actually does the work. It shares the
	// background pool with the warmer for the same reason: a refresh must never
	// hold a connection the request path needs.
	rollupRefresher := service.NewRollupRefresher(d.bgPool, service.RollupRefreshInterval, d.logger)
	go rollupRefresher.Run(ctx)
	slog.Info("rollup refresher started",
		"backstop_interval", service.RollupRefreshInterval,
		"poll_interval", service.RollupPollInterval,
		"lock_key", rollupRefresher.LockKey())
}

// Ad-hoc registry walks (POST /registries/{id}/scan) run under
// scanner.AdhocWalks: at most adhocWalkConcurrency at a time across registries,
// each bounded by adhocWalkTimeout.
const (
	adhocWalkConcurrency = 2
	adhocWalkTimeout     = 5 * time.Minute
)

// Cluster auto-ingest after an inventory snapshot runs under its own
// scanner.AdhocWalks: one per cluster, at most clusterIngestConcurrency across
// clusters, each bounded by clusterIngestTimeout.
const (
	clusterIngestConcurrency = 4
	clusterIngestTimeout     = 5 * time.Minute
)

// backgroundPoolMaxConns bounds the pool used by out-of-band work (the stats
// warmer and rollup refresher). It is deliberately tiny and separate from the
// request pool: those jobs run multi-minute aggregates, and when they shared
// the request pool they held every connection continuously, so HTTP handlers
// queued for a connection until they hit the 30s request timeout.
//
// Three, not two: a refresh pass holds one connection for the length of its
// transaction, and the warmer runs two aggregates at a time. At two the
// refresher would silently halve the warmer's concurrency whenever it ran.
const backgroundPoolMaxConns = 3

// setupDatabase opens the request pool and the small background pool. Callers
// must close both.
func setupDatabase(ctx context.Context, cfg *config.Config) (request, background *pgxpool.Pool, err error) {
	var requestMaxConns int32
	if cfg.DatabaseMaxConns > 0 {
		requestMaxConns = int32(cfg.DatabaseMaxConns) //nolint:gosec // G115: value is a configured pool size
	}
	request, err = openPool(ctx, cfg.DatabaseURL, requestMaxConns)
	if err != nil {
		return nil, nil, fmt.Errorf("opening request pool: %w", err)
	}
	background, err = openPool(ctx, cfg.DatabaseURL, backgroundPoolMaxConns)
	if err != nil {
		request.Close()
		return nil, nil, fmt.Errorf("opening background pool: %w", err)
	}
	slog.Info("database connected", "background_max_conns", backgroundPoolMaxConns)
	return request, background, nil
}

// openPool connects a pool and verifies it, overriding MaxConns when maxConns
// is positive so the pgx default stands otherwise.
func openPool(ctx context.Context, url string, maxConns int32) (*pgxpool.Pool, error) {
	poolCfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parsing database config: %w", err)
	}
	poolCfg.ConnConfig.Tracer = tracing.PoolTracer()
	if maxConns > 0 {
		poolCfg.MaxConns = maxConns
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("connecting to database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pinging database: %w", err)
	}
	return pool, nil
}

func setupNATSClient(cfg *config.Config) (*natspkg.Client, error) {
	client, err := natspkg.Connect(natspkg.Config{
		URL:           cfg.NATSURL,
		StreamName:    cfg.NATSStreamName,
		EventTTLHours: cfg.NATSEventTTL,
		Replicas:      cfg.NATSStreamReplicas,
	})
	if err != nil {
		return nil, fmt.Errorf("connecting to NATS: %w", err)
	}
	slog.Info("NATS connected", "url", cfg.NATSURL, "stream", cfg.NATSStreamName)
	return client, nil
}

// buildIdentityProviders assembles the provider list, which is the whole of
// OCIDex's identity configuration.
//
// No single provider is mandatory: an installation may run on GitHub, on an
// OIDC issuer, or on both. What is mandatory is that it ends up with at least
// one, because a server with an empty provider list can mint no session and
// nobody could ever sign in — a failure that would otherwise present itself as
// a login page with no buttons on it.
//
// SESSION_SECRET is required regardless, since it signs the cookies every
// provider's flow depends on.
//
// OIDC discovery is a network call and it is made here, before the server
// listens, so a wrong OIDC_ISSUER_URL stops the process instead of producing a
// login button that 500s on click.
func buildIdentityProviders(ctx context.Context, cfg *config.Config) ([]auth.Provider, error) {
	if cfg.SessionSecret == "" {
		return nil, fmt.Errorf("SESSION_SECRET is required")
	}

	providers := make([]auth.Provider, 0, 2)

	// Half a credential pair is a typo or a half-finished rollout, never an
	// intent to disable GitHub; treating it as the latter would silently drop
	// a login method the operator believes they configured.
	switch {
	case cfg.GitHubClientID != "" && cfg.GitHubClientSecret != "":
		providers = append(providers,
			auth.NewGitHubProvider(cfg.GitHubClientID, cfg.GitHubClientSecret, cfg.GitHubRedirectURL))
	case cfg.GitHubClientID != "" || cfg.GitHubClientSecret != "":
		return nil, fmt.Errorf(
			"GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET must be set together; set both to enable " +
				"GitHub login, or neither to disable it")
	}

	if cfg.OIDCIssuerURL != "" {
		oidcProvider, err := auth.NewOIDCProvider(ctx, auth.OIDCConfig{
			Name:         cfg.OIDCName,
			IssuerURL:    cfg.OIDCIssuerURL,
			ClientID:     cfg.OIDCClientID,
			ClientSecret: cfg.OIDCClientSecret,
			RedirectURL:  cfg.OIDCRedirectURL,
			Scopes:       cfg.OIDCScopes,
		})
		if err != nil {
			return nil, err
		}
		slog.Info("oidc provider configured", "provider", oidcProvider.Name(), "issuer", cfg.OIDCIssuerURL)

		providers = append(providers, oidcProvider)
	}

	if len(providers) == 0 {
		return nil, fmt.Errorf(
			"no identity provider configured: set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET, " +
				"or OIDC_ISSUER_URL and OIDC_CLIENT_ID, or both")
	}

	names := make([]string, 0, len(providers))
	for _, p := range providers {
		names = append(names, p.Name())
	}
	slog.Info("identity providers configured", "providers", names)

	return providers, nil
}

// startRetention leader-elects the SBOM retention sweep (ADR-0056) when
// RETENTION_MODE is dry-run or on. Like the poller, it holds its lock on the
// request pool; its deletes run on the background pool, as the rollup refresher's
// passes do, so a long sweep never holds a connection the request path needs.
func startRetention(ctx context.Context, cfg *config.Config, pool, bgPool *pgxpool.Pool, bus event.Publisher, mp metric.MeterProvider, logger *slog.Logger) {
	if cfg.RetentionMode == config.RetentionOff {
		slog.Info("sbom retention off")
		return
	}
	policy := service.RetentionPolicy{
		KeepLast:       cfg.RetentionKeepLast,
		MaxAge:         cfg.RetentionMaxAge,
		RegistryWindow: cfg.RetentionRegistryWindow,
	}
	sweeper := service.NewRetentionSweeper(service.NewRetentionService(bgPool), policy,
		cfg.RetentionMode == config.RetentionDryRun, cfg.RetentionInterval, cfg.RetentionBatch, logger).
		WithPublisher(event.WithDefaultActor(bus, event.SystemActor("retention"))).
		WithMetrics(mp)
	key := service.LockKey(service.RetentionLockName)
	go service.LeaderElect(ctx, pool, key, sweeper.Run)
	slog.Info("sbom retention election started", "lock_key", key, "mode", cfg.RetentionMode,
		"keep_last", cfg.RetentionKeepLast, "max_age", cfg.RetentionMaxAge,
		"registry_window", cfg.RetentionRegistryWindow, "interval", cfg.RetentionInterval)
}

func warnUnpolledRegistries(ctx context.Context, registrySvc service.RegistryService) {
	pollable, err := registrySvc.ListPollable(ctx)
	if err == nil && len(pollable) > 0 {
		slog.Warn("poll-mode registries exist but registry poller will not run",
			"count", len(pollable),
			"hint", "set SCANNER_ENABLED=true and REGISTRY_POLLER_ENABLED=true")
	}
}

func setupOptionalExts(cfg *config.Config, reg *extension.Manager, natsClient *natspkg.Client, logger *slog.Logger) {
	if cfg.AuditLogEnabled {
		reg.Register(audit.NewExtension(logger))
	}
	reg.Register(natspkg.NewRelayExtension(natsClient, cfg.NATSStreamName, logger))
}

func setupEnrichmentSubmitter(cfg *config.Config, reg *extension.Manager, natsClient *natspkg.Client, logger *slog.Logger) {
	reg.Register(enrichment.NewNATSSubmitter(natsClient, cfg.NATSStreamName, logger))
}

func setupRegistryWalker(cfg *config.Config, natsClient *natspkg.Client, sub api.ScanSubmitter, dl scanner.DigestLister, rec scanner.WalkRecorder, logger *slog.Logger) scanner.RegistryWalker {
	if natsClient != nil {
		// The scanner-worker's catalog extension walks and records the stats.
		return scanner.NewNATSCatalogPublisher(natsClient, cfg.NATSStreamName)
	}
	return scanner.NewDirectWalker(sub, dl, cfg.EgressPolicy, logger).WithRecorder(rec)
}

// setupScannerExt wires the NATS scan submitter when scanning is enabled.
// The API server never scans in-process: it only publishes scan requests to
// NATS, so that syft and its transitive deps stay out of the API binary. A
// dedicated scanner-worker process consumes the requests and runs the scan.
func setupScannerExt(cfg *config.Config, _ *pgxpool.Pool, _ *event.Bus, _ *extension.Manager, natsClient *natspkg.Client, _ *slog.Logger, jobSvc service.JobService) api.ScanSubmitter {
	if !cfg.ScannerEnabled {
		return nil
	}
	return scanner.NewNATSSubmitter(natsClient, cfg.NATSStreamName, jobSvc)
}

// setupMetrics builds the API's MeterProvider, instruments both DB pools, the
// NATS client when there is one, and every registry's last walk window, and
// serves /metrics on METRICS_ADDR
// (ADR-0054). An empty METRICS_ADDR turns off only the listener, so
// OTEL_METRICS_EXPORTER=otlp can still push. When setup fails it returns a
// no-op provider. The returned func stops the listener and flushes the provider.
func setupMetrics(ctx context.Context, cfg *config.Config, pool, bgPool *pgxpool.Pool, natsClient *natspkg.Client, walks scanner.LastWalkLister, clusters service.ClusterService) (metric.MeterProvider, func()) {
	mp, handler, stop := metrics.Start(ctx, "ocidex-api")
	metrics.WatchPool(mp, metrics.PoolMain, pool)
	metrics.WatchPool(mp, metrics.PoolBackground, bgPool)
	if natsClient != nil {
		natsClient.WithMetrics(mp)
	}
	if _, err := scanner.ObserveWalkStats(mp, walks, slog.Default()); err != nil {
		slog.Error("registry walk metrics disabled", "err", err)
	}
	if _, err := service.ObserveClusterHealth(mp, clusters, slog.Default()); err != nil {
		slog.Error("cluster health metric disabled", "err", err)
	}
	if handler == nil || cfg.MetricsAddr == "" {
		slog.Info("metrics listener off", "metrics_addr", cfg.MetricsAddr, "prometheus_export", handler != nil)
		return mp, stop
	}
	srv := metrics.NewServer(cfg.MetricsAddr, handler, slog.Default())
	srv.Start()
	return mp, func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Stop(stopCtx); err != nil {
			slog.Error("metrics server shutdown", "err", err)
		}
		stop()
	}
}

func runSessionCleaner(ctx context.Context, authSvc service.AuthService) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			_ = authSvc.CleanExpiredSessions(ctx)
		case <-ctx.Done():
			return
		}
	}
}

func serveAndWait(srv *http.Server) error {
	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-quit:
		slog.Info("shutdown signal received", "signal", sig)
	case err := <-errCh:
		return fmt.Errorf("server error: %w", err)
	}
	return nil
}

// runMigrate dispatches `ocidex migrate up|down|status|audit|encrypt-secrets|backfill`.
// It deliberately avoids config.Load() because the migration tool has no
// business depending on NATS connectivity — only DATABASE_URL is required.
func runMigrate(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ocidex migrate up|down|status|audit|encrypt-secrets|backfill")
	}
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	if args[0] == "encrypt-secrets" {
		return runEncryptSecrets(context.Background(), dbURL, args[1:])
	}
	if args[0] == "backfill" {
		return runBackfill(context.Background(), dbURL)
	}
	conn, err := sql.Open("pgx", dbURL)
	if err != nil {
		return fmt.Errorf("opening db: %w", err)
	}
	defer conn.Close()

	goose.SetBaseFS(db.Migrations)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("setting dialect: %w", err)
	}

	switch args[0] {
	case "up":
		if err := ownershipPreflight(context.Background(), conn); err != nil {
			return err
		}
		return goose.Up(conn, "migrations")
	case "down":
		return goose.Down(conn, "migrations")
	case "status":
		return goose.Status(conn, "migrations")
	case "audit":
		return ownershipPreflight(context.Background(), conn)
	default:
		return fmt.Errorf("unknown migrate subcommand %q (want up|down|status|audit|encrypt-secrets|backfill)", args[0])
	}
}

// encryptSecretsBatch is how many registry rows encrypt-secrets reads at once.
const encryptSecretsBatch = 100

// runEncryptSecrets is `ocidex migrate encrypt-secrets [--dry-run]` (ADR-051):
// it seals legacy plaintext registry credentials and re-seals those under a
// key other than DATA_ENCRYPTION_ACTIVE_KEY. Without DATA_ENCRYPTION_KEYS it
// is a no-op outside production and an error in it, the same rule the
// services start under.
func runEncryptSecrets(ctx context.Context, dbURL string, args []string) error {
	fs := flag.NewFlagSet("encrypt-secrets", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "Report what would change without writing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	box, err := secretbox.Parse(os.Getenv("DATA_ENCRYPTION_KEYS"), os.Getenv("DATA_ENCRYPTION_ACTIVE_KEY"))
	if err != nil {
		return fmt.Errorf("DATA_ENCRYPTION_KEYS: %w", err)
	}
	if box == nil {
		if os.Getenv("ENVIRONMENT") == "production" {
			return errors.New("DATA_ENCRYPTION_KEYS is required when ENVIRONMENT=production (ADR-051)")
		}
		fmt.Println("encrypt-secrets: DATA_ENCRYPTION_KEYS is not set; nothing to do")
		return nil
	}
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return fmt.Errorf("opening db: %w", err)
	}
	defer pool.Close()

	res, err := service.EncryptRegistrySecrets(ctx, repository.New(pool), box, encryptSecretsBatch, *dryRun)
	if err != nil {
		return err
	}
	verb := "updated"
	if *dryRun {
		verb = "would update (dry run)"
	}
	fmt.Printf("encrypt-secrets: active key %q; %s: %d encrypted, %d rotated; %d already current; %d conflicted (retry)\n",
		box.ActiveKey(), verb, res.Encrypted, res.Rotated, res.Current, res.Conflicted)
	for _, u := range res.Unreadable {
		fmt.Printf("encrypt-secrets: cannot decrypt registry %s; re-enter that credential\n", u)
	}
	return nil
}

// backfillBatches is how much a backfill step reads at once: 50 SBOMs with
// their raw_bom, or 10,000 component rows. The purl step's page is large
// because each page scans the component table: on ocidex-dev's
// 52M components a page took 10-15s, so 50-row pages turned 3,339 rows into
// ~17 minutes.
var backfillBatches = service.BackfillBatches{SBOMs: 50, Components: 10_000}

// runBackfill is `ocidex migrate backfill`: it derives the columns ingest now
// writes for rows stored before it did (service.Backfill). It reads every
// affected SBOM's raw_bom, so it runs by hand, once, rather than in the
// chart's migrate hook (site/src/content/docs/guides/operate/upgrade.md).
func runBackfill(ctx context.Context, dbURL string) error {
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return fmt.Errorf("opening db: %w", err)
	}
	defer pool.Close()

	res, err := service.Backfill(ctx, repository.New(pool), backfillBatches)
	for _, step := range []struct {
		name string
		c    service.BackfillCounts
	}{{"flavor", res.Flavor}, {"purl", res.Purl}, {"provenance", res.Provenance},
		{"license names", res.LicenseNames}, {"license expressions", res.LicenseExpressions},
		{"root enrichment", res.RootEnrichment}} {
		fmt.Printf("backfill %s: %d updated, %d unchanged, %d errored\n", step.name, step.c.Updated, step.c.Skipped, step.c.Errored)
	}
	return err
}

// ownershipPreflight fails the migration before goose touches the schema if any
// public-schema object is owned by another role. Such objects — created by hand
// as a superuser rather than by a migration — cannot be replaced, dropped,
// altered or truncated by the app role, so both the migration and the runtime
// paths that use them fail, the latter silently as HTTP 500s. Only a superuser
// can repair it, so the check reports the exact ALTER statements and stops.
//
// Set OCIDEX_MIGRATE_SKIP_OWNERSHIP_CHECK=1 to bypass, for the case where the
// check itself is wrong and a deploy must go out regardless.
func ownershipPreflight(ctx context.Context, conn *sql.DB) error {
	if os.Getenv("OCIDEX_MIGRATE_SKIP_OWNERSHIP_CHECK") == "1" {
		slog.Warn("ownership preflight skipped by OCIDEX_MIGRATE_SKIP_OWNERSHIP_CHECK")
		return nil
	}
	role, err := dbaudit.CurrentUser(ctx, conn)
	if err != nil {
		return err
	}
	objs, err := dbaudit.Misowned(ctx, conn)
	if err != nil {
		return err
	}
	if len(objs) == 0 {
		slog.Info("ownership preflight passed", "role", role)
		return nil
	}
	return fmt.Errorf("ownership preflight failed:\n\n%s", dbaudit.Report(objs, role))
}

package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/phishguard/edge-api/internal/allowlist"
	"github.com/phishguard/edge-api/internal/auth"
	"github.com/phishguard/edge-api/internal/config"
	"github.com/phishguard/edge-api/internal/feed"
	"github.com/phishguard/edge-api/internal/middleware"
	"github.com/phishguard/edge-api/internal/promoter"
	"github.com/phishguard/edge-api/internal/queue"
	"github.com/phishguard/edge-api/internal/server"
	"github.com/phishguard/edge-api/internal/store"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

func main() {
	runFeedOnce := flag.Bool("run-feed-once", false, "run one threat feed sync cycle and exit")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := config.LoadFromEnv()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pgPool, err := pgxpool.New(ctx, cfg.PostgresDSN)
	if err != nil {
		logger.Error("postgres_pool_init_failed", "error", err.Error())
		os.Exit(1)
	}
	defer pgPool.Close()

	ledger := store.NewPostgresLedger(pgPool)
	if err := ledger.EnsureSchema(ctx); err != nil {
		logger.Error("postgres_schema_init_failed", "error", err.Error())
		os.Exit(1)
	}

	redisClient := redis.NewClient(&redis.Options{
		Addr:         cfg.RedisAddr,
		Password:     cfg.RedisPassword,
		DB:           cfg.RedisDB,
		PoolSize:     64,
		MinIdleConns: 16,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  500 * time.Millisecond,
		WriteTimeout: 500 * time.Millisecond,
	})
	defer redisClient.Close()

	if err := redisClient.Ping(ctx).Err(); err != nil {
		logger.Error("redis_ping_failed", "error", err.Error())
		os.Exit(1)
	}

	prefixCache := store.NewRedisPrefixStore(redisClient)
	rateLimiter := store.NewRedisRateLimiter(redisClient, cfg.RateLimitCapacity, cfg.RateLimitRefillPerSec)

	// Warm Redis hot prefix index from PostgreSQL authoritative ledger on startup.
	if active, ver, err := ledger.ActiveHashesForWarmup(ctx); err == nil && len(active) > 0 {
		if wErr := prefixCache.Warmup(ctx, active, ver); wErr != nil {
			logger.Warn("redis_warmup_failed", "error", wErr.Error())
		} else {
			logger.Info("redis_warmup_complete", "hashes", len(active), "list_version", ver)
		}
	}

	reg := prometheus.NewRegistry()
	metrics := middleware.NewMetrics(reg)

	aggregator := feed.NewAggregator(cfg, ledger, prefixCache, logger, metrics)
	if *runFeedOnce {
		aggregator.RunOnce(ctx)
		return
	}
	if cfg.EnableFeedWorker {
		aggregator.Start(ctx)
	}

	verifier, err := auth.NewVerifier(auth.VerifierConfig{
		Required:       cfg.AttestationRequired,
		ExpectedIssuer: cfg.AttestationIssuer,
		ExpectedAud:    cfg.AttestationAudience,
		ExpectedPkg:    cfg.AttestationPackage,
		PublicKeyPEM:   cfg.AttestationPublicPEM,
		JWKSURL:        cfg.AttestationJWKSURL,
	})
	if err != nil {
		logger.Error("attestation_verifier_init_failed", "error", err.Error())
		os.Exit(1)
	}

	trancoAllowlist, err := allowlist.LoadFromFileOrEmbedded(cfg.TrancoAllowlistPath)
	if err != nil {
		logger.Error("allowlist_init_failed", "error", err.Error())
		os.Exit(1)
	}
	logger.Info("tranco_allowlist_loaded", "domains", trancoAllowlist.Size())

	broker := queue.NewStreamBroker(redisClient)
	if cfg.EnableVerdictPromoter {
		verdictPromoter := promoter.NewVerdictPromoter(
			redisClient,
			ledger,
			prefixCache,
			trancoAllowlist,
			logger,
			metrics,
			cfg.FeedEntryTTL,
		)
		verdictPromoter.Start(ctx)
	}

	// Periodically refresh Redis cache hit ratio and Tier 3 stream lag gauges.
	go func() {
		refresh := func() {
			qCtx, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			if ratio, ok := prefixCache.ComputeCacheHitRatio(qCtx); ok {
				metrics.RedisCacheHitRatio.Set(ratio)
			}
			if lag, lagErr := prefixCache.QueueLag(qCtx); lagErr == nil {
				metrics.SandboxQueueLag.Set(float64(lag))
			}
		}
		refresh()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refresh()
			}
		}
	}()

	router := server.NewRouterWithTier3(
		ledger,
		prefixCache,
		rateLimiter,
		verifier,
		cfg.CacheTTLSeconds,
		logger,
		metrics,
		reg,
		server.Tier3RouterOptions{
			Broker:          broker,
			Allowlist:       trancoAllowlist,
			ReportQuorumMin: cfg.ReportQuorumMin,
			SandboxCooldown: cfg.SandboxCooldown,
		},
	)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           router,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("edge_api_listening", "addr", cfg.ListenAddr, "attestation_required", cfg.AttestationRequired)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http_server_failed", "error", err.Error())
			stop()
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	logger.Info("edge_api_stopped")
}

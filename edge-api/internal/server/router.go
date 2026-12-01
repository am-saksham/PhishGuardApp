package server

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/phishguard/edge-api/internal/allowlist"
	"github.com/phishguard/edge-api/internal/auth"
	"github.com/phishguard/edge-api/internal/handler"
	"github.com/phishguard/edge-api/internal/middleware"
	"github.com/phishguard/edge-api/internal/queue"
	"github.com/phishguard/edge-api/internal/store"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Tier3RouterOptions configures optional Tier 3 queueing and community report protection routes.
type Tier3RouterOptions struct {
	Broker          *queue.StreamBroker
	Allowlist       *allowlist.Allowlist
	ReportQuorumMin int
	SandboxCooldown time.Duration
}

// NewRouter constructs the Tier 2 HTTP handler (preserved for Phase 2 compatibility).
func NewRouter(
	ledger store.ThreatLedger,
	cache store.PrefixCache,
	limiter store.RateLimiter,
	verifier *auth.Verifier,
	cacheTTLSeconds int,
	logger *slog.Logger,
	metrics *middleware.Metrics,
	reg prometheus.Gatherer,
) http.Handler {
	return NewRouterWithTier3(ledger, cache, limiter, verifier, cacheTTLSeconds, logger, metrics, reg, Tier3RouterOptions{})
}

// NewRouterWithTier3 constructs the Tier 2 HTTP handler with Tier 3 async enqueue and /v1/reports.
func NewRouterWithTier3(
	ledger store.ThreatLedger,
	cache store.PrefixCache,
	limiter store.RateLimiter,
	verifier *auth.Verifier,
	cacheTTLSeconds int,
	logger *slog.Logger,
	metrics *middleware.Metrics,
	reg prometheus.Gatherer,
	tier3 Tier3RouterOptions,
) http.Handler {
	mux := http.NewServeMux()

	health := handler.NewHealthHandler(ledger, cache)
	mux.HandleFunc("/health", health.Live)
	mux.HandleFunc("/healthz", health.Live)
	mux.HandleFunc("/readyz", health.Ready)
	if reg != nil {
		mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	} else {
		mux.Handle("/metrics", promhttp.Handler())
	}

	protect := func(h http.Handler) http.Handler {
		if verifier != nil {
			h = verifier.Middleware(h)
		}
		if limiter != nil {
			h = middleware.RateLimitMiddleware(limiter, metrics, h)
		}
		return h
	}

	lookupHandler := handler.NewLookupHandler(cache, cacheTTLSeconds, metrics)
	diffHandler := handler.NewDiffHandler(ledger, cacheTTLSeconds)
	telemetryHandler := handler.NewTelemetryHandler(metrics)
	mux.Handle("/v1/hashes:lookup", protect(lookupHandler))
	mux.Handle("/v1/lists/diff", protect(diffHandler))
	mux.Handle("/v1/telemetry", protect(telemetryHandler))

	if tier3.Broker != nil {
		tranco := tier3.Allowlist
		if tranco == nil {
			tranco, _ = allowlist.NewEmbeddedAllowlist()
		}
		reportHandler := handler.NewReportHandler(
			ledger,
			tier3.Broker,
			tranco,
			metrics,
			tier3.ReportQuorumMin,
			tier3.SandboxCooldown,
		)
		enqueueHandler := handler.NewSandboxEnqueueHandler(
			tier3.Broker,
			tranco,
			metrics,
			tier3.SandboxCooldown,
		)
		mux.Handle("/v1/reports", protect(reportHandler))
		mux.Handle("/v1/sandbox:enqueue", protect(enqueueHandler))
	}

	return middleware.PrivacyLoggingMiddleware(logger, mux)
}

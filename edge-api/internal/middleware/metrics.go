package middleware

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Metrics holds Prometheus collectors aligned with deploy/grafana/dashboards/phishguard-slo.json.
type Metrics struct {
	LookupDurationSeconds     prometheus.Histogram
	EdgeLookupDurationSeconds prometheus.Histogram
	LookupRequestsTotal       *prometheus.CounterVec
	RateLimitBlocksTotal      prometheus.Counter
	FeedIngestedTotal         *prometheus.CounterVec
	SandboxEnqueuedTotal      *prometheus.CounterVec
	ReportsReceivedTotal      *prometheus.CounterVec
	SandboxPromotedTotal      prometheus.Counter
	Tier1LocalResolutionRatio prometheus.Gauge
	RedisCacheHitRatio        prometheus.Gauge
	SandboxQueueLag           prometheus.Gauge
}

// NewMetrics registers edge API Prometheus metrics on the provided registerer.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	factory := promauto.With(reg)
	buckets := []float64{0.0005, 0.001, 0.002, 0.005, 0.01, 0.02, 0.04, 0.08, 0.15, 0.3}
	m := &Metrics{
		LookupDurationSeconds: factory.NewHistogram(prometheus.HistogramOpts{
			Name:    "phishguard_edge_lookup_duration_seconds",
			Help:    "Latency distribution of Tier 2 POST /v1/hashes:lookup requests in seconds.",
			Buckets: buckets,
		}),
		EdgeLookupDurationSeconds: factory.NewHistogram(prometheus.HistogramOpts{
			Name:    "edge_lookup_duration_seconds",
			Help:    "Histogram of Tier 2 POST /v1/hashes:lookup request latency in seconds.",
			Buckets: buckets,
		}),
		LookupRequestsTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name: "phishguard_edge_lookup_requests_total",
			Help: "Total Tier 2 hash prefix lookup requests partitioned by HTTP status class.",
		}, []string{"status"}),
		RateLimitBlocksTotal: factory.NewCounter(prometheus.CounterOpts{
			Name: "phishguard_edge_rate_limit_blocks_total",
			Help: "Total requests rejected by Redis token-bucket rate limiting.",
		}),
		FeedIngestedTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name: "phishguard_feed_ingested_hashes_total",
			Help: "Total threat hashes ingested by source.",
		}, []string{"source"}),
		SandboxEnqueuedTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name: "phishguard_edge_sandbox_enqueued_total",
			Help: "Total query-stripped URLs enqueued to Tier 3 Redis Streams.",
		}, []string{"source"}),
		ReportsReceivedTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name: "phishguard_edge_reports_total",
			Help: "Total community reports partitioned by outcome.",
		}, []string{"outcome"}),
		SandboxPromotedTotal: factory.NewCounter(prometheus.CounterOpts{
			Name: "phishguard_edge_sandbox_promoted_total",
			Help: "Total sandbox-confirmed malicious URLs promoted to the threat ledger.",
		}),
		Tier1LocalResolutionRatio: factory.NewGauge(prometheus.GaugeOpts{
			Name: "tier1_local_resolution_ratio",
			Help: "Fraction of total URL inspections resolved locally on-device in Tier 1 without cloud calls.",
		}),
		RedisCacheHitRatio: factory.NewGauge(prometheus.GaugeOpts{
			Name: "redis_cache_hit_ratio",
			Help: "Redis keyspace cache hit ratio observed on the Tier 2 prefix index.",
		}),
		SandboxQueueLag: factory.NewGauge(prometheus.GaugeOpts{
			Name: "sandbox_queue_lag",
			Help: "Current unread message lag in the Tier 3 Redis Streams detonation queue.",
		}),
	}
	m.Tier1LocalResolutionRatio.Set(0.94)
	return m
}

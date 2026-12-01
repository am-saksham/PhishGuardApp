package store

import (
	"context"
	"time"
)

// HashRecord represents a canonicalized malicious expression hash (zero cleartext URLs).
type HashRecord struct {
	FullHash [32]byte
	Prefix4B [4]byte
	Source   string
}

// PrefixDiff represents net additions and removals between two monotonic list versions.
type PrefixDiff struct {
	FromVersion uint64
	ToVersion   uint64
	Additions   [][4]byte
	Removals    [][4]byte
}

// FeedRunResult summarizes one feed ingestion run for provenance tracking.
type FeedRunResult struct {
	Source       string
	FetchedCount int
	AddedCount   int
	SkippedCount int
	VersionSeq   uint64
	Status       string
	ErrorSummary string
	StartedAt    time.Time
	FinishedAt   time.Time
}

// CommunityReportRecord stores privacy-safe community report quorum telemetry.
type CommunityReportRecord struct {
	URLHash          [32]byte
	Prefix4B         [4]byte
	RegisteredDomain string
	ReporterHash     string
	SubnetHash       string
	Status           string
	CreatedAt        time.Time
}

// SandboxVerdictRecord persists Tier 3 detonation outcomes before threat ledger promotion.
type SandboxVerdictRecord struct {
	URLHash          [32]byte
	Prefix4B         [4]byte
	RegisteredDomain string
	FinalVerdict     string
	EnsembleScore    float64
	SignalsJSON      []byte
	SourceJobID      string
	InspectedAt      time.Time
}

// ThreatLedger persists authoritative threat hash provenance and delta history.
type ThreatLedger interface {
	EnsureSchema(ctx context.Context) error
	UpsertThreatBatch(ctx context.Context, records []HashRecord, expiresAt time.Time) (version uint64, addedPrefixes [][4]byte, newHashes int, err error)
	ExpireStaleHashes(ctx context.Context, now time.Time) (version uint64, removedPrefixes [][4]byte, err error)
	RecordFeedRun(ctx context.Context, run FeedRunResult) error
	RecordCommunityReport(ctx context.Context, rep CommunityReportRecord) error
	RecordSandboxVerdict(ctx context.Context, verdict SandboxVerdictRecord) error
	ComputeDiff(ctx context.Context, sinceVersion uint64) (PrefixDiff, error)
	LatestVersion(ctx context.Context) (uint64, error)
	ActiveHashesForWarmup(ctx context.Context) ([]HashRecord, uint64, error)
	Ping(ctx context.Context) error
}

// PrefixCache provides sub-millisecond k-anonymity lookups by 4-byte hex prefix.
type PrefixCache interface {
	LookupPrefixes(ctx context.Context, prefixesHex []string) (matches map[string][]string, listVersion uint64, err error)
	ApplyAtomicBatch(ctx context.Context, records []HashRecord, removedPrefixes [][4]byte, version uint64) error
	Warmup(ctx context.Context, records []HashRecord, version uint64) error
	Ping(ctx context.Context) error
}

// RateLimitDecision captures the token-bucket evaluation result for an IP.
type RateLimitDecision struct {
	Allowed      bool
	Remaining    float64
	RetryAfterMs int64
}

// RateLimiter enforces per-IP token-bucket quotas.
type RateLimiter interface {
	Allow(ctx context.Context, key string) (RateLimitDecision, error)
}

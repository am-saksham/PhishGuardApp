package promoter

import (
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/phishguard/edge-api/internal/allowlist"
	"github.com/phishguard/edge-api/internal/canonicalizer"
	"github.com/phishguard/edge-api/internal/middleware"
	"github.com/phishguard/edge-api/internal/queue"
	"github.com/phishguard/edge-api/internal/store"
	"github.com/redis/go-redis/v9"
)

// SandboxVerdictMsg mirrors the serialized Redis Stream verdict emitted by sandbox-worker.
type SandboxVerdictMsg struct {
	JobID            string          `json:"job_id"`
	URL              string          `json:"url"`
	RegisteredDomain string          `json:"registered_domain"`
	FinalVerdict     string          `json:"final_verdict"`
	EnsembleScore    float64         `json:"ensemble_score"`
	Signals          json.RawMessage `json:"signals"`
}

// VerdictPromoter consumes Tier 3 sandbox verdicts from Redis Streams, enforces a final
// Tranco allowlist guard, promotes confirmed phishing hashes into PostgreSQL -> Redis,
// and exposes them immediately on mobile delta sync.
type VerdictPromoter struct {
	redis      *redis.Client
	ledger     store.ThreatLedger
	cache      store.PrefixCache
	allowlist  *allowlist.Allowlist
	logger     *slog.Logger
	metrics    *middleware.Metrics
	entryTTL   time.Duration
	consumerID string
}

func NewVerdictPromoter(
	redisClient *redis.Client,
	ledger store.ThreatLedger,
	cache store.PrefixCache,
	trancoAllowlist *allowlist.Allowlist,
	logger *slog.Logger,
	metrics *middleware.Metrics,
	entryTTL time.Duration,
) *VerdictPromoter {
	if entryTTL <= 0 {
		entryTTL = 168 * time.Hour
	}
	return &VerdictPromoter{
		redis:      redisClient,
		ledger:     ledger,
		cache:      cache,
		allowlist:  trancoAllowlist,
		logger:     logger,
		metrics:    metrics,
		entryTTL:   entryTTL,
		consumerID: "edge-api-promoter",
	}
}

// Start creates the consumer group if absent and processes Tier 3 verdicts until ctx closes.
func (p *VerdictPromoter) Start(ctx context.Context) {
	if p.redis == nil {
		return
	}
	_ = p.redis.XGroupCreateMkStream(ctx, queue.Tier3VerdictsStream, queue.Tier3PromoterGroup, "0").Err()

	go func() {
		for ctx.Err() == nil {
			streams, err := p.redis.XReadGroup(ctx, &redis.XReadGroupArgs{
				Group:    queue.Tier3PromoterGroup,
				Consumer: p.consumerID,
				Streams:  []string{queue.Tier3VerdictsStream, ">"},
				Count:    32,
				Block:    2 * time.Second,
			}).Result()
			if err != nil {
				if err == redis.Nil || ctx.Err() != nil {
					continue
				}
				if strings.Contains(err.Error(), "NOGROUP") {
					_ = p.redis.XGroupCreateMkStream(ctx, queue.Tier3VerdictsStream, queue.Tier3PromoterGroup, "0").Err()
					continue
				}
				if p.logger != nil {
					p.logger.Warn("verdict_promoter_read_failed", "error", err.Error())
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
				continue
			}

			for _, stream := range streams {
				for _, msg := range stream.Messages {
					if procErr := p.ProcessStreamMessage(ctx, msg.Values); procErr != nil {
						if p.logger != nil {
							p.logger.Warn("verdict_promoter_process_failed", "msg_id", msg.ID, "error", procErr.Error())
						}
						continue
					}
					_ = p.redis.XAck(ctx, queue.Tier3VerdictsStream, queue.Tier3PromoterGroup, msg.ID).Err()
				}
			}
		}
	}()
}

// ProcessPendingOnce synchronously drains unread messages from Tier3VerdictsStream (useful in integration tests).
func (p *VerdictPromoter) ProcessPendingOnce(ctx context.Context) (int, error) {
	if p.redis == nil {
		return 0, nil
	}
	_ = p.redis.XGroupCreateMkStream(ctx, queue.Tier3VerdictsStream, queue.Tier3PromoterGroup, "0").Err()

	streams, err := p.redis.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group:    queue.Tier3PromoterGroup,
		Consumer: p.consumerID,
		Streams:  []string{queue.Tier3VerdictsStream, ">"},
		Count:    100,
		Block:    10 * time.Millisecond,
	}).Result()
	if err != nil && err != redis.Nil {
		return 0, err
	}
	processed := 0
	for _, stream := range streams {
		for _, msg := range stream.Messages {
			if err := p.ProcessStreamMessage(ctx, msg.Values); err != nil {
				return processed, err
			}
			_ = p.redis.XAck(ctx, queue.Tier3VerdictsStream, queue.Tier3PromoterGroup, msg.ID).Err()
			processed++
		}
	}
	return processed, nil
}

// ProcessStreamMessage validates, persists, and (if confirmed malicious) promotes one Tier 3 result.
func (p *VerdictPromoter) ProcessStreamMessage(ctx context.Context, values map[string]any) error {
	msg, err := decodeStreamValues(values)
	if err != nil {
		return err
	}

	strippedURL, parsed, err := canonicalizer.StripQueryAndFragment(msg.URL)
	if err != nil {
		return err
	}
	entry, err := canonicalizer.NormalizeAndHashPrimary(strippedURL)
	if err != nil {
		return err
	}

	regDomain := msg.RegisteredDomain
	if regDomain == "" {
		regDomain = canonicalizer.RegisteredDomain(parsed.HostASCII)
	}

	if err := p.ledger.RecordSandboxVerdict(ctx, store.SandboxVerdictRecord{
		URLHash:          entry.FullHash,
		Prefix4B:         entry.Prefix4B,
		RegisteredDomain: regDomain,
		FinalVerdict:     msg.FinalVerdict,
		EnsembleScore:    msg.EnsembleScore,
		SignalsJSON:      msg.Signals,
		SourceJobID:      msg.JobID,
		InspectedAt:      time.Now().UTC(),
	}); err != nil {
		return err
	}

	if !strings.EqualFold(msg.FinalVerdict, "malicious") {
		return nil
	}

	// Defense-in-depth: never promote a protected Tranco Top 100k domain even if Tier 3 flagged it.
	if p.allowlist != nil && p.allowlist.IsProtectedHost(parsed.HostASCII) {
		if p.logger != nil {
			p.logger.Warn("sandbox_promotion_blocked_by_allowlist", "job_id", msg.JobID)
		}
		return nil
	}

	rec := store.HashRecord{
		FullHash: entry.FullHash,
		Prefix4B: entry.Prefix4B,
		Source:   "tier3_sandbox",
	}
	ver, _, _, err := p.ledger.UpsertThreatBatch(ctx, []store.HashRecord{rec}, time.Now().UTC().Add(p.entryTTL))
	if err != nil {
		return err
	}
	if err := p.cache.ApplyAtomicBatch(ctx, []store.HashRecord{rec}, nil, ver); err != nil {
		return err
	}
	if p.metrics != nil {
		p.metrics.SandboxPromotedTotal.Inc()
	}
	if p.logger != nil {
		p.logger.Info("sandbox_verdict_promoted", "job_id", msg.JobID, "list_version", ver)
	}
	return nil
}

func decodeStreamValues(values map[string]any) (SandboxVerdictMsg, error) {
	if rawPayload, ok := values["payload"].(string); ok && rawPayload != "" {
		var out SandboxVerdictMsg
		err := json.Unmarshal([]byte(rawPayload), &out)
		return out, err
	}
	str := func(k string) string {
		if v, ok := values[k].(string); ok {
			return v
		}
		return ""
	}
	score, _ := strconv.ParseFloat(str("ensemble_score"), 64)
	sig := json.RawMessage("{}")
	if rawSig := str("signals"); rawSig != "" {
		sig = json.RawMessage(rawSig)
	}
	return SandboxVerdictMsg{
		JobID:            str("job_id"),
		URL:              str("url"),
		RegisteredDomain: str("registered_domain"),
		FinalVerdict:     str("final_verdict"),
		EnsembleScore:    score,
		Signals:          sig,
	}, nil
}

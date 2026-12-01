package queue

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	Tier3QueueStream    = "pg:tier3:queue"
	Tier3VerdictsStream = "pg:tier3:verdicts"
	Tier3WorkerGroup    = "pg:tier3:workers"
	Tier3PromoterGroup  = "pg:tier3:promoters"

	redisDedupRoot       = "pg:tier3:dedup:"
	redisReportSubnets   = "pg:report:subnets:"
	redisReportReporters = "pg:report:rep:"
)

// SandboxJob represents a query-stripped detonation task queued for Tier 3.
type SandboxJob struct {
	JobID            string
	StrippedURL      string
	RegisteredDomain string
	URLHashHex       string
	Source           string
	LexicalScore     float64
}

// VoteOutcome summarizes the Sybil-resistant attested report quorum check.
type VoteOutcome struct {
	DistinctSubnets int64
	ReachedQuorum   bool
	DuplicateVote   bool
}

// StreamBroker coordinates Redis Streams queues and deduplicated report quorum state.
type StreamBroker struct {
	client *redis.Client
}

func NewStreamBroker(client *redis.Client) *StreamBroker {
	return &StreamBroker{client: client}
}

// EnqueueSandboxJob deduplicates stripped URLs and appends a Tier 3 inspection job via XADD.
func (b *StreamBroker) EnqueueSandboxJob(
	ctx context.Context,
	job SandboxJob,
	cooldown time.Duration,
) (enqueued bool, deduped bool, err error) {
	if cooldown <= 0 {
		cooldown = time.Hour
	}
	dedupKey := redisDedupRoot + job.URLHashHex
	ok, err := b.client.SetNX(ctx, dedupKey, "1", cooldown).Result()
	if err != nil {
		return false, false, err
	}
	if !ok {
		return false, true, nil
	}

	if job.JobID == "" {
		job.JobID = newRandomHexID()
	}
	_, err = b.client.XAdd(ctx, &redis.XAddArgs{
		Stream: Tier3QueueStream,
		MaxLen: 10_000,
		Approx: true,
		Values: map[string]any{
			"job_id":            job.JobID,
			"url":               job.StrippedURL,
			"registered_domain": job.RegisteredDomain,
			"url_hash":          job.URLHashHex,
			"source":            job.Source,
			"lexical_score":     strconv.FormatFloat(job.LexicalScore, 'f', 4, 64),
			"enqueued_at":       strconv.FormatInt(time.Now().UTC().Unix(), 10),
		},
	}).Result()
	if err != nil {
		_ = b.client.Del(ctx, dedupKey).Err()
		return false, false, err
	}
	return true, false, nil
}

// RecordReportVote enforces per-reporter cooldowns and counts distinct /24 IPv4 (or /48 IPv6)
// subnets so single-device or same-subnet Sybil bursts cannot poison Tier 3 queues.
func (b *StreamBroker) RecordReportVote(
	ctx context.Context,
	urlHashHex string,
	reporterHash string,
	subnetHash string,
	window time.Duration,
	quorumThreshold int,
) (VoteOutcome, error) {
	if window <= 0 {
		window = 24 * time.Hour
	}
	if quorumThreshold <= 0 {
		quorumThreshold = 2
	}

	repKey := redisReportReporters + urlHashHex + ":" + reporterHash
	firstReporter, err := b.client.SetNX(ctx, repKey, "1", window).Result()
	if err != nil {
		return VoteOutcome{}, err
	}
	if !firstReporter {
		cnt, _ := b.client.SCard(ctx, redisReportSubnets+urlHashHex).Result()
		return VoteOutcome{
			DistinctSubnets: cnt,
			ReachedQuorum:   cnt >= int64(quorumThreshold),
			DuplicateVote:   true,
		}, nil
	}

	subKey := redisReportSubnets + urlHashHex
	pipe := b.client.TxPipeline()
	pipe.SAdd(ctx, subKey, subnetHash)
	pipe.Expire(ctx, subKey, window)
	cardCmd := pipe.SCard(ctx, subKey)
	if _, err := pipe.Exec(ctx); err != nil {
		return VoteOutcome{}, err
	}
	count := cardCmd.Val()
	return VoteOutcome{
		DistinctSubnets: count,
		ReachedQuorum:   count >= int64(quorumThreshold),
		DuplicateVote:   false,
	}, nil
}

// AnonymizedSubnetHash masks RemoteAddr to /24 (IPv4) or /48 (IPv6) and hashes with SHA-256
// so quorum Sybil defense operates without retaining raw client IP addresses.
func AnonymizedSubnetHash(remoteAddr string) string {
	host := strings.TrimSpace(remoteAddr)
	if ap, err := netip.ParseAddrPort(host); err == nil {
		host = ap.Addr().String()
	} else if idx := strings.LastIndex(host, ":"); idx >= 0 && !strings.Contains(host, "]") {
		host = host[:idx]
	}
	host = strings.Trim(host, "[]")

	var prefixStr string
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			p, _ := addr.Prefix(24)
			prefixStr = p.String()
		} else {
			p, _ := addr.Prefix(48)
			prefixStr = p.String()
		}
	} else {
		prefixStr = "unknown"
	}
	sum := sha256.Sum256([]byte("subnet:" + prefixStr))
	return hex.EncodeToString(sum[:16])
}

func newRandomHexID() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("job-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}

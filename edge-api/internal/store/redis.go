package store

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	redisPrefixKeyRoot = "pg:p:"
	redisVersionKey    = "pg:list_version"
	redisRateLimitRoot = "pg:rl:"
)

// tokenBucketLua atomically refills and consumes one token per key in Redis.
var tokenBucketLua = redis.NewScript(`
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_per_sec = tonumber(ARGV[2])
local now_ms = tonumber(ARGV[3])
local requested = tonumber(ARGV[4])
local ttl_ms = tonumber(ARGV[5])

local data = redis.call("HMGET", key, "tokens", "last_ms")
local tokens = tonumber(data[1])
local last_ms = tonumber(data[2])

if tokens == nil or last_ms == nil then
	tokens = capacity
	last_ms = now_ms
else
	local elapsed_ms = math.max(0, now_ms - last_ms)
	tokens = math.min(capacity, tokens + (elapsed_ms / 1000.0) * refill_per_sec)
	last_ms = now_ms
end

local allowed = 0
local retry_after_ms = 0
if tokens >= requested then
	tokens = tokens - requested
	allowed = 1
else
	local deficit = requested - tokens
	retry_after_ms = math.ceil((deficit / refill_per_sec) * 1000.0)
end

redis.call("HSET", key, "tokens", tostring(tokens), "last_ms", tostring(last_ms))
redis.call("PEXPIRE", key, ttl_ms)
return { allowed, tostring(tokens), retry_after_ms }
`)

// RedisPrefixStore provides O(1) prefix lookups and atomic updates backed by Redis HSET/SADD.
type RedisPrefixStore struct {
	client *redis.Client
}

// NewRedisPrefixStore initializes a RedisPrefixStore.
func NewRedisPrefixStore(client *redis.Client) *RedisPrefixStore {
	return &RedisPrefixStore{client: client}
}

func (r *RedisPrefixStore) Ping(ctx context.Context) error {
	return r.client.Ping(ctx).Err()
}

// ComputeCacheHitRatio queries Redis INFO stats and returns hits / (hits + misses).
func (r *RedisPrefixStore) ComputeCacheHitRatio(ctx context.Context) (float64, bool) {
	info, err := r.client.Info(ctx, "stats").Result()
	if err != nil {
		return 0, false
	}
	var hits, misses uint64
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "keyspace_hits:") {
			hits, _ = strconv.ParseUint(strings.TrimPrefix(line, "keyspace_hits:"), 10, 64)
		} else if strings.HasPrefix(line, "keyspace_misses:") {
			misses, _ = strconv.ParseUint(strings.TrimPrefix(line, "keyspace_misses:"), 10, 64)
		}
	}
	if hits+misses == 0 {
		return 1.0, true
	}
	return float64(hits) / float64(hits+misses), true
}

// QueueLag returns unread/backlog count in Redis Stream pg:tier3:queue.
func (r *RedisPrefixStore) QueueLag(ctx context.Context) (int64, error) {
	groups, err := r.client.XInfoGroups(ctx, "pg:tier3:queue").Result()
	if err == nil && len(groups) > 0 {
		return groups[0].Lag + groups[0].Pending, nil
	}
	return r.client.XLen(ctx, "pg:tier3:queue").Result()
}

func (r *RedisPrefixStore) LookupPrefixes(
	ctx context.Context,
	prefixesHex []string,
) (map[string][]string, uint64, error) {
	pipe := r.client.Pipeline()
	cmds := make([]*redis.StringSliceCmd, len(prefixesHex))
	for i, p := range prefixesHex {
		cmds[i] = pipe.HKeys(ctx, redisPrefixKeyRoot+p)
	}
	verCmd := pipe.Get(ctx, redisVersionKey)

	if _, err := pipe.Exec(ctx); err != nil && err != redis.Nil {
		return nil, 0, err
	}

	matches := make(map[string][]string)
	for i, p := range prefixesHex {
		vals, err := cmds[i].Result()
		if err != nil && err != redis.Nil {
			return nil, 0, err
		}
		if len(vals) > 0 {
			matches[p] = vals
		}
	}

	var listVersion uint64
	if vStr, err := verCmd.Result(); err == nil {
		if parsed, convErr := strconv.ParseUint(vStr, 10, 64); convErr == nil {
			listVersion = parsed
		}
	}

	return matches, listVersion, nil
}

func (r *RedisPrefixStore) ApplyAtomicBatch(
	ctx context.Context,
	records []HashRecord,
	removedPrefixes [][4]byte,
	version uint64,
) error {
	if len(records) == 0 && len(removedPrefixes) == 0 {
		return nil
	}

	// Group full hashes by 4-byte prefix so each Redis HSET updates one bucket atomically.
	grouped := make(map[string][]any)
	for _, rec := range records {
		pfxHex := hex.EncodeToString(rec.Prefix4B[:])
		fullHex := hex.EncodeToString(rec.FullHash[:])
		grouped[pfxHex] = append(grouped[pfxHex], fullHex, rec.Source)
	}

	const chunkSize = 2000
	keys := make([]string, 0, len(grouped))
	for k := range grouped {
		keys = append(keys, k)
	}

	for start := 0; start < len(keys); start += chunkSize {
		end := start + chunkSize
		if end > len(keys) {
			end = len(keys)
		}
		pipe := r.client.TxPipeline()
		for _, pfxHex := range keys[start:end] {
			pipe.HSet(ctx, redisPrefixKeyRoot+pfxHex, grouped[pfxHex]...)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return fmt.Errorf("redis atomic batch HSet: %w", err)
		}
	}

	if len(removedPrefixes) > 0 || version > 0 {
		pipe := r.client.TxPipeline()
		for _, p4 := range removedPrefixes {
			pipe.Del(ctx, redisPrefixKeyRoot+hex.EncodeToString(p4[:]))
		}
		if version > 0 {
			pipe.Set(ctx, redisVersionKey, strconv.FormatUint(version, 10), 0)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return fmt.Errorf("redis atomic batch finalize: %w", err)
		}
	}
	return nil
}

func (r *RedisPrefixStore) Warmup(ctx context.Context, records []HashRecord, version uint64) error {
	return r.ApplyAtomicBatch(ctx, records, nil, version)
}

// RedisRateLimiter implements a per-IP token-bucket rate limiter in Redis.
type RedisRateLimiter struct {
	client       *redis.Client
	capacity     float64
	refillPerSec float64
	ttlMs        int64
}

// NewRedisRateLimiter creates a token-bucket rate limiter backed by Redis Lua execution.
func NewRedisRateLimiter(client *redis.Client, capacity, refillPerSec float64) *RedisRateLimiter {
	if capacity <= 0 {
		capacity = 60
	}
	if refillPerSec <= 0 {
		refillPerSec = 20
	}
	ttl := int64((capacity/refillPerSec)*2000.0) + 10_000
	return &RedisRateLimiter{
		client:       client,
		capacity:     capacity,
		refillPerSec: refillPerSec,
		ttlMs:        ttl,
	}
}

func (rl *RedisRateLimiter) Allow(ctx context.Context, ipKey string) (RateLimitDecision, error) {
	nowMs := time.Now().UnixMilli()
	res, err := tokenBucketLua.Run(
		ctx,
		rl.client,
		[]string{redisRateLimitRoot + ipKey},
		rl.capacity,
		rl.refillPerSec,
		nowMs,
		1,
		rl.ttlMs,
	).Slice()
	if err != nil {
		return RateLimitDecision{}, err
	}
	if len(res) != 3 {
		return RateLimitDecision{}, fmt.Errorf("unexpected lua rate-limit response length %d", len(res))
	}

	allowedInt, _ := res[0].(int64)
	remStr, _ := res[1].(string)
	rem, _ := strconv.ParseFloat(remStr, 64)
	retryMs, _ := res[2].(int64)

	return RateLimitDecision{
		Allowed:      allowedInt == 1,
		Remaining:    rem,
		RetryAfterMs: retryMs,
	}, nil
}

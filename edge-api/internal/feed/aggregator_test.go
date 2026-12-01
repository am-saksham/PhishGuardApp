package feed

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/phishguard/edge-api/internal/canonicalizer"
	"github.com/phishguard/edge-api/internal/config"
	"github.com/phishguard/edge-api/internal/store"
	"github.com/redis/go-redis/v9"
)

type stubLedger struct {
	batches [][]store.HashRecord
	runs    []store.FeedRunResult
	ver     uint64
}

func (s *stubLedger) EnsureSchema(context.Context) error            { return nil }
func (s *stubLedger) Ping(context.Context) error                    { return nil }
func (s *stubLedger) LatestVersion(context.Context) (uint64, error) { return s.ver, nil }
func (s *stubLedger) ComputeDiff(context.Context, uint64) (store.PrefixDiff, error) {
	return store.PrefixDiff{}, nil
}
func (s *stubLedger) ActiveHashesForWarmup(context.Context) ([]store.HashRecord, uint64, error) {
	return nil, 0, nil
}
func (s *stubLedger) ExpireStaleHashes(context.Context, time.Time) (uint64, [][4]byte, error) {
	return s.ver, nil, nil
}
func (s *stubLedger) RecordFeedRun(_ context.Context, run store.FeedRunResult) error {
	s.runs = append(s.runs, run)
	return nil
}
func (s *stubLedger) RecordCommunityReport(context.Context, store.CommunityReportRecord) error {
	return nil
}
func (s *stubLedger) RecordSandboxVerdict(context.Context, store.SandboxVerdictRecord) error {
	return nil
}
func (s *stubLedger) UpsertThreatBatch(_ context.Context, records []store.HashRecord, _ time.Time) (uint64, [][4]byte, int, error) {
	s.ver++
	s.batches = append(s.batches, records)
	return s.ver, nil, len(records), nil
}

func TestAggregatorNormalizesAndPublishesToRedis(t *testing.T) {
	openPhishSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("https://PayPal-Verify.tk:443/a/../login#frag\nnot-a-url\n"))
	}))
	defer openPhishSrv.Close()

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("phish_id,url\n1,http://secure-hdfc-kyc.xyz/otp\n"))
	_ = gw.Close()
	phishTankSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(gzBuf.Bytes())
	}))
	defer phishTankSrv.Close()

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	ledger := &stubLedger{}
	cache := store.NewRedisPrefixStore(rdb)
	logger := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))

	cfg := config.Config{
		OpenPhishURL: openPhishSrv.URL,
		PhishTankURL: phishTankSrv.URL,
		FeedEntryTTL: 24 * time.Hour,
	}
	agg := NewAggregator(cfg, ledger, cache, logger, nil)
	agg.RunOnce(context.Background())

	if len(ledger.batches) != 2 {
		t.Fatalf("expected 2 ingested feed batches, got %d", len(ledger.batches))
	}

	expected, err := canonicalizer.NormalizeAndHashPrimary("https://paypal-verify.tk/login")
	if err != nil {
		t.Fatalf("normalize failed: %v", err)
	}
	pfxHex := hex.EncodeToString(expected.Prefix4B[:])
	fullHex := hex.EncodeToString(expected.FullHash[:])

	matches, ver, err := cache.LookupPrefixes(context.Background(), []string{pfxHex})
	if err != nil {
		t.Fatalf("redis lookup: %v", err)
	}
	if ver == 0 || len(matches[pfxHex]) != 1 || matches[pfxHex][0] != fullHex {
		t.Fatalf("expected full hash %s under prefix %s in Redis, got %+v (ver=%d)", fullHex, pfxHex, matches, ver)
	}
}

package feed

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/phishguard/edge-api/internal/canonicalizer"
	"github.com/phishguard/edge-api/internal/config"
	"github.com/phishguard/edge-api/internal/middleware"
	"github.com/phishguard/edge-api/internal/store"
)

// Aggregator periodically pulls threat feeds (OpenPhish, URLhaus, PhishTank, Phishing.Database),
// normalizes them identically to Tier 1, persists provenance in Postgres, and updates Redis atomically.
type Aggregator struct {
	cfg        config.Config
	ledger     store.ThreatLedger
	cache      store.PrefixCache
	httpClient *http.Client
	logger     *slog.Logger
	metrics    *middleware.Metrics
}

func NewAggregator(
	cfg config.Config,
	ledger store.ThreatLedger,
	cache store.PrefixCache,
	logger *slog.Logger,
	metrics *middleware.Metrics,
) *Aggregator {
	return &Aggregator{
		cfg:        cfg,
		ledger:     ledger,
		cache:      cache,
		httpClient: &http.Client{Timeout: 45 * time.Second},
		logger:     logger,
		metrics:    metrics,
	}
}

// Start runs an immediate initial sync and then polls every FeedSyncInterval (default 30m).
func (a *Aggregator) Start(ctx context.Context) {
	interval := a.cfg.FeedSyncInterval
	if interval <= 0 {
		interval = 30 * time.Minute
	}
	go func() {
		a.RunOnce(ctx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				a.RunOnce(ctx)
			}
		}
	}()
}

// RunOnce executes one full ingestion & expiration cycle across all configured feeds.
func (a *Aggregator) RunOnce(ctx context.Context) {
	type sourceFetch struct {
		name string
		fn   func(context.Context) ([]string, error)
	}
	sources := []sourceFetch{
		{name: "openphish", fn: func(c context.Context) ([]string, error) { return a.fetchLineFeed(c, a.cfg.OpenPhishURL, 50_000) }},
		{name: "phishtank", fn: a.fetchPhishTank},
		{name: "urlhaus", fn: a.fetchURLhaus},
		{name: "phishing_database", fn: func(c context.Context) ([]string, error) {
			return a.fetchLineFeed(c, a.cfg.PhishingDatabaseURL, 50_000)
		}},
	}

	expiresAt := time.Now().UTC().Add(a.cfg.FeedEntryTTL)
	for _, s := range sources {
		if ctx.Err() != nil {
			return
		}
		started := time.Now().UTC()
		urls, err := s.fn(ctx)
		if err != nil {
			a.logger.Warn("feed_fetch_failed", "source", s.name, "error", err.Error())
			_ = a.ledger.RecordFeedRun(ctx, store.FeedRunResult{
				Source:       s.name,
				Status:       "error",
				ErrorSummary: err.Error(),
				StartedAt:    started,
				FinishedAt:   time.Now().UTC(),
			})
			continue
		}
		if len(urls) == 0 {
			continue
		}

		records, skipped := normalizeFeedRecords(s.name, urls)
		ver, _, affected, upsertErr := a.ledger.UpsertThreatBatch(ctx, records, expiresAt)
		if upsertErr != nil {
			a.logger.Error("feed_ledger_upsert_failed", "source", s.name, "error", upsertErr.Error())
			continue
		}
		if cacheErr := a.cache.ApplyAtomicBatch(ctx, records, nil, ver); cacheErr != nil {
			a.logger.Error("feed_redis_update_failed", "source", s.name, "error", cacheErr.Error())
			continue
		}
		if a.metrics != nil {
			a.metrics.FeedIngestedTotal.WithLabelValues(s.name).Add(float64(len(records)))
		}
		_ = a.ledger.RecordFeedRun(ctx, store.FeedRunResult{
			Source:       s.name,
			FetchedCount: len(urls),
			AddedCount:   affected,
			SkippedCount: skipped,
			VersionSeq:   ver,
			Status:       "ok",
			StartedAt:    started,
			FinishedAt:   time.Now().UTC(),
		})
		a.logger.Info("feed_ingested",
			"source", s.name,
			"fetched", len(urls),
			"normalized", len(records),
			"skipped", skipped,
			"list_version", ver,
		)
	}

	if ver, removed, err := a.ledger.ExpireStaleHashes(ctx, time.Now().UTC()); err == nil && len(removed) > 0 {
		if cacheErr := a.cache.ApplyAtomicBatch(ctx, nil, removed, ver); cacheErr != nil {
			a.logger.Error("feed_redis_expire_failed", "error", cacheErr.Error())
		}
	}
}

func normalizeFeedRecords(source string, rawURLs []string) ([]store.HashRecord, int) {
	records := make([]store.HashRecord, 0, len(rawURLs))
	skipped := 0
	for _, raw := range rawURLs {
		entry, err := canonicalizer.NormalizeAndHashPrimary(raw)
		if err != nil {
			skipped++
			continue
		}
		records = append(records, store.HashRecord{
			FullHash: entry.FullHash,
			Prefix4B: entry.Prefix4B,
			Source:   source,
		})
	}
	return records, skipped
}

func (a *Aggregator) fetchLineFeed(ctx context.Context, feedURL string, limit int) ([]string, error) {
	if strings.TrimSpace(feedURL) == "" {
		return nil, nil
	}
	body, err := a.doGet(ctx, feedURL)
	if err != nil {
		return nil, err
	}
	var urls []string
	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		ln := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(ln, "http://") || strings.HasPrefix(ln, "https://") {
			urls = append(urls, ln)
			if limit > 0 && len(urls) >= limit {
				break
			}
		}
	}
	return urls, scanner.Err()
}

func (a *Aggregator) fetchPhishTank(ctx context.Context) ([]string, error) {
	if strings.TrimSpace(a.cfg.PhishTankURL) == "" {
		return nil, nil
	}
	body, err := a.doGet(ctx, a.cfg.PhishTankURL)
	if err != nil {
		return nil, err
	}
	var csvReader io.Reader = bytes.NewReader(body)
	if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
		gz, gzErr := gzip.NewReader(bytes.NewReader(body))
		if gzErr != nil {
			return nil, gzErr
		}
		defer gz.Close()
		csvReader = gz
	}
	r := csv.NewReader(csvReader)
	headers, err := r.Read()
	if err != nil {
		return nil, err
	}
	urlIdx := -1
	for i, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h), "url") {
			urlIdx = i
			break
		}
	}
	if urlIdx < 0 {
		return nil, fmt.Errorf("phishtank csv missing url column")
	}
	var urls []string
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		if urlIdx < len(row) {
			u := strings.TrimSpace(row[urlIdx])
			if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
				urls = append(urls, u)
			}
		}
	}
	return urls, nil
}

func (a *Aggregator) fetchURLhaus(ctx context.Context) ([]string, error) {
	key := strings.TrimSpace(a.cfg.URLhausAuthKey)
	if key == "" {
		return nil, nil
	}
	endpoint := fmt.Sprintf("https://urlhaus-api.abuse.ch/v2/files/exports/%s/csv_recent/", key)
	body, err := a.doGet(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	var textReader io.Reader = bytes.NewReader(body)
	if len(body) >= 2 && body[0] == 'P' && body[1] == 'K' {
		zr, zErr := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if zErr != nil {
			return nil, zErr
		}
		if len(zr.File) > 0 {
			rc, oErr := zr.File[0].Open()
			if oErr != nil {
				return nil, oErr
			}
			defer rc.Close()
			textReader = rc
		}
	}

	var urls []string
	scanner := bufio.NewScanner(textReader)
	for scanner.Scan() {
		ln := strings.TrimSpace(scanner.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		r := csv.NewReader(strings.NewReader(ln))
		row, rErr := r.Read()
		if rErr != nil || len(row) < 3 {
			continue
		}
		u := strings.TrimSpace(row[2])
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			urls = append(urls, u)
		}
	}
	return urls, scanner.Err()
}

func (a *Aggregator) doGet(ctx context.Context, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "PhishGuard-Edge-Aggregator/1.0")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
}

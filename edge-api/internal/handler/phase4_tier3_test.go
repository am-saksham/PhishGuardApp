package handler_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/phishguard/edge-api/internal/allowlist"
	"github.com/phishguard/edge-api/internal/auth"
	"github.com/phishguard/edge-api/internal/canonicalizer"
	"github.com/phishguard/edge-api/internal/handler"
	"github.com/phishguard/edge-api/internal/middleware"
	"github.com/phishguard/edge-api/internal/promoter"
	"github.com/phishguard/edge-api/internal/queue"
	"github.com/phishguard/edge-api/internal/server"
	"github.com/phishguard/edge-api/internal/store"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

func setupTier3TestEnv(t *testing.T) (
	http.Handler,
	*memoryLedger,
	*store.RedisPrefixStore,
	*redis.Client,
	*allowlist.Allowlist,
	*bytes.Buffer,
	*ecdsa.PrivateKey,
) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cache := store.NewRedisPrefixStore(rdb)
	limiter := store.NewRedisRateLimiter(rdb, 200, 100)
	ledger := newMemoryLedger()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	verifier, err := auth.NewVerifier(auth.VerifierConfig{
		Required:       true,
		ExpectedIssuer: "https://phishguard.local/attestation",
		ExpectedAud:    "phishguard-edge-api",
		ExpectedPkg:    "com.phishguard.android",
		PublicKeyPEM:   pubPEM,
	})
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}

	tranco, err := allowlist.NewEmbeddedAllowlist()
	if err != nil {
		t.Fatalf("embedded allowlist: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	reg := prometheus.NewRegistry()
	metrics := middleware.NewMetrics(reg)
	broker := queue.NewStreamBroker(rdb)

	h := server.NewRouterWithTier3(
		ledger,
		cache,
		limiter,
		verifier,
		300,
		logger,
		metrics,
		reg,
		server.Tier3RouterOptions{
			Broker:          broker,
			Allowlist:       tranco,
			ReportQuorumMin: 2,
			SandboxCooldown: time.Hour,
		},
	)
	return h, ledger, cache, rdb, tranco, &logBuf, priv
}

func signDeviceToken(t *testing.T, priv *ecdsa.PrivateKey, subject string) string {
	t.Helper()
	claims := auth.AttestationClaims{
		PackageName:              "com.phishguard.android",
		DeviceRecognitionVerdict: []string{"MEETS_DEVICE_INTEGRITY"},
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   subject,
			Issuer:    "https://phishguard.local/attestation",
			Audience:  jwt.ClaimStrings{"phishguard-edge-api"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signed
}

func TestCommunityReportTrancoGuardAndSybilQuorumAndQueryStripping(t *testing.T) {
	h, ledger, _, rdb, _, logBuf, priv := setupTier3TestEnv(t)
	ctx := context.Background()

	// 1. Unattested POST /v1/reports must fail with 401 and leave Redis unchanged.
	unauthBody, _ := json.Marshal(handler.ReportRequest{URL: "https://fake-login-portal.tk/auth?reset_token=SECRET123"})
	unauthReq := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(unauthBody))
	unauthResp := httptest.NewRecorder()
	h.ServeHTTP(unauthResp, unauthReq)
	if unauthResp.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unattested report, got %d", unauthResp.Code)
	}

	// 2. Attested reports against Tranco Top 100k domains (amazon.in, google.com) must NEVER queue or block.
	tok1 := signDeviceToken(t, priv, "device-1")
	tok2 := signDeviceToken(t, priv, "device-2")
	for _, pair := range []struct {
		tok  string
		addr string
	}{
		{tok1, "198.51.100.10:1111"},
		{tok2, "203.0.113.20:2222"},
	} {
		protectedBody, _ := json.Marshal(handler.ReportRequest{URL: "https://www.amazon.in/dp/B09G9BL5CP?ref=attack"})
		req := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(protectedBody))
		req.RemoteAddr = pair.addr
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-PhishGuard-Attestation", pair.tok)
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		if resp.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d", resp.Code)
		}
		var rr handler.ReportResponse
		_ = json.Unmarshal(resp.Body.Bytes(), &rr)
		if rr.Status != "protected_allowlist_hold" || rr.Queued || rr.Promoted {
			t.Fatalf("expected protected_allowlist_hold without queue/promotion, got %+v", rr)
		}
	}

	if qLen, _ := rdb.XLen(ctx, queue.Tier3QueueStream).Result(); qLen != 0 {
		t.Fatalf("expected 0 queued jobs for Tranco allowlist domain, got %d", qLen)
	}

	// 3. Same-subnet Sybil burst against an unknown phishing domain cannot hit quorum.
	targetURL := "https://fake-login-portal.tk/auth/reset?reset_token=SECRET_OTP_987#frag"
	for i := 0; i < 4; i++ {
		tokSameNet := signDeviceToken(t, priv, "sybil-dev-"+string(rune('a'+i)))
		b, _ := json.Marshal(handler.ReportRequest{URL: targetURL})
		req := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(b))
		req.RemoteAddr = "198.51.100." + string(rune('1'+i)) + ":4444" // all inside same /24 subnet
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-PhishGuard-Attestation", tokSameNet)
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		var rr handler.ReportResponse
		_ = json.Unmarshal(resp.Body.Bytes(), &rr)
		if rr.Status != "pending_quorum" || rr.Votes != 1 || rr.Queued || rr.Promoted {
			t.Fatalf("expected pending_quorum with 1 /24 subnet vote, got %+v", rr)
		}
	}

	// Ledger threat index and Redis prefix cache must STILL be empty before sandbox confirmation!
	if len(ledger.active) != 0 {
		t.Fatalf("community reports must never write directly to active threat_hashes, got %d", len(ledger.active))
	}
	if qLen, _ := rdb.XLen(ctx, queue.Tier3QueueStream).Result(); qLen != 0 {
		t.Fatalf("expected 0 queued jobs before multi-subnet quorum, got %d", qLen)
	}

	// 4. Second distinct /24 subnet reaches quorum -> enqueues query-stripped URL ONLY (still not promoted!).
	b2, _ := json.Marshal(handler.ReportRequest{URL: targetURL})
	req2 := httptest.NewRequest(http.MethodPost, "/v1/reports", bytes.NewReader(b2))
	req2.RemoteAddr = "203.0.113.55:4444"
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-PhishGuard-Attestation", tok2)
	resp2 := httptest.NewRecorder()
	h.ServeHTTP(resp2, req2)
	var rr2 handler.ReportResponse
	_ = json.Unmarshal(resp2.Body.Bytes(), &rr2)
	if rr2.Status != "queued_for_sandbox" || !rr2.Queued || rr2.Promoted || rr2.Votes != 2 {
		t.Fatalf("expected queued_for_sandbox after distinct quorum, got %+v", rr2)
	}
	if len(ledger.active) != 0 {
		t.Fatalf("expected 0 active hashes prior to sandbox confirmation, got %d", len(ledger.active))
	}

	// Inspect Redis Stream payload: must contain ONLY stripped scheme://host/path (zero SECRET_OTP_987).
	msgs, err := rdb.XRange(ctx, queue.Tier3QueueStream, "-", "+").Result()
	if err != nil || len(msgs) != 1 {
		t.Fatalf("expected 1 stream job, got len=%d err=%v", len(msgs), err)
	}
	queuedURL, _ := msgs[0].Values["url"].(string)
	if queuedURL != "https://fake-login-portal.tk/auth/reset" {
		t.Fatalf("expected query-stripped URL in stream, got %q", queuedURL)
	}
	if strings.Contains(queuedURL, "SECRET_OTP_987") || strings.Contains(logBuf.String(), "SECRET_OTP_987") || strings.Contains(logBuf.String(), "fake-login-portal.tk") {
		t.Fatalf("privacy violation: query token or URL leaked")
	}
}

func TestTier3VerdictPromoterClosedLoopToRedisAndMobileDeltaSync(t *testing.T) {
	h, ledger, cache, rdb, tranco, _, priv := setupTier3TestEnv(t)
	ctx := context.Background()
	token := signDeviceToken(t, priv, "mobile-sync-tester")

	// Publish a sandbox-confirmed malicious verdict AND an attempted false-positive on protected google.com.
	phishStripped := "https://sbi-kyc-update-alert-2026.xyz/login/otp"
	for _, msg := range []map[string]any{
		{
			"job_id":            "job-mal-1",
			"url":               phishStripped + "?should_not_matter=1",
			"registered_domain": "sbi-kyc-update-alert-2026.xyz",
			"final_verdict":     "malicious",
			"ensemble_score":    "0.94",
			"signals":           `{"rdap_age_days":2,"has_otp_field":true,"phash_brand":"sbi"}`,
		},
		{
			"job_id":            "job-tranco-fp",
			"url":               "https://accounts.google.com/signin",
			"registered_domain": "google.com",
			"final_verdict":     "malicious",
			"ensemble_score":    "0.88",
			"signals":           `{"has_password_field":true}`,
		},
	} {
		if err := rdb.XAdd(ctx, &redis.XAddArgs{Stream: queue.Tier3VerdictsStream, Values: msg}).Err(); err != nil {
			t.Fatalf("xadd verdict: %v", err)
		}
	}

	prom := promoter.NewVerdictPromoter(rdb, ledger, cache, tranco, nil, nil, 24*time.Hour)
	processed, err := prom.ProcessPendingOnce(ctx)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if processed != 2 {
		t.Fatalf("expected 2 processed verdicts, got %d", processed)
	}

	// Verify google.com was NOT promoted while sbi-kyc-update-alert-2026.xyz WAS promoted!
	entry, _ := canonicalizer.NormalizeAndHashPrimary(phishStripped)
	pfxHex := hex.EncodeToString(entry.Prefix4B[:])
	fullHex := hex.EncodeToString(entry.FullHash[:])

	googleEntry, _ := canonicalizer.NormalizeAndHashPrimary("https://accounts.google.com/signin")
	googlePfxHex := hex.EncodeToString(googleEntry.Prefix4B[:])

	lookupBody, _ := json.Marshal(handler.LookupRequest{Prefixes: []string{pfxHex, googlePfxHex}})
	lReq := httptest.NewRequest(http.MethodPost, "/v1/hashes:lookup", bytes.NewReader(lookupBody))
	lReq.RemoteAddr = "198.51.100.42:1234"
	lReq.Header.Set("Content-Type", "application/json")
	lReq.Header.Set("X-PhishGuard-Attestation", token)
	lResp := httptest.NewRecorder()
	h.ServeHTTP(lResp, lReq)
	if lResp.Code != http.StatusOK {
		t.Fatalf("lookup status=%d", lResp.Code)
	}

	var parsed handler.LookupResponse
	_ = json.Unmarshal(lResp.Body.Bytes(), &parsed)
	if len(parsed.Matches) != 1 || parsed.Matches[0].Prefix != pfxHex || !slices.Contains(parsed.Matches[0].FullHashes, fullHex) {
		t.Fatalf("expected promoted Tier 3 phishing hash in Redis lookup and zero Tranco false positives, got %+v", parsed)
	}

	// Verify mobile PGDL delta sync exposes the newly promoted prefix!
	dReq := httptest.NewRequest(http.MethodGet, "/v1/lists/diff?since_version=0", nil)
	dReq.RemoteAddr = "198.51.100.42:1234"
	dReq.Header.Set("X-PhishGuard-Attestation", token)
	dResp := httptest.NewRecorder()
	h.ServeHTTP(dResp, dReq)
	if dResp.Code != http.StatusOK {
		t.Fatalf("diff status=%d", dResp.Code)
	}
	raw := dResp.Body.Bytes()
	if len(raw) != 36 || string(raw[:4]) != "PGDL" || binary.LittleEndian.Uint32(raw[24:28]) != 1 || !bytes.Equal(raw[32:36], entry.Prefix4B[:]) {
		t.Fatalf("expected PGDL delta with promoted prefix %x, got len=%d", entry.Prefix4B, len(raw))
	}
}

func TestSandboxEnqueueStripsQueryParamsAndAllowsMultiTenantSubdomains(t *testing.T) {
	h, _, _, rdb, _, logBuf, priv := setupTier3TestEnv(t)
	ctx := context.Background()
	token := signDeviceToken(t, priv, "mobile-enqueue-tester")

	// 1. Multi-tenant phishing subdomain (evil-bank.blogspot.com) should enqueue stripped URL.
	raw := "https://evil-bank.blogspot.com/auth/signin?otp=991122#frag"
	body, _ := json.Marshal(handler.SandboxEnqueueRequest{URL: raw, LexicalScore: 0.91})
	req := httptest.NewRequest(http.MethodPost, "/v1/sandbox:enqueue", bytes.NewReader(body))
	req.RemoteAddr = "198.51.100.88:5555"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-PhishGuard-Attestation", token)
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)
	if resp.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", resp.Code, resp.Body.String())
	}
	var er handler.SandboxEnqueueResponse
	_ = json.Unmarshal(resp.Body.Bytes(), &er)
	if !er.Queued || er.Status != "queued" {
		t.Fatalf("expected queued=true, got %+v", er)
	}

	// Duplicate enqueue within cooldown is deduped.
	reqDup := httptest.NewRequest(http.MethodPost, "/v1/sandbox:enqueue", bytes.NewReader(body))
	reqDup.RemoteAddr = "198.51.100.88:5555"
	reqDup.Header.Set("Content-Type", "application/json")
	reqDup.Header.Set("X-PhishGuard-Attestation", token)
	respDup := httptest.NewRecorder()
	h.ServeHTTP(respDup, reqDup)
	var erDup handler.SandboxEnqueueResponse
	_ = json.Unmarshal(respDup.Body.Bytes(), &erDup)
	if erDup.Queued || erDup.Status != "cooldown_deduped" {
		t.Fatalf("expected cooldown_deduped, got %+v", erDup)
	}

	msgs, err := rdb.XRange(ctx, queue.Tier3QueueStream, "-", "+").Result()
	if err != nil || len(msgs) != 1 {
		t.Fatalf("expected 1 job in stream, got %d (err=%v)", len(msgs), err)
	}
	if got := msgs[0].Values["url"]; got != "https://evil-bank.blogspot.com/auth/signin" {
		t.Fatalf("expected stripped URL, got %v", got)
	}
	if strings.Contains(logBuf.String(), "991122") || strings.Contains(logBuf.String(), "evil-bank.blogspot.com") {
		t.Fatalf("privacy violation in logs:\n%s", logBuf.String())
	}
}

func TestPhase5PrometheusMetricsAndHealthAlias(t *testing.T) {
	h, _, _, _, _, _, priv := setupTier3TestEnv(t)
	token := signDeviceToken(t, priv, "telemetry-tester")

	// /health alias must respond 200 OK
	hReq := httptest.NewRequest(http.MethodGet, "/health", nil)
	hResp := httptest.NewRecorder()
	h.ServeHTTP(hResp, hReq)
	if hResp.Code != http.StatusOK {
		t.Fatalf("expected /health 200, got %d", hResp.Code)
	}

	// Update tier1_local_resolution_ratio via integer-only aggregate /v1/telemetry
	tBody := []byte(`{"tier1_resolved":94,"tier2_escalated":6}`)
	tReq := httptest.NewRequest(http.MethodPost, "/v1/telemetry", bytes.NewReader(tBody))
	tReq.RemoteAddr = "198.51.100.77:1234"
	tReq.Header.Set("Content-Type", "application/json")
	tReq.Header.Set("X-PhishGuard-Attestation", token)
	tResp := httptest.NewRecorder()
	h.ServeHTTP(tResp, tReq)
	if tResp.Code != http.StatusAccepted {
		t.Fatalf("expected 202 from /v1/telemetry, got %d: %s", tResp.Code, tResp.Body.String())
	}

	// Trigger one lookup so edge_lookup_duration_seconds histogram appears in /metrics
	lBody, _ := json.Marshal(handler.LookupRequest{Prefixes: []string{"01020304"}})
	lReq := httptest.NewRequest(http.MethodPost, "/v1/hashes:lookup", bytes.NewReader(lBody))
	lReq.RemoteAddr = "198.51.100.77:1234"
	lReq.Header.Set("Content-Type", "application/json")
	lReq.Header.Set("X-PhishGuard-Attestation", token)
	lResp := httptest.NewRecorder()
	h.ServeHTTP(lResp, lReq)
	if lResp.Code != http.StatusOK {
		t.Fatalf("lookup status=%d", lResp.Code)
	}

	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mResp := httptest.NewRecorder()
	h.ServeHTTP(mResp, mReq)
	metricsText := mResp.Body.String()
	for _, want := range []string{
		"edge_lookup_duration_seconds_bucket",
		"tier1_local_resolution_ratio 0.94",
		"redis_cache_hit_ratio",
		"sandbox_queue_lag",
	} {
		if !strings.Contains(metricsText, want) {
			t.Fatalf("missing Prometheus metric %q in /metrics output", want)
		}
	}
}

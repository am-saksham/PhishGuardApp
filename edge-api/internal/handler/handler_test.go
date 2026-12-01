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
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/phishguard/edge-api/internal/auth"
	"github.com/phishguard/edge-api/internal/canonicalizer"
	"github.com/phishguard/edge-api/internal/handler"
	"github.com/phishguard/edge-api/internal/middleware"
	"github.com/phishguard/edge-api/internal/server"
	"github.com/phishguard/edge-api/internal/store"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

type memoryLedger struct {
	mu       sync.Mutex
	version  uint64
	active   map[[32]byte]store.HashRecord
	deltas   []deltaEntry
	reports  []store.CommunityReportRecord
	verdicts map[[32]byte]store.SandboxVerdictRecord
}

type deltaEntry struct {
	version uint64
	prefix  [4]byte
	op      int16
}

func newMemoryLedger() *memoryLedger {
	return &memoryLedger{
		active:   make(map[[32]byte]store.HashRecord),
		verdicts: make(map[[32]byte]store.SandboxVerdictRecord),
	}
}

func (m *memoryLedger) EnsureSchema(context.Context) error { return nil }
func (m *memoryLedger) Ping(context.Context) error         { return nil }
func (m *memoryLedger) RecordFeedRun(context.Context, store.FeedRunResult) error {
	return nil
}

func (m *memoryLedger) RecordCommunityReport(_ context.Context, rep store.CommunityReportRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reports = append(m.reports, rep)
	return nil
}

func (m *memoryLedger) RecordSandboxVerdict(_ context.Context, v store.SandboxVerdictRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verdicts[v.URLHash] = v
	return nil
}

func (m *memoryLedger) LatestVersion(context.Context) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version, nil
}

func (m *memoryLedger) UpsertThreatBatch(_ context.Context, records []store.HashRecord, _ time.Time) (uint64, [][4]byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(records) == 0 {
		return m.version, nil, 0, nil
	}
	activePrefixes := make(map[[4]byte]bool)
	for _, r := range m.active {
		activePrefixes[r.Prefix4B] = true
	}
	var added [][4]byte
	seenAdd := make(map[[4]byte]bool)
	for _, r := range records {
		m.active[r.FullHash] = r
		if !activePrefixes[r.Prefix4B] && !seenAdd[r.Prefix4B] {
			seenAdd[r.Prefix4B] = true
			added = append(added, r.Prefix4B)
		}
	}
	if len(added) > 0 {
		m.version++
		for _, p := range added {
			m.deltas = append(m.deltas, deltaEntry{version: m.version, prefix: p, op: 1})
		}
	}
	return m.version, added, len(records), nil
}

func (m *memoryLedger) ExpireStaleHashes(context.Context, time.Time) (uint64, [][4]byte, error) {
	return m.version, nil, nil
}

func (m *memoryLedger) RevokePrefix(_ context.Context, prefix [4]byte) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := false
	for k, v := range m.active {
		if v.Prefix4B == prefix {
			delete(m.active, k)
			removed = true
		}
	}
	if removed {
		m.version++
		m.deltas = append(m.deltas, deltaEntry{version: m.version, prefix: prefix, op: -1})
	}
	return m.version
}

func (m *memoryLedger) ComputeDiff(_ context.Context, sinceVersion uint64) (store.PrefixDiff, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sinceVersion >= m.version {
		return store.PrefixDiff{FromVersion: sinceVersion, ToVersion: m.version}, nil
	}
	if sinceVersion == 0 {
		seen := make(map[[4]byte]bool)
		var adds [][4]byte
		for _, r := range m.active {
			if !seen[r.Prefix4B] {
				seen[r.Prefix4B] = true
				adds = append(adds, r.Prefix4B)
			}
		}
		sort.Slice(adds, func(i, j int) bool { return bytes.Compare(adds[i][:], adds[j][:]) < 0 })
		return store.PrefixDiff{FromVersion: 0, ToVersion: m.version, Additions: adds}, nil
	}
	net := make(map[[4]byte]int16)
	for _, d := range m.deltas {
		if d.version > sinceVersion && d.version <= m.version {
			net[d.prefix] += d.op
		}
	}
	var adds, rems [][4]byte
	for p, sum := range net {
		if sum > 0 {
			adds = append(adds, p)
		} else if sum < 0 {
			rems = append(rems, p)
		}
	}
	sort.Slice(adds, func(i, j int) bool { return bytes.Compare(adds[i][:], adds[j][:]) < 0 })
	sort.Slice(rems, func(i, j int) bool { return bytes.Compare(rems[i][:], rems[j][:]) < 0 })
	return store.PrefixDiff{FromVersion: sinceVersion, ToVersion: m.version, Additions: adds, Removals: rems}, nil
}

func (m *memoryLedger) ActiveHashesForWarmup(context.Context) ([]store.HashRecord, uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.HashRecord, 0, len(m.active))
	for _, r := range m.active {
		out = append(out, r)
	}
	return out, m.version, nil
}

func setupTestEnv(t *testing.T, rlCapacity float64) (http.Handler, *memoryLedger, *store.RedisPrefixStore, *bytes.Buffer, string) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cache := store.NewRedisPrefixStore(rdb)
	limiter := store.NewRedisRateLimiter(rdb, rlCapacity, 1.0)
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

	claims := auth.AttestationClaims{
		PackageName:              "com.phishguard.android",
		DeviceRecognitionVerdict: []string{"MEETS_DEVICE_INTEGRITY"},
		RegisteredClaims: jwt.RegisteredClaims{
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

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	reg := prometheus.NewRegistry()
	metrics := middleware.NewMetrics(reg)

	h := server.NewRouter(ledger, cache, limiter, verifier, 300, logger, metrics, reg)
	return h, ledger, cache, &logBuf, signed
}

func TestLookupKAnonymityAndZeroCleartextURLLogging(t *testing.T) {
	h, ledger, cache, logBuf, token := setupTestEnv(t, 100)

	phishURL := "https://evil-login-verify.tk/secure/session?secret_token=abc123"
	entry, err := canonicalizer.NormalizeAndHashPrimary(phishURL)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	rec := store.HashRecord{FullHash: entry.FullHash, Prefix4B: entry.Prefix4B, Source: "openphish"}
	ver, _, _, err := ledger.UpsertThreatBatch(context.Background(), []store.HashRecord{rec}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := cache.ApplyAtomicBatch(context.Background(), []store.HashRecord{rec}, nil, ver); err != nil {
		t.Fatalf("redis batch: %v", err)
	}

	pfxHex := hex.EncodeToString(entry.Prefix4B[:])
	fullHex := hex.EncodeToString(entry.FullHash[:])

	// Valid k-anonymity lookup
	body, _ := json.Marshal(handler.LookupRequest{Prefixes: []string{pfxHex, "deadbeef"}})
	req := httptest.NewRequest(http.MethodPost, "/v1/hashes:lookup", bytes.NewReader(body))
	req.RemoteAddr = "203.0.113.10:1234"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-PhishGuard-Attestation", token)
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if got := resp.Header().Get("Cache-TTL-Seconds"); got != "300" {
		t.Fatalf("expected Cache-TTL-Seconds=300, got %q", got)
	}

	var parsed handler.LookupResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if len(parsed.Matches) != 1 || parsed.Matches[0].Prefix != pfxHex || !slices.Contains(parsed.Matches[0].FullHashes, fullHex) {
		t.Fatalf("unexpected lookup response: %+v", parsed)
	}

	// Adversarial attempt to send a cleartext URL in lookup payload -> must return 400 AND never log URL
	badBody, _ := json.Marshal(handler.LookupRequest{Prefixes: []string{"https://secret-user-bank.example.com/reset?token=xyz"}})
	req2 := httptest.NewRequest(http.MethodPost, "/v1/hashes:lookup?url=https://never-log-this.example.org/private", bytes.NewReader(badBody))
	req2.RemoteAddr = "203.0.113.11:1234"
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-PhishGuard-Attestation", token)
	resp2 := httptest.NewRecorder()
	h.ServeHTTP(resp2, req2)

	if resp2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on cleartext URL in prefix field, got %d", resp2.Code)
	}

	// Assert ZERO cleartext URLs or query values ever entered server logs
	logs := logBuf.String()
	for _, forbidden := range []string{"http://", "https://", "secret-user-bank", "never-log-this", "evil-login-verify", "secret_token", "token=xyz"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("privacy violation: forbidden cleartext %q found in logs:\n%s", forbidden, logs)
		}
	}
}

func TestDeltaSyncPGDLWireFormatAndNetFolding(t *testing.T) {
	h, ledger, _, _, token := setupTestEnv(t, 100)

	e1, _ := canonicalizer.NormalizeAndHashPrimary("https://phish-one.xyz/login")
	e2, _ := canonicalizer.NormalizeAndHashPrimary("https://phish-two.top/otp")
	r1 := store.HashRecord{FullHash: e1.FullHash, Prefix4B: e1.Prefix4B, Source: "openphish"}
	r2 := store.HashRecord{FullHash: e2.FullHash, Prefix4B: e2.Prefix4B, Source: "phishtank"}

	v1, _, _, _ := ledger.UpsertThreatBatch(context.Background(), []store.HashRecord{r1}, time.Now().Add(time.Hour))
	v2, _, _, _ := ledger.UpsertThreatBatch(context.Background(), []store.HashRecord{r2}, time.Now().Add(time.Hour))

	// Diff since version 1 should contain ONLY r2 addition
	req := httptest.NewRequest(http.MethodGet, "/v1/lists/diff?since_version=1", nil)
	req.Header.Set("X-PhishGuard-Attestation", token)
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.Code)
	}
	raw := resp.Body.Bytes()
	if len(raw) != 32+4 || string(raw[:4]) != "PGDL" {
		t.Fatalf("unexpected PGDL payload length=%d magic=%q", len(raw), string(raw[:4]))
	}
	fromVer := binary.LittleEndian.Uint64(raw[8:16])
	toVer := binary.LittleEndian.Uint64(raw[16:24])
	addCnt := binary.LittleEndian.Uint32(raw[24:28])
	remCnt := binary.LittleEndian.Uint32(raw[28:32])
	if fromVer != v1 || toVer != v2 || addCnt != 1 || remCnt != 0 {
		t.Fatalf("unexpected diff header: from=%d to=%d add=%d rem=%d", fromVer, toVer, addCnt, remCnt)
	}
	if !bytes.Equal(raw[32:36], e2.Prefix4B[:]) {
		t.Fatalf("expected prefix %x, got %x", e2.Prefix4B, raw[32:36])
	}

	// Revoking r2 after v2 should net out to 0 additions/0 removals since v1!
	_ = ledger.RevokePrefix(context.Background(), e2.Prefix4B)
	req2 := httptest.NewRequest(http.MethodGet, "/v1/lists/diff?since_version=1", nil)
	req2.Header.Set("X-PhishGuard-Attestation", token)
	resp2 := httptest.NewRecorder()
	h.ServeHTTP(resp2, req2)
	raw2 := resp2.Body.Bytes()
	if add := binary.LittleEndian.Uint32(raw2[24:28]); add != 0 {
		t.Fatalf("expected net 0 additions after add+revoke, got %d", add)
	}
}

func TestRedisPerIPTokenBucketRateLimit(t *testing.T) {
	// Capacity = 3 tokens so 4th consecutive burst request must return 429
	h, _, _, _, token := setupTestEnv(t, 3)

	body, _ := json.Marshal(handler.LookupRequest{Prefixes: []string{"01020304"}})
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/hashes:lookup", bytes.NewReader(body))
		req.RemoteAddr = "198.51.100.77:5555"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-PhishGuard-Attestation", token)
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		if i < 3 && resp.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i, resp.Code)
		}
		if i == 3 && resp.Code != http.StatusTooManyRequests {
			t.Fatalf("request %d expected 429 rate limit, got %d", i, resp.Code)
		}
	}
}

package handler

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/phishguard/edge-api/internal/middleware"
	"github.com/phishguard/edge-api/internal/store"
)

const (
	maxLookupBodyBytes = 4096
	maxPrefixesPerReq  = 32
)

type LookupRequest struct {
	Prefixes []string `json:"prefixes"`
}

type PrefixMatch struct {
	Prefix     string   `json:"prefix"`
	FullHashes []string `json:"full_hashes"`
}

type LookupResponse struct {
	Matches         []PrefixMatch `json:"matches"`
	CacheTTLSeconds int           `json:"cache_ttl_seconds"`
	ListVersion     uint64        `json:"list_version"`
}

// LookupHandler handles POST /v1/hashes:lookup using strict 4-byte k-anonymity prefixes.
type LookupHandler struct {
	cache           store.PrefixCache
	cacheTTLSeconds int
	metrics         *middleware.Metrics
}

func NewLookupHandler(cache store.PrefixCache, cacheTTLSeconds int, metrics *middleware.Metrics) *LookupHandler {
	if cacheTTLSeconds <= 0 {
		cacheTTLSeconds = 300
	}
	return &LookupHandler{
		cache:           cache,
		cacheTTLSeconds: cacheTTLSeconds,
		metrics:         metrics,
	}
}

func (h *LookupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	statusLabel := "200"
	defer func() {
		if h.metrics != nil {
			elapsed := time.Since(started).Seconds()
			h.metrics.LookupDurationSeconds.Observe(elapsed)
			h.metrics.EdgeLookupDurationSeconds.Observe(elapsed)
			h.metrics.LookupRequestsTotal.WithLabelValues(statusLabel).Inc()
		}
	}()

	if r.Method != http.MethodPost {
		statusLabel = "405"
		http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLookupBodyBytes)
	var req LookupRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		statusLabel = "400"
		http.Error(w, `{"error":"invalid_json_payload"}`, http.StatusBadRequest)
		return
	}

	if len(req.Prefixes) == 0 || len(req.Prefixes) > maxPrefixesPerReq {
		statusLabel = "400"
		http.Error(w, `{"error":"invalid_prefix_count"}`, http.StatusBadRequest)
		return
	}

	normalized := make([]string, 0, len(req.Prefixes))
	seen := make(map[string]struct{}, len(req.Prefixes))
	for _, raw := range req.Prefixes {
		p, ok := validateHexPrefix4B(raw)
		if !ok {
			// Reject cleartext URLs or malformed prefixes without echoing input back.
			statusLabel = "400"
			http.Error(w, `{"error":"invalid_prefix_format"}`, http.StatusBadRequest)
			return
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			normalized = append(normalized, p)
		}
	}

	rawMatches, listVersion, err := h.cache.LookupPrefixes(r.Context(), normalized)
	if err != nil {
		statusLabel = "503"
		http.Error(w, `{"error":"prefix_index_unavailable"}`, http.StatusServiceUnavailable)
		return
	}

	matches := make([]PrefixMatch, 0, len(rawMatches))
	for _, p := range normalized {
		if fulls, found := rawMatches[p]; found && len(fulls) > 0 {
			matches = append(matches, PrefixMatch{
				Prefix:     p,
				FullHashes: fulls,
			})
		}
	}

	ttlStr := strconv.Itoa(h.cacheTTLSeconds)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-TTL-Seconds", ttlStr)
	w.Header().Set("Cache-Control", "public, max-age="+ttlStr)
	w.Header().Set("X-List-Version", strconv.FormatUint(listVersion, 10))
	w.WriteHeader(http.StatusOK)

	_ = json.NewEncoder(w).Encode(LookupResponse{
		Matches:         matches,
		CacheTTLSeconds: h.cacheTTLSeconds,
		ListVersion:     listVersion,
	})
}

func validateHexPrefix4B(raw string) (string, bool) {
	if len(raw) != 8 {
		return "", false
	}
	for i := 0; i < 8; i++ {
		c := raw[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return "", false
		}
	}
	return strings.ToLower(raw), true
}

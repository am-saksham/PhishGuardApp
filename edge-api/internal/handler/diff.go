package handler

import (
	"encoding/binary"
	"net/http"
	"strconv"

	"github.com/phishguard/edge-api/internal/store"
)

const (
	pgdlMagic      = "PGDL"
	pgdlVersion    = uint32(1)
	pgdlHeaderSize = 32 // 4 (magic) + 4 (ver) + 8 (from) + 8 (to) + 4 (add_cnt) + 4 (rem_cnt)
)

// DiffHandler serves compact binary PGDL prefix deltas on GET /v1/lists/diff?since_version=...
type DiffHandler struct {
	ledger          store.ThreatLedger
	cacheTTLSeconds int
}

func NewDiffHandler(ledger store.ThreatLedger, cacheTTLSeconds int) *DiffHandler {
	if cacheTTLSeconds <= 0 {
		cacheTTLSeconds = 300
	}
	return &DiffHandler{
		ledger:          ledger,
		cacheTTLSeconds: cacheTTLSeconds,
	}
}

func (h *DiffHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	var sinceVersion uint64
	if raw := r.URL.Query().Get("since_version"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			http.Error(w, `{"error":"invalid_since_version"}`, http.StatusBadRequest)
			return
		}
		sinceVersion = parsed
	}

	diff, err := h.ledger.ComputeDiff(r.Context(), sinceVersion)
	if err != nil {
		http.Error(w, `{"error":"diff_unavailable"}`, http.StatusServiceUnavailable)
		return
	}

	payload := EncodePGDL(diff)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-List-Version", strconv.FormatUint(diff.ToVersion, 10))
	w.Header().Set("Cache-TTL-Seconds", strconv.Itoa(h.cacheTTLSeconds))
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

// EncodePGDL serializes a PrefixDiff into the compact PGDL v1 binary wire format.
func EncodePGDL(diff store.PrefixDiff) []byte {
	addCount := uint32(len(diff.Additions))
	remCount := uint32(len(diff.Removals))
	buf := make([]byte, pgdlHeaderSize+int(addCount+remCount)*4)

	copy(buf[0:4], pgdlMagic)
	binary.LittleEndian.PutUint32(buf[4:8], pgdlVersion)
	binary.LittleEndian.PutUint64(buf[8:16], diff.FromVersion)
	binary.LittleEndian.PutUint64(buf[16:24], diff.ToVersion)
	binary.LittleEndian.PutUint32(buf[24:28], addCount)
	binary.LittleEndian.PutUint32(buf[28:32], remCount)

	offset := pgdlHeaderSize
	for _, p := range diff.Additions {
		copy(buf[offset:offset+4], p[:])
		offset += 4
	}
	for _, p := range diff.Removals {
		copy(buf[offset:offset+4], p[:])
		offset += 4
	}
	return buf
}

package handler

import (
	"encoding/json"
	"net/http"
	"sync/atomic"

	"github.com/phishguard/edge-api/internal/middleware"
)

type TelemetryBatchRequest struct {
	Tier1Resolved  uint64 `json:"tier1_resolved"`
	Tier2Escalated uint64 `json:"tier2_escalated"`
}

// TelemetryHandler accepts strictly integer-only aggregate counts (zero URLs/PII)
// to update the live tier1_local_resolution_ratio Prometheus gauge.
type TelemetryHandler struct {
	metrics        *middleware.Metrics
	tier1Resolved  atomic.Uint64
	tier2Escalated atomic.Uint64
}

func NewTelemetryHandler(metrics *middleware.Metrics) *TelemetryHandler {
	return &TelemetryHandler{metrics: metrics}
}

func (h *TelemetryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512)
	var req TelemetryBatchRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_json_payload"}`, http.StatusBadRequest)
		return
	}
	t1 := h.tier1Resolved.Add(req.Tier1Resolved)
	t2 := h.tier2Escalated.Add(req.Tier2Escalated)
	total := t1 + t2
	if total > 0 && h.metrics != nil {
		h.metrics.Tier1LocalResolutionRatio.Set(float64(t1) / float64(total))
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status": "accepted",
		"ratio":  float64(t1) / float64(maxUint64(total, 1)),
	})
}

func maxUint64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

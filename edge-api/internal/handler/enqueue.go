package handler

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/phishguard/edge-api/internal/allowlist"
	"github.com/phishguard/edge-api/internal/canonicalizer"
	"github.com/phishguard/edge-api/internal/middleware"
	"github.com/phishguard/edge-api/internal/queue"
)

type SandboxEnqueueRequest struct {
	URL          string  `json:"url"`
	LexicalScore float64 `json:"lexical_score,omitempty"`
}

type SandboxEnqueueResponse struct {
	Status string `json:"status"`
	Queued bool   `json:"queued"`
	JobID  string `json:"job_id,omitempty"`
}

// SandboxEnqueueHandler queues uncached, lexically suspicious URLs into Tier 3 Redis Streams
// after stripping all query strings and fragments (protecting single-use reset/OTP tokens).
type SandboxEnqueueHandler struct {
	broker    *queue.StreamBroker
	allowlist *allowlist.Allowlist
	metrics   *middleware.Metrics
	cooldown  time.Duration
}

func NewSandboxEnqueueHandler(
	broker *queue.StreamBroker,
	trancoAllowlist *allowlist.Allowlist,
	metrics *middleware.Metrics,
	cooldown time.Duration,
) *SandboxEnqueueHandler {
	if cooldown <= 0 {
		cooldown = time.Hour
	}
	return &SandboxEnqueueHandler{
		broker:    broker,
		allowlist: trancoAllowlist,
		metrics:   metrics,
		cooldown:  cooldown,
	}
}

func (h *SandboxEnqueueHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxReportBodyBytes)
	var req SandboxEnqueueRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_json_payload"}`, http.StatusBadRequest)
		return
	}

	strippedURL, parsed, err := canonicalizer.StripQueryAndFragment(req.URL)
	if err != nil {
		http.Error(w, `{"error":"invalid_url"}`, http.StatusBadRequest)
		return
	}

	if h.allowlist != nil && h.allowlist.IsProtectedHost(parsed.HostASCII) {
		writeJSON(w, http.StatusAccepted, SandboxEnqueueResponse{
			Status: "protected_allowlist_skip",
			Queued: false,
		})
		return
	}

	if h.broker == nil {
		http.Error(w, `{"error":"sandbox_queue_unavailable"}`, http.StatusServiceUnavailable)
		return
	}

	primary, err := canonicalizer.NormalizeAndHashPrimary(strippedURL)
	if err != nil {
		http.Error(w, `{"error":"invalid_url"}`, http.StatusBadRequest)
		return
	}

	job := queue.SandboxJob{
		StrippedURL:      strippedURL,
		RegisteredDomain: canonicalizer.RegisteredDomain(parsed.HostASCII),
		URLHashHex:       hex.EncodeToString(primary.FullHash[:]),
		Source:           "lexical_escalation",
		LexicalScore:     req.LexicalScore,
	}
	enqueued, deduped, err := h.broker.EnqueueSandboxJob(r.Context(), job, h.cooldown)
	if err != nil {
		http.Error(w, `{"error":"sandbox_queue_unavailable"}`, http.StatusServiceUnavailable)
		return
	}

	status := "queued"
	if deduped {
		status = "cooldown_deduped"
	} else if enqueued && h.metrics != nil {
		h.metrics.SandboxEnqueuedTotal.WithLabelValues("lexical_escalation").Inc()
	}
	writeJSON(w, http.StatusAccepted, SandboxEnqueueResponse{
		Status: status,
		Queued: enqueued,
		JobID:  job.JobID,
	})
}

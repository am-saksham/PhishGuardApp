package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/phishguard/edge-api/internal/allowlist"
	"github.com/phishguard/edge-api/internal/auth"
	"github.com/phishguard/edge-api/internal/canonicalizer"
	"github.com/phishguard/edge-api/internal/middleware"
	"github.com/phishguard/edge-api/internal/queue"
	"github.com/phishguard/edge-api/internal/store"
)

const maxReportBodyBytes = 4096

type ReportRequest struct {
	URL string `json:"url"`
}

type ReportResponse struct {
	Status         string `json:"status"`
	Queued         bool   `json:"queued"`
	Promoted       bool   `json:"promoted"`
	Votes          int64  `json:"votes,omitempty"`
	RequiredQuorum int    `json:"required_quorum,omitempty"`
}

// ReportHandler handles POST /v1/reports with Tranco allowlist protection, Sybil-resistant
// attested quorum, query-string stripping, and zero direct write path to Redis/Postgres threat indexes.
type ReportHandler struct {
	ledger          store.ThreatLedger
	broker          *queue.StreamBroker
	allowlist       *allowlist.Allowlist
	metrics         *middleware.Metrics
	quorumThreshold int
	sandboxCooldown time.Duration
}

func NewReportHandler(
	ledger store.ThreatLedger,
	broker *queue.StreamBroker,
	trancoAllowlist *allowlist.Allowlist,
	metrics *middleware.Metrics,
	quorumThreshold int,
	sandboxCooldown time.Duration,
) *ReportHandler {
	if quorumThreshold <= 0 {
		quorumThreshold = 2
	}
	if sandboxCooldown <= 0 {
		sandboxCooldown = time.Hour
	}
	return &ReportHandler{
		ledger:          ledger,
		broker:          broker,
		allowlist:       trancoAllowlist,
		metrics:         metrics,
		quorumThreshold: quorumThreshold,
		sandboxCooldown: sandboxCooldown,
	}
}

func (h *ReportHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxReportBodyBytes)
	var req ReportRequest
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

	regDomain := canonicalizer.RegisteredDomain(parsed.HostASCII)
	primary, err := canonicalizer.NormalizeAndHashPrimary(strippedURL)
	if err != nil {
		http.Error(w, `{"error":"invalid_url"}`, http.StatusBadRequest)
		return
	}
	urlHashHex := hex.EncodeToString(primary.FullHash[:])

	subnetHash := queue.AnonymizedSubnetHash(r.RemoteAddr)
	reporterHash := auth.ReporterHashFromContext(r)
	if reporterHash == "" {
		sum := sha256.Sum256([]byte("anon-sub:" + subnetHash))
		reporterHash = hex.EncodeToString(sum[:16])
	}

	recordAudit := func(status string) {
		if h.ledger != nil {
			_ = h.ledger.RecordCommunityReport(r.Context(), store.CommunityReportRecord{
				URLHash:          primary.FullHash,
				Prefix4B:         primary.Prefix4B,
				RegisteredDomain: regDomain,
				ReporterHash:     reporterHash,
				SubnetHash:       subnetHash,
				Status:           status,
				CreatedAt:        time.Now().UTC(),
			})
		}
		if h.metrics != nil {
			h.metrics.ReportsReceivedTotal.WithLabelValues(status).Inc()
		}
	}

	// Hard protection: Tranco Top 100k domains can never be auto-promoted or weaponized via reports.
	if h.allowlist != nil && h.allowlist.IsProtectedHost(parsed.HostASCII) {
		recordAudit("protected_allowlist_hold")
		writeJSON(w, http.StatusAccepted, ReportResponse{
			Status:   "protected_allowlist_hold",
			Queued:   false,
			Promoted: false,
		})
		return
	}

	if h.broker == nil {
		http.Error(w, `{"error":"sandbox_queue_unavailable"}`, http.StatusServiceUnavailable)
		return
	}

	vote, err := h.broker.RecordReportVote(
		r.Context(),
		urlHashHex,
		reporterHash,
		subnetHash,
		24*time.Hour,
		h.quorumThreshold,
	)
	if err != nil {
		http.Error(w, `{"error":"quorum_store_unavailable"}`, http.StatusServiceUnavailable)
		return
	}

	if vote.DuplicateVote {
		recordAudit("duplicate_report")
		writeJSON(w, http.StatusAccepted, ReportResponse{
			Status:         "duplicate_report",
			Queued:         false,
			Promoted:       false,
			Votes:          vote.DistinctSubnets,
			RequiredQuorum: h.quorumThreshold,
		})
		return
	}

	if !vote.ReachedQuorum {
		recordAudit("pending_quorum")
		writeJSON(w, http.StatusAccepted, ReportResponse{
			Status:         "pending_quorum",
			Queued:         false,
			Promoted:       false,
			Votes:          vote.DistinctSubnets,
			RequiredQuorum: h.quorumThreshold,
		})
		return
	}

	// Quorum reached: enqueue query-stripped URL for mandatory Tier 3 sandbox confirmation.
	enqueued, deduped, err := h.broker.EnqueueSandboxJob(
		r.Context(),
		queue.SandboxJob{
			StrippedURL:      strippedURL,
			RegisteredDomain: regDomain,
			URLHashHex:       urlHashHex,
			Source:           "community_report",
		},
		h.sandboxCooldown,
	)
	if err != nil {
		http.Error(w, `{"error":"sandbox_queue_unavailable"}`, http.StatusServiceUnavailable)
		return
	}

	status := "queued_for_sandbox"
	if deduped {
		status = "cooldown_deduped"
	}
	recordAudit(status)
	if enqueued && h.metrics != nil {
		h.metrics.SandboxEnqueuedTotal.WithLabelValues("community_report").Inc()
	}

	writeJSON(w, http.StatusAccepted, ReportResponse{
		Status:         status,
		Queued:         enqueued,
		Promoted:       false,
		Votes:          vote.DistinctSubnets,
		RequiredQuorum: h.quorumThreshold,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

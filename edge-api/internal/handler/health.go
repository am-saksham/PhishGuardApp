package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/phishguard/edge-api/internal/store"
)

type HealthHandler struct {
	ledger store.ThreatLedger
	cache  store.PrefixCache
}

func NewHealthHandler(ledger store.ThreatLedger, cache store.PrefixCache) *HealthHandler {
	return &HealthHandler{ledger: ledger, cache: cache}
}

func (h *HealthHandler) Live(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (h *HealthHandler) Ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if h.ledger != nil {
		if err := h.ledger.Ping(ctx); err != nil {
			http.Error(w, `{"status":"not_ready","dependency":"postgres"}`, http.StatusServiceUnavailable)
			return
		}
	}
	if h.cache != nil {
		if err := h.cache.Ping(ctx); err != nil {
			http.Error(w, `{"status":"not_ready","dependency":"redis"}`, http.StatusServiceUnavailable)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ready"})
}

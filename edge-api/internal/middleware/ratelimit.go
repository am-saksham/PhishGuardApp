package middleware

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/phishguard/edge-api/internal/store"
)

// RateLimitMiddleware enforces a per-IP token-bucket rate limit in Redis.
func RateLimitMiddleware(limiter store.RateLimiter, metrics *Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limiter == nil {
			next.ServeHTTP(w, r)
			return
		}
		ip := extractClientIP(r)
		decision, err := limiter.Allow(r.Context(), ip)
		if err != nil {
			// Fail open on transient Redis rate-limiter errors so benign users are never blocked.
			next.ServeHTTP(w, r)
			return
		}

		w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%.0f", math.Max(0, decision.Remaining)))
		if !decision.Allowed {
			if metrics != nil {
				metrics.RateLimitBlocksTotal.Inc()
			}
			retrySec := max(1, int(math.Ceil(float64(decision.RetryAfterMs)/1000.0)))
			w.Header().Set("Retry-After", strconv.Itoa(retrySec))
			http.Error(w, `{"error":"rate_limit_exceeded"}`, http.StatusTooManyRequests)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		if ip := net.ParseIP(strings.TrimSpace(first)); ip != nil {
			return ip.String()
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip := net.ParseIP(xri); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown"
}

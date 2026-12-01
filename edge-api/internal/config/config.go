package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime configuration for the Tier 2 edge API and feed aggregator.
type Config struct {
	ListenAddr            string
	PostgresDSN           string
	RedisAddr             string
	RedisPassword         string
	RedisDB               int
	CacheTTLSeconds       int
	RateLimitCapacity     float64
	RateLimitRefillPerSec float64
	AttestationRequired   bool
	AttestationIssuer     string
	AttestationAudience   string
	AttestationPackage    string
	AttestationPublicPEM  string
	AttestationJWKSURL    string
	FeedSyncInterval      time.Duration
	FeedEntryTTL          time.Duration
	OpenPhishURL          string
	PhishTankURL          string
	URLhausAuthKey        string
	PhishingDatabaseURL   string
	EnableFeedWorker      bool
	ReportQuorumMin       int
	SandboxCooldown       time.Duration
	TrancoAllowlistPath   string
	EnableVerdictPromoter bool
}

// LoadFromEnv loads configuration with safe local development defaults.
func LoadFromEnv() Config {
	return Config{
		ListenAddr:            envOrDefault("EDGE_LISTEN_ADDR", ":8080"),
		PostgresDSN:           envOrDefault("POSTGRES_DSN", "postgres://phishguard:phishguard_dev@127.0.0.1:5432/phishguard?sslmode=disable"),
		RedisAddr:             envOrDefault("REDIS_ADDR", "127.0.0.1:6379"),
		RedisPassword:         os.Getenv("REDIS_PASSWORD"),
		RedisDB:               envInt("REDIS_DB", 0),
		CacheTTLSeconds:       envInt("CACHE_TTL_SECONDS", 300),
		RateLimitCapacity:     envFloat("RATE_LIMIT_CAPACITY", 120),
		RateLimitRefillPerSec: envFloat("RATE_LIMIT_REFILL_PER_SEC", 40),
		AttestationRequired:   envBool("ATTESTATION_REQUIRED", true),
		AttestationIssuer:     envOrDefault("ATTESTATION_ISSUER", "https://phishguard.local/attestation"),
		AttestationAudience:   envOrDefault("ATTESTATION_AUDIENCE", "phishguard-edge-api"),
		AttestationPackage:    envOrDefault("ATTESTATION_PACKAGE", "com.phishguard.android"),
		AttestationPublicPEM:  strings.ReplaceAll(os.Getenv("ATTESTATION_PUBLIC_PEM"), `\n`, "\n"),
		AttestationJWKSURL:    os.Getenv("ATTESTATION_JWKS_URL"),
		FeedSyncInterval:      time.Duration(envInt("FEED_SYNC_INTERVAL_SECONDS", 1800)) * time.Second,
		FeedEntryTTL:          time.Duration(envInt("FEED_ENTRY_TTL_HOURS", 168)) * time.Hour,
		OpenPhishURL:          envOrDefault("OPENPHISH_FEED_URL", "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"),
		PhishTankURL:          envOrDefault("PHISHTANK_FEED_URL", "https://data.phishtank.com/data/online-valid.csv.gz"),
		URLhausAuthKey:        strings.TrimSpace(os.Getenv("URLHAUS_AUTH_KEY")),
		PhishingDatabaseURL:   envOrDefault("PHISHING_DB_FEED_URL", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"),
		EnableFeedWorker:      envBool("ENABLE_FEED_WORKER", true),
		ReportQuorumMin:       envInt("REPORT_QUORUM_MIN", 2),
		SandboxCooldown:       time.Duration(envInt("SANDBOX_COOLDOWN_SECONDS", 3600)) * time.Second,
		TrancoAllowlistPath:   strings.TrimSpace(os.Getenv("TRANCO_ALLOWLIST_PATH")),
		EnableVerdictPromoter: envBool("ENABLE_VERDICT_PROMOTER", true),
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil {
			return parsed
		}
	}
	return fallback
}

func envFloat(key string, fallback float64) float64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if parsed, err := strconv.ParseFloat(v, 64); err == nil {
			return parsed
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if parsed, err := strconv.ParseBool(v); err == nil {
			return parsed
		}
	}
	return fallback
}

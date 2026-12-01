package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrMissingToken   = errors.New("missing attestation token")
	ErrInvalidToken   = errors.New("invalid attestation token")
	ErrUntrustedClaim = errors.New("device integrity claim missing or insufficient")
)

// AttestationClaims models Play Integrity / Firebase App Check JWT claims verified by the edge API.
type AttestationClaims struct {
	PackageName              string   `json:"package_name,omitempty"`
	DeviceRecognitionVerdict []string `json:"device_recognition_verdict,omitempty"`
	jwt.RegisteredClaims
}

// Verifier validates Play Integrity / Firebase App Check JWTs without static APK API keys.
type Verifier struct {
	required       bool
	expectedIssuer string
	expectedAud    string
	expectedPkg    string
	staticKeys     map[string]any
	defaultKey     any
	jwksURL        string
	httpClient     *http.Client

	mu        sync.RWMutex
	jwksKeys  map[string]any
	jwksUntil time.Time
}

type VerifierConfig struct {
	Required       bool
	ExpectedIssuer string
	ExpectedAud    string
	ExpectedPkg    string
	PublicKeyPEM   string
	JWKSURL        string
}

func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	v := &Verifier{
		required:       cfg.Required,
		expectedIssuer: cfg.ExpectedIssuer,
		expectedAud:    cfg.ExpectedAud,
		expectedPkg:    cfg.ExpectedPkg,
		staticKeys:     make(map[string]any),
		jwksKeys:       make(map[string]any),
		jwksURL:        strings.TrimSpace(cfg.JWKSURL),
		httpClient:     &http.Client{Timeout: 5 * time.Second},
	}

	if strings.TrimSpace(cfg.PublicKeyPEM) != "" {
		pub, err := parsePublicKeyPEM(cfg.PublicKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("parse attestation public PEM: %w", err)
		}
		v.defaultKey = pub
	}
	return v, nil
}

func parsePublicKeyPEM(rawPEM string) (any, error) {
	block, _ := pem.Decode([]byte(rawPEM))
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
		return k, nil
	default:
		return nil, fmt.Errorf("unsupported public key type %T", pub)
	}
}

type contextKey string

const (
	claimsContextKey       contextKey = "phishguard_attestation_claims"
	reporterHashContextKey contextKey = "phishguard_reporter_hash"
)

// ReporterHashFromContext returns an anonymized SHA-256 reporter identifier derived from
// the verified attestation claim or fallback header/remote identity.
func ReporterHashFromContext(r *http.Request) string {
	if h, ok := r.Context().Value(reporterHashContextKey).(string); ok && h != "" {
		return h
	}
	if tok := extractAttestationToken(r); tok != "" {
		sum := sha256.Sum256([]byte("tok:" + tok))
		return hex.EncodeToString(sum[:16])
	}
	return ""
}

// Middleware enforces Play Integrity / Firebase App Check tokens on protected HTTP routes.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !v.required {
			next.ServeHTTP(w, r)
			return
		}
		token := extractAttestationToken(r)
		if token == "" {
			http.Error(w, `{"error":"missing_attestation_token"}`, http.StatusUnauthorized)
			return
		}
		claims, err := v.Verify(r.Context(), token)
		if err != nil {
			status := http.StatusUnauthorized
			code := "invalid_attestation_token"
			if errors.Is(err, ErrUntrustedClaim) {
				status = http.StatusForbidden
				code = "device_integrity_failed"
			}
			http.Error(w, fmt.Sprintf(`{"error":"%s"}`, code), status)
			return
		}
		idSeed := claims.Subject
		if strings.TrimSpace(idSeed) == "" {
			idSeed = token
		}
		sum := sha256.Sum256([]byte("rep:" + claims.PackageName + ":" + idSeed))
		ctx := context.WithValue(r.Context(), claimsContextKey, claims)
		ctx = context.WithValue(ctx, reporterHashContextKey, hex.EncodeToString(sum[:16]))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func extractAttestationToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-PhishGuard-Attestation")); tok != "" {
		return tok
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Firebase-AppCheck")); tok != "" {
		return tok
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

func (v *Verifier) Verify(ctx context.Context, rawToken string) (*AttestationClaims, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, ErrMissingToken
	}

	claims := &AttestationClaims{}
	parserOpts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"ES256", "RS256"}),
		jwt.WithLeeway(30 * time.Second),
	}
	if v.expectedIssuer != "" {
		parserOpts = append(parserOpts, jwt.WithIssuer(v.expectedIssuer))
	}
	if v.expectedAud != "" {
		parserOpts = append(parserOpts, jwt.WithAudience(v.expectedAud))
	}

	parsed, err := jwt.ParseWithClaims(rawToken, claims, func(tok *jwt.Token) (any, error) {
		kid, _ := tok.Header["kid"].(string)
		return v.resolveKey(ctx, kid)
	}, parserOpts...)
	if err != nil || !parsed.Valid {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	if v.expectedPkg != "" && claims.PackageName != "" && claims.PackageName != v.expectedPkg {
		return nil, ErrUntrustedClaim
	}
	if len(claims.DeviceRecognitionVerdict) > 0 &&
		!slices.Contains(claims.DeviceRecognitionVerdict, "MEETS_DEVICE_INTEGRITY") &&
		!slices.Contains(claims.DeviceRecognitionVerdict, "MEETS_STRONG_INTEGRITY") {
		return nil, ErrUntrustedClaim
	}
	return claims, nil
}

func (v *Verifier) resolveKey(ctx context.Context, kid string) (any, error) {
	if kid != "" {
		if k, ok := v.staticKeys[kid]; ok {
			return k, nil
		}
	}
	if v.defaultKey != nil {
		return v.defaultKey, nil
	}
	if v.jwksURL == "" {
		return nil, errors.New("no verification key configured")
	}

	v.mu.RLock()
	if time.Now().Before(v.jwksUntil) {
		if k, ok := v.jwksKeys[kid]; ok {
			v.mu.RUnlock()
			return k, nil
		}
	}
	v.mu.RUnlock()

	if err := v.refreshJWKS(ctx); err != nil {
		return nil, err
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if k, ok := v.jwksKeys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown jwk kid %q", kid)
}

type jwksPayload struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (v *Verifier) refreshJWKS(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks fetch failed with status %d", resp.StatusCode)
	}

	var doc jwksPayload
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}
	loaded := make(map[string]any, len(doc.Keys))
	for _, k := range doc.Keys {
		switch k.Kty {
		case "EC":
			if k.Crv != "P-256" {
				continue
			}
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 == nil && err2 == nil {
				loaded[k.Kid] = &ecdsa.PublicKey{
					Curve: elliptic.P256(),
					X:     new(big.Int).SetBytes(xb),
					Y:     new(big.Int).SetBytes(yb),
				}
			}
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 == nil && err2 == nil {
				exp := int(new(big.Int).SetBytes(eb).Int64())
				loaded[k.Kid] = &rsa.PublicKey{
					N: new(big.Int).SetBytes(nb),
					E: exp,
				}
			}
		}
	}

	v.mu.Lock()
	v.jwksKeys = loaded
	v.jwksUntil = time.Now().Add(15 * time.Minute)
	v.mu.Unlock()
	return nil
}

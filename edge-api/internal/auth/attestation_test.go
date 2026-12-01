package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func generateTestECDSAKeypair(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return priv, string(pubPEM)
}

func signTestToken(
	t *testing.T,
	priv *ecdsa.PrivateKey,
	issuer, aud, pkg string,
	verdicts []string,
	exp time.Time,
) string {
	t.Helper()
	claims := AttestationClaims{
		PackageName:              pkg,
		DeviceRecognitionVerdict: verdicts,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Audience:  jwt.ClaimStrings{aud},
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now().Add(-time.Minute)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}

func TestAttestationVerifierMiddleware(t *testing.T) {
	priv, pubPEM := generateTestECDSAKeypair(t)
	verifier, err := NewVerifier(VerifierConfig{
		Required:       true,
		ExpectedIssuer: "https://phishguard.local/attestation",
		ExpectedAud:    "phishguard-edge-api",
		ExpectedPkg:    "com.phishguard.android",
		PublicKeyPEM:   pubPEM,
	})
	if err != nil {
		t.Fatalf("NewVerifier failed: %v", err)
	}

	protected := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Missing token -> 401
	req := httptest.NewRequest(http.MethodPost, "/v1/hashes:lookup", nil)
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing token, got %d", rec.Code)
	}

	// 2. Expired token -> 401
	expired := signTestToken(t, priv, "https://phishguard.local/attestation", "phishguard-edge-api", "com.phishguard.android", []string{"MEETS_DEVICE_INTEGRITY"}, time.Now().Add(-10*time.Minute))
	req = httptest.NewRequest(http.MethodPost, "/v1/hashes:lookup", nil)
	req.Header.Set("X-PhishGuard-Attestation", expired)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired token, got %d", rec.Code)
	}

	// 3. Compromised / unverified device verdict -> 403
	untrusted := signTestToken(t, priv, "https://phishguard.local/attestation", "phishguard-edge-api", "com.phishguard.android", []string{"MEETS_VIRTUAL_INTEGRITY"}, time.Now().Add(10*time.Minute))
	req = httptest.NewRequest(http.MethodPost, "/v1/hashes:lookup", nil)
	req.Header.Set("X-Firebase-AppCheck", untrusted)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted verdict, got %d", rec.Code)
	}

	// 4. Valid attested token -> 200
	valid := signTestToken(t, priv, "https://phishguard.local/attestation", "phishguard-edge-api", "com.phishguard.android", []string{"MEETS_DEVICE_INTEGRITY"}, time.Now().Add(10*time.Minute))
	req = httptest.NewRequest(http.MethodPost, "/v1/hashes:lookup", nil)
	req.Header.Set("X-PhishGuard-Attestation", valid)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid attested token, got %d", rec.Code)
	}
}

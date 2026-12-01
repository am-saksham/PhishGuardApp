package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/phishguard/edge-api/internal/auth"
)

// Generates an ephemeral ES256 keypair + short-lived attested JWT for local k6 load testing
// without committing static credentials or API keys.
func main() {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		panic(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	claims := auth.AttestationClaims{
		PackageName:              "com.phishguard.android",
		DeviceRecognitionVerdict: []string{"MEETS_DEVICE_INTEGRITY"},
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://phishguard.local/attestation",
			Audience:  jwt.ClaimStrings{"phishguard-edge-api"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(2 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now().Add(-time.Minute)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	signed, err := tok.SignedString(priv)
	if err != nil {
		panic(err)
	}

	out := map[string]string{
		"public_pem": pubPEM,
		"token":      signed,
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

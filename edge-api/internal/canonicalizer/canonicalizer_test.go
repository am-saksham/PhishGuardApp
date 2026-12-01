package canonicalizer

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type parityRecord struct {
	RawURL       string `json:"raw_url"`
	CanonicalURL string `json:"canonical_url"`
}

func TestCanonicalizeURLNormalization(t *testing.T) {
	c, err := CanonicalizeURL("  HTTPS://WWW.Example.COM:443/a/b/../c/./page.html?x=1#section  ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, want := c.CanonicalURL, "https://www.example.com/a/c/page.html?x=1"; got != want {
		t.Fatalf("canonical URL mismatch: got %q, want %q", got, want)
	}
}

func TestCanonicalizePunycodeAndHexIP(t *testing.T) {
	c, err := CanonicalizeURL("http://0x7f000001/secret")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.CanonicalURL != "http://127.0.0.1/secret" || !c.IsIPLiteral {
		t.Fatalf("unexpected hex IP result: %+v", c)
	}

	c2, err := CanonicalizeURL("http://xn--pple-43d.com/login")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c2.HostASCII != "xn--pple-43d.com" {
		t.Fatalf("unexpected host: %s", c2.HostASCII)
	}
	exprs := GenerateLookupExpressions(c2)
	hashes := HashExpressions(exprs)
	if len(hashes) < 2 {
		t.Fatalf("expected >= 2 expressions, got %d", len(hashes))
	}
	if hex.EncodeToString(hashes[0].FullHash[:4]) != PrefixHex(hashes[0].Prefix4B) {
		t.Fatalf("prefix mismatch")
	}
}

func TestParityWithCoreRustFixtures(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "..", "core-rust", "tests", "fixtures", "feature_parity.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("failed reading parity fixture %s: %v", fixturePath, err)
	}
	var records []parityRecord
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatalf("failed decoding parity fixture: %v", err)
	}
	if len(records) < 20 {
		t.Fatalf("expected >= 20 parity records, got %d", len(records))
	}
	for i, rec := range records {
		c, err := CanonicalizeURL(rec.RawURL)
		if err != nil {
			t.Fatalf("row %d (%s) canonicalize failed: %v", i, rec.RawURL, err)
		}
		if c.CanonicalURL != rec.CanonicalURL {
			t.Fatalf("row %d canonical mismatch for %q:\n  go:   %s\n  rust: %s", i, rec.RawURL, c.CanonicalURL, rec.CanonicalURL)
		}
	}
}

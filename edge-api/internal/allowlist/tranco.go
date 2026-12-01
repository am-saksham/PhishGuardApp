package allowlist

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"os"
	"strings"

	"github.com/phishguard/edge-api/internal/canonicalizer"
)

//go:embed tranco_top100k.txt.gz
var embeddedTrancoTop100kGZ []byte

// multiTenantHostingSuffixes match core-rust MULTI_TENANT_HOSTING_SUFFIXES: the root domain
// itself stays protected, while tenant subdomains (e.g. evil-bank.blogspot.com) may still be
// inspected and path-blocked independently.
var multiTenantHostingSuffixes = map[string]struct{}{
	"blogspot.com":      {},
	"blogspot.in":       {},
	"github.io":         {},
	"gitlab.io":         {},
	"gitbook.io":        {},
	"pages.dev":         {},
	"vercel.app":        {},
	"netlify.app":       {},
	"herokuapp.com":     {},
	"firebaseapp.com":   {},
	"web.app":           {},
	"workers.dev":       {},
	"sites.google.com":  {},
	"docs.google.com":   {},
	"drive.google.com":  {},
	"notion.site":       {},
	"webflow.io":        {},
	"wixsite.com":       {},
	"wordpress.com":     {},
	"tumblr.com":        {},
	"duckdns.org":       {},
	"ngrok.io":          {},
	"trycloudflare.com": {},
}

// Allowlist guards protected Tranco Top-100k domains against report poisoning or auto-blocking.
type Allowlist struct {
	domains map[string]struct{}
}

// NewEmbeddedAllowlist loads the bundled gzipped Tranco Top 100k domain set.
func NewEmbeddedAllowlist() (*Allowlist, error) {
	gz, err := gzip.NewReader(bytes.NewReader(embeddedTrancoTop100kGZ))
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	domains := make(map[string]struct{}, 100_000)
	scanner := bufio.NewScanner(gz)
	for scanner.Scan() {
		d := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if d != "" {
			domains[d] = struct{}{}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return &Allowlist{domains: domains}, nil
}

// LoadFromFileOrEmbedded loads a CSV/text allowlist from path when provided, falling back to embedded.
func LoadFromFileOrEmbedded(path string) (*Allowlist, error) {
	if strings.TrimSpace(path) == "" {
		return NewEmbeddedAllowlist()
	}
	f, err := os.Open(path)
	if err != nil {
		return NewEmbeddedAllowlist()
	}
	defer f.Close()

	domains := make(map[string]struct{}, 100_000)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, ','); idx >= 0 {
			line = line[idx+1:]
		}
		d := strings.ToLower(strings.TrimSpace(line))
		if d != "" {
			domains[d] = struct{}{}
		}
		if len(domains) >= 100_000 {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return &Allowlist{domains: domains}, nil
}

// NewFromDomains constructs an explicit Allowlist for deterministic unit tests.
func NewFromDomains(domains []string) *Allowlist {
	m := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		clean := strings.ToLower(strings.TrimSpace(d))
		if clean != "" {
			m[clean] = struct{}{}
		}
	}
	return &Allowlist{domains: m}
}

// Size returns the number of protected apex domains loaded.
func (a *Allowlist) Size() int {
	if a == nil {
		return 0
	}
	return len(a.domains)
}

// IsProtectedHost reports whether hostASCII (or its registered eTLD+1 when non-multi-tenant)
// belongs to the Tranco Top 100k protected allowlist.
func (a *Allowlist) IsProtectedHost(hostASCII string) bool {
	if a == nil || len(a.domains) == 0 {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostASCII), "."))
	if h == "" {
		return false
	}
	if _, ok := a.domains[h]; ok {
		return true
	}
	for suffix := range multiTenantHostingSuffixes {
		if h == suffix {
			return true
		}
		if strings.HasSuffix(h, "."+suffix) {
			return false
		}
	}
	reg := canonicalizer.RegisteredDomain(h)
	if reg != "" {
		if _, ok := a.domains[reg]; ok {
			return true
		}
	}
	return false
}

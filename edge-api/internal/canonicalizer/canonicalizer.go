package canonicalizer

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

var (
	ErrEmptyURL          = errors.New("empty URL")
	ErrUnsupportedScheme = errors.New("unsupported URL scheme")
	ErrMissingHost       = errors.New("missing host in URL")
	ErrInvalidURL        = errors.New("invalid URL")
)

// CanonicalURL holds deterministically normalized URL components matching core-rust Tier 1.
type CanonicalURL struct {
	CanonicalURL      string
	Scheme            string
	HostASCII         string
	Port              int
	HasNonDefaultPort bool
	IsIPLiteral       bool
	Path              string
	Query             string
}

// HashEntry represents a single Safe-Browsing-style expression and its SHA-256 hashes.
type HashEntry struct {
	Expression string
	Prefix4B   [4]byte
	FullHash   [32]byte
}

func stripCtrlAndWS(raw string) string {
	trimmed := strings.TrimSpace(raw)
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		if r >= 0x20 && r != '\t' && r != '\r' && r != '\n' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unhex(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func percentDecodeOnce(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := unhex(s[i+1]); ok1 {
				if lo, ok2 := unhex(s[i+2]); ok2 {
					out = append(out, (hi<<4)|lo)
					i += 2
					continue
				}
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

func recursiveUnescape(s string) string {
	cur := s
	for range 8 {
		nxt := percentDecodeOnce(cur)
		if nxt == cur {
			break
		}
		cur = nxt
	}
	return cur
}

func safeEscapeBytes(raw []byte) string {
	const hexChars = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		if c <= 0x20 || c >= 0x7F || c == '#' || c == '%' {
			b.WriteByte('%')
			b.WriteByte(hexChars[c>>4])
			b.WriteByte(hexChars[c&0x0F])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func normalizePath(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	unescaped := recursiveUnescape(rawPath)
	var collapsed strings.Builder
	collapsed.Grow(len(unescaped) + 1)
	prevSlash := false
	for i := 0; i < len(unescaped); i++ {
		if unescaped[i] == '/' {
			if !prevSlash {
				collapsed.WriteByte('/')
			}
			prevSlash = true
		} else {
			collapsed.WriteByte(unescaped[i])
			prevSlash = false
		}
	}
	s := collapsed.String()
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	trailingSlash := strings.HasSuffix(s, "/") && len(s) > 1
	norm := path.Clean(s)
	if norm == "." || norm == "//" {
		norm = "/"
	}
	if trailingSlash && !strings.HasSuffix(norm, "/") {
		norm += "/"
	}
	return safeEscapeBytes([]byte(norm))
}

func normalizeQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	return safeEscapeBytes([]byte(recursiveUnescape(rawQuery)))
}

func tryParseNumericIPv4(raw string) (string, bool) {
	if !strings.Contains(raw, ".") {
		v, err := strconv.ParseUint(raw, 0, 32)
		if err != nil {
			return "", false
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b).String(), true
	}
	parts := strings.Split(raw, ".")
	if len(parts) > 4 || len(parts) < 2 {
		return "", false
	}
	var octets [4]byte
	for i := 0; i < len(parts)-1; i++ {
		v, err := strconv.ParseUint(parts[i], 0, 8)
		if err != nil {
			return "", false
		}
		octets[i] = byte(v)
	}
	lastBits := (4 - (len(parts) - 1)) * 8
	lastVal, err := strconv.ParseUint(parts[len(parts)-1], 0, lastBits)
	if err != nil {
		return "", false
	}
	shift := lastBits - 8
	for i := len(parts) - 1; i < 4; i++ {
		octets[i] = byte((lastVal >> shift) & 0xFF)
		shift -= 8
	}
	return netip.AddrFrom4(octets).String(), true
}

func normalizeHost(rawHost string) (hostASCII string, isIPLiteral bool, err error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawHost), ".")
	if trimmed == "" {
		return "", false, ErrMissingHost
	}

	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		inner := trimmed[1 : len(trimmed)-1]
		addr, parseErr := netip.ParseAddr(inner)
		if parseErr != nil || !addr.Is6() {
			return "", false, ErrInvalidURL
		}
		return fmt.Sprintf("[%s]", addr.String()), true, nil
	}

	if addr, parseErr := netip.ParseAddr(trimmed); parseErr == nil {
		if addr.Is6() {
			return fmt.Sprintf("[%s]", addr.String()), true, nil
		}
		return addr.String(), true, nil
	}

	if ipStr, ok := tryParseNumericIPv4(trimmed); ok {
		return ipStr, true, nil
	}

	// Collapse consecutive dots
	var collapsed strings.Builder
	collapsed.Grow(len(trimmed))
	prevDot := false
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '.' {
			if !prevDot {
				collapsed.WriteByte('.')
			}
			prevDot = true
		} else {
			collapsed.WriteByte(trimmed[i])
			prevDot = false
		}
	}
	dom := strings.Trim(strings.ToLower(collapsed.String()), ".")
	if dom == "" {
		return "", false, ErrMissingHost
	}
	ascii, idnaErr := idna.Lookup.ToASCII(dom)
	if idnaErr != nil {
		return dom, false, nil
	}
	return strings.ToLower(ascii), false, nil
}

// CanonicalizeURL normalizes a URL deterministically to match Tier 1 (core-rust).
func CanonicalizeURL(rawURL string) (CanonicalURL, error) {
	cleaned := stripCtrlAndWS(rawURL)
	if cleaned == "" {
		return CanonicalURL{}, ErrEmptyURL
	}
	withScheme := cleaned
	if !strings.Contains(withScheme, "://") {
		withScheme = "http://" + withScheme
	}

	parsed, err := url.Parse(withScheme)
	if err != nil {
		return CanonicalURL{}, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return CanonicalURL{}, fmt.Errorf("%w: %s", ErrUnsupportedScheme, scheme)
	}

	rawHostname := parsed.Hostname()
	if rawHostname == "" {
		return CanonicalURL{}, ErrMissingHost
	}
	// Preserve bracket form if IPv6 literal
	if strings.Contains(rawHostname, ":") {
		rawHostname = "[" + rawHostname + "]"
	}

	hostASCII, isIP, err := normalizeHost(rawHostname)
	if err != nil {
		return CanonicalURL{}, err
	}

	defaultPort := 80
	if scheme == "https" {
		defaultPort = 443
	}
	keptPort := 0
	hasNonDefaultPort := false
	if portStr := parsed.Port(); portStr != "" {
		p, portErr := strconv.Atoi(portStr)
		if portErr != nil || p < 1 || p > 65535 {
			return CanonicalURL{}, ErrInvalidURL
		}
		if p != defaultPort {
			keptPort = p
			hasNonDefaultPort = true
		}
	}

	rawPath := parsed.EscapedPath()
	normPath := normalizePath(rawPath)
	normQuery := normalizeQuery(parsed.RawQuery)

	var out strings.Builder
	out.WriteString(scheme)
	out.WriteString("://")
	out.WriteString(hostASCII)
	if hasNonDefaultPort {
		out.WriteByte(':')
		out.WriteString(strconv.Itoa(keptPort))
	}
	out.WriteString(normPath)
	if normQuery != "" {
		out.WriteByte('?')
		out.WriteString(normQuery)
	}

	return CanonicalURL{
		CanonicalURL:      out.String(),
		Scheme:            scheme,
		HostASCII:         hostASCII,
		Port:              keptPort,
		HasNonDefaultPort: hasNonDefaultPort,
		IsIPLiteral:       isIP,
		Path:              normPath,
		Query:             normQuery,
	}, nil
}

// GenerateLookupExpressions returns Safe-Browsing-style host-suffix / path-prefix expressions.
func GenerateLookupExpressions(c CanonicalURL) []string {
	var hosts []string
	if c.IsIPLiteral {
		hosts = []string{c.HostASCII}
	} else {
		labels := strings.Split(c.HostASCII, ".")
		if len(labels) <= 2 {
			hosts = []string{c.HostASCII}
		} else {
			hosts = append(hosts, c.HostASCII)
			start := 1
			if len(labels) > 5 {
				start = len(labels) - 4
			}
			for i := start; i < len(labels)-1; i++ {
				cand := strings.Join(labels[i:], ".")
				if !containsStr(hosts, cand) {
					hosts = append(hosts, cand)
				}
			}
			if len(hosts) > 5 {
				hosts = hosts[:5]
			}
		}
	}

	var paths []string
	if c.Query != "" {
		paths = append(paths, c.Path+"?"+c.Query)
	}
	if !containsStr(paths, c.Path) {
		paths = append(paths, c.Path)
	}

	if c.Path != "/" {
		trimmed := strings.TrimPrefix(c.Path, "/")
		segs := strings.Split(trimmed, "/")
		var dirPrefixes []string
		cur := ""
		for _, seg := range segs[:len(segs)-1] {
			cur += "/" + seg
			p := cur + "/"
			if !containsStr(paths, p) && !containsStr(dirPrefixes, p) {
				dirPrefixes = append(dirPrefixes, p)
			}
		}
		for i := len(dirPrefixes) - 1; i >= 0 && len(paths) < 6; i-- {
			paths = append(paths, dirPrefixes[i])
		}
	}
	if len(paths) < 6 && !containsStr(paths, "/") {
		paths = append(paths, "/")
	}

	exprs := make([]string, 0, len(hosts)*len(paths))
	for _, h := range hosts {
		for _, p := range paths {
			expr := h + p
			if !containsStr(exprs, expr) {
				exprs = append(exprs, expr)
			}
		}
	}
	return exprs
}

// HashExpressions hashes each Safe-Browsing expression with SHA-256 and extracts its 4-byte prefix.
func HashExpressions(expressions []string) []HashEntry {
	out := make([]HashEntry, 0, len(expressions))
	for _, expr := range expressions {
		sum := sha256.Sum256([]byte(expr))
		var p4 [4]byte
		copy(p4[:], sum[:4])
		out = append(out, HashEntry{
			Expression: expr,
			Prefix4B:   p4,
			FullHash:   sum,
		})
	}
	return out
}

// NormalizeAndHashPrimary computes the primary Safe-Browsing expression hash for a feed URL.
func NormalizeAndHashPrimary(rawURL string) (HashEntry, error) {
	c, err := CanonicalizeURL(rawURL)
	if err != nil {
		return HashEntry{}, err
	}
	exprs := GenerateLookupExpressions(c)
	if len(exprs) == 0 {
		return HashEntry{}, ErrInvalidURL
	}
	entries := HashExpressions(exprs[:1])
	return entries[0], nil
}

// PrefixHex encodes a 4-byte prefix as lowercase 8-character hex.
func PrefixHex(prefix [4]byte) string {
	return hex.EncodeToString(prefix[:])
}

// RegisteredDomain returns the ICANN eTLD+1 registered domain in lowercase ASCII.
func RegisteredDomain(hostASCII string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostASCII), "."))
	if h == "" {
		return ""
	}
	etld, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil || etld == "" {
		return h
	}
	return etld
}

// StripQueryAndFragment canonicalizes a URL and returns scheme://host[:port]/path with query strings
// and fragments removed so OTP/password-reset tokens are never detonated in Tier 3.
func StripQueryAndFragment(rawURL string) (string, CanonicalURL, error) {
	c, err := CanonicalizeURL(rawURL)
	if err != nil {
		return "", CanonicalURL{}, err
	}
	var out strings.Builder
	out.WriteString(c.Scheme)
	out.WriteString("://")
	out.WriteString(c.HostASCII)
	if c.HasNonDefaultPort {
		out.WriteByte(':')
		out.WriteString(strconv.Itoa(c.Port))
	}
	out.WriteString(c.Path)
	c.Query = ""
	c.CanonicalURL = out.String()
	return c.CanonicalURL, c, nil
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

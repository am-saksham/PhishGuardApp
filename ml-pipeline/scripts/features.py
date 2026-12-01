"""Canonical URL normalization, Safe-Browsing hashing, Bloom/Prefix serialization, and lexical feature extraction.

This module shares an exact specification with `core-rust/src/` (`feature_spec.json`)
so feature vectors and hash expressions match byte-for-byte between Python training and Rust runtime.
"""

from __future__ import annotations

import hashlib
import idna
import ipaddress
import json
import math
import posixpath
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import unquote, urlsplit

import tldextract

SPEC_PATH = Path(__file__).resolve().parent / "feature_spec.json"
with SPEC_PATH.open("r", encoding="utf-8") as _f:
    FEATURE_SPEC = json.load(_f)

FEATURE_NAMES: list[str] = FEATURE_SPEC["feature_names"]
TARGET_BRANDS: tuple[str, ...] = tuple(FEATURE_SPEC["target_brands"])
TRUSTED_BRAND_TLDS: set[str] = set(FEATURE_SPEC["trusted_brand_tlds"])
RISKY_TLDS: set[str] = set(FEATURE_SPEC["risky_tlds"])
SUSPICIOUS_TOKENS: tuple[str, ...] = tuple(FEATURE_SPEC["suspicious_tokens"])

# Use bundled Mozilla PSL offline (ICANN public suffixes only) so Python and Rust `psl` crate match 100%.
_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False
)

_HEX_ESCAPES = set("0123456789ABCDEFabcdef")
_IPV4_OR_HEX_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.IGNORECASE)


@dataclass(frozen=True)
class CanonicalUrl:
    canonical_url: str
    scheme: str
    host_ascii: str
    decoded_host: str
    port: int | None
    has_non_default_port: bool
    has_userinfo: bool
    is_ip_literal: bool
    registered_domain: str
    subdomain: str
    sld: str
    tld: str
    path: str
    query: str


def _strip_ctrl_and_ws(raw: str) -> str:
    return "".join(ch for ch in raw.strip() if ord(ch) >= 0x20 and ch not in "\t\r\n")


def _recursive_unescape(s: str, max_rounds: int = 8) -> str:
    cur = s
    for _ in range(max_rounds):
        nxt = unquote(cur, errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _safe_escape_bytes(raw: bytes, space_safe: bool = False) -> str:
    out: list[str] = []
    for b in raw:
        if b <= 0x20 or b >= 0x7F or b in (0x23, 0x25):  # ctrl/space, non-ASCII, '#', '%'
            out.append(f"%{b:02X}")
        else:
            out.append(chr(b))
    return "".join(out)


def _normalize_path(path: str) -> str:
    if not path:
        return "/"
    unescaped = _recursive_unescape(path)
    # Collapse consecutive slashes and resolve dot-segments.
    collapsed = re.sub(r"/{2,}", "/", unescaped)
    if not collapsed.startswith("/"):
        collapsed = "/" + collapsed
    trailing_slash = collapsed.endswith("/") and len(collapsed) > 1
    # Replace /\.\. safely via posixpath.normpath
    norm = posixpath.normpath(collapsed)
    if norm == "//" or norm == ".":
        norm = "/"
    if trailing_slash and not norm.endswith("/"):
        norm += "/"
    return _safe_escape_bytes(norm.encode("utf-8", errors="replace"))


def _normalize_query(query: str) -> str:
    if not query:
        return ""
    unescaped = _recursive_unescape(query)
    return _safe_escape_bytes(unescaped.encode("utf-8", errors="replace"))


def _normalize_host(raw_host: str) -> tuple[str, str, bool]:
    """Returns (host_ascii, decoded_unicode_host, is_ip_literal)."""
    host = raw_host.strip().rstrip(".")
    if not host:
        raise ValueError("empty host")

    # Bracketed IPv6 literal
    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1]
        addr = ipaddress.IPv6Address(inner)
        formatted = f"[{addr.compressed}]"
        return formatted, formatted, True

    # Try standard / integer / octal IPv4 forms
    if _IPV4_OR_HEX_RE.match(host):
        try:
            # Handle dotted integer / single 32-bit int
            if "." not in host:
                val = int(host, 0)
                if 0 <= val <= 0xFFFFFFFF:
                    ip = str(ipaddress.IPv4Address(val))
                    return ip, ip, True
            else:
                parts = host.split(".")
                if len(parts) == 4 and all(p.isdigit() and int(p) <= 255 for p in parts):
                    ip = ".".join(str(int(p)) for p in parts)
                    return ip, ip, True
        except ValueError:
            pass

    try:
        ip_obj = ipaddress.ip_address(host)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            formatted = f"[{ip_obj.compressed}]"
            return formatted, formatted, True
        formatted = str(ip_obj)
        return formatted, formatted, True
    except ValueError:
        pass

    # Collapse multiple dots in hostname
    host = re.sub(r"\.{2,}", ".", host).strip(".")
    if not host:
        raise ValueError("empty host after normalization")

    # Normalize via IDNA UTS-46 / Punycode to canonical lowercase ASCII, then decode to Unicode.
    try:
        ascii_bytes = idna.encode(host.lower(), uts46=True, std3_rules=False)
        host_ascii = ascii_bytes.decode("ascii").lower()
    except idna.IDNAError:
        # Fallback for malformed labels: keep lowercase ASCII-safe
        host_ascii = host.lower()

    try:
        decoded_host = idna.decode(host_ascii).lower()
    except idna.IDNAError:
        decoded_host = host_ascii

    return host_ascii, decoded_host, False


def canonicalize_url(raw_url: str) -> CanonicalUrl:
    cleaned = _strip_ctrl_and_ws(raw_url)
    if not cleaned:
        raise ValueError("empty URL")

    if "://" not in cleaned:
        cleaned = "http://" + cleaned

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme: {scheme}")

    if not parts.netloc:
        raise ValueError("missing host")

    has_userinfo = "@" in parts.netloc
    hostport = parts.netloc.rsplit("@", 1)[-1]

    # Parse host & optional port
    port: int | None = None
    raw_host = hostport
    if hostport.startswith("["):
        end_bracket = hostport.find("]")
        if end_bracket == -1:
            raise ValueError("unclosed IPv6 bracket")
        raw_host = hostport[: end_bracket + 1]
        rest = hostport[end_bracket + 1 :]
        if rest.startswith(":"):
            port_str = rest[1:]
            if port_str:
                port = int(port_str)
    elif ":" in hostport:
        host_part, port_part = hostport.rsplit(":", 1)
        if port_part.isdigit():
            raw_host = host_part
            port = int(port_part)

    host_ascii, decoded_host, is_ip_literal = _normalize_host(raw_host)

    default_port = 80 if scheme == "http" else 443
    has_non_default_port = port is not None and port != default_port
    kept_port = port if has_non_default_port else None

    path = _normalize_path(parts.path)
    query = _normalize_query(parts.query)

    port_suffix = f":{kept_port}" if kept_port is not None else ""
    query_suffix = f"?{query}" if query else ""
    canonical = f"{scheme}://{host_ascii}{port_suffix}{path}{query_suffix}"

    if is_ip_literal:
        registered_domain = ""
        subdomain = ""
        sld = host_ascii
        tld = ""
    else:
        ext = _EXTRACTOR(host_ascii)
        if ext.domain and ext.suffix:
            registered_domain = f"{ext.domain}.{ext.suffix}".lower()
            subdomain = ext.subdomain.lower()
            sld = ext.domain.lower()
            tld = ext.suffix.lower()
        else:
            registered_domain = host_ascii
            subdomain = ""
            sld = host_ascii
            tld = ""

    return CanonicalUrl(
        canonical_url=canonical,
        scheme=scheme,
        host_ascii=host_ascii,
        decoded_host=decoded_host,
        port=kept_port,
        has_non_default_port=has_non_default_port,
        has_userinfo=has_userinfo,
        is_ip_literal=is_ip_literal,
        registered_domain=registered_domain,
        subdomain=subdomain,
        sld=sld,
        tld=tld,
        path=path,
        query=query,
    )


def generate_lookup_expressions(canon: CanonicalUrl) -> list[str]:
    """Generate Safe Browsing v5 style host-suffix / path-prefix expressions."""
    if canon.is_ip_literal:
        hosts = [canon.host_ascii]
    else:
        labels = canon.host_ascii.split(".")
        hosts = []
        # Full host first, then strip leftmost labels up to 5 suffixes (down to eTLD+1 / 2 labels).
        if len(labels) <= 2:
            hosts.append(canon.host_ascii)
        else:
            max_start = max(0, len(labels) - 5)
            hosts.append(canon.host_ascii)
            for idx in range(max_start + 1 if len(labels) > 5 else 1, len(labels) - 1):
                candidate = ".".join(labels[idx:])
                if candidate not in hosts:
                    hosts.append(candidate)
            hosts = hosts[:5]

    paths: list[str] = []
    if canon.query:
        paths.append(f"{canon.path}?{canon.query}")
    if canon.path not in paths:
        paths.append(canon.path)

    # Progressive directory prefixes up to 4 additional components ending in '/'
    if canon.path != "/":
        trimmed = canon.path.lstrip("/")
        segments = trimmed.split("/")
        # Exclude trailing empty or file segment; collect directory prefixes
        dir_prefixes: list[str] = []
        cur = ""
        for seg in segments[:-1]:
            cur += "/" + seg
            p = cur + "/"
            if p not in paths and p not in dir_prefixes:
                dir_prefixes.append(p)
        for p in reversed(dir_prefixes):
            if len(paths) >= 6:
                break
            paths.append(p)
    if "/" not in paths and len(paths) < 6:
        paths.append("/")

    expressions: list[str] = []
    for h in hosts:
        for p in paths:
            expr = f"{h}{p}"
            if expr not in expressions:
                expressions.append(expr)
    return expressions


def sha256_prefixes(expressions: Iterable[str]) -> list[tuple[bytes, bytes]]:
    """Returns list of (4-byte prefix, 32-byte full digest) pairs."""
    out: list[tuple[bytes, bytes]] = []
    for expr in expressions:
        digest = hashlib.sha256(expr.encode("utf-8")).digest()
        out.append((digest[:4], digest))
    return out


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    raw = data.encode("utf-8")
    n = len(raw)
    counts: dict[int, int] = {}
    for b in raw:
        counts[b] = counts.get(b, 0) + 1
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _decode_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return idna.decode(label).lower()
        except idna.IDNAError:
            return label
    return label


def extract_features(raw_url: str, canon: CanonicalUrl | None = None) -> list[float]:
    if canon is None:
        canon = canonicalize_url(raw_url)

    url_s = canon.canonical_url
    host = canon.host_ascii
    decoded_host = canon.decoded_host
    path = canon.path
    query = canon.query
    path_query = f"{path}?{query}" if query else path

    url_len = float(len(url_s))
    host_len = float(len(host))
    path_len = float(len(path))
    query_len = float(len(query))

    host_entropy = float(_shannon_entropy(host))
    path_query_entropy = float(_shannon_entropy(path_query))

    digit_count_host = float(sum(1 for c in host if "0" <= c <= "9"))
    digit_ratio_host = digit_count_host / max(1.0, host_len)
    digit_count_url = sum(1 for c in url_s if "0" <= c <= "9")
    digit_ratio_url = float(digit_count_url) / max(1.0, url_len)

    hyphen_count_host = float(host.count("-"))
    hyphen_count_path = float(path.count("-"))
    dot_count_host = float(host.count("."))

    subdomain_depth = float(len(canon.subdomain.split("."))) if canon.subdomain else 0.0
    is_ip_literal = 1.0 if canon.is_ip_literal else 0.0
    has_non_default_port = 1.0 if canon.has_non_default_port else 0.0

    host_labels = host.split(".")
    has_punycode = 1.0 if any(lbl.startswith("xn--") for lbl in host_labels) else 0.0
    has_non_ascii_idn = 1.0 if any(ord(c) > 127 for c in decoded_host) else 0.0

    last_tld = host_labels[-1] if (not canon.is_ip_literal and len(host_labels) > 1) else ""
    is_risky_tld = 1.0 if (last_tld in RISKY_TLDS or canon.tld in RISKY_TLDS) else 0.0

    sld_decoded = _decode_label(canon.sld) if not canon.is_ip_literal else ""
    is_official_brand_sld = (
        not canon.is_ip_literal
        and sld_decoded in TARGET_BRANDS
        and (canon.tld in TRUSTED_BRAND_TLDS or last_tld in TRUSTED_BRAND_TLDS)
        and is_risky_tld == 0.0
    )

    if canon.is_ip_literal or is_official_brand_sld:
        min_brand_lev = 10.0
    else:
        best = 10
        decoded_labels = [_decode_label(lbl) for lbl in host_labels[:-1]] or [sld_decoded]
        for lbl in decoded_labels:
            if not lbl or len(lbl) < 3:
                continue
            for brand in TARGET_BRANDS:
                # Quick length bound prune
                if abs(len(lbl) - len(brand)) >= best:
                    continue
                d = _levenshtein(lbl, brand)
                if d < best:
                    best = d
        min_brand_lev = float(best)

    if canon.is_ip_literal or is_official_brand_sld:
        brand_in_non_brand_host = 0.0
    else:
        brand_hit = any(brand in host or brand in decoded_host for brand in TARGET_BRANDS)
        brand_in_non_brand_host = 1.0 if brand_hit else 0.0

    lower_host_path = f"{host}{path}".lower()
    suspicious_token_count = float(
        sum(1 for tok in SUSPICIOUS_TOKENS if tok in lower_host_path)
    )

    has_userinfo_or_double_slash = (
        1.0 if (canon.has_userinfo or "//" in path[1:]) else 0.0
    )
    is_https = 1.0 if canon.scheme == "https" else 0.0

    return [
        url_len,
        host_len,
        path_len,
        query_len,
        host_entropy,
        path_query_entropy,
        digit_count_host,
        digit_ratio_host,
        digit_ratio_url,
        hyphen_count_host,
        hyphen_count_path,
        dot_count_host,
        subdomain_depth,
        is_ip_literal,
        has_non_default_port,
        has_punycode,
        has_non_ascii_idn,
        is_risky_tld,
        min_brand_lev,
        brand_in_non_brand_host,
        suspicious_token_count,
        has_userinfo_or_double_slash,
        is_https,
    ]


class BloomFilter:
    """Deterministic SHA-256 double-hashed Bloom filter matching `core-rust/src/bloom.rs`."""

    MAGIC = b"PGBF"
    VERSION = 1

    def __init__(self, expected_items: int, fpr: float = 0.0001) -> None:
        if expected_items <= 0:
            raise ValueError("expected_items must be > 0")
        ln2_sq = math.log(2.0) ** 2
        m = int(math.ceil(-(expected_items * math.log(fpr)) / ln2_sq))
        # Round bit count up to byte boundary (multiple of 8)
        m = max(64, ((m + 7) // 8) * 8)
        k = max(1, int(round((m / expected_items) * math.log(2.0))))
        self.num_bits = m
        self.num_hashes = k
        self.bits = bytearray(m // 8)

    @staticmethod
    def _pair_hashes(item: str) -> tuple[int, int]:
        digest = hashlib.sha256(item.lower().encode("utf-8")).digest()
        h1, h2 = struct.unpack_from("<QQ", digest, 0)
        return h1, h2

    def add(self, item: str) -> None:
        h1, h2 = self._pair_hashes(item)
        m = self.num_bits
        h1_m = h1 % m
        h2_m = h2 % m
        for i in range(self.num_hashes):
            bit_idx = (h1_m + i * h2_m) % m
            self.bits[bit_idx >> 3] |= 1 << (bit_idx & 7)

    def contains(self, item: str) -> bool:
        h1, h2 = self._pair_hashes(item)
        m = self.num_bits
        h1_m = h1 % m
        h2_m = h2 % m
        for i in range(self.num_hashes):
            bit_idx = (h1_m + i * h2_m) % m
            if not (self.bits[bit_idx >> 3] & (1 << (bit_idx & 7))):
                return False
        return True

    def to_bytes(self) -> bytes:
        header = struct.pack("<4sIQI", self.MAGIC, self.VERSION, self.num_bits, self.num_hashes)
        return header + bytes(self.bits)


def serialize_prefix_index(prefixes_4b: Iterable[bytes]) -> bytes:
    """Serialize sorted, unique 4-byte SHA-256 prefixes in PGPI format."""
    unique_sorted = sorted({p for p in prefixes_4b if len(p) == 4})
    header = struct.pack("<4sII", b"PGPI", 1, len(unique_sorted))
    return header + b"".join(unique_sorted)

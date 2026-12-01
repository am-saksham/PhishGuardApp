from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from features import (
    FEATURE_NAMES,
    BloomFilter,
    canonicalize_url,
    extract_features,
    generate_lookup_expressions,
    serialize_prefix_index,
    sha256_prefixes,
)


def test_canonicalization_normalizes_host_dot_segments_and_fragment() -> None:
    c = canonicalize_url("  HTTPS://WWW.Example.COM:443/a/b/../c/./page.html?k=1#frag  ")
    assert c.canonical_url == "https://www.example.com/a/c/page.html?k=1"
    assert c.registered_domain == "example.com"
    assert c.subdomain == "www"


def test_canonicalization_decodes_punycode_and_preserves_ascii_host() -> None:
    c = canonicalize_url("http://xn--pple-43d.com/login")
    assert c.host_ascii == "xn--pple-43d.com"
    assert c.decoded_host == "аpple.com"
    feats = extract_features("http://xn--pple-43d.com/login", c)
    assert len(feats) == len(FEATURE_NAMES)
    idx_puny = FEATURE_NAMES.index("has_punycode")
    idx_non_ascii = FEATURE_NAMES.index("has_non_ascii_idn")
    idx_lev = FEATURE_NAMES.index("min_brand_levenshtein")
    assert feats[idx_puny] == 1.0
    assert feats[idx_non_ascii] == 1.0
    assert feats[idx_lev] == 1.0


def test_safe_browsing_expressions_and_prefix_index() -> None:
    c = canonicalize_url("https://a.b.c.example.com/1/2/3.html?x=1")
    exprs = generate_lookup_expressions(c)
    assert "a.b.c.example.com/1/2/3.html?x=1" in exprs
    assert "a.b.c.example.com/1/2/3.html" in exprs
    assert "example.com/" in exprs
    hashes = sha256_prefixes(exprs)
    raw = serialize_prefix_index([p4 for p4, _ in hashes])
    assert raw[:4] == b"PGPI"


def test_bloom_filter_roundtrip() -> None:
    bf = BloomFilter(expected_items=1000, fpr=0.001)
    bf.add("google.com")
    bf.add("amazon.in")
    assert bf.contains("google.com")
    assert bf.contains("amazon.in")
    assert not bf.contains("evil-phish-login.tk")
    raw = bf.to_bytes()
    assert raw[:4] == b"PGBF"


def test_icann_psl_extraction_handles_multi_level_cctlds() -> None:
    c = canonicalize_url("https://www.bbc.co.uk/news")
    assert c.registered_domain == "bbc.co.uk"
    assert c.tld == "co.uk"
    c2 = canonicalize_url("https://mitamxsklgxn.gitbook.io/login")
    assert c2.registered_domain == "gitbook.io"
    assert c2.subdomain == "mitamxsklgxn"

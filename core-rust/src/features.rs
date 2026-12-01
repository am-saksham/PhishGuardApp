use crate::canonicalizer::{decode_label_unicode, CanonicalUrl};
use serde::Deserialize;
use std::collections::HashSet;
use std::sync::LazyLock;

const SPEC_JSON: &str = include_str!("../assets/feature_spec.json");

#[derive(Deserialize)]
struct FeatureSpec {
    target_brands: Vec<String>,
    trusted_brand_tlds: Vec<String>,
    risky_tlds: Vec<String>,
    suspicious_tokens: Vec<String>,
}

struct CompiledSpec {
    target_brands: Vec<String>,
    target_brands_set: HashSet<String>,
    trusted_brand_tlds: HashSet<String>,
    risky_tlds: HashSet<String>,
    suspicious_tokens: Vec<String>,
}

static SPEC: LazyLock<CompiledSpec> = LazyLock::new(|| {
    let parsed: FeatureSpec =
        serde_json::from_str(SPEC_JSON).expect("embedded feature_spec.json must be valid");
    let target_brands_set = parsed.target_brands.iter().cloned().collect();
    CompiledSpec {
        target_brands: parsed.target_brands,
        target_brands_set,
        trusted_brand_tlds: parsed.trusted_brand_tlds.into_iter().collect(),
        risky_tlds: parsed.risky_tlds.into_iter().collect(),
        suspicious_tokens: parsed.suspicious_tokens,
    }
});

pub const NUM_FEATURES: usize = 23;

fn shannon_entropy(s: &str) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    let bytes = s.as_bytes();
    let n = bytes.len() as f64;
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let mut ent = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / n;
            ent -= p * p.log2();
        }
    }
    ent as f32
}

fn levenshtein_chars(a: &str, b: &str) -> usize {
    if a == b {
        return 0;
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (curr[j] + 1).min(prev[j + 1] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

/// Extract the exact 23-element lexical feature vector matching `ml-pipeline/scripts/features.py`.
pub fn extract_features(canon: &CanonicalUrl) -> [f32; NUM_FEATURES] {
    let spec = &*SPEC;
    let url_s = &canon.canonical_url;
    let host = &canon.host_ascii;
    let decoded_host = &canon.decoded_host;
    let path = &canon.path;
    let query = &canon.query;

    let path_query = if query.is_empty() {
        path.clone()
    } else {
        format!("{path}?{query}")
    };

    let url_len = url_s.chars().count() as f32;
    let host_len = host.chars().count() as f32;
    let path_len = path.chars().count() as f32;
    let query_len = query.chars().count() as f32;

    let host_entropy = shannon_entropy(host);
    let path_query_entropy = shannon_entropy(&path_query);

    let digit_count_host = host.bytes().filter(|b| b.is_ascii_digit()).count() as f32;
    let digit_ratio_host = digit_count_host / host_len.max(1.0);
    let digit_count_url = url_s.bytes().filter(|b| b.is_ascii_digit()).count() as f32;
    let digit_ratio_url = digit_count_url / url_len.max(1.0);

    let hyphen_count_host = host.bytes().filter(|&b| b == b'-').count() as f32;
    let hyphen_count_path = path.bytes().filter(|&b| b == b'-').count() as f32;
    let dot_count_host = host.bytes().filter(|&b| b == b'.').count() as f32;

    let subdomain_depth = if canon.subdomain.is_empty() {
        0.0
    } else {
        canon.subdomain.split('.').count() as f32
    };
    let is_ip_literal = if canon.is_ip_literal { 1.0 } else { 0.0 };
    let has_non_default_port = if canon.has_non_default_port { 1.0 } else { 0.0 };

    let host_labels: Vec<&str> = host.split('.').collect();
    let has_punycode = if host_labels.iter().any(|lbl| lbl.starts_with("xn--")) {
        1.0
    } else {
        0.0
    };
    let has_non_ascii_idn = if decoded_host.chars().any(|c| (c as u32) > 127) {
        1.0
    } else {
        0.0
    };

    let last_tld = if !canon.is_ip_literal && host_labels.len() > 1 {
        *host_labels.last().unwrap_or(&"")
    } else {
        ""
    };
    let is_risky_tld = if spec.risky_tlds.contains(last_tld) || spec.risky_tlds.contains(&canon.tld)
    {
        1.0
    } else {
        0.0
    };

    let sld_decoded = if !canon.is_ip_literal {
        decode_label_unicode(&canon.sld)
    } else {
        String::new()
    };

    let is_official_brand_sld = !canon.is_ip_literal
        && spec.target_brands_set.contains(&sld_decoded)
        && (spec.trusted_brand_tlds.contains(&canon.tld)
            || spec.trusted_brand_tlds.contains(last_tld))
        && is_risky_tld == 0.0;

    let min_brand_lev = if canon.is_ip_literal || is_official_brand_sld {
        10.0
    } else {
        let mut best = 10usize;
        let decoded_labels: Vec<String> = if host_labels.len() > 1 {
            host_labels[..host_labels.len() - 1]
                .iter()
                .map(|lbl| decode_label_unicode(lbl))
                .collect()
        } else {
            vec![sld_decoded]
        };
        for lbl in &decoded_labels {
            let lbl_char_len = lbl.chars().count();
            if lbl_char_len < 3 {
                continue;
            }
            for brand in &spec.target_brands {
                let brand_len = brand.chars().count();
                if lbl_char_len.abs_diff(brand_len) >= best {
                    continue;
                }
                let d = levenshtein_chars(lbl, brand);
                if d < best {
                    best = d;
                }
            }
        }
        best as f32
    };

    let brand_in_non_brand_host = if canon.is_ip_literal || is_official_brand_sld {
        0.0
    } else if spec
        .target_brands
        .iter()
        .any(|brand| host.contains(brand) || decoded_host.contains(brand))
    {
        1.0
    } else {
        0.0
    };

    let lower_host_path = format!("{host}{path}").to_ascii_lowercase();
    let suspicious_token_count = spec
        .suspicious_tokens
        .iter()
        .filter(|tok| lower_host_path.contains(tok.as_str()))
        .count() as f32;

    let path_after_leading_slash = path.get(1..).unwrap_or("");
    let has_userinfo_or_double_slash =
        if canon.has_userinfo || path_after_leading_slash.contains("//") {
            1.0
        } else {
            0.0
        };

    let is_https = if canon.scheme == "https" { 1.0 } else { 0.0 };

    [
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
}

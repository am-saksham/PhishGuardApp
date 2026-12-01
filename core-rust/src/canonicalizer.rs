use idna::{domain_to_ascii, domain_to_unicode};
use psl::{Psl, Type};
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr};
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error)]
pub enum CanonicalizeError {
    #[error("empty URL")]
    EmptyUrl,
    #[error("unsupported URL scheme: {0}")]
    UnsupportedScheme(String),
    #[error("missing host in URL")]
    MissingHost,
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalUrl {
    pub canonical_url: String,
    pub scheme: String,
    pub host_ascii: String,
    pub decoded_host: String,
    pub port: Option<u16>,
    pub has_non_default_port: bool,
    pub has_userinfo: bool,
    pub is_ip_literal: bool,
    pub registered_domain: String,
    pub subdomain: String,
    pub sld: String,
    pub tld: String,
    pub path: String,
    pub query: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashEntry {
    pub expression: String,
    pub prefix_4b: [u8; 4],
    pub full_hash: [u8; 32],
}

fn strip_ctrl_and_ws(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|&c| (c as u32) >= 0x20 && c != '\t' && c != '\r' && c != '\n')
        .collect()
}

fn unhex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (unhex(bytes[i + 1]), unhex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn recursive_unescape(input: &str) -> String {
    let mut cur = input.to_string();
    for _ in 0..8 {
        let nxt = percent_decode_once(&cur);
        if nxt == cur {
            break;
        }
        cur = nxt;
    }
    cur
}

fn safe_escape_bytes(raw: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        if b <= 0x20 || b >= 0x7F || b == b'#' || b == b'%' {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

fn normalize_path(raw_path: &str) -> String {
    if raw_path.is_empty() {
        return "/".to_string();
    }
    let unescaped = recursive_unescape(raw_path);
    // Collapse consecutive slashes
    let mut collapsed = String::with_capacity(unescaped.len() + 1);
    let mut prev_slash = false;
    for ch in unescaped.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if !collapsed.starts_with('/') {
        collapsed.insert(0, '/');
    }

    let trailing_slash = collapsed.ends_with('/') && collapsed.len() > 1;
    let mut stack: Vec<&str> = Vec::new();
    for seg in collapsed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }

    let mut norm = if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    };
    if trailing_slash && !norm.ends_with('/') {
        norm.push('/');
    }
    safe_escape_bytes(norm.as_bytes())
}

fn normalize_query(raw_query: &str) -> String {
    if raw_query.is_empty() {
        return String::new();
    }
    let unescaped = recursive_unescape(raw_query);
    safe_escape_bytes(unescaped.as_bytes())
}

fn parse_netloc_has_at_and_raw_port(with_scheme: &str) -> (bool, Option<u16>) {
    let after_scheme = match with_scheme.split_once("://") {
        Some((_, rest)) => rest,
        None => return (false, None),
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let has_at = authority.contains('@');
    let hostport = authority.rsplit('@').next().unwrap_or("");
    let raw_port = if hostport.starts_with('[') {
        hostport
            .find(']')
            .and_then(|idx| hostport[idx + 1..].strip_prefix(':'))
            .and_then(|p| p.parse::<u16>().ok())
    } else {
        hostport.rsplit_once(':').and_then(|(_, p)| {
            if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                p.parse::<u16>().ok()
            } else {
                None
            }
        })
    };
    (has_at, raw_port)
}

fn normalize_host(host: Host<&str>) -> Result<(String, String, bool), CanonicalizeError> {
    match host {
        Host::Ipv4(ip) => {
            let s = ip.to_string();
            Ok((s.clone(), s, true))
        }
        Host::Ipv6(ip) => {
            let s = format!("[{ip}]");
            Ok((s.clone(), s, true))
        }
        Host::Domain(raw) => {
            let trimmed = raw.trim().trim_end_matches('.');
            if trimmed.is_empty() {
                return Err(CanonicalizeError::MissingHost);
            }
            if let Ok(ip4) = trimmed.parse::<Ipv4Addr>() {
                let s = ip4.to_string();
                return Ok((s.clone(), s, true));
            }
            if let Ok(ip6) = trimmed.parse::<Ipv6Addr>() {
                let s = format!("[{ip6}]");
                return Ok((s.clone(), s, true));
            }
            // Collapse multiple consecutive dots
            let mut collapsed = String::with_capacity(trimmed.len());
            let mut prev_dot = false;
            for ch in trimmed.chars() {
                if ch == '.' {
                    if !prev_dot {
                        collapsed.push('.');
                    }
                    prev_dot = true;
                } else {
                    collapsed.push(ch);
                    prev_dot = false;
                }
            }
            let collapsed = collapsed.trim_matches('.').to_lowercase();
            if collapsed.is_empty() {
                return Err(CanonicalizeError::MissingHost);
            }
            let host_ascii = domain_to_ascii(&collapsed)
                .unwrap_or_else(|_| collapsed.clone())
                .to_lowercase();
            let (decoded, res) = domain_to_unicode(&host_ascii);
            let decoded_host = if res.is_ok() {
                decoded.to_lowercase()
            } else {
                host_ascii.clone()
            };
            Ok((host_ascii, decoded_host, false))
        }
    }
}

/// Deterministically normalize a URL (lowercase host, punycode/IDN decoding, dot-segment resolution,
/// default-port stripping, and fragment removal).
pub fn canonicalize_url(raw_url: &str) -> Result<CanonicalUrl, CanonicalizeError> {
    let cleaned = strip_ctrl_and_ws(raw_url);
    if cleaned.is_empty() {
        return Err(CanonicalizeError::EmptyUrl);
    }

    let with_scheme = if cleaned.contains("://") {
        cleaned
    } else {
        format!("http://{cleaned}")
    };

    let (has_userinfo, raw_port) = parse_netloc_has_at_and_raw_port(&with_scheme);

    let parsed =
        Url::parse(&with_scheme).map_err(|e| CanonicalizeError::InvalidUrl(e.to_string()))?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(CanonicalizeError::UnsupportedScheme(scheme));
    }

    let host = parsed.host().ok_or(CanonicalizeError::MissingHost)?;
    let (host_ascii, decoded_host, is_ip_literal) = normalize_host(host)?;

    let default_port = if scheme == "http" { 80 } else { 443 };
    let effective_port = parsed.port().or(raw_port);
    let has_non_default_port = effective_port.is_some_and(|p| p != default_port);
    let kept_port = if has_non_default_port {
        effective_port
    } else {
        None
    };

    let path = normalize_path(parsed.path());
    let query = normalize_query(parsed.query().unwrap_or(""));

    let port_suffix = kept_port.map_or_else(String::new, |p| format!(":{p}"));
    let query_suffix = if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    };
    let canonical_url = format!("{scheme}://{host_ascii}{port_suffix}{path}{query_suffix}");

    let (registered_domain, subdomain, sld, tld) = if is_ip_literal {
        (
            String::new(),
            String::new(),
            host_ascii.clone(),
            String::new(),
        )
    } else if let Some((reg, suffix)) = extract_icann_domain(&host_ascii) {
        let sld_part = reg
            .strip_suffix(&format!(".{suffix}"))
            .unwrap_or(&reg)
            .to_string();
        let sub_part = host_ascii
            .strip_suffix(&format!(".{reg}"))
            .unwrap_or("")
            .to_string();
        (reg, sub_part, sld_part, suffix)
    } else {
        (
            host_ascii.clone(),
            String::new(),
            host_ascii.clone(),
            String::new(),
        )
    };

    Ok(CanonicalUrl {
        canonical_url,
        scheme,
        host_ascii,
        decoded_host,
        port: kept_port,
        has_non_default_port,
        has_userinfo,
        is_ip_literal,
        registered_domain,
        subdomain,
        sld,
        tld,
        path,
        query,
    })
}

fn extract_icann_domain(host_ascii: &str) -> Option<(String, String)> {
    let mut cur = host_ascii;
    let mut icann_suffix: Option<String> = None;
    for _ in 0..16 {
        if let Some(suf) = psl::List.suffix(cur.as_bytes()) {
            let suf_str = std::str::from_utf8(suf.as_bytes()).ok()?.to_lowercase();
            if suf.typ() == Some(Type::Icann) {
                icann_suffix = Some(suf_str);
                break;
            }
            if let Some((_, rest)) = suf_str.split_once('.') {
                let offset = cur.len() - rest.len();
                cur = &cur[offset..];
                continue;
            }
        }
        if let Some((_, rest)) = cur.split_once('.') {
            cur = rest;
        } else {
            break;
        }
    }
    let suffix = icann_suffix?;
    let prefix = host_ascii.strip_suffix(&format!(".{suffix}"))?;
    let sld = prefix.rsplit('.').next()?;
    if sld.is_empty() {
        return None;
    }
    Some((format!("{sld}.{suffix}"), suffix))
}

/// Generate Safe-Browsing-style host-suffix / path-prefix expressions.
pub fn generate_lookup_expressions(canon: &CanonicalUrl) -> Vec<String> {
    let hosts: Vec<String> = if canon.is_ip_literal {
        vec![canon.host_ascii.clone()]
    } else {
        let labels: Vec<&str> = canon.host_ascii.split('.').collect();
        let mut h = Vec::new();
        if labels.len() <= 2 {
            h.push(canon.host_ascii.clone());
        } else {
            h.push(canon.host_ascii.clone());
            let start = if labels.len() > 5 {
                labels.len() - 4
            } else {
                1
            };
            for idx in start..labels.len() - 1 {
                let cand = labels[idx..].join(".");
                if !h.contains(&cand) {
                    h.push(cand);
                }
            }
            h.truncate(5);
        }
        h
    };

    let mut paths: Vec<String> = Vec::new();
    if !canon.query.is_empty() {
        paths.push(format!("{}?{}", canon.path, canon.query));
    }
    if !paths.contains(&canon.path) {
        paths.push(canon.path.clone());
    }

    if canon.path != "/" {
        let trimmed = canon.path.trim_start_matches('/');
        let segments: Vec<&str> = trimmed.split('/').collect();
        let mut dir_prefixes = Vec::new();
        let mut cur = String::new();
        for seg in &segments[..segments.len().saturating_sub(1)] {
            cur.push('/');
            cur.push_str(seg);
            let p = format!("{cur}/");
            if !paths.contains(&p) && !dir_prefixes.contains(&p) {
                dir_prefixes.push(p);
            }
        }
        for p in dir_prefixes.into_iter().rev() {
            if paths.len() >= 6 {
                break;
            }
            paths.push(p);
        }
    }
    if paths.len() < 6 && !paths.iter().any(|p| p == "/") {
        paths.push("/".to_string());
    }

    let mut expressions = Vec::with_capacity(hosts.len() * paths.len());
    for h in &hosts {
        for p in &paths {
            let expr = format!("{h}{p}");
            if !expressions.contains(&expr) {
                expressions.push(expr);
            }
        }
    }
    expressions
}

/// Hash each expression with SHA-256 and extract its 4-byte lookup prefix.
pub fn hash_expressions(expressions: &[String]) -> Vec<HashEntry> {
    expressions
        .iter()
        .map(|expr| {
            let digest = Sha256::digest(expr.as_bytes());
            let mut full_hash = [0u8; 32];
            full_hash.copy_from_slice(&digest);
            let mut prefix_4b = [0u8; 4];
            prefix_4b.copy_from_slice(&digest[..4]);
            HashEntry {
                expression: expr.clone(),
                prefix_4b,
                full_hash,
            }
        })
        .collect()
}

pub fn decode_label_unicode(label: &str) -> String {
    if label.starts_with("xn--") {
        let (decoded, res) = domain_to_unicode(label);
        if res.is_ok() {
            return decoded.to_lowercase();
        }
    }
    label.to_lowercase()
}

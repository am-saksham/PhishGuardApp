pub mod bloom;
pub mod canonicalizer;
pub mod classifier;
pub mod dns;
pub mod features;
pub mod prefix_index;

use crate::bloom::BloomFilter;
use crate::canonicalizer::{canonicalize_url, generate_lookup_expressions, hash_expressions};
use crate::classifier::LexicalClassifier;
use crate::dns::{
    build_ipv4_udp_dns_reply, build_nxdomain_dns_response, parse_dns_query, parse_ipv4_udp_dns,
};
use crate::features::extract_features;
use crate::prefix_index::PrefixIndex;
use std::collections::HashSet;
use std::sync::{LazyLock, RwLock};
use std::time::Instant;
use thiserror::Error;

uniffi::setup_scaffolding!();

const DEFAULT_BLOOM_BYTES: &[u8] = include_bytes!("../assets/tranco_top100k.bloom");
const DEFAULT_PREFIX_BYTES: &[u8] = include_bytes!("../assets/malicious_prefixes.bin");
const DEFAULT_MODEL_BYTES: &[u8] = include_bytes!("../assets/lexical_lgbm.onnx");
const DEFAULT_MODEL_CONFIG: &str = include_str!("../assets/model_config.json");

// Shared hosting / user-generated content hosts must never bypass lexical/edge checks via
// root-domain Tranco Bloom membership.
const MULTI_TENANT_HOSTING_SUFFIXES: &[&str] = &[
    "blogspot.com",
    "blogspot.in",
    "github.io",
    "gitlab.io",
    "gitbook.io",
    "pages.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "firebaseapp.com",
    "web.app",
    "workers.dev",
    "sites.google.com",
    "docs.google.com",
    "drive.google.com",
    "notion.site",
    "webflow.io",
    "wixsite.com",
    "wordpress.com",
    "tumblr.com",
    "duckdns.org",
    "ngrok.io",
    "trycloudflare.com",
];

fn is_multi_tenant_ugc_host(host_ascii: &str) -> bool {
    MULTI_TENANT_HOSTING_SUFFIXES
        .iter()
        .any(|suffix| host_ascii == *suffix || host_ascii.ends_with(&format!(".{suffix}")))
}

static GLOBAL_ENGINE: LazyLock<PhishGuardEngine> = LazyLock::new(|| {
    PhishGuardEngine::from_embedded().expect("embedded Tier 1 assets must load cleanly")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VerdictAction {
    Allow,
    NeedsEdgeLookup,
    Block,
    InvalidInput,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TunDnsDecision {
    ForwardUpstream,
    BlockNxdomain,
    IgnoreNonDns,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LocalVerdict {
    pub action: VerdictAction,
    pub canonical_url: String,
    pub registered_domain: String,
    pub decoded_host: String,
    pub primary_prefix_hex: String,
    pub lookup_prefixes_hex: Vec<String>,
    pub bloom_allowlist_hit: bool,
    pub local_prefix_hit: bool,
    pub lexical_score: f32,
    pub reason: String,
    pub latency_micros: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TunDnsInspection {
    pub decision: TunDnsDecision,
    pub domain: String,
    pub dns_query_payload: Vec<u8>,
    pub nxdomain_ip_packet: Vec<u8>,
    pub verdict: LocalVerdict,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DeltaApplyResult {
    pub from_version: u64,
    pub to_version: u64,
    pub added_count: u32,
    pub removed_count: u32,
    pub total_prefixes: u32,
}

#[derive(Debug, Error, uniffi::Error)]
pub enum EngineError {
    #[error("failed to load Bloom filter: {0}")]
    Bloom(String),
    #[error("failed to load prefix index: {0}")]
    PrefixIndex(String),
    #[error("failed to load ONNX classifier: {0}")]
    Classifier(String),
    #[error("invalid PGDL delta payload: {0}")]
    InvalidDelta(String),
}

#[derive(uniffi::Object)]
pub struct PhishGuardEngine {
    bloom: BloomFilter,
    prefixes: RwLock<PrefixIndex>,
    confirmed_hosts: RwLock<HashSet<String>>,
    classifier: LexicalClassifier,
}

impl PhishGuardEngine {
    pub fn from_bytes(
        bloom_bytes: &[u8],
        prefix_bytes: &[u8],
        model_bytes: &[u8],
        model_config_json: &str,
    ) -> Result<Self, EngineError> {
        let bloom =
            BloomFilter::from_bytes(bloom_bytes).map_err(|e| EngineError::Bloom(e.to_string()))?;
        let prefixes = PrefixIndex::from_bytes(prefix_bytes)
            .map_err(|e| EngineError::PrefixIndex(e.to_string()))?;
        let classifier = LexicalClassifier::from_bytes(model_bytes, model_config_json)
            .map_err(|e| EngineError::Classifier(e.to_string()))?;
        Ok(Self {
            bloom,
            prefixes: RwLock::new(prefixes),
            confirmed_hosts: RwLock::new(HashSet::new()),
            classifier,
        })
    }

    pub fn from_components(
        bloom: BloomFilter,
        prefixes: PrefixIndex,
        classifier: LexicalClassifier,
    ) -> Self {
        Self {
            bloom,
            prefixes: RwLock::new(prefixes),
            confirmed_hosts: RwLock::new(HashSet::new()),
            classifier,
        }
    }

    pub fn threshold(&self) -> f32 {
        self.classifier.threshold()
    }
}

#[uniffi::export]
impl PhishGuardEngine {
    #[uniffi::constructor]
    pub fn from_embedded() -> Result<Self, EngineError> {
        Self::from_bytes(
            DEFAULT_BLOOM_BYTES,
            DEFAULT_PREFIX_BYTES,
            DEFAULT_MODEL_BYTES,
            DEFAULT_MODEL_CONFIG,
        )
    }

    pub fn evaluate(&self, raw_url: String) -> LocalVerdict {
        let started = Instant::now();

        let canon = match canonicalize_url(&raw_url) {
            Ok(c) => c,
            Err(err) => {
                return LocalVerdict {
                    action: VerdictAction::InvalidInput,
                    canonical_url: String::new(),
                    registered_domain: String::new(),
                    decoded_host: String::new(),
                    primary_prefix_hex: String::new(),
                    lookup_prefixes_hex: Vec::new(),
                    bloom_allowlist_hit: false,
                    local_prefix_hit: false,
                    lexical_score: 0.0,
                    reason: format!("invalid_url: {err}"),
                    latency_micros: started.elapsed().as_micros() as u64,
                };
            }
        };

        let expressions = generate_lookup_expressions(&canon);
        let hashes = hash_expressions(&expressions);

        let mut lookup_prefixes_hex = Vec::with_capacity(hashes.len());
        let mut local_prefix_hit = false;
        {
            let guard = self.prefixes.read().expect("prefix index lock poisoned");
            for entry in &hashes {
                let p_hex = hex::encode(entry.prefix_4b);
                if !lookup_prefixes_hex.contains(&p_hex) {
                    lookup_prefixes_hex.push(p_hex);
                }
                if !local_prefix_hit && guard.contains_prefix(&entry.prefix_4b) {
                    local_prefix_hit = true;
                }
            }
        }
        let primary_prefix_hex = lookup_prefixes_hex.first().cloned().unwrap_or_default();

        let is_confirmed_host = {
            let confirmed = self
                .confirmed_hosts
                .read()
                .expect("confirmed hosts lock poisoned");
            confirmed.contains(&canon.host_ascii)
                || (!canon.registered_domain.is_empty()
                    && confirmed.contains(&canon.registered_domain))
        };

        // Check Tranco Bloom filter on registered eTLD+1 (excluding IP literals and shared UGC hosting).
        let allowlist_key = if !canon.registered_domain.is_empty() {
            canon.registered_domain.as_str()
        } else {
            canon.host_ascii.as_str()
        };
        let bloom_allowlist_hit = !canon.is_ip_literal
            && !is_multi_tenant_ugc_host(&canon.host_ascii)
            && self.bloom.contains(allowlist_key);

        let feats = extract_features(&canon);
        let lexical_score = self.classifier.predict_proba(&feats).unwrap_or(0.0);

        let suspicious_lexical = lexical_score >= self.classifier.threshold();

        let (action, reason) = if is_confirmed_host {
            (VerdictAction::Block, "confirmed_malicious_host".to_string())
        } else if local_prefix_hit {
            (
                VerdictAction::NeedsEdgeLookup,
                "local_threat_prefix_collision".to_string(),
            )
        } else if bloom_allowlist_hit && !suspicious_lexical {
            (
                VerdictAction::Allow,
                "tranco_allowlist_and_clean_lexical".to_string(),
            )
        } else if suspicious_lexical {
            (
                VerdictAction::NeedsEdgeLookup,
                "suspicious_lexical_score".to_string(),
            )
        } else {
            (VerdictAction::Allow, "clean_lexical_score".to_string())
        };

        LocalVerdict {
            action,
            canonical_url: canon.canonical_url,
            registered_domain: canon.registered_domain,
            decoded_host: canon.decoded_host,
            primary_prefix_hex,
            lookup_prefixes_hex,
            bloom_allowlist_hit,
            local_prefix_hit,
            lexical_score,
            reason,
            latency_micros: started.elapsed().as_micros() as u64,
        }
    }

    pub fn add_confirmed_malicious_host(&self, host: String) {
        if let Ok(canon) = canonicalize_url(&host) {
            let mut confirmed = self
                .confirmed_hosts
                .write()
                .expect("confirmed hosts lock poisoned");
            confirmed.insert(canon.host_ascii);
        }
    }

    pub fn inspect_dns_tun_packet(&self, ip_packet: Vec<u8>) -> TunDnsInspection {
        let empty_verdict = || LocalVerdict {
            action: VerdictAction::InvalidInput,
            canonical_url: String::new(),
            registered_domain: String::new(),
            decoded_host: String::new(),
            primary_prefix_hex: String::new(),
            lookup_prefixes_hex: Vec::new(),
            bloom_allowlist_hit: false,
            local_prefix_hit: false,
            lexical_score: 0.0,
            reason: "non_dns_packet".to_string(),
            latency_micros: 0,
        };

        let udp_info = match parse_ipv4_udp_dns(&ip_packet) {
            Ok(info) => info,
            Err(_) => {
                return TunDnsInspection {
                    decision: TunDnsDecision::IgnoreNonDns,
                    domain: String::new(),
                    dns_query_payload: Vec::new(),
                    nxdomain_ip_packet: Vec::new(),
                    verdict: empty_verdict(),
                };
            }
        };

        let dns_slice = &ip_packet
            [udp_info.udp_payload_offset..udp_info.udp_payload_offset + udp_info.udp_payload_len];
        let query_info = match parse_dns_query(dns_slice) {
            Ok(q) => q,
            Err(_) => {
                return TunDnsInspection {
                    decision: TunDnsDecision::IgnoreNonDns,
                    domain: String::new(),
                    dns_query_payload: Vec::new(),
                    nxdomain_ip_packet: Vec::new(),
                    verdict: empty_verdict(),
                };
            }
        };

        let verdict = self.evaluate(format!("http://{}/", query_info.domain));
        if verdict.action == VerdictAction::Block {
            if let Ok(nx_dns) = build_nxdomain_dns_response(dns_slice) {
                let reply_ip = build_ipv4_udp_dns_reply(&udp_info, &nx_dns);
                return TunDnsInspection {
                    decision: TunDnsDecision::BlockNxdomain,
                    domain: query_info.domain,
                    dns_query_payload: dns_slice.to_vec(),
                    nxdomain_ip_packet: reply_ip,
                    verdict,
                };
            }
        }

        TunDnsInspection {
            decision: TunDnsDecision::ForwardUpstream,
            domain: query_info.domain,
            dns_query_payload: dns_slice.to_vec(),
            nxdomain_ip_packet: Vec::new(),
            verdict,
        }
    }

    pub fn apply_pgdl_delta(&self, pgdl_bytes: Vec<u8>) -> Result<DeltaApplyResult, EngineError> {
        const HEADER_LEN: usize = 32;
        if pgdl_bytes.len() < HEADER_LEN || &pgdl_bytes[0..4] != b"PGDL" {
            return Err(EngineError::InvalidDelta("bad PGDL header".to_string()));
        }
        let version = u32::from_le_bytes(pgdl_bytes[4..8].try_into().unwrap());
        if version != 1 {
            return Err(EngineError::InvalidDelta(format!(
                "unsupported PGDL version {version}"
            )));
        }
        let from_version = u64::from_le_bytes(pgdl_bytes[8..16].try_into().unwrap());
        let to_version = u64::from_le_bytes(pgdl_bytes[16..24].try_into().unwrap());
        let add_count = u32::from_le_bytes(pgdl_bytes[24..28].try_into().unwrap());
        let rem_count = u32::from_le_bytes(pgdl_bytes[28..32].try_into().unwrap());

        let expected_len = HEADER_LEN + ((add_count as usize) + (rem_count as usize)) * 4;
        if pgdl_bytes.len() != expected_len {
            return Err(EngineError::InvalidDelta(format!(
                "truncated PGDL payload: expected {expected_len}, got {}",
                pgdl_bytes.len()
            )));
        }

        let mut offset = HEADER_LEN;
        let mut adds = Vec::with_capacity(add_count as usize);
        for _ in 0..add_count {
            let mut p = [0u8; 4];
            p.copy_from_slice(&pgdl_bytes[offset..offset + 4]);
            adds.push(p);
            offset += 4;
        }
        let mut rems = Vec::with_capacity(rem_count as usize);
        for _ in 0..rem_count {
            let mut p = [0u8; 4];
            p.copy_from_slice(&pgdl_bytes[offset..offset + 4]);
            rems.push(p);
            offset += 4;
        }

        let total_prefixes = {
            let mut guard = self.prefixes.write().expect("prefix index lock poisoned");
            guard.apply_delta(&adds, &rems);
            guard.len() as u32
        };

        Ok(DeltaApplyResult {
            from_version,
            to_version,
            added_count: add_count,
            removed_count: rem_count,
            total_prefixes,
        })
    }
}

/// Top-level UniFFI entry point exposed to Android Kotlin callers.
#[uniffi::export]
pub fn evaluate_url(raw_url: String) -> LocalVerdict {
    GLOBAL_ENGINE.evaluate(raw_url)
}

/// Top-level UniFFI helper for inspecting an IPv4 UDP/53 packet read from Android VpnService TUN.
#[uniffi::export]
pub fn inspect_dns_tun_packet(ip_packet: Vec<u8>) -> TunDnsInspection {
    GLOBAL_ENGINE.inspect_dns_tun_packet(ip_packet)
}

/// Top-level UniFFI helper to wrap an upstream UDP DNS reply into an IPv4+UDP packet for TUN write.
#[uniffi::export]
pub fn build_dns_tun_reply(request_ip_packet: Vec<u8>, dns_response_payload: Vec<u8>) -> Vec<u8> {
    match parse_ipv4_udp_dns(&request_ip_packet) {
        Ok(req_info) => build_ipv4_udp_dns_reply(&req_info, &dns_response_payload),
        Err(_) => Vec::new(),
    }
}

/// Top-level UniFFI helper checking k-anonymity 32-byte full SHA-256 hash matches locally on device.
#[uniffi::export]
pub fn verify_full_hash_match(raw_url: String, candidate_full_hashes_hex: Vec<String>) -> bool {
    let Ok(canon) = canonicalize_url(&raw_url) else {
        return false;
    };
    let exprs = generate_lookup_expressions(&canon);
    let hashes = hash_expressions(&exprs);
    let candidates: HashSet<String> = candidate_full_hashes_hex
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    hashes
        .iter()
        .any(|entry| candidates.contains(&hex::encode(entry.full_hash)))
}

/// Top-level UniFFI helper registering a confirmed malicious host for immediate NXDOMAIN blocking.
#[uniffi::export]
pub fn add_confirmed_malicious_host(host: String) {
    GLOBAL_ENGINE.add_confirmed_malicious_host(host);
}

/// Top-level UniFFI helper applying a binary PGDL v1 delta update to the embedded Tier 1 prefix index.
#[uniffi::export]
pub fn apply_pgdl_delta(pgdl_bytes: Vec<u8>) -> Result<DeltaApplyResult, EngineError> {
    GLOBAL_ENGINE.apply_pgdl_delta(pgdl_bytes)
}

use phishguard_core::bloom::BloomFilter;
use phishguard_core::canonicalizer::{
    canonicalize_url, generate_lookup_expressions, hash_expressions,
};
use phishguard_core::dns::{build_ipv4_udp_dns_reply, parse_dns_query, parse_ipv4_udp_dns};
use phishguard_core::features::{extract_features, NUM_FEATURES};
use phishguard_core::prefix_index::PrefixIndex;
use phishguard_core::{
    add_confirmed_malicious_host, apply_pgdl_delta, build_dns_tun_reply, evaluate_url,
    inspect_dns_tun_packet, verify_full_hash_match, PhishGuardEngine, TunDnsDecision,
    VerdictAction,
};
use serde::Deserialize;
use std::time::Instant;

#[derive(Deserialize)]
struct ParityRecord {
    raw_url: String,
    canonical_url: String,
    registered_domain: String,
    decoded_host: String,
    features: Vec<f32>,
    onnx_prob: f32,
}

#[test]
fn canonicalizer_normalizes_case_dots_port_and_fragment() {
    let c = canonicalize_url("  HTTPS://WWW.Example.COM:443/a/b/../c/./page.html?x=1#section  ")
        .expect("valid url");
    assert_eq!(c.canonical_url, "https://www.example.com/a/c/page.html?x=1");
    assert_eq!(c.registered_domain, "example.com");
    assert_eq!(c.subdomain, "www");
    assert!(!c.has_non_default_port);
}

#[test]
fn canonicalizer_decodes_punycode_idn_and_generates_sb_hashes() {
    let c = canonicalize_url("http://xn--pple-43d.com/login").expect("valid punycode");
    assert_eq!(c.host_ascii, "xn--pple-43d.com");
    assert_eq!(c.decoded_host, "аpple.com");
    let exprs = generate_lookup_expressions(&c);
    assert!(exprs.contains(&"xn--pple-43d.com/login".to_string()));
    assert!(exprs.contains(&"xn--pple-43d.com/".to_string()));
    let hashes = hash_expressions(&exprs);
    assert_eq!(hashes[0].prefix_4b, hashes[0].full_hash[..4]);
}

#[test]
fn prefix_index_binary_search_and_delta_sync_work_sub_ms() {
    let mut prefixes = Vec::with_capacity(10_000);
    for i in 0u32..10_000 {
        prefixes.push(i.to_be_bytes());
    }
    let mut index = PrefixIndex::from_prefixes(&prefixes);
    assert_eq!(index.len(), 10_000);

    let start = Instant::now();
    for i in 0u32..1_000 {
        assert!(index.contains_prefix(&(i * 7).to_be_bytes()));
    }
    let elapsed_us = start.elapsed().as_micros();
    // Target is <1 ms per O(log N) lookup; 1,000 unoptimized debug lookups stay under 10 ms even on shared CI VMs.
    assert!(elapsed_us < 10_000, "1000 lookups took {elapsed_us} us");

    let new_prefix = [0xDE, 0xAD, 0xBE, 0xEF];
    let removed_prefix = 5u32.to_be_bytes();
    index.apply_delta(&[new_prefix], &[removed_prefix]);
    assert!(index.contains_prefix(&new_prefix));
    assert!(!index.contains_prefix(&removed_prefix));
}

#[test]
fn bloom_filter_roundtrip_and_embedded_tranco() {
    let mut bf = BloomFilter::new(1000, 0.001);
    bf.insert("example.com");
    let bytes = bf.to_bytes();
    let loaded = BloomFilter::from_bytes(&bytes).expect("valid bloom");
    assert!(loaded.contains("EXAMPLE.COM"));
    assert!(!loaded.contains("never-seen-phish.tk"));
}

#[test]
fn python_rust_feature_and_onnx_parity() {
    let raw = include_str!("fixtures/feature_parity.json");
    let records: Vec<ParityRecord> = serde_json::from_str(raw).expect("valid parity fixture");
    assert!(records.len() >= 20, "expected >= 20 parity records");

    let engine = PhishGuardEngine::from_embedded().expect("load embedded engine");
    for (idx, rec) in records.iter().enumerate() {
        let canon = canonicalize_url(&rec.raw_url).expect("canonicalize parity url");
        assert_eq!(
            canon.canonical_url, rec.canonical_url,
            "canonical_url mismatch on row {idx}: {}",
            rec.raw_url
        );
        assert_eq!(
            canon.registered_domain, rec.registered_domain,
            "registered_domain mismatch on row {idx}: {}",
            rec.raw_url
        );
        assert_eq!(
            canon.decoded_host, rec.decoded_host,
            "decoded_host mismatch on row {idx}: {}",
            rec.raw_url
        );

        let feats = extract_features(&canon);
        assert_eq!(rec.features.len(), NUM_FEATURES);
        for (f_idx, (&rust_val, &py_val)) in feats.iter().zip(rec.features.iter()).enumerate() {
            let diff = (rust_val - py_val).abs();
            assert!(
                diff < 1e-4,
                "feature[{f_idx}] mismatch on row {idx} ({}): rust={rust_val} python={py_val}",
                rec.raw_url
            );
        }

        let verdict = engine.evaluate(rec.raw_url.clone());
        let prob_diff = (verdict.lexical_score - rec.onnx_prob).abs();
        assert!(
            prob_diff < 1e-4,
            "ONNX prob mismatch on row {idx} ({}): rust={} python={}",
            rec.raw_url,
            verdict.lexical_score,
            rec.onnx_prob
        );
    }
}

#[test]
fn evaluate_url_known_benign_and_suspicious_urls() {
    let safe_urls = [
        "https://www.google.com/search?q=rust+lang",
        "https://www.amazon.in/dp/B09G9BL5CP?ref=sr_1_1",
        "https://github.com/login",
        "https://netbanking.hdfcbank.com/netbanking/",
        "https://accounts.google.com/v3/signin/identifier",
    ];
    for url in safe_urls {
        let v = evaluate_url(url.to_string());
        assert_eq!(
            v.action,
            VerdictAction::Allow,
            "expected Allow for {url}, got {:?} (reason={}, score={})",
            v.action,
            v.reason,
            v.lexical_score
        );
        assert!(v.bloom_allowlist_hit, "expected Bloom hit for {url}");
    }

    let invalid = evaluate_url("ftp://example.com/file".to_string());
    assert_eq!(invalid.action, VerdictAction::InvalidInput);

    let multi_tenant = evaluate_url("https://evil-kyc-update.blogspot.com/login".to_string());
    assert!(
        !multi_tenant.bloom_allowlist_hit,
        "shared multi-tenant hosting subdomains must not receive Tranco Bloom allowlist hit"
    );
}

#[test]
fn p99_scan_latency_is_under_10ms() {
    // Warm up LazyLock engine and ONNX Runtime session once before timing.
    let _ = evaluate_url("https://www.google.com/".to_string());

    let sample_urls = [
        "https://www.google.com/search?q=phishguard",
        "https://www.amazon.in/dp/B09G9BL5CP",
        "https://github.com/rust-lang/rust",
        "https://paypal-security-verify.login-update.xyz/webscr/login.php",
        "http://xn--pple-43d.com/account/verify",
        "https://docs.python.org/3/library/hashlib.html",
        "https://www.wikipedia.org/wiki/Phishing",
        "http://secure-hdfc-kyc-update.top/otp/verify?id=42",
        "https://www.bbc.co.uk/news",
        "https://stackoverflow.com/questions/tagged/rust",
    ];

    let iterations = 1_000usize;
    let mut latencies_us = Vec::with_capacity(iterations);
    for i in 0..iterations {
        let url = sample_urls[i % sample_urls.len()];
        let verdict = evaluate_url(url.to_string());
        latencies_us.push(verdict.latency_micros);
    }
    latencies_us.sort_unstable();
    let p50 = latencies_us[iterations / 2];
    let p95 = latencies_us[(iterations * 95) / 100];
    let p99 = latencies_us[(iterations * 99) / 100];
    println!("Rust Tier 1 scan latencies (N={iterations}): p50={p50}us, p95={p95}us, p99={p99}us");
    assert!(
        p99 < 10_000,
        "p99 latency {p99}us exceeded 10,000us (10ms) Phase 1 exit gate"
    );
}

fn build_test_ipv4_udp_dns_packet(domain: &str, tx_id: u16) -> Vec<u8> {
    let mut dns = Vec::new();
    dns.extend_from_slice(&tx_id.to_be_bytes());
    dns.extend_from_slice(&[0x01, 0x00]); // Standard query, RD=1
    dns.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    dns.extend_from_slice(&0u16.to_be_bytes());
    dns.extend_from_slice(&0u16.to_be_bytes());
    dns.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.split('.') {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0); // root label
    dns.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    dns.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN

    let udp_len = 8 + dns.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
    pkt[16..20].copy_from_slice(&[10, 0, 0, 1]);
    pkt[20..22].copy_from_slice(&55555u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(&dns);
    pkt
}

#[test]
fn dns_tun_parser_crafts_valid_nxdomain_for_confirmed_malicious_domain() {
    let safe_pkt = build_test_ipv4_udp_dns_packet("www.google.com", 0x1234);
    let safe_res = inspect_dns_tun_packet(safe_pkt.clone());
    assert_eq!(safe_res.decision, TunDnsDecision::ForwardUpstream);
    assert_eq!(safe_res.domain, "www.google.com");
    assert_eq!(safe_res.verdict.action, VerdictAction::Allow);

    // Reply wrapping preserves swapped src/dst endpoints
    let wrapped = build_dns_tun_reply(safe_pkt, safe_res.dns_query_payload.clone());
    assert_eq!(&wrapped[12..16], &[10, 0, 0, 1]);
    assert_eq!(&wrapped[16..20], &[10, 0, 0, 2]);
    assert_eq!(u16::from_be_bytes([wrapped[20], wrapped[21]]), 53);
    assert_eq!(u16::from_be_bytes([wrapped[22], wrapped[23]]), 55555);

    // Confirm a malicious domain and verify NXDOMAIN packet response
    let evil_dom = "evil-confirmed-login-phish.tk";
    add_confirmed_malicious_host(evil_dom.to_string());
    let evil_pkt = build_test_ipv4_udp_dns_packet(evil_dom, 0xABCD);
    let evil_res = inspect_dns_tun_packet(evil_pkt);
    assert_eq!(evil_res.decision, TunDnsDecision::BlockNxdomain);
    assert_eq!(evil_res.verdict.action, VerdictAction::Block);

    let reply_info = parse_ipv4_udp_dns(&evil_res.nxdomain_ip_packet);
    assert!(reply_info.is_err());
    let nx_dns = &evil_res.nxdomain_ip_packet[28..];
    assert_eq!(u16::from_be_bytes([nx_dns[0], nx_dns[1]]), 0xABCD);
    assert_eq!(nx_dns[3] & 0x0F, 3); // RCODE = 3 (NXDOMAIN)
    let _ = parse_dns_query(&evil_res.dns_query_payload).expect("valid query");
    let _ = build_ipv4_udp_dns_reply(
        &parse_ipv4_udp_dns(&build_test_ipv4_udp_dns_packet(evil_dom, 0x1111)).unwrap(),
        &[0u8; 12],
    );
}

#[test]
fn k_anonymity_full_hash_verify_and_pgdl_delta_apply() {
    let url = "https://newly-reported-phish-example.xyz/login";
    let canon = canonicalize_url(url).expect("canonicalize");
    let exprs = generate_lookup_expressions(&canon);
    let hashes = hash_expressions(&exprs);
    let full_hex = hex::encode(hashes[0].full_hash);

    assert!(verify_full_hash_match(
        url.to_string(),
        vec![full_hex, "00".repeat(32)]
    ));
    assert!(!verify_full_hash_match(
        "https://safe-example.com/".to_string(),
        vec!["00".repeat(32)]
    ));

    let mut pgdl = Vec::new();
    pgdl.extend_from_slice(b"PGDL");
    pgdl.extend_from_slice(&1u32.to_le_bytes());
    pgdl.extend_from_slice(&1u64.to_le_bytes());
    pgdl.extend_from_slice(&2u64.to_le_bytes());
    pgdl.extend_from_slice(&1u32.to_le_bytes());
    pgdl.extend_from_slice(&0u32.to_le_bytes());
    pgdl.extend_from_slice(&hashes[0].prefix_4b);

    let applied = apply_pgdl_delta(pgdl).expect("apply PGDL");
    assert_eq!(applied.to_version, 2);
    assert_eq!(applied.added_count, 1);

    let verdict = evaluate_url(url.to_string());
    assert!(verdict.local_prefix_hit);
    assert_eq!(verdict.action, VerdictAction::NeedsEdgeLookup);
}

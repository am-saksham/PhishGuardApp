use phishguard_core::canonicalizer::canonicalize_url;
use phishguard_core::{evaluate_url, VerdictAction};
use std::env;
use std::fs;
use std::time::Instant;

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let tranco_path = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("../ml-pipeline/data/tranco_top1m.csv");

    // Warm up embedded engine once (loads Bloom, PrefixIndex, ONNX Runtime session).
    let warmup_start = Instant::now();
    let _ = evaluate_url("https://www.google.com/".to_string());
    let warmup_ms = warmup_start.elapsed().as_secs_f64() * 1000.0;

    let raw_csv = fs::read_to_string(tranco_path)
        .expect("tranco_top1m.csv not found; pass path as arg 1 or run download_data.py");

    let paths = [
        "/",
        "/login",
        "/account/settings",
        "/docs/api",
        "/search?q=security",
        "/products/item-42?ref=home",
    ];

    // Evaluate 5,000 held-out Tranco domains (ranks 150,001..155,000 — outside Top 100k Bloom filter)
    let mut held_out_urls = Vec::with_capacity(5_000);
    for (idx, line) in raw_csv.lines().skip(150_000).take(5_000).enumerate() {
        if let Some((_, dom)) = line.split_once(',') {
            let dom = dom.trim();
            if !dom.is_empty() {
                held_out_urls.push(format!("https://{}{}", dom, paths[idx % paths.len()]));
            }
        }
    }

    // Also include 5,000 top-100k Tranco domains (Bloom fast-path distribution)
    let mut top100k_urls = Vec::with_capacity(5_000);
    for (idx, line) in raw_csv.lines().take(5_000).enumerate() {
        if let Some((_, dom)) = line.split_once(',') {
            let dom = dom.trim();
            if !dom.is_empty() {
                top100k_urls.push(format!("https://{}{}", dom, paths[idx % paths.len()]));
            }
        }
    }

    let mut held_out_latencies = Vec::with_capacity(held_out_urls.len());
    let mut held_out_flagged = 0usize;
    let mut held_out_bloom_hits = 0usize;
    let mut held_out_prefix_hits = 0usize;
    for u in &held_out_urls {
        if canonicalize_url(u).is_err() {
            continue;
        }
        let v = evaluate_url(u.clone());
        held_out_latencies.push(v.latency_micros);
        if v.bloom_allowlist_hit {
            held_out_bloom_hits += 1;
        }
        if v.local_prefix_hit {
            held_out_prefix_hits += 1;
        }
        if v.action != VerdictAction::Allow && !v.local_prefix_hit {
            held_out_flagged += 1;
        }
    }

    let mut top100k_latencies = Vec::with_capacity(top100k_urls.len());
    let mut top100k_flagged = 0usize;
    for u in &top100k_urls {
        if canonicalize_url(u).is_err() {
            continue;
        }
        let v = evaluate_url(u.clone());
        top100k_latencies.push(v.latency_micros);
        if v.action != VerdictAction::Allow && !v.local_prefix_hit {
            top100k_flagged += 1;
        }
    }

    held_out_latencies.sort_unstable();
    top100k_latencies.sort_unstable();

    let held_n = held_out_latencies.len().max(1);
    let top_n = top100k_latencies.len().max(1);

    println!("Warmup (cold asset load): {warmup_ms:.2} ms");
    println!(
        "Top-100k Tranco (N={}): p50={:.3} ms, p95={:.3} ms, p99={:.3} ms, lexical_flagged={} ({:.4}%)",
        top_n,
        percentile(&top100k_latencies, 50) as f64 / 1000.0,
        percentile(&top100k_latencies, 95) as f64 / 1000.0,
        percentile(&top100k_latencies, 99) as f64 / 1000.0,
        top100k_flagged,
        (top100k_flagged as f64 * 100.0) / (top_n as f64)
    );
    println!(
        "Held-out Tranco 150k..155k (N={}): p50={:.3} ms, p95={:.3} ms, p99={:.3} ms, bloom_hits={}, prefix_hits={}, lexical_flagged={} ({:.4}%)",
        held_n,
        percentile(&held_out_latencies, 50) as f64 / 1000.0,
        percentile(&held_out_latencies, 95) as f64 / 1000.0,
        percentile(&held_out_latencies, 99) as f64 / 1000.0,
        held_out_bloom_hits,
        held_out_prefix_hits,
        held_out_flagged,
        (held_out_flagged as f64 * 100.0) / (held_n as f64)
    );
}

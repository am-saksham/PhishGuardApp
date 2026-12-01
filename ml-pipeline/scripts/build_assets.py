"""Build compact on-device Tier 1 binary assets for `core-rust/assets/`:
  - tranco_top100k.bloom  (Tranco Top 100k domains, p=0.0001, ~240 KB)
  - malicious_prefixes.bin (sorted 4-byte SHA-256 prefix index from confirmed malicious feed URLs)
  - copies `lexical_lgbm.onnx`, `model_config.json`, and `feature_spec.json`
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from features import (
    FEATURE_SPEC,
    BloomFilter,
    canonicalize_url,
    generate_lookup_expressions,
    serialize_prefix_index,
    sha256_prefixes,
)

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
MODELS_DIR = ROOT / "models"
ASSETS_DIR = ROOT.parent / "core-rust" / "assets"
ASSETS_DIR.mkdir(parents=True, exist_ok=True)


def build_tranco_bloom(limit: int = 100_000) -> Path:
    csv_path = DATA_DIR / "tranco_top1m.csv"
    lines = csv_path.read_text(encoding="utf-8", errors="replace").splitlines()[:limit]
    bloom_cfg = FEATURE_SPEC["bloom"]
    bf = BloomFilter(expected_items=limit, fpr=float(bloom_cfg["false_positive_rate"]))
    count = 0
    for ln in lines:
        parts = ln.split(",", 1)
        if len(parts) == 2:
            domain = parts[1].strip().lower()
            if domain:
                bf.add(domain)
                count += 1
    out_path = ASSETS_DIR / "tranco_top100k.bloom"
    raw = bf.to_bytes()
    out_path.write_bytes(raw)
    print(
        f"Built {out_path.name}: {count} domains, {bf.num_bits} bits ({len(raw) / 1024:.1f} KB), k={bf.num_hashes}"
    )
    return out_path


def build_prefix_index() -> Path:
    prefixes: list[bytes] = []
    feed_files = [
        DATA_DIR / "openphish_feed.txt",
        DATA_DIR / "phishing_database_active.txt",
        DATA_DIR / "urlhaus_urls.txt",
        DATA_DIR / "phishtank_urls.txt",
    ]
    url_count = 0
    for path in feed_files:
        if not path.exists():
            continue
        for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
            u = ln.strip()
            if not u:
                continue
            try:
                canon = canonicalize_url(u)
                exprs = generate_lookup_expressions(canon)
                # Store the primary canonical host+path prefix (exact expression 0)
                if exprs:
                    p4, _ = sha256_prefixes([exprs[0]])[0]
                    prefixes.append(p4)
                    url_count += 1
            except Exception:
                continue

    out_path = ASSETS_DIR / "malicious_prefixes.bin"
    raw = serialize_prefix_index(prefixes)
    out_path.write_bytes(raw)
    entry_count = (len(raw) - 12) // 4
    print(
        f"Built {out_path.name}: {url_count} feed URLs -> {entry_count} sorted unique 4-byte prefixes ({len(raw) / 1024:.1f} KB)"
    )
    return out_path


def copy_model_assets() -> None:
    shutil.copy2(MODELS_DIR / "lexical_lgbm.onnx", ASSETS_DIR / "lexical_lgbm.onnx")
    cfg = json.loads((MODELS_DIR / "model_config.json").read_text(encoding="utf-8"))
    (ASSETS_DIR / "model_config.json").write_text(
        json.dumps(
            {
                "threshold": cfg["threshold"],
                "num_features": cfg["num_features"],
                "model_sha256": cfg["model_sha256"],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    shutil.copy2(Path(__file__).resolve().parent / "feature_spec.json", ASSETS_DIR / "feature_spec.json")
    print("Copied ONNX model, model_config.json, and feature_spec.json to core-rust/assets/")


def main() -> None:
    build_tranco_bloom()
    build_prefix_index()
    copy_model_assets()


if __name__ == "__main__":
    main()

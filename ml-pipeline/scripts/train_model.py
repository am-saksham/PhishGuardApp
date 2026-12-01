"""Train LightGBM lexical phishing classifier with strict domain-grouped splits,
tune threshold for FPR < 0.1%, export compact ONNX (<2 MB), and emit Rust parity fixtures.
"""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

import lightgbm as lgb
import numpy as np
import onnx
import onnxruntime as ort
from onnxmltools import convert_lightgbm
from onnxmltools.convert.common.data_types import FloatTensorType
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

from features import FEATURE_NAMES, canonicalize_url, extract_features

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
MODELS_DIR = ROOT / "models"
MODELS_DIR.mkdir(parents=True, exist_ok=True)
RUST_ASSETS_DIR = ROOT.parent / "core-rust" / "assets"
RUST_FIXTURES_DIR = ROOT.parent / "core-rust" / "tests" / "fixtures"

SEED = 42

# Procedural vocabulary for realistic benign deep URLs so LightGBM cannot memorize fixed
# (path_len, query_len, entropy) templates.
_BENIGN_WORDS = [
    "api", "v1", "v2", "app", "web", "docs", "go", "home", "index", "main",
    "about", "company", "careers", "press", "team", "blog", "news", "guides",
    "help", "faq", "pricing", "plans", "enterprise", "developers", "reference",
    "changelog", "status", "terms", "privacy", "contact", "catalog", "collections",
    "featured", "reviews", "downloads", "releases", "tutorials", "community",
    "forum", "events", "webinars", "partners", "solutions", "platform", "overview",
    "cloud", "analytics", "security", "storage", "compute", "network", "mobile",
    "design", "engineering", "research", "architecture", "performance", "hardware",
    "software", "electronics", "books", "apparel", "garden", "sports",
    "travel", "finance", "health", "education", "science", "history", "culture",
]
_BENIGN_AUTH_PATHS = [
    "/login", "/signin", "/account/settings", "/user/profile", "/checkout/cart",
    "/billing/invoices", "/oauth/authorize", "/session/new", "/dashboard",
]
_QUERY_KEYS = ["q", "page", "ref", "sort", "tab", "id", "lang", "category", "utm_source", "v"]
_BENIGN_SUBDOMAINS = ["", "", "", "", "www.", "www.", "docs.", "support.", "blog.", "shop.", "m.", "app."]


def _generate_benign_url(rng: random.Random, domain: str, scheme_override: str | None = None) -> str:
    scheme = scheme_override or ("https" if rng.random() > 0.08 else "http")
    sub = rng.choice(_BENIGN_SUBDOMAINS)
    roll = rng.random()
    if roll < 0.25:
        path = "/"
    elif roll < 0.35:
        path = rng.choice(_BENIGN_AUTH_PATHS)
    else:
        depth = rng.randint(1, 4)
        segs: list[str] = []
        for d in range(depth):
            w1 = rng.choice(_BENIGN_WORDS)
            if d == depth - 1 and rng.random() < 0.45:
                segs.append(f"{w1}-{rng.choice(_BENIGN_WORDS)}-{rng.randint(1, 9999)}")
            elif d == 1 and rng.random() < 0.25:
                segs.append(str(rng.randint(2019, 2026)))
            elif rng.random() < 0.35:
                segs.append(f"{w1}-{rng.choice(_BENIGN_WORDS)}")
            else:
                segs.append(w1)
        path = "/" + "/".join(segs)
        if rng.random() < 0.20:
            path += rng.choice([".html", ".pdf", "/"])

    if path != "/" and rng.random() < 0.40:
        num_params = rng.randint(1, 3)
        params = []
        for k in rng.sample(_QUERY_KEYS, num_params):
            if k in ("page", "id", "v"):
                val = str(rng.randint(1, 99999))
            elif k == "lang":
                val = rng.choice(["en", "en-us", "de", "fr", "hi", "ja"])
            else:
                val = f"{rng.choice(_BENIGN_WORDS)}+{rng.choice(_BENIGN_WORDS)}" if k == "q" else rng.choice(_BENIGN_WORDS)
            params.append(f"{k}={val}")
        query = "?" + "&".join(params)
    else:
        query = ""

    return f"{scheme}://{sub}{domain}{path}{query}"


# Completely disjoint unseen paths for out-of-distribution held-out Tranco evaluation
_UNSEEN_EVAL_PATHS = [
    "/",
    "/login",
    "/account/settings",
    "/docs/api",
    "/search?q=security",
    "/products/item-42?ref=home",
    "/releases/v2.4.1",
    "/articles/memory-safety-2026?lang=en",
]


def _load_malicious_urls() -> list[tuple[str, str]]:
    sources: list[tuple[str, Path]] = [
        ("openphish", DATA_DIR / "openphish_feed.txt"),
        ("phishing_database", DATA_DIR / "phishing_database_active.txt"),
        ("urlhaus", DATA_DIR / "urlhaus_urls.txt"),
        ("phishtank", DATA_DIR / "phishtank_urls.txt"),
    ]
    rows: list[tuple[str, str]] = []
    seen: set[str] = set()
    for source_name, path in sources:
        if not path.exists():
            continue
        for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
            u = ln.strip()
            if u and u not in seen:
                seen.add(u)
                rows.append((u, source_name))
    return rows


def _load_tranco_domains(limit: int = 250_000) -> list[str]:
    csv_path = DATA_DIR / "tranco_top1m.csv"
    if not csv_path.exists():
        raise FileNotFoundError(f"Missing {csv_path}. Run download_data.py first.")
    domains: list[str] = []
    for ln in csv_path.read_text(encoding="utf-8", errors="replace").splitlines()[:limit]:
        parts = ln.split(",", 1)
        if len(parts) == 2:
            dom = parts[1].strip().lower()
            if dom:
                domains.append(dom)
    return domains


def _build_dataset() -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str], list[str]]:
    rng = random.Random(SEED)

    malicious_raw = _load_malicious_urls()
    if len(malicious_raw) < 500:
        raise RuntimeError(f"Expected >= 500 malicious URLs, got {len(malicious_raw)}")

    tranco = _load_tranco_domains(limit=300_000)
    # Reserve:
    # - Tranco 1..150,000 -> Bloom filter (1..100k) + domain-grouped train/val/test pool
    # - Tranco 150,001..250,000 -> Strictly unseen held-out Tranco evaluation slice
    benign_candidates: list[str] = []
    # Mix bare apex domains and procedurally varied deep URLs across Tranco ranks 1..150,000
    sampled_domains = rng.sample(tranco[:150_000], min(len(malicious_raw) * 3, 90_000))
    for dom in sampled_domains:
        benign_candidates.append(_generate_benign_url(rng, dom))

    # Add extra explicit clean deep URLs on popular brands so brand-in-official-host isn't penalized
    official_examples = [
        "https://accounts.google.com/v3/signin/identifier",
        "https://www.amazon.in/dp/B09G9BL5CP?ref=sr_1_1",
        "https://www.paypal.com/signin",
        "https://netbanking.hdfcbank.com/netbanking/",
        "https://retail.onlinesbi.sbi/retail/login.htm",
        "https://appleid.apple.com/sign-in",
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "https://github.com/login",
        "https://www.flipkart.com/account/login",
        "https://paytm.com/recharge",
    ]
    benign_candidates.extend(official_examples)

    X_rows: list[list[float]] = []
    y_rows: list[int] = []
    groups: list[str] = []
    urls: list[str] = []
    sources: list[str] = []

    malicious_domains: set[str] = set()
    for raw_u, src in malicious_raw:
        try:
            canon = canonicalize_url(raw_u)
            feats = extract_features(raw_u, canon)
        except Exception:
            continue
        grp = canon.registered_domain or canon.host_ascii
        malicious_domains.add(grp)
        X_rows.append(feats)
        y_rows.append(1)
        groups.append(grp)
        urls.append(canon.canonical_url)
        sources.append(src)

    for raw_u in benign_candidates:
        try:
            canon = canonicalize_url(raw_u)
            grp = canon.registered_domain or canon.host_ascii
            # Exclude any domain that also appeared in malicious feeds (avoid noisy labels)
            if grp in malicious_domains:
                continue
            feats = extract_features(raw_u, canon)
        except Exception:
            continue
        X_rows.append(feats)
        y_rows.append(0)
        groups.append(grp)
        urls.append(canon.canonical_url)
        sources.append("tranco_benign")

    X = np.array(X_rows, dtype=np.float32)
    y = np.array(y_rows, dtype=np.int32)
    g = np.array(groups)
    return X, y, g, urls, sources


def _tune_threshold_for_fpr(y_true: np.ndarray, probs: np.ndarray, max_fpr: float = 0.0008) -> float:
    """Choose the lowest threshold whose validation FPR is strictly <= max_fpr."""
    neg_probs = np.sort(probs[y_true == 0])
    if len(neg_probs) == 0:
        return 0.9
    # Allow at most floor(max_fpr * len(neg_probs)) false positives
    allowed_fp = int(np.floor(max_fpr * len(neg_probs)))
    idx = max(0, len(neg_probs) - 1 - allowed_fp)
    thr = float(neg_probs[idx]) + 1e-6
    return min(max(thr, 0.5), 0.999)


def _eval_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float) -> dict:
    preds = (probs >= threshold).astype(np.int32)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    fpr = float(fp / max(1, fp + tn))
    return {
        "threshold": round(threshold, 6),
        "samples": int(len(y_true)),
        "positives": int(np.sum(y_true == 1)),
        "negatives": int(np.sum(y_true == 0)),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 6),
        "fpr": round(fpr, 6),
        "fpr_percent": round(fpr * 100.0, 4),
        "roc_auc": round(float(roc_auc_score(y_true, probs)), 6),
        "pr_auc": round(float(average_precision_score(y_true, probs)), 6),
    }


def main() -> None:
    X, y, groups, urls, sources = _build_dataset()
    print(f"Dataset assembled: {len(y)} rows ({int(y.sum())} malicious, {int((y == 0).sum())} benign)")

    # 1. Outer domain-grouped split: 80% train+val / 20% test
    outer_splitter = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=SEED)
    train_val_idx, test_idx = next(outer_splitter.split(X, y, groups))

    # 2. Inner domain-grouped split: 75% of train_val -> train, 25% -> calibration/threshold tuning
    inner_splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=SEED + 1)
    tr_rel, val_rel = next(
        inner_splitter.split(X[train_val_idx], y[train_val_idx], groups[train_val_idx])
    )
    train_idx = train_val_idx[tr_rel]
    val_idx = train_val_idx[val_rel]

    # Assert zero registered-domain leakage across train, val, and test
    train_doms = set(groups[train_idx])
    val_doms = set(groups[val_idx])
    test_doms = set(groups[test_idx])
    assert len(train_doms & val_doms) == 0, "Domain leakage between train and val!"
    assert len(train_doms & test_doms) == 0, "Domain leakage between train and test!"
    assert len(val_doms & test_doms) == 0, "Domain leakage between val and test!"

    model = lgb.LGBMClassifier(
        objective="binary",
        n_estimators=140,
        max_depth=6,
        num_leaves=31,
        learning_rate=0.06,
        subsample_for_bin=50000,
        colsample_bytree=0.9,
        subsample=0.9,
        min_child_samples=25,
        class_weight="balanced",
        random_state=SEED,
        n_jobs=4,
        verbose=-1,
    )
    model.fit(X[train_idx], y[train_idx])

    val_probs = model.predict_proba(X[val_idx])[:, 1]
    test_probs = model.predict_proba(X[test_idx])[:, 1]

    # Tune threshold on validation split targeting FPR <= 0.035% (headroom under 0.1% exit gate)
    threshold = _tune_threshold_for_fpr(y[val_idx], val_probs, max_fpr=0.00035)

    val_metrics = _eval_metrics(y[val_idx], val_probs, threshold)
    test_metrics = _eval_metrics(y[test_idx], test_probs, threshold)

    # Also evaluate strictly unseen Tranco 150k..250k domains (never in training or Bloom filter)
    tranco_all = _load_tranco_domains(limit=250_000)
    used_benign_doms = set(groups[y == 0])
    held_out_tranco = [d for d in tranco_all[150_000:250_000] if d not in used_benign_doms][:25_000]
    tranco_eval_urls: list[str] = []
    tranco_eval_X: list[list[float]] = []
    for i, dom in enumerate(held_out_tranco):
        sub = _BENIGN_SUBDOMAINS[i % len(_BENIGN_SUBDOMAINS)]
        path = _UNSEEN_EVAL_PATHS[i % len(_UNSEEN_EVAL_PATHS)]
        u = f"https://{sub}{dom}{path}"
        try:
            canon = canonicalize_url(u)
            tranco_eval_X.append(extract_features(u, canon))
            tranco_eval_urls.append(u)
        except Exception:
            continue
    tranco_X_np = np.array(tranco_eval_X, dtype=np.float32)

    # Export ONNX model with zipmap=False so probabilities output as float tensor [N, 2]
    onnx_path = MODELS_DIR / "lexical_lgbm.onnx"
    initial_types = [("float_input", FloatTensorType([None, len(FEATURE_NAMES)]))]
    onnx_model = convert_lightgbm(
        model,
        initial_types=initial_types,
        target_opset=15,
        zipmap=False,
    )
    onnx.checker.check_model(onnx_model)
    onnx_path.write_bytes(onnx_model.SerializeToString())
    onnx_size_kb = onnx_path.stat().st_size / 1024.0
    assert onnx_path.stat().st_size < 2 * 1024 * 1024, f"ONNX exceeded 2MB: {onnx_size_kb:.1f} KB"

    # Verify ONNXRuntime matches LightGBM predictions
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name
    ort_out = sess.run(None, {input_name: X[test_idx]})
    ort_probs = ort_out[1][:, 1]
    max_diff = float(np.max(np.abs(ort_probs - test_probs)))
    assert max_diff < 1e-4, f"ONNX vs LightGBM discrepancy too large: {max_diff}"

    # Evaluate held-out unseen Tranco domains via ONNXRuntime
    tranco_ort_probs = sess.run(None, {input_name: tranco_X_np})[1][:, 1]
    tranco_fp = int(np.sum(tranco_ort_probs >= threshold))
    tranco_fpr = tranco_fp / max(1, len(tranco_ort_probs))

    # Feature importances
    importances = sorted(
        zip(FEATURE_NAMES, [int(v) for v in model.booster_.feature_importance(importance_type="gain")]),
        key=lambda x: x[1],
        reverse=True,
    )

    config_payload = {
        "model_file": onnx_path.name,
        "model_sha256": hashlib.sha256(onnx_path.read_bytes()).hexdigest(),
        "model_size_bytes": onnx_path.stat().st_size,
        "model_size_kb": round(onnx_size_kb, 2),
        "threshold": round(threshold, 6),
        "num_features": len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "onnx_vs_lgbm_max_prob_diff": max_diff,
        "dataset": {
            "total_rows": int(len(y)),
            "train_rows": int(len(train_idx)),
            "val_rows": int(len(val_idx)),
            "test_rows": int(len(test_idx)),
            "unique_train_domains": len(train_doms),
            "unique_val_domains": len(val_doms),
            "unique_test_domains": len(test_doms),
            "domain_overlap_count": 0,
        },
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "held_out_tranco_unseen": {
            "samples": int(len(tranco_ort_probs)),
            "false_positives": tranco_fp,
            "fpr": round(tranco_fpr, 6),
            "fpr_percent": round(tranco_fpr * 100.0, 4),
        },
        "top_features_by_gain": [{"feature": k, "gain": v} for k, v in importances[:10]],
    }

    (MODELS_DIR / "model_config.json").write_text(
        json.dumps(config_payload, indent=2) + "\n", encoding="utf-8"
    )

    # Generate Rust parity test fixture covering edge cases + random test samples
    parity_urls = [
        "https://www.google.com/search?q=phishguard",
        "https://accounts.google.com/v3/signin/identifier?flowName=GlifWebSignIn",
        "https://www.amazon.in/dp/B09G9BL5CP?ref=sr_1_1#reviews",
        "https://netbanking.hdfcbank.com/netbanking/",
        "https://www.bbc.co.uk/news/technology",
        "http://xn--pple-43d.com/login",
        "https://paypal-security-update.verify-account.xyz/webscr/login.php",
        "http://192.168.1.50:8080/admin/login",
        "http://0x7f000001/secret",
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "https://secure-hdfc-kyc-update.top/otp/verify?session=123",
        "https://example.com/a/b/../c/./page.html?x=1%202#frag",
        "https://github.com/rust-lang/rust",
        "https://www.paypal.com/signin",
        "http://amazon-support-ticket99.cfd/unlock",
    ]
    # Add 25 samples from test split
    for idx in test_idx[:25]:
        parity_urls.append(urls[idx])

    parity_records = []
    for u in parity_urls:
        try:
            canon = canonicalize_url(u)
            feats = extract_features(u, canon)
            prob = float(sess.run(None, {input_name: np.array([feats], dtype=np.float32)})[1][0, 1])
            parity_records.append(
                {
                    "raw_url": u,
                    "canonical_url": canon.canonical_url,
                    "registered_domain": canon.registered_domain,
                    "decoded_host": canon.decoded_host,
                    "features": [float(v) for v in feats],
                    "onnx_prob": prob,
                }
            )
        except Exception:
            continue

    RUST_FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    (RUST_FIXTURES_DIR / "feature_parity.json").write_text(
        json.dumps(parity_records, indent=2) + "\n", encoding="utf-8"
    )

    print("\n=== Training & Evaluation Summary ===")
    print(json.dumps(config_payload, indent=2))


if __name__ == "__main__":
    main()

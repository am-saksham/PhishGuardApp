# PhishGuard Lexical ML Pipeline

Reproducible dataset acquisition, domain-grouped LightGBM training, ONNX export (`< 2 MB`), and Tier 1 asset generation.

## Reproducibility Steps

```bash
cd ml-pipeline
uv venv .venv
uv pip install --python .venv/bin/python -r requirements.txt

# 1. Fetch Tranco Top 1M + OpenPhish + Phishing.Database + PhishTank
#    (Optional: export URLHAUS_AUTH_KEY=... to include URLhaus exports)
.venv/bin/python scripts/download_data.py

# 2. Train LightGBM with strict eTLD+1 domain-grouped splits, tune threshold for FPR < 0.1%,
#    export lexical_lgbm.onnx, and emit core-rust/tests/fixtures/feature_parity.json
.venv/bin/python scripts/train_model.py

# 3. Build Tranco Top 100k Bloom filter + sorted 4-byte SHA-256 prefix index -> core-rust/assets/
.venv/bin/python scripts/build_assets.py

# 4. Run Python canonicalizer & feature unit tests
.venv/bin/pytest -v tests/
```

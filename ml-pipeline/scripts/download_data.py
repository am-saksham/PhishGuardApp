"""Reproducible dataset downloader for PhishGuard lexical ML & Tranco Bloom filter.

Pulls:
  - Benign domains: Tranco Top 1M (https://tranco-list.eu/top-1m.csv.zip)
  - Malicious URLs: OpenPhish community feed + URLhaus recent CSV + PhishTank (when accessible)

Outputs raw snapshots + `dataset_manifest.json` under `ml-pipeline/data/`.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import requests

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

HEADERS = {"User-Agent": "PhishGuard-Research-Pipeline/1.0 (+https://github.com/phishguard)"}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_tranco(limit: int = 1_000_000) -> dict:
    out_csv = DATA_DIR / "tranco_top1m.csv"
    url = "https://tranco-list.eu/top-1m.csv.zip"
    if out_csv.exists() and out_csv.stat().st_size > 1_000_000:
        rows = sum(1 for _ in out_csv.open("r", encoding="utf-8", errors="replace"))
        return {"source": url, "rows": rows, "file": out_csv.name, "sha256": _sha256_file(out_csv), "cached": True}
    print(f"Downloading Tranco Top 1M from {url} ...")
    resp = requests.get(url, headers=HEADERS, timeout=60)
    resp.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        inner_name = zf.namelist()[0]
        raw_text = zf.read(inner_name).decode("utf-8", errors="replace")

    lines = [ln.strip() for ln in raw_text.splitlines() if "," in ln][:limit]
    out_csv.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "source": url,
        "rows": len(lines),
        "file": out_csv.name,
        "sha256": _sha256_file(out_csv),
    }


def fetch_openphish() -> dict:
    out_txt = DATA_DIR / "openphish_feed.txt"
    urls_to_try = [
        "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
        "https://openphish.com/feed.txt",
    ]
    last_err = None
    for url in urls_to_try:
        try:
            print(f"Downloading OpenPhish from {url} ...")
            resp = requests.get(url, headers=HEADERS, timeout=30)
            resp.raise_for_status()
            lines = [
                ln.strip()
                for ln in resp.text.splitlines()
                if ln.strip().startswith(("http://", "https://"))
            ]
            if lines:
                out_txt.write_text("\n".join(lines) + "\n", encoding="utf-8")
                return {
                    "source": url,
                    "rows": len(lines),
                    "file": out_txt.name,
                    "sha256": _sha256_file(out_txt),
                }
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
    return {"source": urls_to_try[0], "rows": 0, "error": last_err}


def fetch_urlhaus() -> dict:
    out_txt = DATA_DIR / "urlhaus_urls.txt"
    auth_key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        print("URLHAUS_AUTH_KEY not set (URLhaus retired unauthenticated exports); skipping.")
        out_txt.write_text("", encoding="utf-8")
        return {"source": "https://urlhaus-api.abuse.ch/", "rows": 0, "skipped": "URLHAUS_AUTH_KEY not set"}

    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/csv_recent/"
    try:
        print("Downloading URLhaus authenticated export ...")
        resp = requests.get(url, headers=HEADERS, timeout=60)
        resp.raise_for_status()
        if resp.content[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                text = zf.read(zf.namelist()[0]).decode("utf-8", errors="replace")
        else:
            text = resp.text

        extracted: list[str] = []
        reader = csv.reader(ln for ln in text.splitlines() if ln and not ln.startswith("#"))
        for row in reader:
            if len(row) >= 3 and row[2].startswith(("http://", "https://")):
                extracted.append(row[2].strip())

        out_txt.write_text("\n".join(extracted) + "\n", encoding="utf-8")
        return {
            "source": "https://urlhaus-api.abuse.ch/v2/files/exports/<redacted>/csv_recent/",
            "rows": len(extracted),
            "file": out_txt.name,
            "sha256": _sha256_file(out_txt),
        }
    except Exception as exc:  # noqa: BLE001
        out_txt.write_text("", encoding="utf-8")
        return {"source": "https://urlhaus-api.abuse.ch/", "rows": 0, "error": str(exc)}


def fetch_phishing_database(max_rows: int = 50_000) -> dict:
    out_txt = DATA_DIR / "phishing_database_active.txt"
    urls_to_try = [
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
        "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
    ]
    last_err = None
    for url in urls_to_try:
        try:
            print(f"Downloading Phishing.Database active links from {url} ...")
            resp = requests.get(url, headers=HEADERS, timeout=60)
            resp.raise_for_status()
            lines = [
                ln.strip()
                for ln in resp.text.splitlines()
                if ln.strip().startswith(("http://", "https://"))
            ][:max_rows]
            if lines:
                out_txt.write_text("\n".join(lines) + "\n", encoding="utf-8")
                return {
                    "source": url,
                    "rows": len(lines),
                    "file": out_txt.name,
                    "sha256": _sha256_file(out_txt),
                }
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
    out_txt.write_text("", encoding="utf-8")
    return {"source": urls_to_try[0], "rows": 0, "error": last_err}


def fetch_phishtank() -> dict:
    out_txt = DATA_DIR / "phishtank_urls.txt"
    url = "https://data.phishtank.com/data/online-valid.csv.gz"
    print(f"Attempting PhishTank download from {url} ...")
    try:
        resp = requests.get(url, headers=HEADERS, timeout=45)
        resp.raise_for_status()
        raw_csv = gzip.decompress(resp.content).decode("utf-8", errors="replace")
        reader = csv.DictReader(io.StringIO(raw_csv))
        urls = [
            row["url"].strip()
            for row in reader
            if row.get("url", "").startswith(("http://", "https://"))
        ]
        out_txt.write_text("\n".join(urls) + "\n", encoding="utf-8")
        return {
            "source": url,
            "rows": len(urls),
            "file": out_txt.name,
            "sha256": _sha256_file(out_txt),
        }
    except Exception as exc:  # noqa: BLE001
        print(f"PhishTank skipped/rate-limited ({exc}); continuing with OpenPhish + Phishing.Database.")
        out_txt.write_text("", encoding="utf-8")
        return {"source": url, "rows": 0, "error": str(exc)}


def main() -> None:
    manifest = {
        "fetched_at_utc": datetime.now(timezone.utc).isoformat(),
        "sources": {
            "tranco": fetch_tranco(),
            "openphish": fetch_openphish(),
            "phishing_database": fetch_phishing_database(),
            "urlhaus": fetch_urlhaus(),
            "phishtank": fetch_phishtank(),
        },
    }
    manifest_path = DATA_DIR / "dataset_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("\nDataset download complete. Summary:")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()

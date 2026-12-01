from __future__ import annotations

import io
import math
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable

import numpy as np
from PIL import Image, ImageDraw, ImageFont


@dataclass(frozen=True)
class BrandTemplate:
    brand: str
    official_domains: tuple[str, ...]
    phash: int


@dataclass(frozen=True)
class BrandMatchResult:
    matched_brand: str | None
    min_hamming_distance: int
    official_domain_match: bool
    is_brand_clone: bool


_BRAND_SPECS: tuple[tuple[str, tuple[str, ...], tuple[int, int, int], tuple[int, int, int], str], ...] = (
    ("sbi", ("sbi.co.in", "onlinesbi.sbi", "bank.sbi"), (15, 76, 129), (255, 255, 255), "SBI"),
    ("hdfc", ("hdfcbank.com", "hdfc.com"), (0, 76, 143), (237, 28, 36), "HDFC"),
    ("icici", ("icicibank.com",), (176, 42, 48), (245, 130, 32), "ICICI"),
    ("phonepe", ("phonepe.com",), (95, 37, 159), (255, 255, 255), "PhonePe"),
    ("paytm", ("paytm.com",), (0, 186, 242), (0, 46, 110), "Paytm"),
    ("paypal", ("paypal.com", "paypal.me"), (0, 48, 135), (0, 156, 222), "PayPal"),
    ("google", ("google.com", "accounts.google.com", "google.co.in"), (66, 133, 244), (234, 67, 53), "G"),
    ("microsoft", ("microsoft.com", "login.microsoftonline.com", "live.com"), (242, 80, 34), (0, 164, 239), "MS"),
    ("amazon", ("amazon.com", "amazon.in"), (35, 47, 62), (255, 153, 0), "amazon"),
)


@lru_cache(maxsize=1)
def _dct_matrix_32() -> np.ndarray:
    n = 32
    k = np.arange(n)[:, None]
    i = np.arange(n)[None, :]
    mat = np.cos(math.pi * k * (2 * i + 1) / (2 * n))
    mat[0, :] *= 1.0 / math.sqrt(n)
    mat[1:, :] *= math.sqrt(2.0 / n)
    return mat


def compute_phash(image: Image.Image) -> int:
    """Compute a 64-bit 2D-DCT perceptual hash from a PIL Image."""
    gray = image.convert("L").resize((32, 32), Image.Resampling.LANCZOS)
    arr = np.asarray(gray, dtype=np.float64)
    c = _dct_matrix_32()
    dct = c @ arr @ c.T
    # Skip DC component [0,0]; keep low-frequency 8x8 block (excluding row=0,col=0) -> 63+1=64 via [0:8,0:8] minus [0,0] + [0,8]
    # Standard pHash uses top-left 8x8 compared against median of the 63 AC coefficients.
    low = dct[:8, :8].flatten()
    median = float(np.median(low[1:]))
    bits = 0
    for idx, val in enumerate(low):
        if val > median:
            bits |= 1 << (63 - idx)
    return bits


def hamming_distance(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def render_reference_brand_logo(brand: str, size: tuple[int, int] = (240, 80)) -> Image.Image:
    """Render deterministic reference banner/logo image for brand visual-clone checks."""
    spec = next((s for s in _BRAND_SPECS if s[0] == brand), None)
    if spec is None:
        raise ValueError(f"unknown brand {brand!r}")
    _name, _doms, bg, accent, label = spec
    w, h = size
    img = Image.new("RGB", (w, h), bg)
    draw = ImageDraw.Draw(img)
    # Left geometric emblem bar/emblem + crisp brand stripe/text
    draw.rectangle((10, 14, 48, h - 14), fill=accent)
    draw.ellipse((16, h // 2 - 12, 42, h // 2 + 12), fill=(255, 255, 255))
    draw.rectangle((58, h // 2 - 4, w - 16, h // 2 + 4), fill=(245, 247, 250))
    font = ImageFont.load_default()
    draw.text((60, 14), label, fill=(255, 255, 255), font=font)
    return img


@lru_cache(maxsize=1)
def load_brand_library() -> tuple[BrandTemplate, ...]:
    templates: list[BrandTemplate] = []
    for brand, domains, *_rest in _BRAND_SPECS:
        logo_img = render_reference_brand_logo(brand)
        templates.append(
            BrandTemplate(
                brand=brand,
                official_domains=domains,
                phash=compute_phash(logo_img),
            )
        )
    return tuple(templates)


def host_matches_official_brand(host_ascii: str, official_domains: Iterable[str]) -> bool:
    h = host_ascii.strip().lower().rstrip(".")
    for dom in official_domains:
        if h == dom or h.endswith("." + dom):
            return True
    return False


def match_rendered_screenshot(
    screenshot_png: bytes,
    final_host: str,
    threshold: int = 10,
) -> BrandMatchResult:
    """
    Compare multiple candidate header/banner crops (plus full frame) against known
    banking, UPI, and tech brand templates using 64-bit DCT pHash Hamming distance.
    """
    if not screenshot_png:
        return BrandMatchResult(None, 64, False, False)

    with Image.open(io.BytesIO(screenshot_png)) as img:
        w, h = img.size
        crops: list[Image.Image] = [
            img,
            # Top-center banner region commonly hosting cloned login logos
            img.crop((max(0, w // 2 - 120), 0, min(w, w // 2 + 120), min(h, 80))),
            # Upper login card header region
            img.crop((0, 0, w, min(h, max(80, h // 4)))),
            # Explicit top-left region (0, 0, 240, 80)
            img.crop((0, 0, min(w, 240), min(h, 80))),
        ]
        crop_hashes = [compute_phash(c) for c in crops if c.width > 0 and c.height > 0]

    best_brand: str | None = None
    best_dist = 64
    best_official = False

    for tmpl in load_brand_library():
        for ch in crop_hashes:
            dist = hamming_distance(ch, tmpl.phash)
            if dist < best_dist:
                best_dist = dist
                best_brand = tmpl.brand
                best_official = host_matches_official_brand(final_host, tmpl.official_domains)

    if best_brand is not None and best_dist <= threshold:
        return BrandMatchResult(
            matched_brand=best_brand,
            min_hamming_distance=best_dist,
            official_domain_match=best_official,
            is_brand_clone=not best_official,
        )
    return BrandMatchResult(None, best_dist, False, False)

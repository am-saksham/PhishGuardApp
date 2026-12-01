from __future__ import annotations

import asyncio
import json
import re
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Iterable
from urllib.parse import urlparse

import tldextract

from sandbox_worker.ip_validator import (
    DEFAULT_ALLOWED_PORTS,
    ResolverFn,
    SsrfBlockedError,
    resolve_and_pin_host,
    validate_url_syntax,
)

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_OTP_REGEX = re.compile(r"(otp|one[-_ ]?time|mpin|cvv|pin|passcode|upi)", re.IGNORECASE)

# JavaScript executed inside Playwright page context to inspect form inputs and collect strictly
# visible DOM text (excluding script/style/comments/hidden CSS nodes).
BROWSER_DOM_INSPECT_JS = """() => {
  const inputs = Array.from(document.querySelectorAll('input'));
  let hasPassword = false;
  let hasOtp = false;
  const otpRe = /(otp|one[-_ ]?time|mpin|cvv|pin|passcode|upi)/i;
  for (const el of inputs) {
    const t = (el.getAttribute('type') || '').toLowerCase();
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    const meta = [el.name, el.id, el.placeholder, el.getAttribute('aria-label')].filter(Boolean).join(' ');
    if (t === 'password') hasPassword = true;
    if (ac === 'one-time-code' || otpRe.test(meta)) hasOtp = true;
  }
  const formActions = Array.from(document.querySelectorAll('form'))
    .map(f => f.getAttribute('action') || '')
    .filter(a => a && !a.startsWith('#') && !a.toLowerCase().startsWith('javascript:'));

  const visibleParts = [];
  const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT);
  let node;
  while ((node = walker.nextNode())) {
    const parent = node.parentElement;
    if (!parent) continue;
    const tag = parent.tagName.toUpperCase();
    if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') continue;
    const style = window.getComputedStyle(parent);
    if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity || '1') === 0) continue;
    const rect = parent.getBoundingClientRect();
    if (rect.width <= 0 && rect.height <= 0) continue;
    const txt = (node.nodeValue || '').replace(/\\s+/g, ' ').trim();
    if (txt) visibleParts.push(txt);
    if (visibleParts.join(' ').length > 3500) break;
  }
  return {
    title: document.title || '',
    hasPassword,
    hasOtp,
    formActions,
    visibleText: visibleParts.join(' ').slice(0, 3500),
  };
}"""


@dataclass
class DomSignals:
    title: str = ""
    has_password_field: bool = False
    has_otp_field: bool = False
    cross_domain_form_action: bool = False
    form_action_hosts: list[str] = field(default_factory=list)
    visible_text: str = ""


@dataclass
class TlsInspectionResult:
    valid_tls: bool = False
    cert_age_days: float | None = None
    issuer_org: str = ""
    san_count: int = 0


def registered_domain_of(host: str) -> str:
    clean = (host or "").strip().lower().rstrip(".")
    if not clean:
        return ""
    ext = _TLD_EXTRACTOR(clean)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return clean


def evaluate_form_actions(final_host: str, form_actions: Iterable[str]) -> tuple[bool, list[str]]:
    page_reg = registered_domain_of(final_host)
    cross_domain = False
    hosts: list[str] = []
    for raw_action in form_actions:
        if not raw_action:
            continue
        parsed = urlparse(raw_action)
        if parsed.scheme in ("http", "https") and parsed.hostname:
            action_host = parsed.hostname.lower().rstrip(".")
            if action_host not in hosts:
                hosts.append(action_host)
            action_reg = registered_domain_of(action_host)
            if action_reg and page_reg and action_reg != page_reg:
                cross_domain = True
    return cross_domain, hosts


_VOID_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)


class _StaticDomExtractor(HTMLParser):
    """Fallback HTML extractor that ignores comments, scripts, styles, and hidden elements."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_stack: list[str] = []
        self._in_title = False
        self.title_parts: list[str] = []
        self.visible_parts: list[str] = []
        self.has_password = False
        self.has_otp = False
        self.form_actions: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tl = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "").replace(" ", "").lower()
        hidden = (
            "hidden" in attr_map
            or "display:none" in style
            or "visibility:hidden" in style
            or "opacity:0" in style
            or attr_map.get("aria-hidden", "").lower() == "true"
        )
        if tl in _VOID_TAGS:
            if not self._skip_stack and tl == "input":
                itype = attr_map.get("type", "").lower()
                ac = attr_map.get("autocomplete", "").lower()
                meta = " ".join(
                    attr_map.get(k, "") for k in ("name", "id", "placeholder", "aria-label")
                )
                if itype == "password":
                    self.has_password = True
                if ac == "one-time-code" or _OTP_REGEX.search(meta):
                    self.has_otp = True
            return

        if tl in ("script", "style", "noscript", "template") or hidden:
            self._skip_stack.append(tl)
            return
        if self._skip_stack:
            self._skip_stack.append(tl)
            return
        if tl == "title":
            self._in_title = True
        elif tl == "form":
            action = attr_map.get("action", "").strip()
            if action:
                self.form_actions.append(action)

    def handle_endtag(self, tag: str) -> None:
        tl = tag.lower()
        if self._skip_stack:
            # Ignore unmatched synthetic closing tags (e.g. prompt-injection </untrusted_dom_...>)
            if tl in self._skip_stack:
                while self._skip_stack:
                    top = self._skip_stack.pop()
                    if top == tl:
                        break
            return
        if tl == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._skip_stack:
            return
        cleaned = re.sub(r"\s+", " ", data).strip()
        if not cleaned:
            return
        if self._in_title:
            self.title_parts.append(cleaned)
        else:
            self.visible_parts.append(cleaned)

    def handle_comment(self, data: str) -> None:
        # Never forward HTML comments into LLM triage text.
        return


def analyze_static_html(html: str, final_host: str) -> DomSignals:
    parser = _StaticDomExtractor()
    parser.feed(html or "")
    parser.close()
    cross_dom, hosts = evaluate_form_actions(final_host, parser.form_actions)
    return DomSignals(
        title=" ".join(parser.title_parts)[:200],
        has_password_field=parser.has_password,
        has_otp_field=parser.has_otp,
        cross_domain_form_action=cross_dom,
        form_action_hosts=hosts,
        visible_text=" ".join(parser.visible_parts)[:3500],
    )


async def ssrf_safe_http_get(
    url: str,
    resolver: ResolverFn | None = None,
    allowed_ports: Iterable[int] = DEFAULT_ALLOWED_PORTS,
    timeout_sec: float = 2.5,
) -> tuple[int, bytes]:
    """Perform an SSRF-safe single GET directly against a pinned validated public IP."""
    scheme, host, port = validate_url_syntax(url, allowed_ports=allowed_ports)
    dest = await resolve_and_pin_host(
        host=host,
        port=port,
        scheme=scheme,
        resolver=resolver,
        allowed_ports=allowed_ports,
    )
    ssl_ctx = ssl.create_default_context() if scheme == "https" else None
    server_name = host if scheme == "https" else None

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(dest.pinned_ip, dest.port, ssl=ssl_ctx, server_hostname=server_name),
        timeout=timeout_sec,
    )
    try:
        parsed = urlparse(url)
        target_path = parsed.path or "/"
        if parsed.query:
            target_path = f"{target_path}?{parsed.query}"
        host_hdr = host if dest.port in (80, 443) else f"{host}:{dest.port}"
        req = (
            f"GET {target_path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"Accept: application/json\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(512 * 1024), timeout=timeout_sec)
    finally:
        writer.close()

    head_end = raw.find(b"\r\n\r\n")
    if head_end < 0:
        return 0, raw
    head = raw[:head_end].decode("latin-1", "replace").split("\r\n")[0]
    parts = head.split(" ", 2)
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, raw[head_end + 4 :]


async def query_rdap_domain_age(
    registered_domain: str,
    rdap_base_url: str = "https://rdap.org/domain/",
    resolver: ResolverFn | None = None,
    allowed_ports: Iterable[int] = DEFAULT_ALLOWED_PORTS,
    timeout_sec: float = 2.5,
) -> float | None:
    """Query RDAP using SSRF-safe pin-at-connect GET and return domain age in days."""
    clean_dom = (registered_domain or "").strip().lower().rstrip(".")
    base = (rdap_base_url or "").strip()
    if not base or not clean_dom or "." not in clean_dom:
        return None
    try:
        status, body = await ssrf_safe_http_get(
            f"{rdap_base_url.rstrip('/')}/{clean_dom}",
            resolver=resolver,
            allowed_ports=allowed_ports,
            timeout_sec=timeout_sec,
        )
        if status != 200 or not body:
            return None
        doc = json.loads(body.decode("utf-8", "replace"))
        for ev in doc.get("events", []):
            if str(ev.get("eventAction", "")).lower() == "registration":
                dt_raw = ev.get("eventDate")
                if isinstance(dt_raw, str) and dt_raw:
                    parsed = datetime.fromisoformat(dt_raw.replace("Z", "+00:00"))
                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=timezone.utc)
                    delta = datetime.now(timezone.utc) - parsed
                    return max(0.0, delta.total_seconds() / 86400.0)
    except SsrfBlockedError:
        raise
    except Exception:
        return None
    return None


async def inspect_tls_certificate(
    host: str,
    port: int = 443,
    resolver: ResolverFn | None = None,
    allowed_ports: Iterable[int] = DEFAULT_ALLOWED_PORTS,
    timeout_sec: float = 2.5,
) -> TlsInspectionResult:
    """Inspect X.509 certificate issuance timestamp using SSRF-validated pinned IP."""
    try:
        dest = await resolve_and_pin_host(
            host=host,
            port=port,
            scheme="https",
            resolver=resolver,
            allowed_ports=allowed_ports,
        )
        ctx = ssl.create_default_context()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(dest.pinned_ip, dest.port, ssl=ctx, server_hostname=host),
            timeout=timeout_sec,
        )
        try:
            ssl_obj = writer.get_extra_info("ssl_object")
            cert = ssl_obj.getpeercert() if ssl_obj is not None else None
        finally:
            writer.close()

        if not cert:
            return TlsInspectionResult(valid_tls=False)

        age_days: float | None = None
        not_before = cert.get("notBefore")
        if isinstance(not_before, str):
            ts = ssl.cert_time_to_seconds(not_before)
            age_days = max(0.0, (datetime.now(timezone.utc).timestamp() - ts) / 86400.0)

        issuer_org = ""
        for entry in cert.get("issuer", ()):
            for k, v in entry:
                if k in ("organizationName", "commonName"):
                    issuer_org = v
        san_count = len(cert.get("subjectAltName", ()))
        return TlsInspectionResult(
            valid_tls=True,
            cert_age_days=age_days,
            issuer_org=issuer_org,
            san_count=san_count,
        )
    except SsrfBlockedError:
        raise
    except Exception:
        return TlsInspectionResult(valid_tls=False)

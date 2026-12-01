from __future__ import annotations

import asyncio
import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from sandbox_worker.enricher import (
    BROWSER_DOM_INSPECT_JS,
    DomSignals,
    TlsInspectionResult,
    evaluate_form_actions,
    inspect_tls_certificate,
    query_rdap_domain_age,
    registered_domain_of,
)
from sandbox_worker.ip_validator import (
    DEFAULT_ALLOWED_PORTS,
    ResolverFn,
    SsrfBlockedError,
    resolve_and_pin_host,
    strip_query_and_fragment,
    validate_url_syntax,
)
from sandbox_worker.metrics import SandboxMetrics
from sandbox_worker.phash import match_rendered_screenshot
from sandbox_worker.scorer import (
    CalibratedVerdict,
    MultiSignalInput,
    combine_with_llm,
    compute_deterministic_score,
    should_invoke_llm,
)
from sandbox_worker.ssrf_proxy import MAX_REDIRECT_HOPS, ProxyPolicy, SsrfValidatingProxy
from sandbox_worker.triage_llm import GeminiFlashLiteClient, LlmTriageResult

DEFAULT_DETONATION_TIMEOUT_SEC = 10.0


@dataclass
class BrowserRenderOutput:
    final_url: str
    dom: DomSignals
    screenshot_png: bytes
    redirect_hops: int


@dataclass
class DetonationReport:
    job_id: str
    stripped_url: str
    registered_domain: str
    verdict: CalibratedVerdict
    rdap_age_days: float | None
    tls: TlsInspectionResult
    phash_brand: str | None
    phash_distance: int
    redirect_hops: int
    latency_ms: float
    ssrf_blocked_reason: str | None = None
    extra_signals: dict[str, Any] = field(default_factory=dict)


def _count_redirect_chain(req: Any) -> int:
    count = 0
    cur = req.redirected_from
    while cur is not None:
        count += 1
        cur = cur.redirected_from
        if count > 20:
            break
    return count


def _resolve_browser_executable() -> str | None:
    env_path = os.getenv("PLAYWRIGHT_EXECUTABLE_PATH", "").strip()
    if env_path and os.path.exists(env_path):
        return env_path
    mac_chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    if os.path.exists(mac_chrome):
        return mac_chrome
    return None


class PlaywrightBrowserRenderer:
    """
    Executes isolated headless Chromium inside container security constraints, routing every
    request through our Pin-at-Connect SSRF Egress Proxy with zero direct DNS resolution.
    """

    def __init__(
        self,
        max_redirect_hops: int = MAX_REDIRECT_HOPS,
        allowed_ports: frozenset[int] = frozenset(DEFAULT_ALLOWED_PORTS),
        resolver: ResolverFn | None = None,
        metrics: SandboxMetrics | None = None,
    ) -> None:
        self._max_hops = max_redirect_hops
        self._allowed_ports = allowed_ports
        self._resolver = resolver
        self._metrics = metrics

    async def render(
        self,
        url: str,
        proxy_url: str,
        timeout_sec: float = DEFAULT_DETONATION_TIMEOUT_SEC,
    ) -> BrowserRenderOutput:
        from playwright.async_api import async_playwright

        nav_blocked_error: list[SsrfBlockedError] = []
        max_hops_seen = [0]

        launch_args = [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-sync",
            "--js-flags=--max-old-space-size=128",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        ]
        exec_path = _resolve_browser_executable()

        async with async_playwright() as pw:
            launch_kwargs: dict[str, Any] = {
                "headless": True,
                "args": launch_args,
                "proxy": {"server": proxy_url},
            }
            if exec_path is not None:
                launch_kwargs["executable_path"] = exec_path
            browser = await asyncio.wait_for(
                pw.chromium.launch(**launch_kwargs),
                timeout=max(10.0, timeout_sec),
            )
            try:
                async def detonate_page() -> BrowserRenderOutput:
                    context = await browser.new_context(
                        viewport={"width": 1280, "height": 720},
                        ignore_https_errors=True,
                        java_script_enabled=True,
                    )
                    page = await context.new_page()

                    async def route_guard(route: Any) -> None:
                        req = route.request
                        req_url = req.url
                        scheme_lower = (urlparse(req_url).scheme or "").lower()
                        # Allow inline data/blob/about subresources without opening sockets;
                        # forbid non-http/https top-level navigations.
                        if not req.is_navigation_request() and scheme_lower in ("data", "blob", "about"):
                            await route.continue_()
                            return
                        try:
                            scheme, host, port = validate_url_syntax(
                                req_url,
                                allowed_ports=self._allowed_ports,
                            )
                            await resolve_and_pin_host(
                                host=host,
                                port=port,
                                scheme=scheme,
                                resolver=self._resolver,
                                allowed_ports=self._allowed_ports,
                            )
                            if req.is_navigation_request():
                                hops = _count_redirect_chain(req)
                                max_hops_seen[0] = max(max_hops_seen[0], hops)
                                if hops > self._max_hops:
                                    raise SsrfBlockedError(
                                        "redirect_hop_limit",
                                        f"exceeded {self._max_hops} redirect hops",
                                    )
                        except SsrfBlockedError as err:
                            if self._metrics is not None:
                                self._metrics.ssrf_blocks_total.labels(reason=err.reason).inc()
                            if req.is_navigation_request():
                                nav_blocked_error.append(err)
                            await route.abort("blockedbyclient")
                            return
                        await route.continue_()

                    await page.route("**/*", route_guard)
                    response = await page.goto(
                        url,
                        wait_until="domcontentloaded",
                        timeout=int(timeout_sec * 1000),
                    )
                    if nav_blocked_error:
                        raise nav_blocked_error[0]

                    final_url = page.url or url
                    final_host = (urlparse(final_url).hostname or "").lower()
                    dom_raw = await page.evaluate(BROWSER_DOM_INSPECT_JS)
                    cross_dom, action_hosts = evaluate_form_actions(
                        final_host,
                        dom_raw.get("formActions", []),
                    )
                    dom = DomSignals(
                        title=str(dom_raw.get("title", ""))[:200],
                        has_password_field=bool(dom_raw.get("hasPassword", False)),
                        has_otp_field=bool(dom_raw.get("hasOtp", False)),
                        cross_domain_form_action=cross_dom,
                        form_action_hosts=action_hosts,
                        visible_text=str(dom_raw.get("visibleText", ""))[:3500],
                    )
                    screenshot_png = await page.screenshot(type="png", full_page=False)
                    if response is not None:
                        hops = _count_redirect_chain(response.request)
                        max_hops_seen[0] = max(max_hops_seen[0], hops)
                    return BrowserRenderOutput(
                        final_url=final_url,
                        dom=dom,
                        screenshot_png=screenshot_png,
                        redirect_hops=max_hops_seen[0],
                    )

                return await asyncio.wait_for(detonate_page(), timeout=timeout_sec)
            finally:
                await browser.close()


class DetonationPipeline:
    """Coordinates Tier 3 detonation, SSRF proxy gating, enrichment, pHash, LLM triage, and scoring."""

    def __init__(
        self,
        renderer: Any | None = None,
        llm_client: GeminiFlashLiteClient | None = None,
        metrics: SandboxMetrics | None = None,
        resolver: ResolverFn | None = None,
        allowed_ports: frozenset[int] = frozenset(DEFAULT_ALLOWED_PORTS),
        rdap_base_url: str = "https://rdap.org/domain/",
        timeout_sec: float = DEFAULT_DETONATION_TIMEOUT_SEC,
    ) -> None:
        self._resolver = resolver
        self._allowed_ports = allowed_ports
        self._renderer = renderer or PlaywrightBrowserRenderer(
            allowed_ports=allowed_ports,
            resolver=resolver,
            metrics=metrics,
        )
        self._llm = llm_client or GeminiFlashLiteClient()
        self._metrics = metrics
        self._rdap_base_url = rdap_base_url
        self._timeout_sec = timeout_sec

    async def inspect(
        self,
        job_id: str,
        raw_url: str,
        lexical_score: float = 0.0,
    ) -> DetonationReport:
        started = time.perf_counter()
        try:
            stripped_url = strip_query_and_fragment(raw_url)
            scheme, host, port = validate_url_syntax(
                stripped_url,
                allowed_ports=self._allowed_ports,
            )
            await resolve_and_pin_host(
                host=host,
                port=port,
                scheme=scheme,
                resolver=self._resolver,
                allowed_ports=self._allowed_ports,
            )
        except SsrfBlockedError as blocked:
            if self._metrics is not None:
                self._metrics.ssrf_blocks_total.labels(reason=blocked.reason).inc()
                self._metrics.detonations_total.labels(verdict="blocked_ssrf").inc()
            elapsed = (time.perf_counter() - started) * 1000.0
            return DetonationReport(
                job_id=job_id,
                stripped_url="",
                registered_domain=registered_domain_of(urlparse(raw_url).hostname or ""),
                verdict=CalibratedVerdict(
                    final_verdict="benign",
                    deterministic_score=0.0,
                    ensemble_score=0.0,
                    llm_invoked=False,
                    llm_score=None,
                    signals=[f"ssrf_blocked:{blocked.reason}"],
                ),
                rdap_age_days=None,
                tls=TlsInspectionResult(valid_tls=False),
                phash_brand=None,
                phash_distance=64,
                redirect_hops=0,
                latency_ms=elapsed,
                ssrf_blocked_reason=blocked.reason,
            )

        reg_domain = registered_domain_of(host)
        proxy = SsrfValidatingProxy(
            resolver=self._resolver,
            policy=ProxyPolicy(allowed_ports=self._allowed_ports),
            metrics=self._metrics,
        )
        await proxy.start()
        try:
            render_task = self._renderer.render(
                stripped_url,
                proxy.proxy_url,
                timeout_sec=self._timeout_sec,
            )
            rdap_task = query_rdap_domain_age(
                reg_domain,
                rdap_base_url=self._rdap_base_url,
                resolver=self._resolver,
                allowed_ports=self._allowed_ports,
            )
            tls_task = (
                inspect_tls_certificate(
                    host,
                    port=port,
                    resolver=self._resolver,
                    allowed_ports=self._allowed_ports,
                )
                if scheme == "https"
                else asyncio.sleep(0, result=TlsInspectionResult(valid_tls=False))
            )
            render_res, rdap_age, tls_res = await asyncio.wait_for(
                asyncio.gather(render_task, rdap_task, tls_task),
                timeout=self._timeout_sec + 1.0,
            )
        except SsrfBlockedError as blocked:
            if self._metrics is not None:
                self._metrics.ssrf_blocks_total.labels(reason=blocked.reason).inc()
                self._metrics.detonations_total.labels(verdict="blocked_ssrf").inc()
            elapsed = (time.perf_counter() - started) * 1000.0
            return DetonationReport(
                job_id=job_id,
                stripped_url=stripped_url,
                registered_domain=reg_domain,
                verdict=CalibratedVerdict(
                    final_verdict="benign",
                    deterministic_score=0.0,
                    ensemble_score=0.0,
                    llm_invoked=False,
                    llm_score=None,
                    signals=[f"ssrf_blocked:{blocked.reason}"],
                ),
                rdap_age_days=None,
                tls=TlsInspectionResult(valid_tls=False),
                phash_brand=None,
                phash_distance=64,
                redirect_hops=0,
                latency_ms=elapsed,
                ssrf_blocked_reason=blocked.reason,
            )
        finally:
            await proxy.stop()

        final_host = (urlparse(render_res.final_url).hostname or host).lower()
        phash_res = match_rendered_screenshot(render_res.screenshot_png, final_host)

        sig_inp = MultiSignalInput(
            scheme=scheme,
            lexical_score=lexical_score,
            rdap_age_days=rdap_age,
            tls=tls_res,
            dom=render_res.dom,
            phash=phash_res,
            redirect_hops=render_res.redirect_hops,
        )
        det_score, signals = compute_deterministic_score(sig_inp)

        llm_res: LlmTriageResult | None = None
        if should_invoke_llm(det_score, sig_inp):
            llm_res = await self._llm.triage(
                stripped_url=stripped_url,
                title=render_res.dom.title,
                visible_dom_text=render_res.dom.visible_text,
            )
            if self._metrics is not None and llm_res.invoked:
                outcome = "valid" if llm_res.valid else "fail_closed"
                self._metrics.llm_invocations_total.labels(outcome=outcome).inc()

        verdict = combine_with_llm(det_score, signals, llm_res)
        elapsed_sec = time.perf_counter() - started
        if self._metrics is not None:
            self._metrics.detonations_total.labels(verdict=verdict.final_verdict).inc()
            self._metrics.detonation_duration_seconds.observe(elapsed_sec)

        return DetonationReport(
            job_id=job_id,
            stripped_url=stripped_url,
            registered_domain=reg_domain,
            verdict=verdict,
            rdap_age_days=rdap_age,
            tls=tls_res,
            phash_brand=phash_res.matched_brand,
            phash_distance=phash_res.min_hamming_distance,
            redirect_hops=render_res.redirect_hops,
            latency_ms=round(elapsed_sec * 1000.0, 2),
            extra_signals={
                "rdap_age_days": rdap_age,
                "tls_valid": tls_res.valid_tls,
                "tls_cert_age_days": tls_res.cert_age_days,
                "has_password_field": render_res.dom.has_password_field,
                "has_otp_field": render_res.dom.has_otp_field,
                "cross_domain_form_action": render_res.dom.cross_domain_form_action,
                "phash_brand": phash_res.matched_brand,
                "phash_distance": phash_res.min_hamming_distance,
                "redirect_hops": render_res.redirect_hops,
                "llm_invoked": verdict.llm_invoked,
                "llm_score": verdict.llm_score,
            },
        )

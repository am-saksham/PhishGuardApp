from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)


class _MirroredCounter:
    """Forwards increments cleanly to two metric series (domain-prefixed + Phase 5 SLO alias)."""

    def __init__(self, primary: Counter, alias: Counter) -> None:
        self._primary = primary
        self._alias = alias

    def labels(self, **kwargs: str) -> "_MirroredLabelChild":
        return _MirroredLabelChild(self._primary.labels(**kwargs), self._alias.labels(**kwargs))


class _MirroredLabelChild:
    def __init__(self, c1: Counter, c2: Counter) -> None:
        self._c1 = c1
        self._c2 = c2

    def inc(self, amount: float = 1.0) -> None:
        self._c1.inc(amount)
        self._c2.inc(amount)

    @property
    def _value(self):  # Preserve test inspection compatibility
        return self._c1._value


class SandboxMetrics:
    """Prometheus collectors aligned with deploy/grafana/dashboards/phishguard-slo.json."""

    def __init__(self, registry: Optional[CollectorRegistry] = None) -> None:
        self.registry = registry or CollectorRegistry()
        self.detonations_total = Counter(
            "phishguard_sandbox_detonations_total",
            "Total Tier 3 asynchronous sandbox detonations by verdict.",
            labelnames=("verdict",),
            registry=self.registry,
        )
        _prefixed_ssrf = Counter(
            "phishguard_sandbox_ssrf_blocks_total",
            "Total outbound requests blocked by the SSRF & DNS-rebinding egress proxy.",
            labelnames=("reason",),
            registry=self.registry,
        )
        _alias_ssrf = Counter(
            "sandbox_ssrf_blocked_total",
            "Total outbound requests blocked by the Tier 3 SSRF & DNS-rebinding egress proxy.",
            labelnames=("reason",),
            registry=self.registry,
        )
        self.ssrf_blocks_total = _MirroredCounter(_prefixed_ssrf, _alias_ssrf)
        self.detonation_duration_seconds = Histogram(
            "phishguard_sandbox_duration_seconds",
            "End-to-end Tier 3 sandbox inspection duration per job in seconds.",
            buckets=(0.25, 0.5, 1.0, 2.0, 4.0, 6.0, 8.0, 10.0),
            registry=self.registry,
        )
        self.llm_invocations_total = Counter(
            "phishguard_sandbox_llm_invocations_total",
            "Total conditional Gemini Flash-Lite invocations by outcome.",
            labelnames=("outcome",),
            registry=self.registry,
        )
        self.sandbox_queue_lag = Gauge(
            "sandbox_queue_lag",
            "Unread message lag in the Tier 3 Redis Streams detonation queue.",
            registry=self.registry,
        )


def start_metrics_server(
    metrics: SandboxMetrics,
    host: str = "0.0.0.0",
    port: int = 8090,
) -> ThreadingHTTPServer:
    """Serve /metrics, /health, and /healthz on the configured port in a background daemon thread."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/metrics":
                payload = generate_latest(metrics.registry)
                self.send_response(200)
                self.send_header("Content-Type", CONTENT_TYPE_LATEST)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path in ("/health", "/healthz", "/readyz"):
                payload = b'{"status":"ok"}\n'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A003
            return

    server = ThreadingHTTPServer((host, port), Handler)
    t = threading.Thread(target=server.serve_forever, name="sandbox-metrics", daemon=True)
    t.start()
    return server

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
from typing import Any

import redis.asyncio as aioredis

from sandbox_worker.browser_detonator import DetonationPipeline, DetonationReport
from sandbox_worker.metrics import SandboxMetrics, start_metrics_server

TIER3_QUEUE_STREAM = "pg:tier3:queue"
TIER3_VERDICTS_STREAM = "pg:tier3:verdicts"
TIER3_WORKER_GROUP = "pg:tier3:workers"

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format='{"time":"%(asctime)s","level":"%(levelname)s","msg":%(message)r}',
)
logger = logging.getLogger("phishguard.sandbox")


class SandboxWorker:
    """Consumes query-stripped URL jobs from Redis Streams and publishes Tier 3 verdicts."""

    def __init__(
        self,
        redis_client: aioredis.Redis,
        pipeline: DetonationPipeline,
        consumer_name: str = "sandbox-worker-1",
        metrics: SandboxMetrics | None = None,
    ) -> None:
        self._redis = redis_client
        self._pipeline = pipeline
        self._consumer = consumer_name
        self._metrics = metrics

    async def ensure_group(self) -> None:
        try:
            await self._redis.xgroup_create(
                name=TIER3_QUEUE_STREAM,
                groupname=TIER3_WORKER_GROUP,
                id="0",
                mkstream=True,
            )
        except aioredis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    async def process_one(self, msg_id: str, fields: dict[Any, Any]) -> DetonationReport:
        def get_field(key: str, default: str = "") -> str:
            val = fields.get(key)
            if val is None:
                val = fields.get(key.encode("utf-8"))
            if isinstance(val, bytes):
                return val.decode("utf-8", "replace")
            return str(val) if val is not None else default

        job_id = get_field("job_id", msg_id)
        raw_url = get_field("url", "")
        lex_raw = get_field("lexical_score", "0")
        try:
            lexical_score = float(lex_raw)
        except ValueError:
            lexical_score = 0.0

        report = await self._pipeline.inspect(
            job_id=job_id,
            raw_url=raw_url,
            lexical_score=lexical_score,
        )

        # Publish structured verdict onto Redis Stream pg:tier3:verdicts for edge-api promotion.
        target_url = report.stripped_url or raw_url
        if not report.ssrf_blocked_reason and target_url:
            await self._redis.xadd(
                TIER3_VERDICTS_STREAM,
                {
                    "job_id": report.job_id,
                    "url": target_url,
                    "registered_domain": report.registered_domain,
                    "final_verdict": report.verdict.final_verdict,
                    "ensemble_score": f"{report.verdict.ensemble_score:.4f}",
                    "signals": json.dumps(report.extra_signals, separators=(",", ":")),
                },
                maxlen=10_000,
                approximate=True,
            )

        await self._redis.xack(TIER3_QUEUE_STREAM, TIER3_WORKER_GROUP, msg_id)

        # Strict privacy logging: never log cleartext URLs or domains.
        logger.info(
            json.dumps(
                {
                    "event": "sandbox_detonation_complete",
                    "job_id": report.job_id,
                    "verdict": report.verdict.final_verdict,
                    "score": report.verdict.ensemble_score,
                    "ssrf_blocked": report.ssrf_blocked_reason,
                    "latency_ms": report.latency_ms,
                }
            )
        )
        return report

    async def process_pending_batch(self, block_ms: int = 10) -> int:
        await self.ensure_group()
        if self._metrics is not None and hasattr(self._redis, "xlen"):
            try:
                qlen = await self._redis.xlen(TIER3_QUEUE_STREAM)
                self._metrics.sandbox_queue_lag.set(float(qlen))
            except Exception:
                pass
        resp = await self._redis.xreadgroup(
            groupname=TIER3_WORKER_GROUP,
            consumername=self._consumer,
            streams={TIER3_QUEUE_STREAM: ">"},
            count=8,
            block=block_ms,
        )
        if not resp:
            if self._metrics is not None:
                self._metrics.sandbox_queue_lag.set(0.0)
            return 0
        processed = 0
        for _stream_name, entries in resp:
            for msg_id, fields in entries:
                mid = msg_id.decode("utf-8") if isinstance(msg_id, bytes) else str(msg_id)
                await self.process_one(mid, fields)
                processed += 1
        if self._metrics is not None and hasattr(self._redis, "xlen"):
            try:
                qlen = await self._redis.xlen(TIER3_QUEUE_STREAM)
                self._metrics.sandbox_queue_lag.set(float(max(0, qlen - processed)))
            except Exception:
                pass
        return processed

    async def run_forever(self, stop_event: asyncio.Event) -> None:
        await self.ensure_group()
        while not stop_event.is_set():
            try:
                await self.process_pending_batch(block_ms=2000)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                if "NOGROUP" in str(exc):
                    await self.ensure_group()
                    continue
                logger.warning(json.dumps({"event": "worker_loop_error", "error": type(exc).__name__}))
                await asyncio.sleep(1.0)


async def async_main() -> None:
    redis_url = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    metrics_port = int(os.getenv("METRICS_PORT", "8090"))
    consumer_name = os.getenv("SANDBOX_CONSUMER_NAME", f"worker-{os.getpid()}")

    metrics = SandboxMetrics()
    metrics_srv = start_metrics_server(metrics, host="0.0.0.0", port=metrics_port)

    redis_client = aioredis.from_url(redis_url, decode_responses=False)
    pipeline = DetonationPipeline(metrics=metrics)
    worker = SandboxWorker(
        redis_client=redis_client,
        pipeline=pipeline,
        consumer_name=consumer_name,
        metrics=metrics,
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    logger.info(json.dumps({"event": "sandbox_worker_started", "metrics_port": metrics_port}))
    try:
        await worker.run_forever(stop_event)
    finally:
        await redis_client.aclose()
        metrics_srv.shutdown()


if __name__ == "__main__":
    asyncio.run(async_main())

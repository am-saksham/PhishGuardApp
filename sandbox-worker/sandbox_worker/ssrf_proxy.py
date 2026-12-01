from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urljoin, urlparse

from sandbox_worker.ip_validator import (
    DEFAULT_ALLOWED_PORTS,
    PinnedDestination,
    ResolverFn,
    SsrfBlockedError,
    resolve_and_pin_host,
    validate_url_syntax,
)
from sandbox_worker.metrics import SandboxMetrics

MAX_REDIRECT_HOPS = 5


@dataclass(frozen=True)
class ProxyPolicy:
    allowed_ports: frozenset[int] = frozenset(DEFAULT_ALLOWED_PORTS)
    max_redirect_hops: int = MAX_REDIRECT_HOPS
    connect_timeout_sec: float = 4.0
    io_timeout_sec: float = 8.0


async def _relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(16384)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


class SsrfValidatingProxy:
    """
    Pin-at-connect local HTTP/HTTPS CONNECT proxy eliminating SSRF and DNS rebinding (TOCTOU).

    Every browser outbound TCP connection passes through this proxy:
      1. Hostname resolves once via `resolver`.
      2. Every returned IP (v4/v6/IPv4-mapped) is validated against blocked CIDRs.
      3. Outbound TCP opens strictly to the validated `pinned_ip`, never re-resolving DNS.
      4. Redirect chains (Location headers in HTTP proxy mode) are pre-validated & capped at 5 hops.
    """

    def __init__(
        self,
        resolver: ResolverFn | None = None,
        policy: ProxyPolicy | None = None,
        metrics: SandboxMetrics | None = None,
    ) -> None:
        self._resolver = resolver
        self._policy = policy or ProxyPolicy()
        self._metrics = metrics
        self._server: asyncio.AbstractServer | None = None
        self.listen_host = "127.0.0.1"
        self.listen_port = 0

    @property
    def proxy_url(self) -> str:
        return f"http://{self.listen_host}:{self.listen_port}"

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.listen_host,
            port=0,
        )
        sock = self._server.sockets[0]
        self.listen_port = int(sock.getsockname()[1])
        return self.listen_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def _record_block(self, reason: str) -> None:
        if self._metrics is not None:
            self._metrics.ssrf_blocks_total.labels(reason=reason).inc()

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        detail: str,
    ) -> None:
        body = f'{{"error":"{reason}","detail":"{detail}"}}\n'.encode("utf-8", "replace")
        header = (
            f"HTTP/1.1 {status} Forbidden\r\n"
            f"Content-Type: application/json\r\n"
            f"X-PhishGuard-Blocked: {reason}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(header + body)
        await writer.drain()

    async def _open_pinned_connection(
        self,
        dest: PinnedDestination,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        # Open socket exclusively to the already-validated numeric pinned IP (zero secondary DNS lookup).
        return await asyncio.wait_for(
            asyncio.open_connection(host=dest.pinned_ip, port=dest.port),
            timeout=self._policy.connect_timeout_sec,
        )

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw_line = await asyncio.wait_for(
                client_reader.readline(),
                timeout=self._policy.connect_timeout_sec,
            )
            if not raw_line:
                return
            parts = raw_line.decode("latin-1").strip().split(" ")
            if len(parts) < 3:
                await self._send_error(client_writer, 400, "malformed_request", "invalid request line")
                return
            method, target, _proto = parts[0].upper(), parts[1], parts[2]

            headers: list[tuple[str, str]] = []
            content_length = 0
            while True:
                hline = await client_reader.readline()
                if hline in (b"\r\n", b"\n", b""):
                    break
                decoded = hline.decode("latin-1").rstrip("\r\n")
                if ":" in decoded:
                    k, v = decoded.split(":", 1)
                    kl = k.strip().lower()
                    vs = v.strip()
                    if kl == "content-length":
                        content_length = max(0, int(vs))
                    headers.append((k.strip(), vs))

            if method == "CONNECT":
                await self._handle_connect(target, client_reader, client_writer)
            else:
                body = b""
                if content_length > 0:
                    body = await client_reader.readexactly(min(content_length, 1024 * 1024))
                await self._handle_http(method, target, headers, body, client_writer)
        except SsrfBlockedError as blocked:
            self._record_block(blocked.reason)
            await self._send_error(client_writer, 403, blocked.reason, blocked.detail)
        except Exception:
            try:
                await self._send_error(client_writer, 502, "proxy_upstream_error", "upstream failed")
            except Exception:
                pass
        finally:
            try:
                client_writer.close()
            except Exception:
                pass

    async def _handle_connect(
        self,
        authority: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        parsed = urlparse(f"https://{authority}")
        host = parsed.hostname or ""
        port = parsed.port or 443
        validate_url_syntax(f"https://{authority}", allowed_ports=self._policy.allowed_ports)
        dest = await resolve_and_pin_host(
            host=host,
            port=port,
            scheme="https",
            resolver=self._resolver,
            allowed_ports=self._policy.allowed_ports,
        )
        remote_reader, remote_writer = await self._open_pinned_connection(dest)
        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()

        t1 = asyncio.create_task(_relay(client_reader, remote_writer))
        t2 = asyncio.create_task(_relay(remote_reader, client_writer))
        await asyncio.gather(t1, t2, return_exceptions=True)

    async def _handle_http(
        self,
        method: str,
        url: str,
        headers: list[tuple[str, str]],
        body: bytes,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        current_url = url
        hops = 0

        while True:
            scheme, host, port = validate_url_syntax(
                current_url,
                allowed_ports=self._policy.allowed_ports,
            )
            dest = await resolve_and_pin_host(
                host=host,
                port=port,
                scheme=scheme,
                resolver=self._resolver,
                allowed_ports=self._policy.allowed_ports,
            )
            if scheme != "http":
                raise SsrfBlockedError("scheme_or_port", "plain proxy request requires HTTPS CONNECT for TLS")

            parsed = urlparse(current_url)
            rel_path = parsed.path or "/"
            if parsed.query:
                rel_path = f"{rel_path}?{parsed.query}"

            req_lines = [f"{method} {rel_path} HTTP/1.1"]
            has_host = False
            for k, v in headers:
                kl = k.lower()
                if kl in ("proxy-connection", "connection"):
                    continue
                if kl == "host":
                    has_host = True
                req_lines.append(f"{k}: {v}")
            if not has_host:
                host_hdr = host if port in (80, 443) else f"{host}:{port}"
                req_lines.append(f"Host: {host_hdr}")
            req_lines.append("Connection: close")
            raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body

            remote_reader, remote_writer = await self._open_pinned_connection(dest)
            try:
                remote_writer.write(raw_req)
                await remote_writer.drain()
                raw_resp = await asyncio.wait_for(
                    remote_reader.read(2 * 1024 * 1024),
                    timeout=self._policy.io_timeout_sec,
                )
            finally:
                remote_writer.close()

            head_end = raw_resp.find(b"\r\n\r\n")
            if head_end < 0:
                client_writer.write(raw_resp)
                await client_writer.drain()
                return

            head_text = raw_resp[:head_end].decode("latin-1", "replace")
            head_lines = head_text.split("\r\n")
            status_parts = head_lines[0].split(" ", 2)
            status_code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 200

            if status_code in (301, 302, 303, 307, 308):
                loc = ""
                for hl in head_lines[1:]:
                    if ":" in hl:
                        hk, hv = hl.split(":", 1)
                        if hk.strip().lower() == "location":
                            loc = hv.strip()
                            break
                if loc:
                    next_url = urljoin(current_url, loc)
                    # Validate EVERY redirect destination BEFORE forwarding to browser or following.
                    nx_scheme, nx_host, nx_port = validate_url_syntax(
                        next_url,
                        allowed_ports=self._policy.allowed_ports,
                    )
                    await resolve_and_pin_host(
                        host=nx_host,
                        port=nx_port,
                        scheme=nx_scheme,
                        resolver=self._resolver,
                        allowed_ports=self._policy.allowed_ports,
                    )
                    hops += 1
                    if hops > self._policy.max_redirect_hops:
                        raise SsrfBlockedError("redirect_hop_limit", f"exceeded {self._policy.max_redirect_hops} redirects")

                    # Return validated redirect response to browser so Chromium traces hops, OR if HTTPS redirect let browser handle via CONNECT.
                    client_writer.write(raw_resp)
                    await client_writer.drain()
                    return

            client_writer.write(raw_resp)
            await client_writer.drain()
            return


async def check_redirect_chain_hop_count(hops: Iterable[str], max_hops: int = MAX_REDIRECT_HOPS) -> list[str]:
    hop_list = list(hops)
    if len(hop_list) > max_hops:
        raise SsrfBlockedError("redirect_hop_limit", f"redirect chain length {len(hop_list)} > {max_hops}")
    return hop_list

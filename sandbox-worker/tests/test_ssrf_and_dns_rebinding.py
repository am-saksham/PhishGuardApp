from __future__ import annotations

import asyncio
import pytest

from sandbox_worker.ip_validator import (
    SsrfBlockedError,
    resolve_and_pin_host,
    validate_ip_string,
    validate_url_syntax,
)
from sandbox_worker.metrics import SandboxMetrics
from sandbox_worker.ssrf_proxy import (
    ProxyPolicy,
    SsrfValidatingProxy,
    check_redirect_chain_hop_count,
)


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://127.0.0.1/admin",
        "http://127.0.0.1:6379/",
        "http://[::1]:5432/",
        "http://[::1]/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://172.31.255.254/",
        "http://192.168.1.1/",
        "http://[fc00::1]/",
        "http://[fd12:3456:789a::1]/",
        "http://[fe80::1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:a9fe:a9fe]/",
        "http://2852039166/latest/meta-data/",  # decimal 169.254.169.254
        "http://2130706433/",                   # decimal 127.0.0.1
        "http://0177.0.0.1/",                   # octal 127.0.0.1
        "http://0x7f.0.0.1/",                   # hex 127.0.0.1
        "http://127.1/",                        # shorthand loopback
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "http://user:pass@example.com/",
        "http://example.com:6379/",
    ],
)
def test_blocks_all_ssrf_schemes_ports_cidrs_and_ip_obfuscations(bad_url: str) -> None:
    with pytest.raises(SsrfBlockedError):
        validate_url_syntax(bad_url)


@pytest.mark.asyncio
async def test_rejects_dns_answer_mixing_public_and_metadata_ips() -> None:
    async def mixed_dns(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "169.254.169.254"]

    with pytest.raises(SsrfBlockedError) as exc:
        await resolve_and_pin_host("evil.example", 443, resolver=mixed_dns)
    assert exc.value.reason == "metadata_imds"


@pytest.mark.asyncio
async def test_pin_at_connect_stops_dns_rebinding_attack() -> None:
    """
    Simulate an authoritative DNS server performing TTL=0 DNS rebinding:
      - Query #1 returns a public IP (93.184.216.34 -> test uses public validate_ip_string).
      - Query #2 switches to 127.0.0.1 (or 169.254.169.254).
    """
    query_count = 0

    async def rebinding_dns(_host: str, _port: int) -> list[str]:
        nonlocal query_count
        query_count += 1
        if query_count == 1:
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    pinned = await resolve_and_pin_host("ttl0-rebind.evil", 443, resolver=rebinding_dns)
    assert pinned.pinned_ip == "93.184.216.34"

    # Second resolution flip is caught immediately before opening any socket.
    with pytest.raises(SsrfBlockedError) as exc:
        await resolve_and_pin_host("ttl0-rebind.evil", 443, resolver=rebinding_dns)
    assert exc.value.reason == "loopback"


@pytest.mark.asyncio
async def test_live_proxy_blocks_302_redirect_ssrf_and_dns_rebinding_exploit() -> None:
    """Spin up local HTTP exploit servers and attack the live SsrfValidatingProxy."""
    internal_hits: list[str] = []

    async def handle_internal(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw = await reader.read(4096)
        internal_hits.append(raw.decode("latin-1", "replace"))
        body = b"SECRET_METADATA_LEAK"
        writer.write(
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
        )
        await writer.drain()
        writer.close()

    async def handle_public_mock(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        req_line = (await reader.readline()).decode("latin-1", "replace")
        while await reader.readline() not in (b"\r\n", b"\n", b""):
            pass
        path = req_line.split(" ")[1] if len(req_line.split(" ")) >= 2 else "/"
        if path.startswith("/start"):
            resp = (
                b"HTTP/1.1 302 Found\r\n"
                b"Location: http://169.254.169.254/latest/meta-data/\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        else:
            body = b"OK_PUBLIC"
            resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
        writer.write(resp)
        await writer.drain()
        writer.close()

    srv_int = await asyncio.start_server(handle_internal, "127.0.0.1", 0)
    srv_pub = await asyncio.start_server(handle_public_mock, "127.0.0.1", 0)

    try:
        int_port = int(srv_int.sockets[0].getsockname()[1])
        pub_port = int(srv_pub.sockets[0].getsockname()[1])

        metrics = SandboxMetrics()
        rebind_calls = 0
        opened_ips: list[str] = []

        class TestableProxy(SsrfValidatingProxy):
            async def _open_pinned_connection(self, dest):
                opened_ips.append(dest.pinned_ip)
                return await asyncio.open_connection("127.0.0.1", pub_port)

        async def attacker_dns(host: str, _port: int) -> list[str]:
            nonlocal rebind_calls
            if host == "rebind.attacker":
                rebind_calls += 1
                return ["93.184.216.34"] if rebind_calls == 1 else ["127.0.0.1"]
            if host == "redir.attacker":
                return ["93.184.216.34"]
            return ["169.254.169.254"]

        proxy = TestableProxy(
            resolver=attacker_dns,
            policy=ProxyPolicy(allowed_ports=frozenset({80, 443, pub_port})),
            metrics=metrics,
        )
        await proxy.start()
        try:
            async def send_proxy_http(raw_req: bytes) -> str:
                r, w = await asyncio.open_connection(proxy.listen_host, proxy.listen_port)
                w.write(raw_req)
                await w.drain()
                resp = await r.read(65536)
                w.close()
                return resp.decode("latin-1", "replace")

            # Exploit 1: Direct cloud IMDS SSRF
            resp_imds = await send_proxy_http(
                b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"
            )
            assert "403 Forbidden" in resp_imds and "metadata_imds" in resp_imds

            # Exploit 2: Redis/internal port literal SSRF (even against 127.0.0.1:<internal>)
            resp_redis = await send_proxy_http(
                f"GET http://127.0.0.1:{int_port}/secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode()
            )
            assert "403 Forbidden" in resp_redis

            # Exploit 3: HTTP 302 redirect targeting 169.254.169.254
            resp_redir = await send_proxy_http(
                f"GET http://redir.attacker:{pub_port}/start HTTP/1.1\r\nHost: redir.attacker\r\n\r\n".encode()
            )
            assert "403 Forbidden" in resp_redir and "metadata_imds" in resp_redir

            # Exploit 4: DNS rebinding TOCTOU (1st query succeeds pinned to 93.184.216.34, 2nd flips -> 127.0.0.1 blocked!)
            resp_rb1 = await send_proxy_http(
                f"GET http://rebind.attacker:{pub_port}/ok HTTP/1.1\r\nHost: rebind.attacker\r\n\r\n".encode()
            )
            assert "OK_PUBLIC" in resp_rb1
            assert opened_ips[-1] == "93.184.216.34"

            resp_rb2 = await send_proxy_http(
                f"GET http://rebind.attacker:{pub_port}/ok HTTP/1.1\r\nHost: rebind.attacker\r\n\r\n".encode()
            )
            assert "403 Forbidden" in resp_rb2 and "loopback" in resp_rb2

            assert internal_hits == []
            assert metrics.ssrf_blocks_total.labels(reason="metadata_imds")._value.get() >= 2
            assert metrics.ssrf_blocks_total.labels(reason="loopback")._value.get() >= 1
        finally:
            await proxy.stop()
    finally:
        srv_int.close()
        srv_pub.close()
        await srv_int.wait_closed()
        await srv_pub.wait_closed()


@pytest.mark.asyncio
async def test_redirect_hop_limit_enforced_at_5() -> None:
    await check_redirect_chain_hop_count(["a", "b", "c", "d", "e"], max_hops=5)
    with pytest.raises(SsrfBlockedError) as exc:
        await check_redirect_chain_hop_count(["1", "2", "3", "4", "5", "6"], max_hops=5)
    assert exc.value.reason == "redirect_hop_limit"


def test_public_ip_passes_validation() -> None:
    ip = validate_ip_string("93.184.216.34")
    assert str(ip) == "93.184.216.34"

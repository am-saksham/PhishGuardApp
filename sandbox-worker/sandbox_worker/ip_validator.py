from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from typing import Awaitable, Callable, Iterable, Sequence
from urllib.parse import urlparse, urlunparse

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_ALLOWED_PORTS = frozenset({80, 443})

_BLOCKED_V4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),    # Loopback
    ipaddress.ip_network("169.254.0.0/16"), # Link-local / Cloud IMDS
    ipaddress.ip_network("172.16.0.0/12"),  # RFC 1918
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"), # RFC 1918
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),    # Multicast
    ipaddress.ip_network("240.0.0.0/4"),    # Reserved / broadcast
)

_BLOCKED_V6_NETWORKS = (
    ipaddress.ip_network("::/128"),          # Unspecified
    ipaddress.ip_network("::1/128"),         # Loopback
    ipaddress.ip_network("64:ff9b::/96"),    # NAT64
    ipaddress.ip_network("64:ff9b:1::/48"),  # NAT64 local
    ipaddress.ip_network("100::/64"),        # Discard
    ipaddress.ip_network("2001:db8::/32"),   # Documentation
    ipaddress.ip_network("fc00::/7"),        # ULA private
    ipaddress.ip_network("fe80::/10"),       # Link-local
    ipaddress.ip_network("ff00::/8"),        # Multicast
)


class SsrfBlockedError(Exception):
    """Raised when an outbound destination violates SSRF or DNS rebinding policies."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class PinnedDestination:
    scheme: str
    host: str
    port: int
    pinned_ip: str


ResolverFn = Callable[[str, int], Awaitable[Sequence[str]]]


def strip_query_and_fragment(raw_url: str) -> str:
    """Return canonical scheme://host[:port]/path with query params and fragments stripped."""
    raw = (raw_url or "").strip()
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SsrfBlockedError("scheme_or_port", f"disallowed scheme {scheme!r}")
    if not parsed.hostname:
        raise SsrfBlockedError("scheme_or_port", "missing hostname")
    host = parsed.hostname.rstrip(".").lower()
    if ":" in host and not host.startswith("["):
        netloc_host = f"[{host}]"
    else:
        netloc_host = host
    port = parsed.port
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc_host}:{port}"
    else:
        netloc = netloc_host
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, "", "", ""))


def parse_obfuscated_ip(host: str) -> IPAddress | None:
    """Decode standard IPv4/IPv6 plus decimal/octal/hex/shorthand IPv4 literals."""
    clean = host.strip().strip("[]").rstrip(".")
    if not clean:
        return None
    if "%" in clean:
        # Reject IPv6 zone IDs (e.g. fe80::1%en0)
        clean = clean.split("%", 1)[0]
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass

    # Support BSD/inet_aton integer, octal (0177.0.0.1), hex (0x7f.0.0.1), and shorthand (127.1).
    try:
        packed = socket.inet_aton(clean)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def classify_blocked_ip(ip: IPAddress) -> str | None:
    """Return a Prometheus block reason if ip is private/reserved/non-global, else None."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            v4_reason = classify_blocked_ip(ip.ipv4_mapped)
            return v4_reason or "private_cidr"
        if ip.sixtofour is not None:
            if r := classify_blocked_ip(ip.sixtofour):
                return r
        if ip.teredo is not None:
            client_v4, server_v4 = ip.teredo
            if r := classify_blocked_ip(client_v4):
                return r
            if r := classify_blocked_ip(server_v4):
                return r
        if ip.is_loopback or ip in ipaddress.ip_network("::1/128"):
            return "loopback"
        if ip.is_link_local or ip in ipaddress.ip_network("fe80::/10"):
            return "link_local"
        for net in _BLOCKED_V6_NETWORKS:
            if ip in net:
                return "private_cidr"
        if not ip.is_global:
            return "private_cidr"
        return None

    # IPv4 checks
    if ip == ipaddress.ip_address("169.254.169.254"):
        return "metadata_imds"
    if ip.is_loopback or ip in _BLOCKED_V4_NETWORKS[3]:
        return "loopback"
    if ip.is_link_local or ip in _BLOCKED_V4_NETWORKS[4]:
        return "link_local"
    for net in _BLOCKED_V4_NETWORKS:
        if ip in net:
            return "private_cidr"
    if not ip.is_global:
        return "private_cidr"
    return None


def validate_ip_string(raw_ip: str) -> IPAddress:
    ip = parse_obfuscated_ip(raw_ip)
    if ip is None:
        raise SsrfBlockedError("invalid_ip", f"unparseable address {raw_ip!r}")
    reason = classify_blocked_ip(ip)
    if reason is not None:
        raise SsrfBlockedError(reason, f"blocked IP {ip}")
    return ip


async def system_dns_resolver(host: str, port: int) -> Sequence[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for _fam, _type, _proto, _canon, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def validate_url_syntax(
    raw_url: str,
    allowed_ports: Iterable[int] = DEFAULT_ALLOWED_PORTS,
) -> tuple[str, str, int]:
    """Validate URL scheme/port and check explicit IP literals before any DNS resolution."""
    parsed = urlparse((raw_url or "").strip())
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SsrfBlockedError("scheme_or_port", f"disallowed scheme {scheme!r}")
    if parsed.username or parsed.password:
        raise SsrfBlockedError("scheme_or_port", "userinfo credentials forbidden in URL")
    host = (parsed.hostname or "").strip().rstrip(".")
    if not host:
        raise SsrfBlockedError("scheme_or_port", "missing host")
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    if port not in set(allowed_ports):
        raise SsrfBlockedError("scheme_or_port", f"disallowed port {port}")

    # Reject literal IP obfuscations (integer, octal, hex, IPv4-mapped IPv6, IMDS, loopback) immediately.
    if literal := parse_obfuscated_ip(host):
        reason = classify_blocked_ip(literal)
        if reason is not None:
            raise SsrfBlockedError(reason, f"blocked literal IP {literal}")
    return scheme, host, port


async def resolve_and_pin_host(
    host: str,
    port: int,
    scheme: str = "https",
    resolver: ResolverFn | None = None,
    allowed_ports: Iterable[int] = DEFAULT_ALLOWED_PORTS,
) -> PinnedDestination:
    """Resolve host once, validate EVERY returned IP, and return a pinned IP to prevent DNS rebinding."""
    if port not in set(allowed_ports):
        raise SsrfBlockedError("scheme_or_port", f"disallowed port {port}")

    clean_host = host.strip().strip("[]").rstrip(".")
    if not clean_host:
        raise SsrfBlockedError("scheme_or_port", "empty host")

    if literal := parse_obfuscated_ip(clean_host):
        reason = classify_blocked_ip(literal)
        if reason is not None:
            raise SsrfBlockedError(reason, f"blocked literal IP {literal}")
        return PinnedDestination(scheme=scheme, host=clean_host, port=port, pinned_ip=str(literal))

    resolve_fn = resolver or system_dns_resolver
    try:
        candidates = await resolve_fn(clean_host, port)
    except OSError as exc:
        raise SsrfBlockedError("dns_failure", f"resolve failed for {clean_host}: {exc}") from exc

    if not candidates:
        raise SsrfBlockedError("dns_failure", f"empty DNS answer for {clean_host}")

    validated: list[IPAddress] = []
    for cand in candidates:
        ip = validate_ip_string(cand)
        validated.append(ip)

    # Prefer IPv4 when both v4 and v6 pass so pinned TCP sockets connect reliably in containers.
    chosen = next((ip for ip in validated if isinstance(ip, ipaddress.IPv4Address)), validated[0])
    return PinnedDestination(scheme=scheme, host=clean_host, port=port, pinned_ip=str(chosen))

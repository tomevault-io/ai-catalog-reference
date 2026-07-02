"""SSRF-safe artifact/attestation fetch (PR #47 threat-model item F7).

A Trust Manifest carries URLs a verifier will dereference: the artifact `url`,
attestation `uri`, provenance `statementUri`, and key endpoints. An attacker who
controls a manifest can point those at internal services. This helper enforces
the spec's safe-fetch contract against the two bypasses a naive guard misses:

  * **DNS-rebinding / TOCTOU.** We resolve the host ONCE, validate every returned
    address, and connect to a *pinned* validated IP — the connection cannot
    re-resolve to a different (internal) address between check and use.
  * **Redirect smuggling.** Automatic redirects are refused. A public entry host
    cannot 30x us into `http://127.0.0.1/` or the cloud-metadata endpoint, and
    cannot downgrade https->http.

TLS still validates the certificate against the real hostname (SNI preserved),
so pinning to an IP does not weaken authentication.

The verifier can run fully offline by supplying its own fetcher (e.g. a dict of
local bytes for test vectors); this module is the default network fetcher.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urlparse

MAX_BYTES = 5 * 1024 * 1024
TIMEOUT_SECONDS = 10
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class UnsafeFetchError(Exception):
    """Raised when a URL is disallowed by the safe-fetch policy."""


def _is_blocked_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    # IPv4-mapped IPv6 (::ffff:127.0.0.1) must be judged on the embedded v4 addr.
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_loopback
        or addr.is_link_local      # includes 169.254.169.254 cloud metadata
        or addr.is_private
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified     # 0.0.0.0 / ::
    )


def _resolve_validated(host: str, port: int) -> list[tuple[int, str]]:
    """Resolve a host and require EVERY answer to be a public address.

    Returns [(family, ip)]. Raises if resolution fails or any address is blocked,
    so a record that mixes public and private answers cannot slip through.
    """
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeFetchError(f"cannot resolve host {host!r}: {exc}") from exc
    resolved: list[tuple[int, str]] = []
    for family, _type, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        if _is_blocked_ip(ip):
            raise UnsafeFetchError(f"host {host!r} resolves to blocked address {ip}")
        resolved.append((family, ip))
    if not resolved:
        raise UnsafeFetchError(f"host {host!r} did not resolve to any address")
    return resolved


def assert_safe_url(url: str) -> None:
    """Reject non-HTTPS URLs and any host that resolves to a non-public address.

    Standalone guard for callers that only need a check. Note that fetching must
    use :func:`safe_fetch`, which resolves once and pins the IP — calling this and
    then fetching separately would reintroduce the TOCTOU window.
    """
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise UnsafeFetchError(f"only https is permitted, got {parsed.scheme!r}")
    if not parsed.hostname:
        raise UnsafeFetchError("missing host")
    _resolve_validated(parsed.hostname, parsed.port or 443)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that connects to a pre-validated IP while keeping SNI and
    certificate verification bound to the original hostname."""

    def __init__(self, host: str, pinned_ip: str, **kwargs) -> None:
        super().__init__(host, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:  # noqa: D401
        sock = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)
        # server_hostname=self.host => SNI + cert hostname check use the real host,
        # not the pinned IP, so TLS authentication is unchanged.
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def safe_fetch(url: str) -> bytes:
    """Fetch a URL under the safe-fetch policy: https-only, public-IP-only,
    pinned to a single validated address, no redirects, size-capped."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise UnsafeFetchError(f"only https is permitted, got {parsed.scheme!r}")
    host = parsed.hostname
    if not host:
        raise UnsafeFetchError("missing host")
    port = parsed.port or 443
    pinned_ip = _resolve_validated(host, port)[0][1]

    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    conn = _PinnedHTTPSConnection(
        host, pinned_ip=pinned_ip, port=port,
        timeout=TIMEOUT_SECONDS, context=ssl.create_default_context(),
    )
    try:
        conn.request("GET", path, headers={"User-Agent": "ai-catalog-verifier/0.1"})
        resp = conn.getresponse()
        if resp.status in _REDIRECT_STATUSES:
            raise UnsafeFetchError(
                f"refusing to follow redirect ({resp.status}) to {resp.getheader('Location')!r}"
            )
        if resp.status != 200:
            raise UnsafeFetchError(f"unexpected status {resp.status}")
        data = resp.read(MAX_BYTES + 1)
    finally:
        conn.close()
    if len(data) > MAX_BYTES:
        raise UnsafeFetchError(f"response exceeds {MAX_BYTES} bytes")
    return data

"""SSRF-guard regression tests (red-team findings 1 & 2).

Covers the IP classifier, scheme/host rejection, and the redirect-refusal path.
The full pinned-connection behaviour is structural (single resolve + connect to
the validated IP); here we assert the decision points that gate it.
"""

from __future__ import annotations

import pytest

from tomevault_aicatalog import fetch


def test_http_scheme_rejected():
    with pytest.raises(fetch.UnsafeFetchError):
        fetch.safe_fetch("http://example.com/x")


def test_loopback_host_rejected():
    # localhost resolves to 127.0.0.1 (and ::1) -> every answer must be public.
    with pytest.raises(fetch.UnsafeFetchError):
        fetch.safe_fetch("https://localhost/x")


@pytest.mark.parametrize("ip,blocked", [
    ("127.0.0.1", True),
    ("169.254.169.254", True),     # cloud metadata
    ("10.0.0.1", True),
    ("192.168.1.1", True),
    ("172.16.0.1", True),
    ("0.0.0.0", True),
    ("::1", True),
    ("::ffff:127.0.0.1", True),    # IPv4-mapped loopback
    ("::ffff:169.254.169.254", True),
    ("fc00::1", True),             # unique-local
    ("fe80::1", True),             # link-local
    ("8.8.8.8", False),
    ("1.1.1.1", False),
])
def test_ip_classification(ip, blocked):
    assert fetch._is_blocked_ip(ip) is blocked


def test_redirect_is_refused(monkeypatch):
    """A 30x response must raise rather than being followed (finding 1)."""

    class FakeResp:
        status = 302

        def getheader(self, _key):
            return "http://127.0.0.1/secret"

        def read(self, _n):
            return b""

    class FakeConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            pass

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    # Resolve to a public IP so we reach the request, then return a redirect.
    monkeypatch.setattr(fetch, "_resolve_validated", lambda h, p: [(2, "8.8.8.8")])
    monkeypatch.setattr(fetch, "_PinnedHTTPSConnection", FakeConn)
    with pytest.raises(fetch.UnsafeFetchError):
        fetch.safe_fetch("https://public.example/x")

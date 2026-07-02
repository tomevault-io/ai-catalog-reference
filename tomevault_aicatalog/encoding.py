"""base64url without padding — the JOSE/JWS wire encoding (RFC 7515 §2, RFC 7517).

Shared by the JWS layer (signing input, signatures) and key handling (JWK `x`),
so it lives in its own neutral module rather than either depending on the other.
"""

from __future__ import annotations

import base64


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

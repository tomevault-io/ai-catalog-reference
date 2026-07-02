"""Detached compact JWS over a JCS-canonicalized payload (EdDSA).

Implements the signature primitive the AI Catalog Trust Manifest requires:

  1. JCS-canonicalize the payload object (spec step 1; see jcs.canonicalize).
  2. Compute a *detached* JWS [RFC7515] over those bytes.
  3. Store the compact serialization `header..signature` (empty payload segment).

A detached JWS does not carry the payload in the token. The payload bytes are
still part of the signing input (`BASE64URL(header) || '.' || BASE64URL(payload)`),
but only `BASE64URL(header) || '..' || BASE64URL(signature)` is transmitted; a
verifier re-derives the payload by re-canonicalizing the manifest (RFC 7515 §F).

Algorithm policy follows RFC 8725 and PR #47 (threat-model item F4): `none` and
all symmetric/HMAC algorithms are rejected; only asymmetric signatures are
permitted. This reference verifier implements the EdDSA (Ed25519) branch, which
is what TomeVault signs with; the allowlist documents the full permitted set so
a consumer can see exactly which algorithms a conformant verifier must accept.
"""

from __future__ import annotations

import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Re-exported so callers can keep using `jws.b64url_encode`/`jws.b64url_decode`.
from .encoding import b64url_decode, b64url_encode
from .jcs import canonicalize

# Asymmetric algorithms a conformant Trust Manifest verifier MUST accept (RFC 8725).
PERMITTED_ALGS: frozenset[str] = frozenset(
    {"EdDSA", "ES256", "ES384", "PS256", "PS384", "RS256"}
)
# Explicitly forbidden: the unsecured JWS and every symmetric/keyed-MAC option.
FORBIDDEN_ALGS: frozenset[str] = frozenset({"none", "HS256", "HS384", "HS512"})


class JwsError(Exception):
    """Raised when a JWS is malformed, uses a disallowed algorithm, or fails to verify."""


def read_header(compact: str) -> dict:
    """Decode the protected header of a compact (detached) JWS without verifying.

    Useful to read the `kid` before resolving a key. The header is NOT trusted
    until the signature verifies against the resolved key.
    """
    header = json.loads(b64url_decode(compact.split(".", 1)[0]))
    if not isinstance(header, dict):
        raise JwsError("protected header is not a JSON object")
    return header


def sign_detached(payload_obj: object, private_key: Ed25519PrivateKey, kid: str) -> str:
    """Sign a JSON value as a detached EdDSA JWS over its JCS canonical form.

    Returns compact serialization `header..signature` (empty middle segment).
    """
    header = {"alg": "EdDSA", "kid": kid}
    protected = b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    payload = b64url_encode(canonicalize(payload_obj))
    signing_input = f"{protected}.{payload}".encode("ascii")
    signature = private_key.sign(signing_input)
    return f"{protected}..{b64url_encode(signature)}"


def verify_detached(
    compact: str, payload_obj: object, public_key: Ed25519PublicKey
) -> dict:
    """Verify a detached EdDSA JWS against the JCS canonical form of payload_obj.

    Returns the decoded protected header on success; raises JwsError otherwise.
    The caller supplies payload_obj (the manifest with `signature` removed); this
    function re-canonicalizes it, so any mutation of the manifest invalidates the
    signature — which is exactly the tamper-evidence the Trust Manifest relies on.
    """
    parts = compact.split(".")
    if len(parts) != 3:
        raise JwsError("malformed compact JWS (expected three dot-separated segments)")
    protected_b64, middle, signature_b64 = parts
    if middle != "":
        raise JwsError("expected a detached payload (empty middle segment)")

    try:
        header = json.loads(b64url_decode(protected_b64))
    except (ValueError, json.JSONDecodeError) as exc:
        raise JwsError(f"undecodable protected header: {exc}") from exc
    if not isinstance(header, dict):
        raise JwsError("protected header is not a JSON object")
    # RFC 8725: reject any critical header parameter — we define no extensions,
    # so an attacker cannot smuggle behaviour past us via `crit`.
    if "crit" in header:
        raise JwsError("unsupported critical header parameter(s)")

    alg = header.get("alg")
    # Order matters: reject the unsecured JWS and symmetric MACs explicitly before
    # the allowlist, so a key-confusion downgrade (e.g. HS256 verified against the
    # public key bytes as an HMAC secret) can never reach a verify call.
    if alg == "none" or alg in FORBIDDEN_ALGS:
        raise JwsError(f"forbidden algorithm: {alg!r}")
    if alg not in PERMITTED_ALGS:
        raise JwsError(f"algorithm not in RFC 8725 allowlist: {alg!r}")
    if alg != "EdDSA":
        raise JwsError(
            f"this reference verifier implements EdDSA only; header declared {alg!r}"
        )

    try:
        signature = b64url_decode(signature_b64)
    except ValueError as exc:  # binascii.Error is a ValueError subclass
        raise JwsError(f"undecodable signature segment: {exc}") from exc
    if not signature:
        raise JwsError("empty signature")

    # Canonicalization can reject adversarial payloads (e.g. integers outside the
    # JCS-safe range, NaN). Surface that as a verification failure, never a crash.
    try:
        payload = b64url_encode(canonicalize(payload_obj))
    except Exception as exc:  # noqa: BLE001 — any canonicalization failure => reject
        raise JwsError(f"payload is not canonicalizable (JCS): {exc}") from exc
    signing_input = f"{protected_b64}.{payload}".encode("ascii")
    try:
        public_key.verify(signature, signing_input)
    except InvalidSignature as exc:
        raise JwsError("signature verification failed") from exc
    return header

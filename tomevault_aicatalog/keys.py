"""Ed25519 key handling, JWKS export, and key resolution.

Mirrors TomeVault's production signer conventions so the reference implementation
and the live pipeline derive identical key identifiers:

  * kid = first 16 hex chars of SHA-256(raw 32-byte Ed25519 public key)
  * JWKS entry: {"kty":"OKP","crv":"Ed25519","x":<b64url raw pubkey>,"kid":...,
                 "alg":"EdDSA","use":"sig"}

Resolution follows the spec's "Key Resolution" section: a verifier picks the key
from a JWK Set (by `kid`) fetched from the publisher's `.well-known/jwks.json`,
or from a `did:web` DID Document's verificationMethod array.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .encoding import b64url_decode, b64url_encode


def private_from_seed(seed: bytes) -> Ed25519PrivateKey:
    """Deterministic key from a 32-byte seed (used to make test vectors reproducible)."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed)


def load_private_pem(pem_bytes: bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("expected an Ed25519 private key")
    return key


def raw_public_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def compute_kid(public_key: Ed25519PublicKey) -> str:
    """kid = first 16 hex of SHA-256(raw public key). Matches TomeVault's signer."""
    return hashlib.sha256(raw_public_bytes(public_key)).hexdigest()[:16]


def public_jwk(public_key: Ed25519PublicKey, kid: str | None = None) -> dict:
    kid = kid or compute_kid(public_key)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": b64url_encode(raw_public_bytes(public_key)),
        "kid": kid,
        "alg": "EdDSA",
        "use": "sig",
    }


def jwks(public_key: Ed25519PublicKey, kid: str | None = None) -> dict:
    return {"keys": [public_jwk(public_key, kid)]}


def public_from_jwk(jwk: dict) -> Ed25519PublicKey:
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise ValueError("expected an OKP/Ed25519 JWK")
    # If the JWK declares intent, it must be for EdDSA signature verification —
    # never trust a key published for encryption or another algorithm.
    if jwk.get("alg") not in (None, "EdDSA"):
        raise ValueError(f"JWK alg is not EdDSA: {jwk.get('alg')!r}")
    if jwk.get("use") not in (None, "sig"):
        raise ValueError(f"JWK use is not 'sig': {jwk.get('use')!r}")
    raw = b64url_decode(jwk["x"])
    if len(raw) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(raw)}")
    return Ed25519PublicKey.from_public_bytes(raw)


def resolve_from_jwks(jwks_doc: dict, kid: str) -> Ed25519PublicKey:
    """Select the key matching `kid` from a JWK Set (spec: Key Resolution, HTTPS JWKS)."""
    for jwk in jwks_doc.get("keys", []):
        if jwk.get("kid") == kid:
            return public_from_jwk(jwk)
    raise KeyError(f"no key with kid {kid!r} in JWK Set")

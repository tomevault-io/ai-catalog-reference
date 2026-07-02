"""TomeVault reference implementation of the AI Catalog Trust Manifest.

A runnable signer + verifier for the AI Catalog (ai-catalog.io) Level 3 "Trusted
Catalog" trust layer, including the PR #47 / ADR-0009 subject-binding hardening,
plus a substitution-attack vector suite that demonstrates the attack is closed.

Public surface:
    keys        — Ed25519 keys, JWKS export, key resolution
    jws         — detached EdDSA JWS over JCS (RFC 7515 + RFC 8785 + RFC 8725)
    manifest    — build/sign/verify a Trust Manifest (subject-binding, anchoring)
    attestations— generic Attestation object + Digest Format helpers (vendor-neutral)
    catalog     — assemble a Level 3 AI Catalog document
    fetch       — SSRF-safe artifact/attestation fetch
    resolve     — resolve an identity (did:web / https JWKS) to its signing key
"""

from . import attestations, catalog, fetch, jcs, jws, keys, manifest, resolve

__all__ = [
    "attestations", "catalog", "fetch", "jcs", "jws", "keys", "manifest", "resolve",
]
__version__ = "0.1.0"

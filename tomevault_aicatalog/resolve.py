"""Key resolution per AI Catalog identity scheme (spec: "Key Resolution").

Maps a Trust Manifest ``identity`` URI to the public key that signed the manifest:

  * ``did:web``  -> fetch the DID document at the identity's own origin, take the
                   verificationMethod key matching the JWS ``kid``.
  * ``https``    -> fetch the JWK Set at the URL, select the key matching ``kid``.

Both anchor on the identity's OWN origin (e.g. a publisher's ``<user>.github.io``),
so the signing key is controlled by whoever controls that origin — not by the
cataloger. This is what makes a GitHub-hosted, domainless publisher's identity
genuinely self-owned. SPIFFE and DNS resolution are out of scope for this
reference.

All fetching goes through the injected fetcher, which defaults to the SSRF-safe
``fetch.safe_fetch``; tests pass an offline fetcher.
"""

from __future__ import annotations

import json
from typing import Callable
from urllib.parse import unquote

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import jws
from .fetch import safe_fetch
from .keys import public_from_jwk, resolve_from_jwks

Fetcher = Callable[[str], bytes]


class ResolutionError(Exception):
    """Raised when an identity cannot be resolved to a verified signing key."""


def did_web_to_url(identity: str) -> str:
    """Transform a ``did:web`` identifier to its DID-document URL (W3C did:web).

    ``did:web:host``            -> ``https://host/.well-known/did.json``
    ``did:web:host:a:b``        -> ``https://host/a/b/did.json`` (no /.well-known
                                   when a path is present).
    """
    if not identity.startswith("did:web:"):
        raise ResolutionError(f"not a did:web identity: {identity!r}")
    parts = [unquote(p) for p in identity[len("did:web:"):].split(":")]
    host = parts[0]
    if not host:
        raise ResolutionError(f"empty did:web host: {identity!r}")
    if len(parts) == 1:
        return f"https://{host}/.well-known/did.json"
    return f"https://{host}/" + "/".join(parts[1:]) + "/did.json"


def _key_from_did_document(doc: dict, kid: str) -> Ed25519PublicKey:
    if not isinstance(doc, dict):
        raise ResolutionError("DID document is not a JSON object")
    for vm in doc.get("verificationMethod") or []:
        if not isinstance(vm, dict):
            continue
        jwk = vm.get("publicKeyJwk")
        if not isinstance(jwk, dict):
            continue
        vm_id = vm.get("id", "")
        if jwk.get("kid") == kid or vm_id == kid or vm_id.endswith("#" + kid):
            return public_from_jwk(jwk)
    raise ResolutionError(f"no verificationMethod matching kid {kid!r} in DID document")


def resolve_key(identity: str, kid: str, *, fetch: Fetcher = safe_fetch) -> Ed25519PublicKey:
    """Resolve the public key for an ``identity`` + JWS ``kid``.

    For ``did:web`` the resolved document's ``id`` MUST equal the identity (per the
    did:web method), so a fetched document cannot claim to be a different DID.
    """
    if identity.startswith("did:web:"):
        url = did_web_to_url(identity)
        try:
            doc = json.loads(fetch(url))
        except ResolutionError:
            raise
        except Exception as exc:  # noqa: BLE001 — any fetch/parse failure => resolution failure
            raise ResolutionError(f"could not fetch DID document at {url}: {exc}") from exc
        if doc.get("id") != identity:
            raise ResolutionError(
                f"DID document id {doc.get('id')!r} does not equal identity {identity!r}")
        return _key_from_did_document(doc, kid)
    if identity.startswith("https://"):
        try:
            jwks_doc = json.loads(fetch(identity))
        except Exception as exc:  # noqa: BLE001
            raise ResolutionError(f"could not fetch JWK Set at {identity}: {exc}") from exc
        return resolve_from_jwks(jwks_doc, kid)
    raise ResolutionError(f"unsupported identity scheme for key resolution: {identity!r}")


def resolve_manifest_key(manifest: dict, *, fetch: Fetcher = safe_fetch) -> Ed25519PublicKey:
    """Resolve the signing key for a Trust Manifest from its identity + signature kid."""
    if not isinstance(manifest, dict):
        raise ResolutionError("manifest is not a JSON object")
    signature = manifest.get("signature")
    if not isinstance(signature, str) or not signature:
        raise ResolutionError("manifest has no signature to read a kid from")
    identity = manifest.get("identity")
    if not isinstance(identity, str):
        raise ResolutionError("manifest has no identity")
    try:
        header = jws.read_header(signature)
    except jws.JwsError as exc:
        raise ResolutionError(f"unreadable signature header: {exc}") from exc
    return resolve_key(identity, header.get("kid"), fetch=fetch)


def verify_manifest_online(
    manifest: dict,
    *,
    entry_identifier: str,
    entry_url: str,
    entry_type: str,
    fetch: Fetcher = safe_fetch,
    now=None,
    max_age=None,
):
    """Resolve the signing key from the manifest's identity, then verify it.

    Returns a structured VerificationResult (never raises): a key that cannot be
    resolved becomes a failed ``key-resolution`` check, consistent with the
    verifier's fail-closed contract.
    """
    from . import manifest as _manifest  # local import avoids any import cycle

    try:
        public_key = resolve_manifest_key(manifest, fetch=fetch)
    except ResolutionError as exc:
        result = _manifest.VerificationResult()
        result.add("key-resolution", False, str(exc))
        return result
    return _manifest.verify_manifest(
        manifest, entry_identifier=entry_identifier, entry_url=entry_url,
        entry_type=entry_type, public_key=public_key, fetch=fetch, now=now, max_age=max_age)

"""Agent Conformance AIR extension — third-party conformance records + the reference consumer.

TomeVault's PROPOSED extension (v0.1, draft, NOT ratified) for recording a conformance
verdict ABOUT an AI resource one does not publish, in the AIR discovery shape decided at
the ard-spec #61 meeting: the ai-catalog entry core plus flat ``@context`` / CURIE ``tv:``
extensions. The flat CURIE form is the ARD shape and stays that way deliberately: ADR-0017
(2026-07-09) recorded that ai-catalog would NOT adopt ``@context``, and would carry custom
data in a single ``extensions`` map instead, while ARD evolves the rich namespaced model
independently. :func:`as_catalog_extensions` renders the same record for an ai-catalog
entry, where flat ``tv:`` keys are not conformant. This module is the reference implementation of the record shape and, crucially,
:func:`verify_conformance_record` — the consumer logic a conformant reader MUST apply.

The flat ``tv:`` grade / scan / consistency values are NON-AUTHORITATIVE discovery hints.
The only trust-bearing object is the signed attestation referenced by ``tv:attestation``.
A conformant consumer reads every value it acts on from the VERIFIED attestation predicate
and rejects any record whose flat hint disagrees — closing the substitution attack at the
layer aggregators actually read.

A catalogue of any size is SHARDED, so it has a second layer: a discovery index listing
sub-catalogue documents. :func:`seal_index` and :func:`verify_conformance_index` close the
substitution attack at that layer too. Signing an index whose entries are bare URLs commits
the issuer to a list of pointers, not to content — an intermediary swaps what a URL serves
and the index signature still verifies. Each shard entry therefore carries the same
``{url, type, digest}`` shape ADR-0019 defines for a signed manifest's ``subject``
(plus a ``size``), applied per sub-catalogue, and the verifier REJECTS a signed index whose
entries lack it rather than reporting a pass on an unbound list.

Spec: https://tomevault.io/docs/attestation/agent-conformance-air-extension
Namespace: https://tomevault.io/ns/agent-conformance/v0.1#
"""

from __future__ import annotations

import json
from typing import Any, Mapping

from . import attestations as _att
from . import jws as _jws
from . import keys as _keys

TV_PREFIX = "tv"
TV_CONTEXT_URI = "https://tomevault.io/ns/agent-conformance/v0.1#"
TV_ROLE = "third-party-conformance-attester"
TV_SPEC_STATUS = "proposed"
RELATIONSHIP = "third-party-cataloger"

# Declared vocabularies (MUST match what the attester emits).
CONFORMANCE_GRADES = ("gold", "silver", "bronze")
SECURITY_SCAN_VALUES = ("pass", "warn", "fail")

# Drift is a CONSUMER-side computation, never a served standing fact.
DRIFT_FRESH = "fresh"
DRIFT_DRIFTED = "drifted"
DRIFT_UNKNOWN = "unknown"

# A shard is itself a catalogue document, so it carries the catalogue type.
SHARD_MEDIA_TYPE = "application/ai-catalog+json"

# ai-catalog extension key for this record. ADR-0017 requires custom data to sit in a
# single `extensions` map under a key that is a URL or a reverse-DNS string; the
# reverse-DNS form matches the `io.tomevault.consistency-scan` attestation type.
CATALOG_EXTENSION_KEY = "io.tomevault.agent-conformance"


def canonical_bytes(document: dict) -> bytes:
    """The canonical serialization an attestation document is content-addressed by:
    compact, sorted-key JSON, UTF-8, no trailing newline. ``tv:attestation.digest`` is
    computed over EXACTLY these bytes, so a host MUST serve exactly these bytes."""
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def content_digest(content: str) -> str:
    """The digest an artifact's content binds to: sha256 over its UTF-8 bytes,
    ``sha256:<hex>``. This is what a consumer recomputes to check drift."""
    return _att.sha256_digest(content.encode("utf-8"))


def compute_drift_state(signed_digest: str | None, live_digest: str | None) -> str:
    """Does the artifact's current content still match the bytes the attestation signed?
    ``unknown`` when the live copy cannot be fetched; never assume fresh."""
    if not live_digest:
        return DRIFT_UNKNOWN
    return DRIFT_FRESH if live_digest == signed_digest else DRIFT_DRIFTED


def build_conformance_entry(
    *,
    identifier: str,
    artifact_type: str,
    url: str,
    publisher: dict,
    attestation_document: dict,
    attestation_uri: str,
    display_name: str | None = None,
    conformance_grade: str | None = None,
    security_scan: str | None = None,
    consistency_tier: str | None = None,
    disclaimer: str,
) -> dict:
    """Assemble a third-party AIR entry: ai-catalog core (author-credited) plus flat
    ``tv:`` extensions and a reference to the signed attestation. No ``trustManifest``
    (that slot is the publisher's own). ``tv:checkedAt`` is the attestation's ``issuedAt``.
    ``tv:driftState`` is deliberately not emitted — freshness is consumer-computed."""
    reference = _att.attestation(
        attestation_document.get("predicateType", "io.tomevault.consistency-scan"),
        attestation_uri,
        digest=_att.sha256_digest(canonical_bytes(attestation_document)),
        size=len(canonical_bytes(attestation_document)),
        description=disclaimer,
    )
    entry: dict = {
        "identifier": identifier,
        "type": artifact_type,
        "url": url,
        "publisher": publisher,
    }
    if display_name:
        entry["displayName"] = display_name
    if conformance_grade is not None:
        entry[f"{TV_PREFIX}:conformanceGrade"] = conformance_grade
    if security_scan is not None:
        entry[f"{TV_PREFIX}:securityScan"] = security_scan
    if consistency_tier is not None:
        entry[f"{TV_PREFIX}:consistency"] = {"prediction": True, "tier": consistency_tier}
    entry[f"{TV_PREFIX}:checkedAt"] = attestation_document.get("issuedAt")
    entry[f"{TV_PREFIX}:relationship"] = RELATIONSHIP
    entry[f"{TV_PREFIX}:attestation"] = reference
    entry[f"{TV_PREFIX}:disclaimer"] = disclaimer
    return entry


def as_catalog_extensions(entry: Mapping) -> dict:
    """Render a flat-CURIE AIR record's ``tv:`` members as an ai-catalog ``extensions`` map.

    ADR-0017 settled that ai-catalog carries custom data in a single ``extensions`` map
    keyed by a URL or reverse-DNS namespace, not as flat prefixed members on the entry.
    A record built for ARD discovery therefore cannot be dropped into an ai-catalog
    document unchanged. This returns ``{CATALOG_EXTENSION_KEY: {...}}`` with the ``tv:``
    prefix stripped from each key, leaving the core members for the caller to keep flat.

    The trust properties are unchanged: the values inside remain NON-AUTHORITATIVE
    discovery hints, and ``attestation`` is still the only trust-bearing member.
    """
    payload = {
        key.split(":", 1)[1]: value
        for key, value in entry.items()
        if isinstance(key, str) and key.startswith(f"{TV_PREFIX}:")
    }
    return {CATALOG_EXTENSION_KEY: payload} if payload else {}


def _verify_attestation(signed: dict, jwks_doc: dict) -> dict:
    """Verify a signed attestation's detached EdDSA JWS, resolving the key from a JWK Set
    by the ``kid`` in the protected header. Returns the header; raises on any failure."""
    signature = signed.get("signature")
    if not isinstance(signature, str) or not signature:
        raise ValueError("attestation has no signature")
    header = _jws.read_header(signature)
    public_key = _keys.resolve_from_jwks(jwks_doc, header.get("kid"))
    payload = {k: v for k, v in signed.items() if k != "signature"}
    _jws.verify_detached(signature, payload, public_key)  # raises JwsError on tamper
    return header


def verify_conformance_record(
    entry: Mapping[str, Any],
    attestation_document: dict,
    jwks: dict,
    *,
    artifact_content: str | None = None,
) -> dict:
    """The reference CONSUMER. Verify a third-party conformance record and return the
    AUTHORITATIVE result derived from the SIGNED attestation, never the entry's flat hints.
    A conformant consumer MUST apply this logic. Fail-closed (raises on any violation):

      1. Bind: the document at ``tv:attestation.uri`` MUST hash to ``tv:attestation.digest``
         over its exact canonical bytes, so the verified document is the one the entry
         references, not a substitute. (The caller passes the fetched document.)
      2. Signature: verify the attestation's detached EdDSA JWS against the published JWKS.
      3. Authoritative read: take grade / scan / consistency from the VERIFIED predicate.
      4. Reconcile: reject if any flat ``tv:`` hint disagrees with the signed predicate;
         ``tv:consistency`` MUST carry ``prediction: true`` so it can never read as a medal.
      5. Correspondence: the attestation ``subject`` (``owner/repo/…``) MUST describe the
         same artifact as the entry ``url`` / ``publisher``.
      6. Freshness: compute drift from ``artifact_content`` (``unknown`` if absent).

    Returns ``{verified, issuer, subject, grade, securityScan, consistency, driftState,
    checkedAt}``. The attestation binds a verdict to CONTENT, not to an author: ``url`` /
    ``publisher`` are the attester's unsigned cataloguing note, not an attested claim.
    """
    ref = entry.get(f"{TV_PREFIX}:attestation") or {}
    if ref.get("digest") != _att.sha256_digest(canonical_bytes(attestation_document)):
        raise ValueError(
            "conformance record rejected: tv:attestation.digest does not match the "
            "attestation document's content address"
        )
    _verify_attestation(attestation_document, jwks)
    predicate = attestation_document.get("predicate") or {}
    subject = attestation_document.get("subject") or {}

    if entry.get(f"{TV_PREFIX}:conformanceGrade", predicate.get("grade")) != predicate.get("grade"):
        raise ValueError("conformance record rejected: flat tv:conformanceGrade disagrees with the signed predicate")
    if entry.get(f"{TV_PREFIX}:securityScan", predicate.get("safe")) != predicate.get("safe"):
        raise ValueError("conformance record rejected: flat tv:securityScan disagrees with the signed predicate")
    fc = entry.get(f"{TV_PREFIX}:consistency")
    if fc is not None:
        if fc.get("prediction") is not True:
            raise ValueError("conformance record rejected: tv:consistency must carry prediction: true")
        if fc.get("tier") != (predicate.get("consistency") or {}).get("tier"):
            raise ValueError("conformance record rejected: flat tv:consistency disagrees with the signed predicate")

    parts = str(subject.get("id") or "").split("/")
    if len(parts) >= 2:
        owner, repo = parts[0], parts[1]
        if not str(entry.get("url") or "").rstrip("/").endswith(f"{owner}/{repo}"):
            raise ValueError("conformance record rejected: attestation subject does not match the entry url")
        if (entry.get("publisher") or {}).get("displayName") not in (owner, None):
            raise ValueError("conformance record rejected: attestation subject does not match the entry publisher")

    live = content_digest(artifact_content) if artifact_content is not None else None
    return {
        "verified": True,
        "issuer": attestation_document.get("issuer"),
        "subject": subject,
        "grade": predicate.get("grade"),
        "securityScan": predicate.get("safe"),
        "consistency": predicate.get("consistency"),
        "driftState": compute_drift_state(subject.get("digest"), live),
        "checkedAt": attestation_document.get("issuedAt"),
    }


# ---------------------------------------------------------------------------
# The index layer: a signed, content-bound listing of sub-catalogue documents.
# ---------------------------------------------------------------------------


def shard_reference(*, url: str, doc_bytes: bytes, count: int) -> dict:
    """A content-BOUND reference to one shard, for the index's ``shards`` list.

    ``digest`` and ``size`` are computed over the bytes a host MUST serve verbatim at
    ``url``. This is ADR-0019's ``subject`` shape (``url`` / ``type`` / ``digest``)
    applied to a sub-catalogue, so no new vocabulary is needed to bind an index to its
    contents; ``count`` is a discovery convenience and carries no trust.
    """
    return {
        "url": url,
        "count": count,
        "type": SHARD_MEDIA_TYPE,
        "digest": _att.sha256_digest(doc_bytes),
        "size": len(doc_bytes),
    }


def _assert_bound_shards(shards: object) -> list[dict]:
    """A signed index MUST commit to shard CONTENT, never to bare URLs. Raises otherwise."""
    if not isinstance(shards, list) or not shards:
        raise ValueError("index rejected: shards must be a non-empty array")
    seen: set[str] = set()
    for i, shard in enumerate(shards):
        if not isinstance(shard, Mapping):
            raise ValueError(f"index rejected: shard {i} is not an object")
        url = shard.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError(f"index rejected: shard {i} has no url")
        if url in seen:
            raise ValueError(f"index rejected: duplicate shard url {url!r}")
        seen.add(url)
        digest = shard.get("digest")
        if not isinstance(digest, str) or not digest.startswith("sha256:") or len(digest) != 71:
            raise ValueError(
                f"index rejected: shard {url} carries no sha256 digest — a signature over "
                "an unbound url list commits the issuer to pointers, not to content"
            )
        if not isinstance(shard.get("size"), int) or shard["size"] < 0:
            raise ValueError(f"index rejected: shard {url} has no size")
    return list(shards)


def seal_index(index: Mapping[str, Any], *, private_key, kid: str, issued_at: str) -> dict:
    """Seal a sharded discovery index: bind it to its shards' content, then sign it.

    Refuses to sign an index whose shard entries are not content-bound (see
    :func:`shard_reference`), because that signature would be misleading rather than
    merely weak. Returns a new document with ``issuedAt`` and a detached JWS in
    ``signature`` covering every other member.
    """
    _assert_bound_shards(index.get("shards"))
    payload = {k: v for k, v in index.items() if k != "signature"}
    payload["issuedAt"] = issued_at
    return {**payload, "signature": _jws.sign_detached(payload, private_key, kid)}


def verify_conformance_index(
    index: Mapping[str, Any],
    jwks: dict,
    *,
    fetch_shard: Any = None,
    now: Any = None,
    max_age: Any = None,
) -> dict:
    """The reference CONSUMER for the index layer. Fail-closed (raises on any violation):

      1. Signature: the index MUST carry a detached EdDSA JWS over every other member,
         verified against the published JWKS.
      2. Binding: every shard entry MUST carry a sha256 ``digest`` and ``size``. A signed
         index of bare URLs is REJECTED, not accepted with a caveat — it commits the issuer
         to a list of pointers an intermediary can repoint under a valid signature.
      3. Freshness: ``issuedAt`` is REQUIRED when signed; with ``max_age`` an index older
         than that is rejected, so a stale index cannot be replayed indefinitely.
      4. Content (when ``fetch_shard`` is supplied): each shard is fetched and its bytes
         MUST match the signed digest and size before any entry inside it is read.

    ``fetch_shard`` maps a url to bytes; supply an SSRF-safe fetcher (see ``fetch.py``).
    Returns ``{verified, kid, issuedAt, shards, boundShards, checkedShards}``.
    """
    signature = index.get("signature")
    if not isinstance(signature, str) or not signature:
        raise ValueError("index rejected: unsigned — an unsealed index carries no commitment")
    header = _jws.read_header(signature)
    public_key = _keys.resolve_from_jwks(jwks, header.get("kid"))
    payload = {k: v for k, v in index.items() if k != "signature"}
    _jws.verify_detached(signature, payload, public_key)  # raises JwsError on tamper

    issued_at = index.get("issuedAt")
    if not isinstance(issued_at, str) or not issued_at:
        raise ValueError("index rejected: signed index has no issuedAt")
    if max_age is not None:
        from datetime import datetime, timezone

        stamped = datetime.fromisoformat(issued_at.replace("Z", "+00:00"))
        if stamped.tzinfo is None:
            stamped = stamped.replace(tzinfo=timezone.utc)
        current = now or datetime.now(timezone.utc)
        if current - stamped > max_age:
            raise ValueError(f"index rejected: issued {issued_at}, older than the accepted age")

    shards = _assert_bound_shards(index.get("shards"))

    checked = 0
    if fetch_shard is not None:
        for shard in shards:
            body = fetch_shard(shard["url"])
            if len(body) != shard["size"]:
                raise ValueError(
                    f"index rejected: shard {shard['url']} served {len(body)} bytes, "
                    f"signed size is {shard['size']}"
                )
            if _att.sha256_digest(body) != shard["digest"]:
                raise ValueError(
                    f"index rejected: shard {shard['url']} content does not match the signed digest"
                )
            checked += 1

    return {
        "verified": True,
        "kid": header.get("kid"),
        "issuedAt": issued_at,
        "shards": len(shards),
        "boundShards": len(shards),
        "checkedShards": checked,
    }

"""Agent Conformance AIR extension — third-party conformance records + the reference consumer.

TomeVault's PROPOSED extension (v0.1, draft, NOT ratified) for recording a conformance
verdict ABOUT an AI resource one does not publish, in the AIR discovery shape decided at
the ard-spec #61 meeting: the ai-catalog entry core plus flat ``@context`` / CURIE ``tv:``
extensions. This module is the reference implementation of the record shape and, crucially,
:func:`verify_conformance_record` — the consumer logic a conformant reader MUST apply.

The flat ``tv:`` grade / scan / consistency values are NON-AUTHORITATIVE discovery hints.
The only trust-bearing object is the signed attestation referenced by ``tv:attestation``.
A conformant consumer reads every value it acts on from the VERIFIED attestation predicate
and rejects any record whose flat hint disagrees — closing the substitution attack at the
layer aggregators actually read.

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

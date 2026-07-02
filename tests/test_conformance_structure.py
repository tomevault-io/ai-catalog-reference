"""Structural conformance against the published AI Catalog CDDL Schema.

No CDDL engine is available in this environment, so this encodes the
required/optional member rules from the spec's "CDDL Schema" section directly and
asserts our emitted documents obey them. It is a faithful structural check
against the published schema (AICatalog / CatalogEntry / HostInfo / Publisher /
TrustManifest / Subject / Attestation / ProvenanceLink), not a general CDDL
validator. The negative tests prove the checker actually rejects violations, so a
green run is meaningful rather than vacuous.
"""

from __future__ import annotations

import pytest

from tomevault_aicatalog import attestations, catalog, keys, manifest

SEED = bytes(range(32))


# --- the structural rules (from the spec CDDL) -------------------------------

def _require(obj: dict, key: str, typ, where: str) -> None:
    assert isinstance(obj, dict), f"{where}: not a JSON object"
    assert key in obj, f"{where}: missing required '{key}'"
    assert isinstance(obj[key], typ), f"{where}: '{key}' must be {typ.__name__}"


def _optional(obj: dict, key: str, typ, where: str) -> None:
    if key in obj:
        assert isinstance(obj[key], typ), f"{where}: '{key}' must be {typ.__name__}"


def validate_attestation(a: dict) -> None:
    _require(a, "type", str, "Attestation")
    _require(a, "uri", str, "Attestation")
    _optional(a, "digest", str, "Attestation")
    _optional(a, "size", int, "Attestation")
    _optional(a, "description", str, "Attestation")


def validate_provenance(p: dict) -> None:
    _require(p, "relation", str, "ProvenanceLink")
    _require(p, "sourceId", str, "ProvenanceLink")
    _optional(p, "sourceDigest", str, "ProvenanceLink")


def validate_subject(s: dict) -> None:
    # PR #47 Subject: mediaType + digest required, url optional.
    _require(s, "mediaType", str, "Subject")
    _require(s, "digest", str, "Subject")
    _optional(s, "url", str, "Subject")


def validate_trust_manifest(tm: dict) -> None:
    _require(tm, "identity", str, "TrustManifest")
    if "subject" in tm:
        validate_subject(tm["subject"])
    for a in tm.get("attestations", []):
        validate_attestation(a)
    for p in tm.get("provenance", []):
        validate_provenance(p)
    _optional(tm, "signature", str, "TrustManifest")
    _optional(tm, "issuedAt", str, "TrustManifest")
    _optional(tm, "metadata", dict, "TrustManifest")


def validate_publisher(p: dict) -> None:
    _require(p, "identifier", str, "Publisher")
    _require(p, "displayName", str, "Publisher")


def validate_entry(e: dict) -> None:
    _require(e, "identifier", str, "CatalogEntry")
    # `mediaType` per spec examples + ADR-0014 (the prose still says `type`; see
    # catalog.catalog_entry — we follow the examples/binding).
    _require(e, "mediaType", str, "CatalogEntry")
    assert ("url" in e) ^ ("data" in e), "CatalogEntry: exactly one of url/data"
    _optional(e, "url", str, "CatalogEntry")
    _optional(e, "displayName", str, "CatalogEntry")
    _optional(e, "version", str, "CatalogEntry")
    _optional(e, "tags", list, "CatalogEntry")
    if "publisher" in e:
        validate_publisher(e["publisher"])
    if "trustManifest" in e:
        validate_trust_manifest(e["trustManifest"])


def validate_catalog(c: dict) -> None:
    _require(c, "specVersion", str, "AICatalog")
    _require(c, "entries", list, "AICatalog")
    if "host" in c:
        _require(c["host"], "displayName", str, "HostInfo")
    _optional(c, "metadata", dict, "AICatalog")
    for e in c["entries"]:
        validate_entry(e)


# --- our emitted output obeys the rules --------------------------------------

@pytest.fixture
def signed_catalog():
    priv = keys.private_from_seed(SEED)
    pub = priv.public_key()
    kid = keys.compute_kid(pub)
    artifact = b"# our own published skill\n"
    url = "https://tomevault.io/a/skill.zip"
    mt = "application/agent-skills+zip"
    report = b'{"grade":"gold","rulesVersion":"v13"}'
    att = attestations.attestation(
        "io.tomevault.consistency-scan", "https://tomevault.io/att.json",
        digest=attestations.sha256_digest(report), size=len(report),
        description="evidence only")
    tm = manifest.build_trust_manifest(
        identity="did:web:tomevault.io", identity_type="did",
        artifact_url=url, artifact_media_type=mt, artifact_bytes=artifact,
        issued_at="2026-06-30T12:00:00Z", expires_at="2027-06-30T12:00:00Z",
        attestations=[att],
        provenance=[{"relation": "publishedFrom",
                     "sourceId": "https://github.com/tomevault/x",
                     "sourceDigest": attestations.sha256_digest(artifact)}],
        metadata={"io.tomevault.scan": {"grade": "gold"}})
    signed = manifest.sign_manifest(tm, priv, kid)
    entry = catalog.catalog_entry(
        identifier="urn:air:tomevault.io:skill:x", artifact_type=mt, url=url,
        display_name="X", version="1.0.0",
        publisher={"identifier": "did:web:tomevault.io", "displayName": "TomeVault",
                   "identityType": "did"},
        trust_manifest=signed)
    return catalog.ai_catalog(
        host_display_name="TomeVault", host_identifier="did:web:tomevault.io",
        documentation_url="https://tomevault.io/docs", entries=[entry])


def test_emitted_catalog_is_structurally_conformant(signed_catalog):
    validate_catalog(signed_catalog)  # raises AssertionError if non-conformant


# --- the checker actually rejects violations (so green is meaningful) --------

def test_rejects_missing_identifier():
    with pytest.raises(AssertionError):
        validate_entry({"mediaType": "t", "url": "u"})


def test_rejects_both_url_and_data():
    with pytest.raises(AssertionError):
        validate_entry({"identifier": "i", "mediaType": "t", "url": "u", "data": {}})


def test_rejects_manifest_without_identity():
    with pytest.raises(AssertionError):
        validate_trust_manifest({"subject": {"mediaType": "m", "digest": "sha256:x"}})


def test_rejects_subject_without_mediatype():
    with pytest.raises(AssertionError):
        validate_subject({"digest": "sha256:x"})


def test_rejects_attestation_without_uri():
    with pytest.raises(AssertionError):
        validate_attestation({"type": "io.tomevault.consistency-scan"})

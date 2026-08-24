"""Alignment with the ai-catalog spec as of head 63909bf (2026-08-20).

Three normative changes landed after this library was last published on
2026-07-14 and are each pinned here, so a regression to the pre-August shape
turns red rather than passing quietly against our own old reading:

  * Subject Binding (ADR-0019, merged 2026-08-02): the signed subject member is
    `type`, not `mediaType`, and MUST equal the containing entry's `type`.
  * Substantive members (ADR-0020, merged 2026-08-02): a Trust Manifest beyond
    `identity` MUST carry a signature, a non-empty `attestations`, a non-empty
    `provenance`, or a `trustSchema`.
  * Extensions (ADR-0017, merged 2026-07-30): custom data lives in a single
    `extensions` map keyed by URL or reverse-DNS, replacing `metadata` and
    ruling out flat prefixed members on an ai-catalog entry.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tomevault_aicatalog import attestations, catalog, conformance, keys, manifest

SEED = bytes(range(32))
ART = b"artifact bytes"
MT = "application/agent-skills+zip"
URL = "https://tomevault.io/artifacts/x.zip"
IDENT = "urn:air:tomevault.io:skill:x"
NOW = datetime(2026, 8, 24, tzinfo=timezone.utc)


def _signed() -> tuple[dict, object]:
    priv = keys.private_from_seed(SEED)
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io",
        artifact_media_type=MT,
        artifact_bytes=ART,
        artifact_url=URL,
        issued_at=NOW.isoformat().replace("+00:00", "Z"),
    )
    return manifest.sign_manifest(m, priv, kid="test-key"), priv.public_key()


def _verify(m: dict, pub, **kw):
    return manifest.verify_manifest(
        m, entry_identifier=IDENT, entry_url=URL, entry_type=MT,
        public_key=pub, fetch=lambda u: ART, now=NOW, **kw)


# --- Subject Binding: `type`, not `mediaType` --------------------------------

def test_built_subject_uses_type_and_never_mediatype():
    m, _ = _signed()
    assert m["subject"]["type"] == MT
    assert "mediaType" not in m["subject"]


def test_subject_carrying_the_old_mediatype_name_fails_verification():
    """The pre-August shape must now be REJECTED, not silently tolerated."""
    priv = keys.private_from_seed(SEED)
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io", artifact_media_type=MT,
        artifact_bytes=ART, artifact_url=URL,
        issued_at=NOW.isoformat().replace("+00:00", "Z"))
    m["subject"]["mediaType"] = m["subject"].pop("type")   # revert to the old name
    signed = manifest.sign_manifest(m, priv, kid="test-key")
    r = _verify(signed, priv.public_key())
    assert not r.ok
    assert any(c.name == "subject-type-matches-entry" and not c.passed for c in r.checks)


def test_subject_type_must_equal_the_entry_type():
    m, pub = _signed()
    r = manifest.verify_manifest(
        m, entry_identifier=IDENT, entry_url=URL,
        entry_type="application/a2a-agent-card+json",   # a DIFFERENT entry type
        public_key=pub, fetch=lambda u: ART, now=NOW)
    assert not r.ok
    assert any(c.name == "subject-type-matches-entry" and not c.passed for c in r.checks)


# --- Substantive members (ADR-0020) ------------------------------------------

@pytest.mark.parametrize("m,expected", [
    ({"identity": "did:web:tomevault.io"}, False),
    ({"identity": "x", "identityType": "did", "privacyPolicyUrl": "https://a"}, False),
    ({"identity": "x", "extensions": {"io.tomevault.scan": {"grade": "gold"}}}, False),
    ({"identity": "x", "subject": {"type": MT, "digest": "sha256:aa"},
      "issuedAt": "2026-08-24T00:00:00Z"}, False),          # unsigned subject: not substantive
    ({"identity": "x", "attestations": []}, False),
    ({"identity": "x", "provenance": []}, False),
    ({"identity": "x", "attestations": [{"type": "t", "uri": "https://a"}]}, True),
    ({"identity": "x", "provenance": [{"relation": "publishedFrom", "sourceId": "s"}]}, True),
    ({"identity": "x", "trustSchema": {"identifier": "s"}}, True),
    ({"identity": "x", "signature": "eyJ..sig"}, True),
    ("not an object", False),
])
def test_is_substantive(m, expected):
    assert manifest.is_substantive(m) is expected


def test_verify_reports_a_non_substantive_manifest():
    r = manifest.verify_manifest(
        {"identity": "did:web:tomevault.io"}, entry_identifier=IDENT, entry_url=URL,
        entry_type=MT, public_key=keys.private_from_seed(SEED).public_key(),
        fetch=lambda u: ART, now=NOW)
    assert any(c.name == "substantive-members" and not c.passed for c in r.checks)


def test_a_signed_manifest_missing_subject_is_substantive_but_unbound():
    """One defect, one failing check: the empty-manifest rule must not double-report."""
    priv = keys.private_from_seed(SEED)
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io", artifact_media_type=MT,
        artifact_bytes=ART, artifact_url=URL,
        issued_at=NOW.isoformat().replace("+00:00", "Z"))
    m.pop("subject")
    signed = manifest.sign_manifest(m, priv, kid="test-key")
    r = _verify(signed, priv.public_key())
    named = {c.name: c.passed for c in r.checks}
    assert named["substantive-members"] is True
    assert named["subject-binding"] is False


# --- Extensions (ADR-0017) ---------------------------------------------------

def test_manifest_and_catalog_carry_extensions_not_metadata():
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io", artifact_media_type=MT,
        artifact_bytes=ART, artifact_url=URL,
        issued_at=NOW.isoformat().replace("+00:00", "Z"),
        extensions={"io.tomevault.scan": {"grade": "gold"}})
    assert m["extensions"] == {"io.tomevault.scan": {"grade": "gold"}}
    assert "metadata" not in m

    doc = catalog.ai_catalog(
        host_display_name="TomeVault",
        entries=[catalog.catalog_entry(
            identifier=IDENT, artifact_type=MT, url=URL, trust_manifest=m,
            extensions={"io.tomevault.scan": {"grade": "gold"}})],
        extensions={"io.tomevault.corpus": {"records": 1}})
    assert "metadata" not in doc and "extensions" in doc
    assert doc["entries"][0]["extensions"] == {"io.tomevault.scan": {"grade": "gold"}}


def test_air_flat_curies_render_into_a_catalog_extensions_map():
    entry = {
        "identifier": IDENT, "type": MT, "url": URL,
        "tv:conformanceGrade": "bronze",
        "tv:attestation": {"type": "io.tomevault.consistency-scan", "uri": "https://a"},
    }
    ext = conformance.as_catalog_extensions(entry)
    assert list(ext) == [conformance.CATALOG_EXTENSION_KEY]
    assert ext[conformance.CATALOG_EXTENSION_KEY]["conformanceGrade"] == "bronze"
    assert "tv:conformanceGrade" not in ext[conformance.CATALOG_EXTENSION_KEY]
    assert conformance.as_catalog_extensions({"identifier": IDENT}) == {}


def test_extension_keys_are_url_or_reverse_dns():
    """ADR-0017: an extensions key MUST be a valid URL or a reverse-DNS string."""
    key = conformance.CATALOG_EXTENSION_KEY
    assert key.startswith("http") or ("." in key and ":" not in key and "/" not in key)


# --- Shard references mirror the Subject shape -------------------------------

def test_shard_reference_mirrors_subject_and_drops_mediatype():
    ref = conformance.shard_reference(url=URL, doc_bytes=b"{}", count=3)
    assert ref["type"] == conformance.SHARD_MEDIA_TYPE
    assert "mediaType" not in ref

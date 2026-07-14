"""Agent Conformance AIR extension: the reference consumer + the substitution vectors.

The load-bearing property is that the flat tv: discovery hints are non-authoritative:
a conformant consumer reads the verdict from the SIGNED attestation predicate and rejects
any record whose flat hint, attestation content-address, subject correspondence, or
consistency honesty-marker has been tampered. Only TomeVault's key produces a valid
signature, so the flat values are convenience, and the signature is truth.
"""

from __future__ import annotations

import copy

import pytest

from tomevault_aicatalog import conformance as conf
from tomevault_aicatalog import jws, keys

SEED = bytes(range(32))
PRIV = keys.private_from_seed(SEED)
KID = keys.compute_kid(PRIV.public_key())
JWKS = keys.jwks(PRIV.public_key(), KID)

UNIT = "someauthor/cool-skills/skills/gh-issues"
CONTENT = "# GH Issues Skill\nTriage issues carefully.\n"
URI = "https://tomevault.io/conformance/attestations/someauthor--cool-skills--skills-gh-issues.json"
DISCLAIMER = "TomeVault catalogs and scans this artifact as a third party. It is not the publisher."


def _signed_attestation(*, grade="gold", safe="pass", consistency=None, content=CONTENT, unit=UNIT):
    predicate = {"grade": grade, "safe": safe}
    if consistency is not None:
        predicate["consistency"] = consistency
    doc = {
        "issuer": "did:web:tomevault.io",
        "subject": {"id": unit, "digest": conf.content_digest(content)},
        "issuedAt": "2026-07-14T09:00:00Z",
        "predicateType": "io.tomevault.consistency-scan",
        "predicate": predicate,
    }
    doc["signature"] = jws.sign_detached({k: v for k, v in doc.items() if k != "signature"}, PRIV, KID)
    return doc


def _record(**kw):
    doc = _signed_attestation(**kw)
    entry = conf.build_conformance_entry(
        identifier="urn:air:io.github.someauthor:cool-skills:skills-gh-issues",
        artifact_type="text/markdown",
        url="https://github.com/someauthor/cool-skills",
        publisher={"identifier": "https://github.com/someauthor", "displayName": "someauthor", "identityType": "url"},
        attestation_document=doc,
        attestation_uri=URI,
        display_name="cool-skills",
        conformance_grade=doc["predicate"].get("grade"),
        security_scan=doc["predicate"].get("safe"),
        consistency_tier=(doc["predicate"].get("consistency") or {}).get("tier"),
        disclaimer=DISCLAIMER,
    )
    return entry, doc


def test_valid_record_returns_the_signed_verdict():
    entry, doc = _record()
    res = conf.verify_conformance_record(entry, doc, JWKS, artifact_content=CONTENT)
    assert res["verified"] is True
    assert res["grade"] == "gold" == doc["predicate"]["grade"]
    assert res["securityScan"] == "pass"
    assert res["driftState"] == conf.DRIFT_FRESH


def test_entry_is_core_plus_only_namespaced_extensions():
    entry, _ = _record()
    core = {"identifier", "type", "url", "publisher", "displayName"}
    for k in entry:
        assert k in core or k.startswith("tv:"), f"un-namespaced field: {k!r}"
    assert "trustManifest" not in entry  # never a publisher self-claim


def test_rejects_a_tampered_flat_grade():
    entry, doc = _record(grade="bronze")
    forged = copy.deepcopy(entry)
    forged["tv:conformanceGrade"] = "gold"  # lie over a genuine bronze attestation
    with pytest.raises(ValueError, match="disagrees with the signed predicate"):
        conf.verify_conformance_record(forged, doc, JWKS, artifact_content=CONTENT)


def test_rejects_a_swapped_attestation_document():
    entry, _ = _record()
    other = _signed_attestation(grade="bronze", unit="someauthor/cool-skills/skills/other")
    with pytest.raises(ValueError, match="content address"):
        conf.verify_conformance_record(entry, other, JWKS, artifact_content=CONTENT)


def test_rejects_consistency_stripped_of_its_prediction_marker():
    entry, doc = _record(consistency={"prediction": True, "tier": "silver"})
    forged = copy.deepcopy(entry)
    forged["tv:consistency"] = {"tier": "gold"}  # prediction removed -> reads as a medal
    with pytest.raises(ValueError, match="prediction: true"):
        conf.verify_conformance_record(forged, doc, JWKS, artifact_content=CONTENT)


def test_rejects_subject_url_mismatch():
    entry, doc = _record()
    forged = copy.deepcopy(entry)
    forged["url"] = "https://github.com/attacker/theirrepo"
    with pytest.raises(ValueError, match="does not match the entry url"):
        conf.verify_conformance_record(forged, doc, JWKS, artifact_content=CONTENT)


def test_tampering_the_signed_predicate_breaks_the_signature():
    from tomevault_aicatalog import attestations
    entry, doc = _record()
    doc = copy.deepcopy(doc)
    doc["predicate"]["grade"] = "gold" if doc["predicate"]["grade"] != "gold" else "bronze"
    # Re-address the entry to the tampered bytes so the BIND check passes and the
    # SIGNATURE is what rejects it (it was computed over the original predicate).
    entry = copy.deepcopy(entry)
    entry["tv:attestation"]["digest"] = attestations.sha256_digest(conf.canonical_bytes(doc))
    entry["tv:attestation"]["size"] = len(conf.canonical_bytes(doc))
    with pytest.raises(jws.JwsError):
        conf.verify_conformance_record(entry, doc, JWKS, artifact_content=CONTENT)


def test_drift_is_a_state_not_a_rejection():
    entry, doc = _record()
    res = conf.verify_conformance_record(entry, doc, JWKS, artifact_content=CONTENT + "\n# edited\n")
    assert res["verified"] is True and res["driftState"] == conf.DRIFT_DRIFTED


def test_unknown_freshness_when_no_artifact_supplied():
    entry, doc = _record()
    res = conf.verify_conformance_record(entry, doc, JWKS)  # no artifact_content
    assert res["driftState"] == conf.DRIFT_UNKNOWN


def test_served_bytes_hash_to_the_entry_digest():
    entry, doc = _record()
    from tomevault_aicatalog import attestations
    canonical = conf.canonical_bytes(doc)
    assert attestations.sha256_digest(canonical) == entry["tv:attestation"]["digest"]
    assert len(canonical) == entry["tv:attestation"]["size"]

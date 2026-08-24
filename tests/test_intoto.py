"""The standard supply-chain envelope: in-toto Statement v1 + DSSE.

The load-bearing property is that a document we emit verifies under an INDEPENDENT
implementation and that a tampered one fails CRYPTOGRAPHICALLY, not structurally. We prove
independence two ways: our own verifier (verify_envelope), and — when securesystemslib is
installed — the in-toto/TUF reference stack, which has no knowledge of TomeVault.

★ Negative-control discipline (learned the hard way 2026-07-23): securesystemslib's
Envelope.from_dict MUTATES its input, so a control that reuses a parsed dict fails with a
KeyError before the signature is ever checked, and prints as a pass while proving nothing.
Every control here starts from a pristine copy AND asserts the rejection is a verification
failure, never merely that something was raised.
"""

from __future__ import annotations

import base64
import copy
import json

import pytest

from tomevault_aicatalog import intoto, keys

SEED = bytes(range(7, 39))
PRIV = keys.private_from_seed(SEED)
KID = keys.compute_kid(PRIV.public_key())
JWKS = keys.jwks(PRIV.public_key(), KID)

ATTACKER = keys.private_from_seed(bytes(range(40, 72)))
ATTACKER_KID = keys.compute_kid(ATTACKER.public_key())


def _scan_doc():
    return {
        "issuer": "did:web:tomevault.io",
        "subject": {
            "id": "someauthor/cool-skills/CLAUDE.md",
            "digest": "sha256:" + "ab" * 32,
        },
        "issuedAt": "2026-07-23T09:00:00+00:00",
        "predicateType": "io.tomevault.consistency-scan",
        "predicate": {"grade": "silver", "safe": "pass"},
    }


def _cert_doc():
    return {
        "issuer": "did:web:tomevault.io",
        "subject": {
            "id": "urn:tomevault:cert:acme-2026",
            "digest": "sha256:" + "cd" * 32,
            "artifacts": [
                {"role": "CLAUDE.md", "digest": "sha256:" + "11" * 32},
                {"role": "AGENTS.md", "digest": "sha256:" + "22" * 32},
            ],
        },
        "issuedAt": "2026-07-23T09:00:00+00:00",
        "predicateType": "io.tomevault.tome-standard-certificate",
        "predicate": {"verdict": {"grade": "gold"}, "attester": {"name": "Acme Agency"}},
    }


# --- conversion --------------------------------------------------------------


def test_scan_maps_to_single_subject_statement():
    stmt = intoto.to_statement(_scan_doc())
    assert stmt["_type"] == intoto.STATEMENT_TYPE
    assert stmt["predicateType"] == "https://tomevault.io/attestation/consistency-scan/v1"
    assert stmt["subject"] == [
        {"name": "someauthor/cool-skills/CLAUDE.md", "digest": {"sha256": "ab" * 32}}
    ]


def test_certificate_maps_to_multi_subject_statement():
    """The commercial document is the better fit: one subject per artifact plus the set."""
    stmt = intoto.to_statement(_cert_doc())
    names = [s["name"] for s in stmt["subject"]]
    assert names == ["urn:tomevault:cert:acme-2026", "CLAUDE.md", "AGENTS.md"]
    assert stmt["subject"][1]["digest"] == {"sha256": "11" * 32}


def test_issuer_and_issuedat_preserved_in_predicate():
    stmt = intoto.to_statement(_scan_doc())
    assert stmt["predicate"]["issuer"] == "did:web:tomevault.io"
    assert stmt["predicate"]["issuedAt"] == "2026-07-23T09:00:00+00:00"


def test_unmapped_predicate_type_is_rejected():
    doc = _scan_doc()
    doc["predicateType"] = "io.tomevault.something-new"
    with pytest.raises(intoto.EnvelopeError, match="no in-toto predicate URI"):
        intoto.to_statement(doc)


def test_conversion_refuses_to_clobber_an_existing_issuer_key():
    doc = _scan_doc()
    doc["predicate"]["issuer"] = "someone-else"
    with pytest.raises(intoto.EnvelopeError, match="already carries issuer"):
        intoto.to_statement(doc)


def test_bad_digest_string_is_rejected():
    doc = _scan_doc()
    doc["subject"]["digest"] = "deadbeef"  # no algo prefix
    with pytest.raises(intoto.EnvelopeError, match="algo-prefixed digest"):
        intoto.to_statement(doc)


# --- round trip through our own verifier -------------------------------------


def test_sign_and_verify_roundtrip():
    env = intoto.sign_statement_from_tv(_scan_doc(), PRIV, KID)
    assert env["payloadType"] == intoto.DSSE_PAYLOAD_TYPE
    stmt = intoto.verify_envelope(env, JWKS)
    assert stmt["subject"][0]["name"] == "someauthor/cool-skills/CLAUDE.md"
    assert stmt["predicate"]["grade"] == "silver"


def test_payload_is_byte_stable():
    a = intoto.build_envelope(intoto.to_statement(_scan_doc()), PRIV, KID)["payload"]
    b = intoto.build_envelope(intoto.to_statement(_scan_doc()), PRIV, KID)["payload"]
    assert a == b


# --- negative controls, each from a pristine copy ----------------------------


def _pristine_env():
    return json.dumps(intoto.sign_statement_from_tv(_scan_doc(), PRIV, KID))


def test_tampered_payload_fails_cryptographically():
    env = json.loads(_pristine_env())
    stmt = json.loads(base64.b64decode(env["payload"]))
    stmt["predicate"]["grade"] = "gold"  # silver -> gold
    env["payload"] = base64.b64encode(
        json.dumps(stmt, separators=(",", ":"), sort_keys=True).encode()
    ).decode()
    with pytest.raises(intoto.EnvelopeError, match="no signature verified"):
        intoto.verify_envelope(env, JWKS)


def test_wrong_payload_type_fails():
    env = json.loads(_pristine_env())
    env["payloadType"] = "application/json"  # PAE differs -> signature no longer matches
    with pytest.raises(intoto.EnvelopeError, match="no signature verified"):
        intoto.verify_envelope(env, JWKS)


def test_flipped_signature_bit_fails():
    env = json.loads(_pristine_env())
    raw = bytearray(base64.b64decode(env["signatures"][0]["sig"]))
    raw[0] ^= 1
    env["signatures"][0]["sig"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(intoto.EnvelopeError, match="no signature verified"):
        intoto.verify_envelope(env, JWKS)


def test_foreign_key_fails():
    env = json.loads(_pristine_env())
    # Sign the same statement with the attacker key but keep OUR kid on the entry, so the
    # verifier resolves our published key and the attacker signature fails against it.
    stmt = json.loads(base64.b64decode(env["payload"]))
    forged = intoto.build_envelope(stmt, ATTACKER, KID)
    with pytest.raises(intoto.EnvelopeError, match="no signature verified"):
        intoto.verify_envelope(forged, JWKS)


def test_unknown_kid_is_rejected():
    env = json.loads(_pristine_env())
    env["signatures"][0]["keyid"] = "0000000000000000"
    with pytest.raises(intoto.EnvelopeError, match="no signature verified"):
        intoto.verify_envelope(env, JWKS)


def test_malformed_envelope_is_rejected_not_crashed():
    for bad in ({}, {"payloadType": "x"}, {"payloadType": "x", "payload": "!!"}):
        with pytest.raises(intoto.EnvelopeError):
            intoto.verify_envelope(bad, JWKS)


# --- independent cross-check (securesystemslib), skipped if absent -----------


@pytest.mark.parametrize("doc_fn", [_scan_doc, _cert_doc])
def test_independent_implementation_verifies(doc_fn):
    sslib = pytest.importorskip("securesystemslib.dsse")
    from securesystemslib.signer import SSlibKey

    env = intoto.sign_statement_from_tv(doc_fn(), PRIV, KID)
    sslib_key = SSlibKey.from_crypto(PRIV.public_key(), keyid=KID)
    accepted = sslib.Envelope.from_dict(copy.deepcopy(env)).verify([sslib_key], threshold=1)
    assert len(accepted) == 1


def test_independent_implementation_rejects_tamper():
    sslib = pytest.importorskip("securesystemslib.dsse")
    from securesystemslib.signer import SSlibKey

    env = intoto.sign_statement_from_tv(_scan_doc(), PRIV, KID)
    stmt = json.loads(base64.b64decode(env["payload"]))
    stmt["predicate"]["grade"] = "gold"
    env["payload"] = base64.b64encode(
        json.dumps(stmt, separators=(",", ":"), sort_keys=True).encode()
    ).decode()
    sslib_key = SSlibKey.from_crypto(PRIV.public_key(), keyid=KID)
    # from_dict MUTATES; deepcopy so the assertion is about crypto, not structure.
    with pytest.raises(Exception) as exc:
        sslib.Envelope.from_dict(copy.deepcopy(env)).verify([sslib_key], threshold=1)
    assert "Verification" in type(exc.value).__name__ or "Signature" in type(exc.value).__name__

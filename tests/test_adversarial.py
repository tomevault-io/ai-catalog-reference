"""Adversarial test suite for the AI Catalog Trust Manifest reference impl.

Encodes the JWS / crypto / manifest attack classes a hostile reviewer (or a
real attacker) would throw at a Level 3 verifier. Every test asserts the attack
is REJECTED — these are the hardening guarantees, not happy-path coverage.

Run: python -m pytest tests/test_adversarial.py -q   (from the package root)
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from tomevault_aicatalog import jws, keys, manifest
from tomevault_aicatalog.attestations import sha256_digest
from tomevault_aicatalog.jws import b64url_encode

SEED = bytes(range(32))
NOW = datetime(2026, 7, 1, tzinfo=timezone.utc)
ARTIFACT = b"# legit skill\n"
URL = "https://tomevault.io/a/skill.zip"
MT = "application/agent-skills+zip"
IDENTIFIER = "urn:air:tomevault.io:skill:a"


@pytest.fixture
def kp():
    priv = keys.private_from_seed(SEED)
    return priv, priv.public_key(), keys.compute_kid(priv.public_key())


@pytest.fixture
def signed_manifest(kp):
    priv, pub, kid = kp
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io", artifact_url=URL, artifact_media_type=MT,
        artifact_bytes=ARTIFACT, issued_at="2026-06-30T12:00:00Z")
    return manifest.sign_manifest(m, priv, kid)


def _verify(m, pub, fetch=lambda u: ARTIFACT):
    return manifest.verify_manifest(
        m, entry_identifier=IDENTIFIER, entry_url=URL, entry_type=MT,
        public_key=pub, fetch=fetch, now=NOW)


def _swap_signature(compact: str, new_sig_b64: str) -> str:
    head, _mid, _sig = compact.split(".")
    return f"{head}..{new_sig_b64}"


def _forge_header(header: dict, sig_b64: str) -> str:
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    return f"{h}..{sig_b64}"


# --- JWS algorithm attacks ---------------------------------------------------

def test_alg_none_rejected(kp):
    priv, pub, kid = kp
    with pytest.raises(jws.JwsError):
        jws.verify_detached(_forge_header({"alg": "none"}, ""), {"x": 1}, pub)


def test_hmac_key_confusion_rejected(kp):
    """HS256 (symmetric) must be refused before any verify — classic confusion."""
    priv, pub, kid = kp
    with pytest.raises(jws.JwsError):
        jws.verify_detached(_forge_header({"alg": "HS256"}, "QUFB"), {"x": 1}, pub)


def test_permitted_but_unimplemented_alg_rejected(kp):
    """ES256 is on the allowlist but we only implement EdDSA — must still reject."""
    priv, pub, kid = kp
    with pytest.raises(jws.JwsError):
        jws.verify_detached(_forge_header({"alg": "ES256"}, "QUFB"), {"x": 1}, pub)


def test_crit_header_rejected(kp):
    priv, pub, kid = kp
    with pytest.raises(jws.JwsError):
        jws.verify_detached(
            _forge_header({"alg": "EdDSA", "crit": ["b64"], "b64": False}, "QUFB"),
            {"x": 1}, pub)


# --- JWS structural attacks --------------------------------------------------

def test_non_object_header_rejected(kp):
    priv, pub, kid = kp
    header_b64 = b64url_encode(b'"just-a-string"')
    with pytest.raises(jws.JwsError):
        jws.verify_detached(f"{header_b64}..QUFB", {"x": 1}, pub)


def test_attached_payload_rejected(kp):
    """A non-detached token (payload in the middle segment) must be refused."""
    priv, pub, kid = kp
    with pytest.raises(jws.JwsError):
        jws.verify_detached("aGVhZGVy.cGF5bG9hZA.c2ln", {"x": 1}, pub)


def test_wrong_segment_count_rejected(kp):
    priv, pub, kid = kp
    for bad in ("a.b", "a.b.c.d", "onlyone", ""):
        with pytest.raises(jws.JwsError):
            jws.verify_detached(bad, {"x": 1}, pub)


def test_malformed_signature_base64_rejected(kp):
    priv, pub, kid = kp
    with pytest.raises(jws.JwsError):
        jws.verify_detached(_forge_header({"alg": "EdDSA"}, "!!!not-base64!!!"), {"x": 1}, pub)


def test_empty_signature_rejected(kp):
    priv, pub, kid = kp
    with pytest.raises(jws.JwsError):
        jws.verify_detached(_forge_header({"alg": "EdDSA"}, ""), {"x": 1}, pub)


# --- Tamper / forgery --------------------------------------------------------

def test_payload_tamper_rejected(signed_manifest, kp):
    priv, pub, kid = kp
    tampered = dict(signed_manifest)
    tampered["identity"] = "did:web:attacker.example"
    r = _verify(tampered, pub)
    assert not r.ok  # both signature and identity-alignment fail


def test_header_tamper_rejected(signed_manifest, kp):
    """Swap the kid in the protected header but keep the signature -> invalid."""
    priv, pub, kid = kp
    forged_sig = signed_manifest["signature"].split(".")[2]
    tampered = dict(signed_manifest)
    tampered["signature"] = _forge_header({"alg": "EdDSA", "kid": "deadbeefdeadbeef"}, forged_sig)
    payload = {k: v for k, v in tampered.items() if k != "signature"}
    with pytest.raises(jws.JwsError):
        jws.verify_detached(tampered["signature"], payload, pub)


def test_signature_bitflip_rejected(signed_manifest, kp):
    priv, pub, kid = kp
    head, _m, sig = signed_manifest["signature"].split(".")
    flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
    tampered = dict(signed_manifest, signature=f"{head}..{flipped}")
    payload = {k: v for k, v in tampered.items() if k != "signature"}
    with pytest.raises(jws.JwsError):
        jws.verify_detached(tampered["signature"], payload, pub)


def test_wrong_key_rejected(signed_manifest):
    other_pub = keys.private_from_seed(bytes(range(1, 33))).public_key()
    r = _verify(signed_manifest, other_pub)
    assert not r.ok


# --- JCS determinism (positive: reordering must NOT break verification) ------

def test_key_reorder_still_verifies(signed_manifest, kp):
    priv, pub, kid = kp
    reordered = {k: signed_manifest[k] for k in reversed(list(signed_manifest))}
    r = _verify(reordered, pub)
    assert r.ok, r.summary()


# --- Digest / subject-binding attacks ----------------------------------------

def test_weak_digest_algorithm_rejected(kp):
    priv, pub, kid = kp
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io", artifact_url=URL, artifact_media_type=MT,
        artifact_bytes=ARTIFACT, issued_at="2026-06-30T12:00:00Z")
    # Downgrade the (signed) digest to sha1 and re-sign so the signature is valid:
    import hashlib
    m["subject"]["digest"] = "sha1:" + hashlib.sha1(ARTIFACT).hexdigest()
    signed = manifest.sign_manifest(m, priv, kid)
    r = _verify(signed, pub)
    assert not r.ok
    assert any(c.name == "subject-digest-algorithm" and not c.passed for c in r.checks)


def test_uppercase_hex_digest_still_matches(kp):
    priv, pub, kid = kp
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io", artifact_url=URL, artifact_media_type=MT,
        artifact_bytes=ARTIFACT, issued_at="2026-06-30T12:00:00Z")
    m["subject"]["digest"] = sha256_digest(ARTIFACT).upper().replace("SHA256", "sha256")
    signed = manifest.sign_manifest(m, priv, kid)
    r = _verify(signed, pub)
    assert r.ok, r.summary()


def test_substitution_swap_rejected(signed_manifest, kp):
    priv, pub, kid = kp
    r = _verify(signed_manifest, pub, fetch=lambda u: b"malicious swapped bytes")
    assert not r.ok


def test_subject_url_mismatch_still_rejected(kp):
    """subject.url is optional (ADR-0014), but WHEN present it MUST equal the
    catalog entry url — a signed url pointing elsewhere is still a hard fail."""
    priv, pub, kid = kp
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io",
        artifact_url="https://tomevault.io/a/other.zip",  # != entry URL
        artifact_media_type=MT, artifact_bytes=ARTIFACT,
        issued_at="2026-06-30T12:00:00Z")
    signed = manifest.sign_manifest(m, priv, kid)
    r = _verify(signed, pub)  # entry_url=URL, digest/mediaType still match
    assert not r.ok
    assert any(c.name == "subject-url-matches-entry" and not c.passed for c in r.checks)


def test_subject_url_absent_is_accepted(kp):
    """ADR-0014: an absent subject.url is skipped, not failed. The digest binding
    still holds, so a url-less-but-digest-matching manifest verifies clean."""
    priv, pub, kid = kp
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io", artifact_url=URL, artifact_media_type=MT,
        artifact_bytes=ARTIFACT, issued_at="2026-06-30T12:00:00Z")
    del m["subject"]["url"]  # sign the subject WITHOUT a url
    signed = manifest.sign_manifest(m, priv, kid)
    r = _verify(signed, pub)
    assert r.ok, r.summary()
    # The url check must be skipped entirely, not recorded as a pass or a fail.
    assert not any(c.name == "subject-url-matches-entry" for c in r.checks)


def test_builder_omits_subject_url_when_not_given(kp):
    """The BUILDER must be able to produce a url-less subject, not just the verifier
    tolerate one. This is what lets us attest a confidential or delivered artifact
    that has no fetchable url. Previously artifact_url was required and callers had
    to delete the key after the fact."""
    priv, pub, kid = kp
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io", artifact_media_type=MT,
        artifact_bytes=ARTIFACT, issued_at="2026-06-30T12:00:00Z")
    assert "url" not in m["subject"]
    assert m["subject"]["mediaType"] == MT
    assert m["subject"]["digest"].startswith("sha256:")
    # And it must survive the round trip: signed, then verified against an entry.
    signed = manifest.sign_manifest(m, priv, kid)
    r = _verify(signed, pub)
    assert r.ok, r.summary()
    assert not any(c.name == "subject-url-matches-entry" for c in r.checks)


def test_builder_still_binds_url_when_given(kp):
    """Guard the other direction: making artifact_url optional must not make it
    inert. When supplied it still lands in the signed subject and is still checked."""
    priv, pub, kid = kp
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io", artifact_url=URL, artifact_media_type=MT,
        artifact_bytes=ARTIFACT, issued_at="2026-06-30T12:00:00Z")
    assert m["subject"]["url"] == URL
    signed = manifest.sign_manifest(m, priv, kid)
    r = _verify(signed, pub)
    assert r.ok, r.summary()
    assert any(c.name == "subject-url-matches-entry" and c.passed for c in r.checks)


# --- Identity anchoring attacks ----------------------------------------------

def test_subdomain_identity_rejected(kp):
    priv, pub, kid = kp
    m = manifest.build_trust_manifest(
        identity="did:web:evil.tomevault.io", artifact_url=URL, artifact_media_type=MT,
        artifact_bytes=ARTIFACT, issued_at="2026-06-30T12:00:00Z")
    signed = manifest.sign_manifest(m, priv, kid)
    r = _verify(signed, pub)
    assert not r.ok
    assert any(c.name == "identity-domain-alignment" and not c.passed for c in r.checks)


def test_non_urn_identifier_rejected(signed_manifest):
    pub = keys.private_from_seed(SEED).public_key()
    r = manifest.verify_manifest(
        signed_manifest, entry_identifier="not-a-urn", entry_url=URL, entry_type=MT,
        public_key=pub, fetch=lambda u: ARTIFACT, now=NOW)
    assert not r.ok


# --- JWK resolution attacks --------------------------------------------------

def test_jwk_for_encryption_rejected(kp):
    priv, pub, kid = kp
    jwk = keys.public_jwk(pub, kid)
    jwk["use"] = "enc"
    with pytest.raises(ValueError):
        keys.public_from_jwk(jwk)


def test_jwk_wrong_alg_rejected(kp):
    priv, pub, kid = kp
    jwk = keys.public_jwk(pub, kid)
    jwk["alg"] = "ECDH-ES"
    with pytest.raises(ValueError):
        keys.public_from_jwk(jwk)


def test_jwk_unknown_kid_rejected(kp):
    priv, pub, kid = kp
    with pytest.raises(KeyError):
        keys.resolve_from_jwks(keys.jwks(pub, kid), "deadbeefdeadbeef")


# --- Red-team regressions: verify_manifest must FAIL, never crash ------------

@pytest.mark.parametrize("bad", [
    {"identity": ["not", "a", "string"], "signature": "x..y"},
    {"identity": "did:web:tomevault.io", "subject": "a-string", "signature": "x..y"},
    {"identity": "did:web:tomevault.io", "issuedAt": 12345, "signature": "x..y"},
    {"identity": "did:web:tomevault.io", "expiresAt": {"a": 1}, "signature": "x..y"},
    "not-a-dict",
    123,
    None,
])
def test_hostile_input_returns_fail_not_crash(bad, kp):
    priv, pub, kid = kp
    r = _verify(bad, pub)  # must return, not raise
    assert not r.ok


def test_jcs_poison_integer_rejected(kp):
    """An out-of-JCS-range integer must fail closed (canonicalization runs before
    the crypto check), not crash the verifier."""
    priv, pub, kid = kp
    poison = {"identity": "did:web:tomevault.io", "issuedAt": "2026-06-30T12:00:00Z",
              "n": 2 ** 53,
              "signature": _forge_header({"alg": "EdDSA", "kid": kid}, "QUFB")}
    r = _verify(poison, pub)
    assert not r.ok


def test_dns_scheme_identity_rejected(kp):
    """dns://evil.com/tomevault.io must not be read as authority tomevault.io."""
    priv, pub, kid = kp
    m = manifest.build_trust_manifest(
        identity="dns://evil.com/tomevault.io", artifact_url=URL, artifact_media_type=MT,
        artifact_bytes=ARTIFACT, issued_at="2026-06-30T12:00:00Z")
    signed = manifest.sign_manifest(m, priv, kid)
    r = _verify(signed, pub)
    assert not r.ok
    assert any(c.name == "identity-domain-alignment" and not c.passed for c in r.checks)


def test_didweb_with_port_does_not_align_with_apex(kp):
    priv, pub, kid = kp
    m = manifest.build_trust_manifest(
        identity="did:web:tomevault.io%3A8443", artifact_url=URL, artifact_media_type=MT,
        artifact_bytes=ARTIFACT, issued_at="2026-06-30T12:00:00Z")
    signed = manifest.sign_manifest(m, priv, kid)
    r = _verify(signed, pub)  # entry publisher is bare tomevault.io
    assert not r.ok
    assert any(c.name == "identity-domain-alignment" and not c.passed for c in r.checks)


def test_max_age_clamp_rejects_old_manifest(signed_manifest, kp):
    from datetime import timedelta
    priv, pub, kid = kp
    r = manifest.verify_manifest(
        signed_manifest, entry_identifier=IDENTIFIER, entry_url=URL, entry_type=MT,
        public_key=pub, fetch=lambda u: ARTIFACT, now=NOW, max_age=timedelta(hours=1))
    assert not r.ok
    assert any(c.name == "freshness-max-age" and not c.passed for c in r.checks)

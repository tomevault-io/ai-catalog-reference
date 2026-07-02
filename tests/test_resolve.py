"""Tests for identity -> key resolution (did:web on github.io + https JWKS).

Covers the GitHub-anchored, self-owned identity path: a domainless publisher's key
resolves from a document at *their own* origin. Adversarial cases ensure a fetched
document cannot claim a different identity, a wrong/absent key is rejected, and an
unresolvable identity fails closed rather than crashing.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from tomevault_aicatalog import keys, manifest, resolve
from tomevault_aicatalog.keys import raw_public_bytes

SEED = bytes(range(32))
NOW = datetime(2026, 7, 1, tzinfo=timezone.utc)
ARTIFACT = b"# skill\n"
MT = "application/agent-skills+zip"


@pytest.fixture
def kp():
    priv = keys.private_from_seed(SEED)
    pub = priv.public_key()
    return priv, pub, keys.compute_kid(pub)


def did_document(identity: str, pub, kid: str) -> dict:
    return {
        "id": identity,
        "verificationMethod": [{
            "id": f"{identity}#{kid}",
            "type": "JsonWebKey2020",
            "controller": identity,
            "publicKeyJwk": keys.public_jwk(pub, kid),
        }],
    }


def fetcher(mapping: dict):
    def _f(url: str) -> bytes:
        if url not in mapping:
            raise KeyError(f"not served: {url}")
        v = mapping[url]
        return v if isinstance(v, bytes) else json.dumps(v).encode()
    return _f


# --- URL transform -----------------------------------------------------------

def test_did_web_to_url_apex():
    assert resolve.did_web_to_url("did:web:alice.github.io") \
        == "https://alice.github.io/.well-known/did.json"


def test_did_web_to_url_path_form_skips_well_known():
    assert resolve.did_web_to_url("did:web:alice.github.io:tome") \
        == "https://alice.github.io/tome/did.json"


# --- resolution --------------------------------------------------------------

def test_resolve_did_web(kp):
    priv, pub, kid = kp
    identity = "did:web:alice.github.io"
    f = fetcher({"https://alice.github.io/.well-known/did.json": did_document(identity, pub, kid)})
    key = resolve.resolve_key(identity, kid, fetch=f)
    assert raw_public_bytes(key) == raw_public_bytes(pub)


def test_resolve_https_jwks(kp):
    priv, pub, kid = kp
    identity = "https://alice.github.io/.well-known/jwks.json"
    f = fetcher({identity: keys.jwks(pub, kid)})
    key = resolve.resolve_key(identity, kid, fetch=f)
    assert raw_public_bytes(key) == raw_public_bytes(pub)


def test_did_document_claiming_other_identity_rejected(kp):
    priv, pub, kid = kp
    identity = "did:web:alice.github.io"
    forged = did_document("did:web:evil.github.io", pub, kid)  # served at alice's URL
    f = fetcher({"https://alice.github.io/.well-known/did.json": forged})
    with pytest.raises(resolve.ResolutionError):
        resolve.resolve_key(identity, kid, fetch=f)


def test_did_document_without_matching_kid_rejected(kp):
    priv, pub, kid = kp
    identity = "did:web:alice.github.io"
    doc = did_document(identity, pub, "someotherkid0001")
    f = fetcher({"https://alice.github.io/.well-known/did.json": doc})
    with pytest.raises(resolve.ResolutionError):
        resolve.resolve_key(identity, kid, fetch=f)


def test_unsupported_scheme_rejected(kp):
    _priv, _pub, kid = kp
    with pytest.raises(resolve.ResolutionError):
        resolve.resolve_key("spiffe://example.org/x", kid, fetch=fetcher({}))


# --- online verification -----------------------------------------------------

def _signed_manifest(priv, pub, kid, identity, url):
    m = manifest.build_trust_manifest(
        identity=identity, artifact_url=url, artifact_media_type=MT,
        artifact_bytes=ARTIFACT, issued_at="2026-06-30T12:00:00Z")
    return manifest.sign_manifest(m, priv, kid)


def test_verify_manifest_online_happy(kp):
    priv, pub, kid = kp
    identity = "did:web:alice.github.io"
    url = "https://alice.github.io/skill.zip"
    signed = _signed_manifest(priv, pub, kid, identity, url)
    f = fetcher({
        "https://alice.github.io/.well-known/did.json": did_document(identity, pub, kid),
        url: ARTIFACT,
    })
    r = resolve.verify_manifest_online(
        signed, entry_identifier="urn:air:alice.github.io:skill:x",
        entry_url=url, entry_type=MT, fetch=f, now=NOW)
    assert r.ok, r.summary()


def test_verify_manifest_online_identity_misalignment_still_fails(kp):
    priv, pub, kid = kp
    identity = "did:web:alice.github.io"
    url = "https://alice.github.io/skill.zip"
    signed = _signed_manifest(priv, pub, kid, identity, url)
    f = fetcher({
        "https://alice.github.io/.well-known/did.json": did_document(identity, pub, kid),
        url: ARTIFACT,
    })
    # Entry publisher is bob.github.io: the key resolves and the signature is valid,
    # but alignment must still reject alice's identity on bob's entry.
    r = resolve.verify_manifest_online(
        signed, entry_identifier="urn:air:bob.github.io:skill:x",
        entry_url=url, entry_type=MT, fetch=f, now=NOW)
    assert not r.ok
    assert any(c.name == "identity-domain-alignment" and not c.passed for c in r.checks)


def test_verify_manifest_online_unresolvable_is_structured_fail(kp):
    priv, pub, kid = kp
    identity = "did:web:alice.github.io"
    url = "https://alice.github.io/skill.zip"
    signed = _signed_manifest(priv, pub, kid, identity, url)
    f = fetcher({url: ARTIFACT})  # DID document not served
    r = resolve.verify_manifest_online(
        signed, entry_identifier="urn:air:alice.github.io:skill:x",
        entry_url=url, entry_type=MT, fetch=f, now=NOW)
    assert not r.ok
    assert any(c.name == "key-resolution" and not c.passed for c in r.checks)

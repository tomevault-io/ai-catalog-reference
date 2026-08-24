"""The index layer: a signed catalogue index must commit to shard CONTENT, not to urls.

A real catalogue is sharded, so the substitution attack ADR-0009 describes reappears one
level up: sign a list of urls and an intermediary repoints a url, serves whatever it likes,
and the index signature still verifies. These vectors run that attack and show it defeated
by carrying ADR-0019's `subject` shape (url / type / digest) on every shard entry.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest

from tomevault_aicatalog import conformance as conf
from tomevault_aicatalog import jws, keys

SEED = bytes(range(1, 33))
PRIV = keys.private_from_seed(SEED)
KID = keys.compute_kid(PRIV.public_key())
JWKS = keys.jwks(PRIV.public_key(), KID)

ATTACKER = keys.private_from_seed(bytes(range(32, 64)))

ISSUED = "2026-07-23T09:00:00+00:00"
SHARD_0 = b'{"specVersion":"1.0","entries":[{"identifier":"urn:air:io.github.a:b:c"}]}'
SHARD_1 = b'{"specVersion":"1.0","entries":[{"identifier":"urn:air:io.github.d:e:f"}]}'
URL_0 = "https://tomevault.io/conformance/shards/0.json"
URL_1 = "https://tomevault.io/conformance/shards/1.json"


def _index(*, bound=True):
    shards = (
        [
            conf.shard_reference(url=URL_0, doc_bytes=SHARD_0, count=1),
            conf.shard_reference(url=URL_1, doc_bytes=SHARD_1, count=1),
        ]
        if bound
        else [{"url": URL_0, "count": 1}, {"url": URL_1, "count": 1}]
    )
    return {
        "specVersion": "1.0",
        "host": {"identifier": "did:web:tomevault.io"},
        "tv:records": 2,
        "shardBaseUrl": "https://tomevault.io/conformance/shards",
        "shards": shards,
    }


def _sealed(**kw):
    return conf.seal_index(_index(**kw), private_key=PRIV, kid=KID, issued_at=ISSUED)


def _serve(swapped=None):
    store = {URL_0: SHARD_0, URL_1: SHARD_1}
    if swapped:
        store.update(swapped)
    return lambda url: store[url]


# --- the happy path -------------------------------------------------------------------


def test_sealed_index_verifies_and_binds_every_shard():
    res = conf.verify_conformance_index(_sealed(), JWKS, fetch_shard=_serve())
    assert res["verified"] is True
    assert res["shards"] == res["boundShards"] == res["checkedShards"] == 2
    assert res["kid"] == KID


def test_seal_adds_issued_at_to_the_signed_payload():
    sealed = _sealed()
    assert sealed["issuedAt"] == ISSUED
    tampered = copy.deepcopy(sealed)
    tampered["issuedAt"] = "2026-07-24T09:00:00+00:00"
    with pytest.raises(jws.JwsError):
        conf.verify_conformance_index(tampered, JWKS)


# --- the attack this layer exists to stop ---------------------------------------------


def test_substituted_shard_content_is_rejected_under_a_valid_signature():
    """The whole point: the index signature still verifies, the swap does not survive."""
    sealed = _sealed()
    # Padded to the exact byte length of the real shard, so `size` cannot be what catches
    # the swap and the digest has to do the work.
    prefix = b'{"specVersion":"1.0","entries":[{"identifier":"urn:air:evil:pkg:'
    suffix = b'"}]}'
    hostile = prefix + b"x" * (len(SHARD_0) - len(prefix) - len(suffix)) + suffix
    assert len(hostile) == len(SHARD_0), "size-preserving swap, so only the digest can catch it"
    with pytest.raises(ValueError, match="does not match the signed digest"):
        conf.verify_conformance_index(sealed, JWKS, fetch_shard=_serve({URL_0: hostile}))


def test_same_swap_succeeds_when_the_index_only_lists_urls():
    """Pre-binding behaviour, demonstrated rather than asserted: an index of bare urls
    carries a valid signature over pointers, so the consumer has nothing to check the
    served bytes against. The verifier refuses to report that as a pass."""
    unbound = _index(bound=False)
    unbound["issuedAt"] = ISSUED
    unbound["signature"] = jws.sign_detached(unbound, PRIV, KID)
    header = jws.read_header(unbound["signature"])
    jws.verify_detached(
        unbound["signature"],
        {k: v for k, v in unbound.items() if k != "signature"},
        keys.resolve_from_jwks(JWKS, header["kid"]),
    )  # the signature itself is entirely valid
    with pytest.raises(ValueError, match="commits the issuer to pointers"):
        conf.verify_conformance_index(unbound, JWKS, fetch_shard=_serve())


def test_signer_refuses_to_seal_an_unbound_index():
    with pytest.raises(ValueError, match="commits the issuer to pointers"):
        conf.seal_index(_index(bound=False), private_key=PRIV, kid=KID, issued_at=ISSUED)


def test_truncated_shard_is_rejected_on_size_before_digest():
    sealed = _sealed()
    with pytest.raises(ValueError, match="signed size is"):
        conf.verify_conformance_index(sealed, JWKS, fetch_shard=_serve({URL_0: SHARD_0[:-1]}))


# --- forgery, tamper, replay ----------------------------------------------------------


def test_index_signed_by_another_key_is_rejected():
    forged = conf.seal_index(_index(), private_key=ATTACKER, kid=KID, issued_at=ISSUED)
    with pytest.raises(jws.JwsError):
        conf.verify_conformance_index(forged, JWKS, fetch_shard=_serve())


def test_added_shard_invalidates_the_index():
    sealed = _sealed()
    sealed["shards"].append(
        conf.shard_reference(url="https://tomevault.io/conformance/shards/2.json",
                             doc_bytes=b"{}", count=0)
    )
    with pytest.raises(jws.JwsError):
        conf.verify_conformance_index(sealed, JWKS)


def test_unsigned_index_is_rejected_not_downgraded():
    bare = _index()
    with pytest.raises(ValueError, match="unsigned"):
        conf.verify_conformance_index(bare, JWKS)


def test_stale_index_is_rejected_when_a_max_age_is_set():
    sealed = _sealed()
    now = datetime(2026, 7, 25, 9, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="older than the accepted age"):
        conf.verify_conformance_index(sealed, JWKS, now=now, max_age=timedelta(days=1))
    res = conf.verify_conformance_index(sealed, JWKS, now=now, max_age=timedelta(days=3))
    assert res["verified"] is True


def test_duplicate_shard_url_is_rejected():
    idx = _index()
    idx["shards"][1] = dict(idx["shards"][0])
    with pytest.raises(ValueError, match="duplicate shard url"):
        conf.seal_index(idx, private_key=PRIV, kid=KID, issued_at=ISSUED)


def test_digest_must_be_a_real_sha256():
    idx = _index()
    idx["shards"][0]["digest"] = "sha256:deadbeef"
    with pytest.raises(ValueError, match="no sha256 digest"):
        conf.seal_index(idx, private_key=PRIV, kid=KID, issued_at=ISSUED)

"""Standard supply-chain envelope: in-toto Statement v1 inside a DSSE envelope.

A TomeVault attestation carries the same information a supply-chain attestation does —
who issued it, the exact bytes it is about, the claim, a signature — but arranged in our
own shape and wrapped in a detached JWS. This module re-expresses that same signed content
in the envelope the wider ecosystem already reads: an
[in-toto Statement v1](https://in-toto.io/Statement/v1) payload inside a
[DSSE](https://github.com/secure-systems-lab/dsse) envelope. The point is that a consumer
holding an off-the-shelf verifier (cosign, the in-toto/TUF reference stack) can check a
TomeVault claim against our published key with no TomeVault code.

Neither envelope is privileged. Both are signed with the same Ed25519 key over the same
content digest, so they cannot disagree about what was checked. This module is additive:
it never touches the TomeVault-envelope path.

DELIBERATE INDEPENDENCE. The DSSE Pre-Authentication Encoding (PAE) is implemented here
from the spec text, not by importing a DSSE library, so that our emitter and any
third-party verifier remain genuinely independent implementations of the same wire format.
That is what makes "an outside tool verifies our record" evidence rather than a tautology.

WHY DSSE AND NOT OUR DETACHED JWS. A detached JWS signs `b64url(header).b64url(payload)`;
DSSE signs `PAE(payloadType, payload)`. They are different signing inputs, so this module
signs the DSSE PAE with the raw Ed25519 key directly rather than reusing `jws.sign_detached`.
The key, and its resolution from the published JWKS by `kid`, are shared with everything else.
"""

from __future__ import annotations

import base64
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import keys as _keys

# in-toto Statement v1 type URI (the `_type` field).
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
# DSSE payload type for an in-toto statement — the value bound into the PAE.
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"

# TomeVault predicate types, as resolvable URIs (in-toto requires a URI; our native
# form is a bare reverse-DNS string). Both MUST resolve to a published shape description
# before any external delivery.
_PREDICATE_TYPE_URI = {
    "io.tomevault.consistency-scan": "https://tomevault.io/attestation/consistency-scan/v1",
    "io.tomevault.tome-standard-certificate": "https://tomevault.io/attestation/tome-standard-certificate/v1",
}


class EnvelopeError(Exception):
    """Raised when a DSSE envelope is malformed or fails verification."""


# --- Statement conversion ----------------------------------------------------


def _digest_map(digest: str) -> dict:
    """`"sha256:<hex>"` -> `{"sha256": "<hex>"}` (in-toto's labelled DigestSet)."""
    algo, sep, hexval = digest.partition(":")
    if not sep or not algo or not hexval:
        raise EnvelopeError(f"not an algo-prefixed digest: {digest!r}")
    return {algo: hexval}


def _subjects(tv_subject: dict) -> list[dict]:
    """A TomeVault subject -> the in-toto subject ARRAY.

    A single-artifact scan yields one subject. A certificate subject that carries an
    `artifacts` set (each `{role, digest}`) yields one subject PER artifact, plus the
    set-level subject, so a multi-file certificate is expressed natively rather than
    flattened. The set-level entry keeps the certificate URN as its name.
    """
    artifacts = tv_subject.get("artifacts")
    if isinstance(artifacts, list) and artifacts:
        out = [
            {"name": tv_subject["id"], "digest": _digest_map(tv_subject["digest"])}
        ]
        for art in artifacts:
            out.append({"name": art["role"], "digest": _digest_map(art["digest"])})
        return out
    return [{"name": tv_subject["id"], "digest": _digest_map(tv_subject["digest"])}]


def to_statement(tv_doc: dict) -> dict:
    """Re-express a (signed or unsigned) TomeVault attestation as an in-toto Statement v1.

    `issuer` and `issuedAt` have no home on an in-toto Statement — the standard assumes
    identity arrives from a certificate authority. TomeVault anchors identity on a
    published key instead, so rather than drop that information we carry it INSIDE the
    predicate. The DSSE `keyid` still resolves to our published key, so identity is not
    lost; it simply is not inferred from a CA we do not use.
    """
    tv_type = tv_doc.get("predicateType")
    predicate_uri = _PREDICATE_TYPE_URI.get(tv_type)
    if predicate_uri is None:
        raise EnvelopeError(f"no in-toto predicate URI mapped for {tv_type!r}")

    predicate = dict(tv_doc.get("predicate") or {})
    # Preserve issuer/issuedAt without colliding with an existing predicate key.
    if "issuer" in predicate or "issuedAt" in predicate:
        raise EnvelopeError("predicate already carries issuer/issuedAt; refusing to overwrite")
    predicate["issuer"] = tv_doc.get("issuer")
    predicate["issuedAt"] = tv_doc.get("issuedAt")

    return {
        "_type": STATEMENT_TYPE,
        "subject": _subjects(tv_doc["subject"]),
        "predicateType": predicate_uri,
        "predicate": predicate,
    }


# --- DSSE envelope -----------------------------------------------------------


def _canonical_payload(statement: dict) -> bytes:
    """The exact payload bytes a host serves and a verifier hashes: compact, sorted-key
    JSON, UTF-8. Byte-stable for a given statement, so the envelope is content-addressable
    exactly like a TomeVault attestation."""
    return json.dumps(statement, separators=(",", ":"), sort_keys=True).encode("utf-8")


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE Pre-Authentication Encoding, implemented from the DSSE spec.

    `DSSEv1 SP len(type) SP type SP len(payload) SP payload`, lengths as ASCII decimal.
    Written out rather than imported so this stays an independent implementation.
    """
    return b"DSSEv1 %d %s %d %s" % (
        len(payload_type.encode("utf-8")),
        payload_type.encode("utf-8"),
        len(payload),
        payload,
    )


def build_envelope(statement: dict, private_key: Ed25519PrivateKey, kid: str) -> dict:
    """Sign an in-toto Statement into a DSSE envelope with the shared Ed25519 key.

    The signature is over `PAE(payloadType, payload)`, per DSSE. `keyid` is our `kid`,
    resolvable from the published JWKS — the same anchor the TomeVault envelope uses.
    """
    payload = _canonical_payload(statement)
    sig = private_key.sign(pae(DSSE_PAYLOAD_TYPE, payload))
    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": kid, "sig": base64.b64encode(sig).decode("ascii")}],
    }


def sign_statement_from_tv(
    tv_doc: dict, private_key: Ed25519PrivateKey, kid: str
) -> dict:
    """Convert a TomeVault attestation and sign it as a DSSE envelope in one call."""
    return build_envelope(to_statement(tv_doc), private_key, kid)


def verify_envelope(envelope: dict, jwks: dict) -> dict:
    """The reference CONSUMER. Verify a DSSE envelope against the published JWKS and return
    the decoded statement. Fail-closed — raises `EnvelopeError` on any violation:

      1. The envelope MUST be well-formed (payloadType, base64 payload, signatures).
      2. At least one signature MUST verify: its `keyid` resolves a key from the JWKS, and
         the Ed25519 signature MUST verify over `PAE(payloadType, payload)`.
      3. Only after a signature verifies is the payload decoded and returned.

    A tampered payload, a wrong payloadType, a flipped signature, or a foreign key all fail
    at step 2 — cryptographically, not structurally.
    """
    if not isinstance(envelope, dict):
        raise EnvelopeError("envelope is not a JSON object")
    payload_type = envelope.get("payloadType")
    payload_b64 = envelope.get("payload")
    signatures = envelope.get("signatures")
    if not isinstance(payload_type, str) or not payload_type:
        raise EnvelopeError("envelope has no payloadType")
    if not isinstance(payload_b64, str) or not payload_b64:
        raise EnvelopeError("envelope has no payload")
    if not isinstance(signatures, list) or not signatures:
        raise EnvelopeError("envelope has no signatures")

    try:
        payload = base64.b64decode(payload_b64, validate=True)
    except (ValueError, base64.binascii.Error) as exc:  # type: ignore[attr-defined]
        raise EnvelopeError(f"payload is not valid base64: {exc}") from exc

    signing_input = pae(payload_type, payload)
    verified = False
    for entry in signatures:
        if not isinstance(entry, dict):
            continue
        kid = entry.get("keyid")
        sig_b64 = entry.get("sig")
        if not isinstance(sig_b64, str) or not sig_b64:
            continue
        try:
            public_key: Ed25519PublicKey = _keys.resolve_from_jwks(jwks, kid)
        except KeyError:
            continue  # unknown key; try the next signature
        try:
            sig = base64.b64decode(sig_b64, validate=True)
        except (ValueError, base64.binascii.Error) as exc:  # type: ignore[attr-defined]
            raise EnvelopeError(f"signature is not valid base64: {exc}") from exc
        try:
            public_key.verify(sig, signing_input)
            verified = True
            break
        except InvalidSignature:
            continue

    if not verified:
        raise EnvelopeError("no signature verified against the JWKS")

    statement = json.loads(payload)
    if not isinstance(statement, dict) or statement.get("_type") != STATEMENT_TYPE:
        raise EnvelopeError("verified payload is not an in-toto Statement v1")
    return statement

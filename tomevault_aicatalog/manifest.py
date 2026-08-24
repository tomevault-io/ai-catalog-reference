"""AI Catalog Trust Manifest: build, sign, and verify.

This implements the Level 3 "Trusted Catalog" trust mechanism as the official AI
Catalog spec (ai-catalog.io, v1.0) defines it — a Trust Manifest with `identity`,
`attestations[]`, `provenance[]`, and a `signature` that is a **detached JWS
[RFC7515] over the JCS [RFC8785] canonicalization** of the manifest with
`signature` removed; keys resolved by `kid` from a DID document or JWK Set.

Subject binding is NORMATIVE. A signed `subject {url?, type, digest}` ties the
signature to the served artifact bytes, closing the substitution attack in which
an attacker who controls the catalog document repoints an entry's `url` while
keeping a valid manifest signature. The spec states: a Trust Manifest that
carries a `signature` MUST include a `subject`, and consumers MUST confirm
`subject.type` equals the entry's `type` and that the fetched bytes match
`subject.digest`.

PROVENANCE, stated precisely because an earlier version of this docstring did
not. The decision is ADR-0019 (dated 2026-06-20, participants: Luca Muscariello,
Cisco), arising from the STRIDE threat model of the Trust Manifest, merged in
PR #47 on 2026-08-02 together with ADR-0020 on substantive members. This library
implemented the binding on 2026-07-02 while it was in flight and called it
"OURS-PROPOSED", which was not accurate: the decision record predates it. The
contribution here is the demonstration and the enforcing verifier, not the idea.

`verify_manifest(require_subject_binding=False)` is retained ONLY to demonstrate
the pre-2026-08-02 behaviour: run it that way and the swapped artifact is
accepted, which is the attack; run it with the default and the signed
`subject.digest` rejects the swap. It is a teaching switch, not a conformance
mode — a consumer that skips subject binding is now non-conformant.

The other checks are likewise spec-conformant:
  * identity anchoring — `identity` domain aligns with the publisher segment of
                        the entry's `urn:air:` identifier.
  * algorithm allowlist (RFC 8725), detached JWS over JCS (RFC 8785/7515).
  * freshness          — `issuedAt` required when signed; optional `expiresAt`.
  * substantive members (ADR-0020) — a manifest carrying only `identity` and
                        informational members MUST be omitted, not served empty.

`verify_manifest` returns a structured VerificationResult listing every check and
its outcome.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from collections.abc import Mapping
from typing import Callable
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import jws
from .attestations import sha256_digest

# urn:air:{publisher}:{namespace...}:{name}
_URN_AIR = re.compile(r"^urn:air:(?P<publisher>[^:]+):(?P<rest>.+)$")

# Spec Digest Format: consumers MUST reject algorithms weaker than SHA-256.
_STRONG_DIGEST_ALGOS = {"sha256", "sha384", "sha512"}


def _parse_digest(digest: str | None) -> tuple[str, str]:
    """Split `algo:hex` into (lowercased algo, hex). ('', '') if malformed."""
    algo, sep, hexval = (digest or "").partition(":")
    if not sep or not hexval:
        return ("", "")
    return (algo.lower(), hexval.lower())


def _compute_digest(data: bytes, algo: str) -> str:
    """Compute `algo:hex` for a permitted strong algorithm."""
    h = hashlib.new(algo)
    h.update(data)
    return f"{algo}:{h.hexdigest()}"


class ManifestError(Exception):
    """Raised for structural problems while building or parsing a manifest."""


def publisher_domain_from_identifier(identifier: str) -> str:
    """Extract the publisher domain segment from a urn:air: identifier."""
    if not isinstance(identifier, str):
        raise ManifestError(f"entry identifier is not a string: {identifier!r}")
    m = _URN_AIR.match(identifier)
    if not m:
        raise ManifestError(
            f"entry identifier is not a urn:air: URN: {identifier!r}"
        )
    return m.group("publisher").lower()


def identity_domain(identity: str) -> str:
    """Trust domain (origin) of an identity URI.

    Supports the schemes we actually issue and resolve: ``did:web``, ``https``,
    ``spiffe``. Any other scheme (including the loosely-defined ``dns:`` form,
    whose authority is ambiguous) is rejected so alignment fails closed rather
    than naming an authority the URI does not control.
    """
    if not isinstance(identity, str):
        raise ManifestError(f"identity is not a string: {identity!r}")
    if identity.startswith("did:web:"):
        # did:web encodes the resolution origin. The first colon-separated element
        # is host[:port], with the port percent-encoded as %3A. Keep the port: it
        # is part of the origin a resolver contacts, so a port-bearing DID must NOT
        # align with the bare apex domain.
        first = identity[len("did:web:") :].split(":", 1)[0]
        if not first:
            raise ManifestError(f"empty did:web host: {identity!r}")
        return first.replace("%3A", ":").replace("%3a", ":").lower()
    parsed = urlparse(identity)
    if parsed.scheme in ("https", "spiffe") and parsed.hostname:
        host = parsed.hostname.lower()
        return f"{host}:{parsed.port}" if parsed.port else host
    raise ManifestError(f"unsupported or ambiguous identity URI scheme: {identity!r}")


def _parse_iso8601(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def build_trust_manifest(
    *,
    identity: str,
    artifact_media_type: str,
    artifact_bytes: bytes,
    issued_at: str,
    artifact_url: str | None = None,
    expires_at: str | None = None,
    attestations: list[dict] | None = None,
    provenance: list[dict] | None = None,
    trust_schema: dict | None = None,
    extensions: dict | None = None,
    identity_type: str | None = None,
) -> dict:
    """Assemble an unsigned Trust Manifest, including the proposed `subject`-binding.

    `subject` binds the signature to the exact served artifact bytes and closes the
    substitution attack once the manifest is signed. It is REQUIRED by the spec
    whenever the manifest is signed (Subject Binding; ADR-0019), and `subject.type`
    MUST equal the containing entry's `type`.

    `artifact_url` is OPTIONAL, matching the spec and `verify_trust_manifest`, which
    skips the url check when the signed subject asserts none. The digest is the
    binding; the url is a convenience. Omitting it is the only way to attest an
    artifact that is not fetchable from a public url — a confidential client file,
    or one delivered into a customer's own storage — which a CatalogEntry cannot
    express at all, since it hard-requires `url` XOR `data`.
    """
    subject: dict = {}
    if artifact_url is not None:
        subject["url"] = artifact_url
    subject["type"] = artifact_media_type
    subject["digest"] = sha256_digest(artifact_bytes)
    manifest: dict = {
        "identity": identity,
        "subject": subject,
        "issuedAt": issued_at,
    }
    if identity_type:
        manifest["identityType"] = identity_type
    if expires_at:
        manifest["expiresAt"] = expires_at
    if trust_schema:
        manifest["trustSchema"] = trust_schema
    if attestations:
        manifest["attestations"] = attestations
    if provenance:
        manifest["provenance"] = provenance
    if extensions:
        manifest["extensions"] = extensions
    return manifest


def is_substantive(manifest: object) -> bool:
    """True when a Trust Manifest carries at least one substantive trust member.

    Spec (Trust Manifest > Required Members, ADR-0020): beyond `identity`, a Trust
    Manifest MUST contain a `signature` (with its required `subject` and
    `issuedAt`), a non-empty `attestations` array, a non-empty `provenance` array,
    or a `trustSchema`. `identity`, `identityType`, `privacyPolicyUrl`,
    `termsOfServiceUrl` and `extensions` do NOT satisfy it, and `subject`,
    `issuedAt` and `expiresAt` count only as part of a `signature` (i.e. they do not
    make an UNSIGNED manifest substantive). A manifest
    that would carry only non-substantive members MUST be omitted rather than
    served empty; consumers SHOULD treat one that violates this as absent.
    """
    if not isinstance(manifest, Mapping):
        return False
    if isinstance(manifest.get("signature"), str) and manifest["signature"]:
        # A signature is substantive on its own. The spec's parenthetical ("with its
        # required `subject` and `issuedAt`") describes the well-formed case; a signed
        # manifest MISSING `subject` breaks the Subject Binding MUST, which the
        # subject-binding check reports. Failing it here too would report one defect
        # twice and would misclassify a substitution-vulnerable manifest as empty.
        return True
    for member in ("attestations", "provenance"):
        value = manifest.get(member)
        if isinstance(value, list) and value:
            return True
    return bool(manifest.get("trustSchema"))


def sign_manifest(
    manifest: dict, private_key: Ed25519PrivateKey, kid: str
) -> dict:
    """Return a copy of the manifest with a detached JWS in `signature`."""
    payload = {k: v for k, v in manifest.items() if k != "signature"}
    signature = jws.sign_detached(payload, private_key, kid)
    return {**payload, "signature": signature}


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class VerificationResult:
    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, passed: bool, detail: str = "") -> bool:
        self.checks.append(Check(name, passed, detail))
        return passed

    @property
    def ok(self) -> bool:
        return all(c.passed for c in self.checks)

    @property
    def failures(self) -> list[Check]:
        return [c for c in self.checks if not c.passed]

    def summary(self) -> str:
        lines = [f"  [{'PASS' if c.passed else 'FAIL'}] {c.name}"
                 + (f" — {c.detail}" if c.detail else "")
                 for c in self.checks]
        verdict = "VERIFIED" if self.ok else "REJECTED"
        return f"{verdict}\n" + "\n".join(lines)


# A fetcher maps a URL to its bytes. The default does an SSRF-safe network fetch;
# tests/vectors pass an offline fetcher backed by a dict.
Fetcher = Callable[[str], bytes]


def verify_manifest(
    manifest: dict,
    *,
    entry_identifier: str,
    entry_url: str,
    entry_type: str,
    public_key: Ed25519PublicKey,
    fetch: Fetcher,
    now: datetime | None = None,
    require_subject_binding: bool = True,
    max_age: timedelta | None = None,
) -> VerificationResult:
    """Verify a Trust Manifest against its catalog entry.

    Set `require_subject_binding=False` to model the pre-2026-08-02 behaviour (no
    signed url/digest binding) — used by the vectors to demonstrate that the
    substitution attack succeeds without subject binding and fails with it. It is
    a demonstration switch: a consumer that skips the binding is non-conformant.
    """
    result = VerificationResult()
    now = now or datetime.now(timezone.utc)

    # A verifier must reject malformed input as a structured FAIL, never crash.
    if not isinstance(manifest, dict):
        result.add("manifest-structure", False, "manifest is not a JSON object")
        return result

    # 0. Substantive members (ADR-0020): a manifest carrying only `identity` and
    #    informational members adds nothing and misleads. The spec requires
    #    producers to omit it entirely and consumers to treat it as absent.
    result.add("substantive-members", is_substantive(manifest),
               "carries a signature, attestations, provenance or trustSchema")

    # 1. Identity anchoring: identity domain MUST align with the entry's publisher.
    try:
        pub_domain = publisher_domain_from_identifier(entry_identifier)
        id_domain = identity_domain(manifest.get("identity"))
        result.add(
            "identity-domain-alignment",
            id_domain == pub_domain,
            f"identity={id_domain!r} vs publisher={pub_domain!r}",
        )
    except (ManifestError, KeyError, AttributeError, TypeError) as exc:
        result.add("identity-domain-alignment", False, str(exc))

    # 2. Signature: detached JWS over JCS of the manifest with `signature` removed.
    #    Algorithm allowlist (reject none/HMAC) is enforced inside verify_detached.
    signature = manifest.get("signature")
    if not signature:
        result.add("signature-present", False, "no signature field")
    else:
        payload = {k: v for k, v in manifest.items() if k != "signature"}
        try:
            header = jws.verify_detached(signature, payload, public_key)
            result.add("signature-valid", True, f"alg={header.get('alg')} kid={header.get('kid')}")
        except jws.JwsError as exc:
            result.add("signature-valid", False, str(exc))

    # 3. Freshness: issuedAt required; expiresAt (if present) must be in the future.
    issued_at = manifest.get("issuedAt")
    if not issued_at:
        result.add("freshness-issuedAt", False, "missing issuedAt")
    else:
        try:
            issued_dt = _parse_iso8601(issued_at)
            result.add("freshness-issuedAt", issued_dt <= now,
                       f"issuedAt={issued_at}")
            # Optional anti-longevity clamp: a manifest with no expiresAt is
            # otherwise valid forever. Off by default (spec leaves expiry optional).
            if max_age is not None:
                result.add("freshness-max-age", (now - issued_dt) <= max_age,
                           f"age={(now - issued_dt)} max={max_age}")
        except (ValueError, AttributeError, TypeError) as exc:
            result.add("freshness-issuedAt", False, f"unparseable issuedAt: {exc}")
    if "expiresAt" in manifest:
        try:
            exp_dt = _parse_iso8601(manifest["expiresAt"])
            result.add("freshness-expiresAt", exp_dt > now,
                       f"expiresAt={manifest['expiresAt']}")
        except (ValueError, AttributeError, TypeError) as exc:
            result.add("freshness-expiresAt", False, f"unparseable expiresAt: {exc}")

    # 4. Subject binding (spec: Subject Binding / ADR-0019): the signed subject
    #    MUST match the served artifact.
    if require_subject_binding:
        subject = manifest.get("subject")
        if not isinstance(subject, dict):
            result.add("subject-binding", False,
                       "no signed subject object (vulnerable to substitution)")
        else:
            # subject.url is OPTIONAL (ADR-0014): the signed digest is the binding,
            # so a manifest need not pin a url. Only enforce the url-match WHEN the
            # signed subject actually asserts one; an absent url means "not bound to
            # a url" and is skipped, not failed. The digest + type checks below
            # remain the substitution-attack guard in either case.
            sig_url = subject.get("url")
            if sig_url is not None:
                if not entry_url or not isinstance(entry_url, str):
                    # subject pins a url but the catalog entry has none to match it
                    # against — a None==None slip must never pass as a match.
                    result.add("subject-url-matches-entry", False,
                               f"subject.url={sig_url!r} but catalog entry has no usable url: {entry_url!r}")
                else:
                    url_ok = sig_url == entry_url
                    result.add("subject-url-matches-entry", url_ok,
                               f"subject.url={sig_url!r} entry.url={entry_url!r}")
            type_ok = subject.get("type") == entry_type
            result.add("subject-type-matches-entry", type_ok,
                       f"subject.type={subject.get('type')!r} entry.type={entry_type!r}")
            sig_digest = subject.get("digest")
            algo, _hex = _parse_digest(sig_digest)
            if algo not in _STRONG_DIGEST_ALGOS:
                # Reject weak/absent algorithms outright (spec Digest Format rule);
                # never fall through to a comparison that could pass on a downgrade.
                result.add("subject-digest-algorithm", False,
                           f"weak or malformed digest algorithm: {sig_digest!r}")
            else:
                try:
                    served = fetch(entry_url)
                    computed = _compute_digest(served, algo)
                    digest_ok = computed == f"{algo}:{_hex}"
                    result.add("subject-digest-matches-served-artifact", digest_ok,
                               f"computed={computed} signed={sig_digest}")
                except Exception as exc:  # noqa: BLE001 — surface any fetch failure as a check
                    result.add("subject-digest-matches-served-artifact", False,
                               f"fetch/compare failed: {exc}")

    return result

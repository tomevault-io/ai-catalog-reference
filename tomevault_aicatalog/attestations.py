"""Generic Attestation object + Digest Format helpers (vendor-neutral).

The AI Catalog spec leaves `attestations[].type` open and deliberately declines
to bless any scanner or quality verdict. This module therefore exposes only the
neutral primitives a conformant implementation needs:

  * the Attestation object shape (type + uri + optional digest/size/description),
  * the Digest Format helper (`sha256:<lowercase hex>`).

Publisher- or scanner-specific attestation TYPES (a particular scan, compliance,
or consistency predicate) are defined by whoever issues them — they are not part
of this reference, which stays neutral about who attests.
"""

from __future__ import annotations

import hashlib


def sha256_digest(data: bytes) -> str:
    """`sha256:<lowercase hex>` per the spec's Digest Format (SHA-256 floor)."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def attestation(
    att_type: str,
    uri: str,
    *,
    digest: str | None = None,
    size: int | None = None,
    description: str | None = None,
) -> dict:
    """Build an AI Catalog Attestation object.

    `att_type` is the open `type` string (RECOMMENDED reverse-DNS for vendor
    types, e.g. `io.example.scan`). `digest` binds the attestation to exact bytes
    a consumer can re-fetch and recompute; it MUST use SHA-256 or stronger.
    """
    att: dict = {"type": att_type, "uri": uri}
    if digest is not None:
        att["digest"] = digest
    if size is not None:
        att["size"] = size
    if description is not None:
        att["description"] = description
    return att

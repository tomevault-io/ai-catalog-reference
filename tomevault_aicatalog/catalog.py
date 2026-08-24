"""Assemble a conformant Level 3 "Trusted Catalog" AI Catalog document.

Level 1 (specVersion + entries) + Level 2 (host) + Level 3 (entry trustManifest).
A TomeVault entry maps an indexed, signed artifact to a catalog entry whose
trustManifest carries the subject-bound, signed attestation built in manifest.py.
"""

from __future__ import annotations

SPEC_VERSION = "1.0"


def catalog_entry(
    *,
    identifier: str,
    artifact_type: str,
    url: str,
    trust_manifest: dict,
    display_name: str | None = None,
    description: str | None = None,
    version: str | None = None,
    tags: list[str] | None = None,
    updated_at: str | None = None,
    publisher: dict | None = None,
    extensions: dict | None = None,
) -> dict:
    entry: dict = {
        "identifier": identifier,
        # The entry's artifact type. ADR-0014 renamed this field `mediaType` ->
        # `type` (and removed `mediaType` from Attestation objects entirely). The
        # signed subject binding is checked against it: `subject.type` MUST equal
        # the entry's `type` (Subject Binding, ADR-0019).
        "type": artifact_type,
        "url": url,
    }
    if display_name:
        entry["displayName"] = display_name
    if description:
        entry["description"] = description
    if version:
        entry["version"] = version
    if tags:
        entry["tags"] = tags
    if updated_at:
        entry["updatedAt"] = updated_at
    if publisher:
        entry["publisher"] = publisher
    if extensions:
        entry["extensions"] = extensions
    entry["trustManifest"] = trust_manifest
    return entry


def ai_catalog(
    *,
    host_display_name: str,
    entries: list[dict],
    host_identifier: str | None = None,
    documentation_url: str | None = None,
    extensions: dict | None = None,
) -> dict:
    host: dict = {"displayName": host_display_name}
    if host_identifier:
        host["identifier"] = host_identifier
    if documentation_url:
        host["documentationUrl"] = documentation_url
    catalog: dict = {
        "specVersion": SPEC_VERSION,
        "host": host,
        "entries": entries,
    }
    if extensions:
        catalog["extensions"] = extensions
    return catalog

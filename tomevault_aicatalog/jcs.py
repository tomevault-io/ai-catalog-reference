"""RFC 8785 JSON Canonicalization Scheme.

A thin, swappable wrapper over the reference `rfc8785` package so the rest of
the library never imports a third-party canonicalizer directly. JCS fixes JSON
key ordering, whitespace, string escaping, and ES6 number serialization so two
independent implementations sign the *same bytes* over the *same object*.

The AI Catalog Trust Manifest signature is computed over the JCS canonical form
of the manifest with the `signature` member removed (spec: "Trust Manifest
Signatures", RFC 8785).
"""

from __future__ import annotations

import rfc8785


def canonicalize(obj: object) -> bytes:
    """Return the RFC 8785 canonical UTF-8 byte string for a JSON value."""
    return rfc8785.dumps(obj)

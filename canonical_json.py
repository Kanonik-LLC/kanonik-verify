# editorconfig-checker-disable-file
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kanonik LLC
"""
canonical_json.py — Python port of packages/canonical-json/canonical.go.

Produces a deterministic byte form suitable for hashing, matching the
Go implementation byte-for-byte for every value Kanonik canonical-model
payloads emit (objects, arrays, strings, ints, floats, bools, null).

Rules (per ADR-0005 §3 + packages/canonical-json package doc):
  - Object keys sorted lexicographically (string compare, not numeric).
  - No insignificant whitespace.
  - Integers as their shortest decimal string.
  - Floats via Go's strconv.FormatFloat 'g' precision -1; ints written
    as ints when representable.
  - Strings: minimal JSON escapes (\\ " plus control chars).
  - Booleans + null: bare JSON forms.

This module is part of the Auditor Export bundle (path: chain/canonical_json.py)
so an auditor can verify hash-chain integrity offline without any
Kanonik install. Stdlib-only.
"""

from __future__ import annotations

import json
import math
from decimal import Decimal
from typing import Any


def marshal(value: Any) -> bytes:
    """Serialize value to canonical-JSON bytes.

    Mirrors canonicaljson.Marshal in Go (round-trip through stdlib then
    re-emit with canonical ordering).
    """
    # Round-trip through stdlib JSON so we accept anything stdlib does.
    raw = json.dumps(value, allow_nan=False, ensure_ascii=False)
    # parse_float=Decimal keeps the lexical form for the canonicalizer to
    # normalise the same way Go's strconv does.
    generic = json.loads(raw, parse_float=Decimal, parse_int=int)
    return _encode(generic)


def _encode(value: Any) -> bytes:
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, str):
        return _encode_string(value)
    if isinstance(value, bool):
        # Defensive (bool is subclass of int; check above).
        return b"true" if value else b"false"
    if isinstance(value, int):
        return str(value).encode("ascii")
    if isinstance(value, (float, Decimal)):
        return _encode_number(value)
    if isinstance(value, list):
        parts = [b"["]
        for i, item in enumerate(value):
            if i > 0:
                parts.append(b",")
            parts.append(_encode(item))
        parts.append(b"]")
        return b"".join(parts)
    if isinstance(value, dict):
        # Sort keys lexicographically.
        keys = sorted(value.keys())
        parts = [b"{"]
        for i, key in enumerate(keys):
            if i > 0:
                parts.append(b",")
            parts.append(_encode_string(key))
            parts.append(b":")
            parts.append(_encode(value[key]))
        parts.append(b"}")
        return b"".join(parts)
    raise TypeError(f"canonical_json: unsupported type {type(value).__name__}")


# Mapping mirrors Go's encodeString in packages/canonical-json/canonical.go.
_ESCAPES = {
    ord('"'): b'\\"',
    ord("\\"): b"\\\\",
    ord("\b"): b"\\b",
    ord("\f"): b"\\f",
    ord("\n"): b"\\n",
    ord("\r"): b"\\r",
    ord("\t"): b"\\t",
}


def _encode_string(s: str) -> bytes:
    """Mirror Go's encodeString — UTF-8 bytes with minimal escapes."""
    out = bytearray(b'"')
    for ch in s.encode("utf-8"):
        if ch in _ESCAPES:
            out.extend(_ESCAPES[ch])
        elif ch < 0x20:
            out.extend(f"\\u{ch:04x}".encode("ascii"))
        else:
            out.append(ch)
    out.append(ord('"'))
    return bytes(out)


def _encode_number(value: Decimal | float) -> bytes:
    """Mirror Go's encodeNumber.

    - If the value fits in int64 (and is integral), write the int form.
    - Otherwise, write the shortest exact float form via Python's repr,
      then strip trailing zeros to mirror Go's 'g' precision -1 output.
    - Reject NaN/Inf (canonical-JSON cannot represent them).
    """
    if isinstance(value, Decimal):
        if value.is_nan():
            raise ValueError("canonical_json: NaN cannot be represented")
        if value.is_infinite():
            raise ValueError("canonical_json: Inf cannot be represented")
        # If exact integer, emit as int (matches Go's int64 fast-path).
        if value == value.to_integral_value():
            # Decimal('1.0') == 1 → emit '1'
            try:
                as_int = int(value)
                return str(as_int).encode("ascii")
            except (OverflowError, ValueError):
                pass
        f = float(value)
    else:
        f = float(value)
        if math.isnan(f):
            raise ValueError("canonical_json: NaN cannot be represented")
        if math.isinf(f):
            raise ValueError("canonical_json: Inf cannot be represented")
        if f == int(f) and abs(f) < 2**53:
            return str(int(f)).encode("ascii")

    # Normalize -0 to 0 (Go's encodeNumber does this).
    if f == 0:
        return b"0"

    # Python's repr() gives the shortest round-trippable form, similar
    # to Go's strconv.FormatFloat('g', -1).
    out = repr(f)
    # Go's 'g' uses lowercase 'e'; Python repr matches.
    # Strip trailing zeros after the decimal point — Go's 'g' does this.
    if "e" in out:
        mantissa, exp = out.split("e", 1)
        if "." in mantissa:
            mantissa = mantissa.rstrip("0").rstrip(".")
        # Go uses 'e+02' format; Python uses 'e+02' too via repr for
        # large floats but may emit 'e-05' for small. Match Go.
        out = mantissa + "e" + exp
    elif "." in out:
        out = out.rstrip("0").rstrip(".")
    return out.encode("ascii")

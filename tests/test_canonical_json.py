# editorconfig-checker-disable-file
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kanonik LLC
"""Unit tests for chain/canonical_json.py.

Mirror the Go reference tests in packages/canonical-json/canonical_test.go
so the two implementations stay byte-for-byte aligned.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

# Allow `python3 -m unittest` from the chain/ dir.
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent))

from canonical_json import marshal  # noqa: E402


class TestCanonicalJSON(unittest.TestCase):
    def test_orders_keys(self):
        out = marshal({"zebra": 1, "alpha": 2, "middle": 3})
        self.assertEqual(out, b'{"alpha":2,"middle":3,"zebra":1}')

    def test_no_whitespace(self):
        out = marshal({"a": [1, 2, 3]})
        self.assertEqual(out, b'{"a":[1,2,3]}')
        for ch in (b" ", b"\t", b"\n", b"\r"):
            self.assertNotIn(ch, out)

    def test_numbers_normalized(self):
        cases = [
            (42, b"42"),
            (-7, b"-7"),
            (1.0, b"1"),
            (1.20, b"1.2"),
            (1.5e2, b"150"),
            (0, b"0"),
            (-0.0, b"0"),
        ]
        for value, want in cases:
            out = marshal({"n": value})
            self.assertEqual(out, b'{"n":' + want + b"}", f"value={value!r}")

    def test_string_escapes(self):
        out = marshal({"k": 'he said "hi"\\there\n'})
        self.assertEqual(out, b'{"k":"he said \\"hi\\"\\\\there\\n"}')

    def test_unicode_passthrough(self):
        out = marshal({"k": "naïve"})
        # UTF-8 bytes preserved verbatim.
        self.assertEqual(out, '{"k":"naïve"}'.encode("utf-8"))

    def test_control_chars_escaped(self):
        out = marshal({"k": "\x01\x1f"})
        self.assertEqual(out, b'{"k":"\\u0001\\u001f"}')

    def test_bool_and_null(self):
        self.assertEqual(marshal({"a": True, "b": False, "c": None}),
                         b'{"a":true,"b":false,"c":null}')

    def test_nested(self):
        out = marshal({
            "z": {"b": 1, "a": 2},
            "a": [{"k": "v"}, 1, [True, False]],
        })
        self.assertEqual(
            out,
            b'{"a":[{"k":"v"},1,[true,false]],"z":{"a":2,"b":1}}'
        )

    def test_rejects_nan(self):
        with self.assertRaises(ValueError):
            marshal(float("nan"))

    def test_rejects_inf(self):
        with self.assertRaises(ValueError):
            marshal(float("inf"))


if __name__ == "__main__":
    unittest.main()

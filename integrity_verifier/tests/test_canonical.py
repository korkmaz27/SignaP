"""
Unit tests for RFC 8785 JSON Canonicalization Scheme (JCS).
"""

import unittest
from integrity_verifier.core.canonical import canonicalize, canonicalize_raw, canonicalize_fields, _format_number


class TestRFC8785Canonicalization(unittest.TestCase):

    def test_key_sorting_utf16(self):
        # UTF-16 code units sort test
        obj = {
            "\u00e9": 1,
            "\U0001f600": 2,
            "a": 3,
            "Z": 4,
            "1": 5
        }
        res = canonicalize(obj).decode("utf-8")
        expected_keys = ['"1"', '"Z"', '"a"', '"\u00e9"', '"\U0001f600"']
        # In canonical string: {"1":5,"Z":4,"a":3,"é":1,"😀":2}
        self.assertEqual(res, '{"1":5,"Z":4,"a":3,"\u00e9":1,"\U0001f600":2}')

    def test_whitespace_elimination(self):
        obj = {"a": [1, 2, 3], "b": {"c": True, "d": None}}
        res = canonicalize(obj).decode("utf-8")
        self.assertEqual(res, '{"a":[1,2,3],"b":{"c":true,"d":null}}')

    def test_string_escapes(self):
        # Only ", \, \b, \f, \n, \r, \t, and \u00XX are escaped.
        # Slashes and unicode characters MUST NOT be escaped.
        s = "Hello / World \n \t \r \" \\ \b \f \u0001 😀"
        obj = {"msg": s}
        res = canonicalize(obj).decode("utf-8")
        self.assertIn('"msg":"Hello / World \\n \\t \\r \\" \\\\ \\b \\f \\u0001 \U0001f600"', res)

    def test_number_formatting(self):
        # ECMA-262 7.1.12.1 ToString tests
        self.assertEqual(_format_number(0), "0")
        self.assertEqual(_format_number(0.0), "0")
        self.assertEqual(_format_number(-0.0), "0")
        self.assertEqual(_format_number(1.0), "1")
        self.assertEqual(_format_number(100.0), "100")
        self.assertEqual(_format_number(12.34), "12.34")
        self.assertEqual(_format_number(-12.34), "-12.34")
        self.assertEqual(_format_number(0.012), "0.012")
        self.assertEqual(_format_number(1e-6), "0.000001")
        self.assertEqual(_format_number(1e-7), "1e-7")
        self.assertEqual(_format_number(1e20), "100000000000000000000")
        self.assertEqual(_format_number(1e21), "1e+21")

    def test_fields_mode_selection(self):
        doc = {
            "timestamp": "2026-09-22T10:00:00Z",
            "http": {
                "status": 200,
                "url": "https://example.com/api"
            },
            "user": {
                "name": "alice"
            },
            "extra_field": "ignore_me"
        }
        fields = ["user.name", "http.status", "non_existent"]
        res = canonicalize_fields(doc, fields).decode("utf-8")
        # non_existent is omitted, extra_field omitted, user.name and http.status included and sorted
        self.assertEqual(res, '{"http.status":200,"user.name":"alice"}')


if __name__ == "__main__":
    unittest.main()

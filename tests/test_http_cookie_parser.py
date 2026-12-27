import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from http_cookie_parser import main, parse_lines, parse_set_cookie


class CookieTests(unittest.TestCase):
    def test_basic_cookie(self):
        self.assertEqual(parse_set_cookie("session=abc")["value"], "abc")

    def test_expires_comma_preserved(self):
        result = parse_set_cookie("id=x; Expires=Wed, 21 Oct 2030 07:28:00 GMT")
        self.assertEqual(result["attributes"][0]["value"], "Wed, 21 Oct 2030 07:28:00 GMT")

    def test_attributes_case_normalized_but_spelling_preserved(self):
        attr = parse_set_cookie("a=b; SameSite=Lax")["attributes"][0]
        self.assertEqual((attr["name"], attr["lowerName"], attr["value"]), ("SameSite", "samesite", "Lax"))

    def test_flag_attributes(self):
        attrs = parse_set_cookie("a=b; Secure; HttpOnly")["attributes"]
        self.assertTrue(all(attr["flag"] for attr in attrs))

    def test_duplicate_attributes_preserved(self):
        attrs = parse_set_cookie("a=b; Path=/one; Path=/two")["attributes"]
        self.assertEqual([attr["value"] for attr in attrs], ["/one", "/two"])

    def test_quotes_in_value_preserved(self):
        self.assertEqual(parse_set_cookie('a="hello!world"')["value"], '"hello!world"')

    def test_valid_cookie_value_octets(self):
        value = "!#$%&'()*+-./0123456789:<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~"
        self.assertEqual(parse_set_cookie(f"a={value}")["value"], value)

    def test_quoted_cookie_value_with_allowed_octets(self):
        value = '"hello!#$%&()*+-./:<>?@[]^_`{|}~"'
        self.assertEqual(parse_set_cookie(f"a={value}")["value"], value)

    def test_invalid_cookie_value_characters_fail(self):
        for value in ("hello world", "hello,world", 'hello"world', r"hello\world", "café", "line\tbreak"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "invalid cookie value"):
                    parse_set_cookie(f"a={value}")

    def test_invalid_quoted_cookie_value_characters_fail(self):
        for value in ('"hello world"', '"hello,world"', '"hello\\world"', '"café"'):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "invalid cookie value"):
                    parse_set_cookie(f"a={value}")

    def test_missing_pair_fails(self):
        with self.assertRaisesRegex(ValueError, "name=value"):
            parse_set_cookie("Secure")

    def test_invalid_cookie_name_fails(self):
        with self.assertRaisesRegex(ValueError, "invalid cookie name"):
            parse_set_cookie("bad name=x")

    def test_line_numbers_in_bulk_error(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            parse_lines("a=b\nnot-a-pair")

    def test_multiple_lines_are_distinct_cookies(self):
        result = parse_lines("a=1; Expires=Wed, 21 Oct 2030 07:28:00 GMT\nb=2; Secure\n")
        self.assertEqual([cookie["name"] for cookie in result], ["a", "b"])

    def test_crlf_and_cr_are_supported_line_endings(self):
        result = parse_lines("a=1\r\nb=2\rc=3")
        self.assertEqual([cookie["name"] for cookie in result], ["a", "b", "c"])

    def test_unicode_line_separators_do_not_split_cookie_values(self):
        for separator in ("\u0085", "\u2028", "\u2029"):
            with self.subTest(separator=hex(ord(separator))):
                with self.assertRaisesRegex(ValueError, "line 1: invalid cookie value"):
                    parse_lines("a=1" + separator + "b=2")

    def test_unicode_whitespace_is_not_trimmed_from_cookie_lines(self):
        for value in ("\u2028a=1", "a=1\u2028"):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    parse_lines(value)

    def test_stdin_accepts_the_same_utf8_bom_as_file_input(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "cookies.txt"
            source.write_bytes(b"\xef\xbb\xbfname=value\n")

            file_output = io.StringIO()
            with contextlib.redirect_stdout(file_output):
                file_status = main([str(source)])

            stdin_output = io.StringIO()
            with patch("sys.stdin", io.StringIO("\ufeffname=value\n")), \
                    contextlib.redirect_stdout(stdin_output):
                stdin_status = main(["-"])

        self.assertEqual(stdin_status, file_status)
        self.assertEqual(json.loads(stdin_output.getvalue()), json.loads(file_output.getvalue()))
        self.assertEqual(json.loads(stdin_output.getvalue())[0]["name"], "name")


if __name__ == "__main__":
    unittest.main()

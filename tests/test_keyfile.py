"""Check that keyfile.py accepts good hex keys and rejects bad ones."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from keyfile import InvalidKeyError, load_hex_key, parse_hex_key  # noqa: E402

GOOD_HEX = "3132333435363738393031323334353637383930" * 2  # 80 chars, 40 bytes
EXACT_64 = "ab" * 32


class TestParseHexKey(unittest.TestCase):
    def test_exactly_64_chars(self):
        self.assertEqual(parse_hex_key(EXACT_64), bytes([0xAB]) * 32)

    def test_longer_than_64_is_fine(self):
        self.assertEqual(len(parse_hex_key(GOOD_HEX)), 40)

    def test_uppercase_is_fine(self):
        self.assertEqual(parse_hex_key(EXACT_64.upper()), parse_hex_key(EXACT_64))

    def test_trailing_newline_is_ignored(self):
        self.assertEqual(parse_hex_key(EXACT_64 + "\n"), parse_hex_key(EXACT_64))

    def test_too_short(self):
        with self.assertRaises(InvalidKeyError):
            parse_hex_key("ab" * 31)  # 62 chars

    def test_not_hex(self):
        # The subject's own example: "NEVER GONNA GIVE YOU UP"
        with self.assertRaises(InvalidKeyError):
            parse_hex_key("NEVER GONNA GIVE YOU UP")
        with self.assertRaises(InvalidKeyError):
            parse_hex_key("g" + EXACT_64[1:])  # 64 chars, one isn't hex

    def test_space_inside_is_rejected(self):
        with self.assertRaises(InvalidKeyError):
            parse_hex_key(EXACT_64[:32] + " " + EXACT_64[32:])

    def test_odd_length(self):
        with self.assertRaises(InvalidKeyError):
            parse_hex_key(EXACT_64 + "a")  # 65 chars

    def test_empty(self):
        with self.assertRaises(InvalidKeyError):
            parse_hex_key("")


class TestLoadHexKey(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_reads_a_file(self):
        path = self.write("key.hex", EXACT_64.encode())
        self.assertEqual(load_hex_key(path), bytes([0xAB]) * 32)

    def test_accepts_hex_directly(self):
        self.assertEqual(load_hex_key(EXACT_64), bytes([0xAB]) * 32)

    def test_binary_file_is_rejected(self):
        path = self.write("junk.bin", bytes(range(200, 256)) * 2)
        with self.assertRaises(InvalidKeyError):
            load_hex_key(path)

    def test_missing_file_is_rejected(self):
        # Not a file and not valid hex either.
        with self.assertRaises(InvalidKeyError):
            load_hex_key(os.path.join(self.tmp.name, "nope.hex"))


if __name__ == "__main__":
    unittest.main()

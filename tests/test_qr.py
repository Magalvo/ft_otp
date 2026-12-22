"""Check the bonus: seed generation, otpauth URI and QR output."""

import base64
import os
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, unquote, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from keyfile import parse_hex_key  # noqa: E402
from otp import totp  # noqa: E402
from qr import new_seed, otpauth_uri, qr_text, save_qr_png  # noqa: E402

RFC_KEY = b"12345678901234567890"


def secret_from_uri(uri: str) -> bytes:
    """Decode the base32 secret back, re-adding the padding we stripped."""
    s = parse_qs(urlparse(uri).query)["secret"][0]
    return base64.b32decode(s + "=" * (-len(s) % 8))


class TestSeed(unittest.TestCase):
    def test_seed_is_a_valid_key(self):
        seed = new_seed()
        self.assertEqual(len(seed), 64)
        self.assertEqual(len(parse_hex_key(seed)), 32)  # passes -g validation

    def test_seeds_differ(self):
        self.assertNotEqual(new_seed(), new_seed())


class TestOtpauthUri(unittest.TestCase):
    def test_rfc_key_base32(self):
        # Well-known value: the RFC key in base32, as apps show it.
        uri = otpauth_uri(RFC_KEY)
        self.assertIn("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", uri)

    def test_format(self):
        u = urlparse(otpauth_uri(RFC_KEY, account="me"))
        q = parse_qs(u.query)
        self.assertEqual((u.scheme, u.netloc), ("otpauth", "totp"))
        self.assertEqual(unquote(u.path), "/ft_otp:me")
        self.assertEqual(q["algorithm"], ["SHA1"])
        self.assertEqual(q["digits"], ["6"])
        self.assertEqual(q["period"], ["30"])
        self.assertNotIn("=", q["secret"][0])  # no base32 padding

    def test_phone_gets_the_same_codes(self):
        # What the app decodes must give the codes ft_otp -k prints.
        key = parse_hex_key(new_seed())
        same = secret_from_uri(otpauth_uri(key))
        self.assertEqual(same, key)
        for t in (0, 59, 1234567890):
            self.assertEqual(totp(same, at=t), totp(key, at=t))


class TestQrOutput(unittest.TestCase):
    def test_png_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "qr.png")
            save_qr_png(otpauth_uri(RFC_KEY), path)
            with open(path, "rb") as f:
                self.assertEqual(f.read(8), b"\x89PNG\r\n\x1a\n")

    def test_terminal_drawing_is_square(self):
        lines = qr_text(otpauth_uri(RFC_KEY)).splitlines()
        width = len(lines[0])
        self.assertTrue(all(len(line) == width for line in lines))
        # two QR rows per text line
        self.assertIn(len(lines), (width // 2, width // 2 + 1))


if __name__ == "__main__":
    unittest.main()

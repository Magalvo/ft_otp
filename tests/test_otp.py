"""Check otp.py against the official test vectors from the RFCs."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from otp import hotp, totp  # noqa: E402

# Both RFCs use this ASCII secret for their SHA1 examples.
RFC_KEY = b"12345678901234567890"


class TestHOTP(unittest.TestCase):
    # RFC 4226, Appendix D: counter -> expected 6-digit code
    VECTORS = {
        0: "755224", 1: "287082", 2: "359152", 3: "969429", 4: "338314",
        5: "254676", 6: "287922", 7: "162583", 8: "399871", 9: "520489",
    }

    def test_rfc4226_vectors(self):
        for counter, expected in self.VECTORS.items():
            with self.subTest(counter=counter):
                self.assertEqual(hotp(RFC_KEY, counter), expected)


class TestTOTP(unittest.TestCase):
    # RFC 6238, Appendix B (SHA1 rows): Unix time -> expected 8-digit code
    VECTORS = {
        59: "94287082",
        1111111109: "07081804",
        1111111111: "14050471",
        1234567890: "89005924",
        2000000000: "69279037",
        20000000000: "65353130",
    }

    def test_rfc6238_vectors_8_digits(self):
        for t, expected in self.VECTORS.items():
            with self.subTest(time=t):
                self.assertEqual(totp(RFC_KEY, at=t, digits=8), expected)

    def test_six_digits_are_the_last_six(self):
        # Our program prints 6 digits: the same codes, last 6 characters.
        for t, expected in self.VECTORS.items():
            with self.subTest(time=t):
                self.assertEqual(totp(RFC_KEY, at=t), expected[-6:])

    def test_leading_zeros_are_kept(self):
        # At t=1234567890 the 6-digit code is "005924": padding matters.
        self.assertEqual(totp(RFC_KEY, at=1234567890), "005924")

    def test_same_window_same_code(self):
        # Every second inside one 30 s window gives the same code.
        self.assertEqual(totp(RFC_KEY, at=60), totp(RFC_KEY, at=89))
        self.assertNotEqual(totp(RFC_KEY, at=89), totp(RFC_KEY, at=90))


if __name__ == "__main__":
    unittest.main()

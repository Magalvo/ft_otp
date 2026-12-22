"""Check that vault.py round-trips keys and refuses bad passphrases/files."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vault import (MAGIC, SALT_SIZE, VaultError, decrypt_key,  # noqa: E402
                   encrypt_key, load_key, save_key)

KEY = bytes(range(32))


class TestEncryptDecrypt(unittest.TestCase):
    def test_round_trip(self):
        blob = encrypt_key(KEY, "correct horse")
        self.assertEqual(decrypt_key(blob, "correct horse"), KEY)

    def test_key_is_not_stored_in_clear(self):
        blob = encrypt_key(KEY, "pw")
        self.assertNotIn(KEY, blob)
        self.assertNotIn(KEY.hex().encode(), blob)

    def test_wrong_passphrase(self):
        blob = encrypt_key(KEY, "right")
        with self.assertRaises(VaultError):
            decrypt_key(blob, "wrong")

    def test_fresh_salt_every_time(self):
        a, b = encrypt_key(KEY, "pw"), encrypt_key(KEY, "pw")
        self.assertNotEqual(a, b)

    def test_tampered_file_is_detected(self):
        blob = bytearray(encrypt_key(KEY, "pw"))
        blob[-5] ^= 0x01  # flip one bit inside the token
        with self.assertRaises(VaultError):
            decrypt_key(bytes(blob), "pw")

    def test_not_our_format(self):
        for junk in (b"", b"hello", MAGIC, MAGIC + b"x" * SALT_SIZE,
                     ("ab" * 32).encode()):  # a plain hex file, not encrypted
            with self.subTest(junk=junk):
                with self.assertRaises(VaultError):
                    decrypt_key(junk, "pw")


class TestFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "ft_otp.key")

    def test_save_then_load(self):
        save_key(self.path, KEY, "pw")
        self.assertEqual(load_key(self.path, "pw"), KEY)

    def test_overwrite_replaces_old_key(self):
        save_key(self.path, b"\x00" * 32, "pw")
        save_key(self.path, KEY, "pw")
        self.assertEqual(load_key(self.path, "pw"), KEY)

    def test_missing_file(self):
        with self.assertRaises(VaultError):
            load_key(os.path.join(self.tmp.name, "nope.key"), "pw")


if __name__ == "__main__":
    unittest.main()

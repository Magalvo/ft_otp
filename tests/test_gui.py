"""Check the GUI helpers, and drive the real window without showing it."""

import os
import sys
import tempfile
import tkinter as tk
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import gui  # noqa: E402
from otp import totp  # noqa: E402
from vault import load_key, save_key  # noqa: E402

KEY = bytes(range(32))


class TestHelpers(unittest.TestCase):
    def test_seconds_left(self):
        self.assertEqual(gui.seconds_left(0), 30)
        self.assertEqual(gui.seconds_left(29.9), 1)
        self.assertEqual(gui.seconds_left(30), 30)
        self.assertEqual(gui.seconds_left(1234567890), 30 - 1234567890 % 30)

    def test_format_code(self):
        self.assertEqual(gui.format_code("012345"), "012 345")


class TestWindow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "ft_otp.key")
        save_key(self.path, KEY, "pw")
        try:
            self.app = gui.App(self.path)
        except tk.TclError as e:  # no display (e.g. CI over SSH)
            self.skipTest(f"no display: {e}")
        self.app.withdraw()  # keep the window off screen
        self.addCleanup(self.app.destroy)

    def unlock(self, passphrase):
        self.app.pass_entry.insert(0, passphrase)
        self.app.unlock()
        self.app.update()

    def test_wrong_passphrase_shows_error(self):
        self.unlock("nope")
        self.assertIsNone(self.app.key)
        self.assertIn("wrong passphrase", self.app.error_label.cget("text"))

    def test_unlock_shows_the_same_code_as_cli(self):
        before = totp(KEY)
        self.unlock("pw")
        after = totp(KEY)  # in case a 30 s window ended in between
        shown = self.app.code_label.cget("text").replace(" ", "")
        self.assertIn(shown, (before, after))
        self.assertRegex(self.app.left_label.cget("text"), r"^\d+ s left$")

    def test_copy_puts_the_code_in_the_clipboard(self):
        self.unlock("pw")
        self.app.copy()
        self.assertEqual(self.app.clipboard_get(), totp(KEY))

    def test_qr_toggle(self):
        self.unlock("pw")
        self.app.toggle_qr()
        self.assertIsNotNone(self.app.qr_image)
        self.app.toggle_qr()
        self.assertIsNone(self.app.qr_image)

    def test_lock_forgets_the_key(self):
        self.unlock("pw")
        self.app.show_unlock()
        self.assertIsNone(self.app.key)

    def test_import_saves_an_encrypted_key(self):
        new_key = bytes([0xAB]) * 32
        self.app.show_import()
        dialog = self.app.winfo_children()[-1]
        entries = [w for w in dialog.winfo_children()
                   if isinstance(w, tk.Entry)]
        row_entry = [w for f in dialog.winfo_children()
                     if isinstance(f, tk.Frame)
                     for w in f.winfo_children() if isinstance(w, tk.Entry)][0]
        row_entry.insert(0, new_key.hex())
        entries[0].insert(0, "new")
        entries[1].insert(0, "new")
        save = [w for w in dialog.winfo_children()
                if isinstance(w, tk.Button) and w.cget("text").startswith("Save")][0]
        save.invoke()
        self.assertEqual(load_key(self.path, "new"), new_key)
        self.assertIn("successfully saved", self.app.error_label.cget("text"))


if __name__ == "__main__":
    unittest.main()

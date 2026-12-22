"""Bonus: graphical interface for ft_otp (Tkinter, part of Python itself).

Two screens:
  1. Unlock: choose the encrypted key file, type the passphrase.
     "Import key..." does what `-g` does (hex file, pasted hex or new seed).
  2. Code: the current 6-digit code, a bar showing the seconds left in the
     30 s window, Copy, Show QR (for phone apps) and Lock.

The GUI only calls the same functions as the command line (load_key, totp,
save_key...), so there is no second implementation of anything.
"""

import os
import sys
import time
import tkinter as tk
from tkinter import filedialog
from tkinter import font as tkfont

from keyfile import InvalidKeyError, load_hex_key
from otp import TIME_STEP, totp
from vault import VaultError, load_key, save_key

# Colours
BG = "#14161b"
PANEL = "#1d2027"
FG = "#e6e8ee"
MUTED = "#8a90a0"
ACCENT = "#4f8cff"
WARN = "#ff6b5e"
OK = "#4fd18b"

REFRESH_MS = 200  # how often the code and the bar are redrawn


def seconds_left(now: float, step: int = TIME_STEP) -> int:
    """Seconds until the current TOTP window ends (step..1)."""
    return step - int(now) % step


def format_code(code: str) -> str:
    """'123456' -> '123 456': easier to read and to type."""
    return f"{code[:3]} {code[3:]}"


class App(tk.Tk):
    def __init__(self, key_file: str = "ft_otp.key") -> None:
        if sys.platform == "win32":
            # Without this, Windows stretches the window on high-DPI
            # screens and the text looks blurry. No effect elsewhere.
            try:
                import ctypes
                ctypes.windll.shcore.SetProcessDpiAwareness(1)
            except (AttributeError, OSError):
                pass
        super().__init__()
        self.title("ft_otp")
        self.configure(bg=BG, padx=28, pady=24)
        self.resizable(False, False)

        mono = tkfont.nametofont("TkFixedFont").actual()["family"]
        self.f_code = tkfont.Font(family=mono, size=40, weight="bold")
        self.f_title = tkfont.Font(size=16, weight="bold")
        self.f_text = tkfont.Font(size=10)

        self.key_file = tk.StringVar(value=key_file)
        self.key: bytes | None = None   # decrypted key, only while unlocked
        self.tick_job: str | None = None
        self.qr_image = None            # keep a reference or Tk drops it
        self.screen: tk.Frame | None = None

        self.show_unlock()

    def destroy(self) -> None:
        """Stop the refresh timer before the window goes away."""
        self.stop_ticking()
        super().destroy()

    def stop_ticking(self) -> None:
        if self.tick_job:
            self.after_cancel(self.tick_job)
            self.tick_job = None

    # ---------- small widget helpers ----------

    def new_screen(self) -> tk.Frame:
        self.stop_ticking()
        if self.screen:
            self.screen.destroy()
        self.screen = tk.Frame(self, bg=BG)
        self.screen.pack()
        return self.screen

    def label(self, parent, text="", **kw) -> tk.Label:
        opts = dict(bg=BG, fg=FG, font=self.f_text, anchor="w")
        opts.update(kw)
        return tk.Label(parent, text=text, **opts)

    def entry(self, parent, var=None, **kw) -> tk.Entry:
        return tk.Entry(parent, textvariable=var, bg=PANEL, fg=FG,
                        insertbackground=FG, relief="flat",
                        highlightthickness=1, highlightbackground=PANEL,
                        highlightcolor=ACCENT, font=self.f_text, **kw)

    def button(self, parent, text, command, primary=False) -> tk.Button:
        return tk.Button(parent, text=text, command=command,
                         bg=ACCENT if primary else PANEL, fg=FG,
                         activebackground=ACCENT, activeforeground=FG,
                         relief="flat", padx=12, pady=5, cursor="hand2",
                         font=self.f_text)

    # ---------- screen 1: unlock ----------

    def show_unlock(self, error: str = "") -> None:
        self.key = None
        s = self.new_screen()
        self.label(s, "ft_otp", font=self.f_title).pack(fill="x")
        self.label(s, "Time-based one-time passwords", fg=MUTED).pack(
            fill="x", pady=(0, 18))

        self.label(s, "Key file").pack(fill="x")
        row = tk.Frame(s, bg=BG)
        row.pack(fill="x", pady=(2, 10))
        self.entry(row, self.key_file, width=30).pack(
            side="left", ipady=4, fill="x", expand=True)
        self.button(row, "Browse…", self.browse_key_file).pack(
            side="left", padx=(6, 0))

        self.label(s, "Passphrase").pack(fill="x")
        self.pass_entry = self.entry(s, show="•")
        self.pass_entry.pack(fill="x", ipady=4, pady=(2, 6))
        self.pass_entry.bind("<Return>", lambda _e: self.unlock())
        self.pass_entry.focus_set()

        self.error_label = self.label(s, error, fg=WARN, wraplength=320)
        self.error_label.pack(fill="x", pady=(0, 8))

        buttons = tk.Frame(s, bg=BG)
        buttons.pack(fill="x")
        self.button(buttons, "Unlock", self.unlock, primary=True).pack(
            side="left")
        self.button(buttons, "Import key…", self.show_import).pack(
            side="right")

    def browse_key_file(self) -> None:
        path = filedialog.askopenfilename(title="Encrypted key file")
        if path:
            self.key_file.set(path)

    def unlock(self) -> None:
        try:
            self.key = load_key(self.key_file.get(), self.pass_entry.get())
        except VaultError as e:
            self.error_label.config(text=str(e))
            return
        self.show_code()

    # ---------- screen 2: live code ----------

    def show_code(self) -> None:
        s = self.new_screen()
        self.label(s, "Current code", fg=MUTED).pack(fill="x")

        self.code_label = tk.Label(s, bg=BG, fg=FG, font=self.f_code)
        self.code_label.pack(pady=(4, 8))

        self.bar = tk.Canvas(s, width=300, height=6, bg=PANEL,
                             highlightthickness=0)
        self.bar.pack()
        self.left_label = self.label(s, fg=MUTED, anchor="center")
        self.left_label.pack(fill="x", pady=(4, 14))

        buttons = tk.Frame(s, bg=BG)
        buttons.pack(fill="x")
        self.button(buttons, "Copy", self.copy, primary=True).pack(
            side="left")
        self.qr_button = self.button(buttons, "Show QR", self.toggle_qr)
        self.qr_button.pack(side="left", padx=6)
        self.button(buttons, "Lock", self.show_unlock).pack(side="right")

        self.status = self.label(s, fg=OK, anchor="center")
        self.status.pack(fill="x", pady=(10, 0))
        self.qr_label = tk.Label(s, bg=BG)
        self.qr_label.pack()

        self.tick()

    def tick(self) -> None:
        """Redraw the code and the countdown, then schedule the next tick."""
        now = time.time()
        left = seconds_left(now)
        self.code_label.config(text=format_code(totp(self.key, at=now)))
        colour = WARN if left <= 5 else ACCENT
        self.bar.delete("all")
        self.bar.create_rectangle(0, 0, 300 * left / TIME_STEP, 6,
                                  fill=colour, width=0)
        self.left_label.config(text=f"{left} s left")
        self.tick_job = self.after(REFRESH_MS, self.tick)

    def copy(self) -> None:
        self.clipboard_clear()
        self.clipboard_append(totp(self.key))
        self.status.config(text="Copied to clipboard", fg=OK)
        self.after(1500, lambda: self.status.winfo_exists()
                   and self.status.config(text=""))

    def toggle_qr(self) -> None:
        if self.qr_image is not None:
            self.qr_label.config(image="")
            self.qr_image = None
            self.qr_button.config(text="Show QR")
            self.status.config(text="")
            return
        try:
            import qrcode
            from PIL import ImageTk
            from qr import otpauth_uri
        except ImportError:
            self.status.config(text="QR needs qrcode + Pillow (run make)",
                               fg=WARN)
            return
        img = qrcode.make(otpauth_uri(self.key), box_size=6, border=2)
        self.qr_image = ImageTk.PhotoImage(img.get_image())
        self.qr_label.config(image=self.qr_image)
        self.qr_button.config(text="Hide QR")
        self.status.config(text="Scan with an authenticator app", fg=MUTED)

    # ---------- import dialog (same as -g) ----------

    def show_import(self) -> None:
        d = tk.Toplevel(self, bg=BG, padx=24, pady=20)
        d.title("Import key")
        d.resizable(False, False)
        d.transient(self)
        d.grab_set()

        hex_var = tk.StringVar()
        self.label(d, "Hex key (64+ characters) or a file containing it").pack(
            fill="x")
        row = tk.Frame(d, bg=BG)
        row.pack(fill="x", pady=(2, 10))
        self.entry(row, hex_var, width=40).pack(
            side="left", ipady=4, fill="x", expand=True)
        self.button(row, "Browse…", lambda: hex_var.set(
            filedialog.askopenfilename(parent=d, title="Hex key file")
            or hex_var.get())).pack(side="left", padx=(6, 0))

        def generate() -> None:
            from qr import new_seed
            hex_var.set(new_seed())
        self.button(d, "Generate random key", generate).pack(anchor="w")

        self.label(d, "New passphrase").pack(fill="x", pady=(12, 0))
        p1 = self.entry(d, show="•")
        p1.pack(fill="x", ipady=4, pady=2)
        self.label(d, "Confirm passphrase").pack(fill="x", pady=(6, 0))
        p2 = self.entry(d, show="•")
        p2.pack(fill="x", ipady=4, pady=2)

        err = self.label(d, fg=WARN, wraplength=360)
        err.pack(fill="x", pady=6)

        def save() -> None:
            try:
                key = load_hex_key(hex_var.get())
            except InvalidKeyError as e:
                err.config(text=str(e))
                return
            if not p1.get():
                err.config(text="passphrase must not be empty.")
                return
            if p1.get() != p2.get():
                err.config(text="passphrases do not match.")
                return
            try:
                save_key(self.key_file.get(), key, p1.get())
            except VaultError as e:
                err.config(text=str(e))
                return
            d.destroy()
            self.show_unlock()
            self.error_label.config(
                text=f"Key was successfully saved in {self.key_file.get()}.",
                fg=OK)

        name = os.path.basename(self.key_file.get()) or "ft_otp.key"
        self.button(d, f"Save to {name}", save,
                    primary=True).pack(anchor="e")


def run(key_file: str) -> None:
    App(key_file).mainloop()

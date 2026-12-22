"""Bonus: random seed generation and a QR code for authenticator apps.

Authenticator apps (Google Authenticator, Authy, FreeOTP...) import a TOTP
account by scanning a QR code that holds an `otpauth://` URI, defined by
Google's "Key Uri Format". Our key is hex, but that format wants the secret
in base32, so we re-encode the same bytes.
"""

import base64
import io
import os
import secrets
from urllib.parse import quote, urlencode

import qrcode

from otp import DIGITS, TIME_STEP

SEED_BYTES = 32  # 32 bytes = 64 hex characters, the subject's minimum


def new_seed() -> str:
    """Return a fresh random key as 64 hex characters.

    `secrets` uses the operating system's cryptographic random generator;
    the `random` module would be predictable and must never be used here.
    """
    return secrets.token_hex(SEED_BYTES)


def otpauth_uri(key: bytes, account: str = "ft_otp",
                issuer: str = "ft_otp") -> str:
    """Return the otpauth:// URI an authenticator app needs for `key`."""
    # base32 of the raw key bytes, without the "=" padding apps don't want.
    secret = base64.b32encode(key).decode("ascii").rstrip("=")
    label = quote(f"{issuer}:{account}")
    params = urlencode({
        "secret": secret,
        "issuer": issuer,
        "algorithm": "SHA1",      # same parameters as otp.totp() and oathtool
        "digits": DIGITS,
        "period": TIME_STEP,
    })
    return f"otpauth://totp/{label}?{params}"


def write_private(path: str, data: bytes) -> None:
    """Write `data` to `path`, readable only by its owner (not on Windows)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def save_qr_png(uri: str, path: str) -> None:
    """Save `uri` as a QR code image at `path` (PNG)."""
    buf = io.BytesIO()
    qrcode.make(uri).save(buf, format="PNG")
    # The image holds the secret in clear, so it gets the same protection.
    write_private(path, buf.getvalue())


def qr_text(uri: str) -> str:
    """Return `uri` as a QR code drawn with characters, for the terminal.

    Each line of text holds two rows of the QR code, using the "upper half
    block" characters, so the code stays roughly square on screen.
    """
    qr = qrcode.QRCode(border=2)
    qr.add_data(uri)
    qr.make(fit=True)
    m = qr.get_matrix()  # True = dark module
    if len(m) % 2:
        m.append([False] * len(m[0]))
    blocks = {(False, False): "\u2588", (True, False): "\u2584",
              (False, True): "\u2580", (True, True): " "}
    # Light modules are drawn as filled blocks: on a dark terminal this
    # gives dark-on-light, which phone cameras read best.
    return "\n".join(
        "".join(blocks[(top, bottom)] for top, bottom in zip(m[y], m[y + 1]))
        for y in range(0, len(m), 2)
    )

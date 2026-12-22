"""Read and validate the hexadecimal master key given to `ft_otp -g`."""

import os
import string

MIN_HEX_CHARS = 64  # subject: "a hexadecimal key of at least 64 characters"
HEX_DIGITS = set(string.hexdigits)  # 0-9, a-f, A-F


class InvalidKeyError(ValueError):
    """Raised when the key is missing, unreadable or not valid hex."""


def parse_hex_key(text: str) -> bytes:
    """Validate a hex string and return the raw key bytes it encodes."""
    # Files usually end with "\n" (echo, editors); `wc -c` in the subject
    # uses `echo -n` to avoid it. Strip it so both kinds of file work.
    text = text.strip()

    if len(text) < MIN_HEX_CHARS or not set(text) <= HEX_DIGITS:
        raise InvalidKeyError("key must be 64 hexadecimal characters.")

    # Every byte is 2 hex characters, so an odd length can't be decoded.
    if len(text) % 2 != 0:
        raise InvalidKeyError("key must have an even number of hexadecimal characters.")

    # "3132..." -> b"12...": this decoded form is what HMAC uses,
    # exactly like `oathtool --totp <hex>` does.
    return bytes.fromhex(text)


def load_hex_key(arg: str) -> bytes:
    """Return the key bytes from `arg`, a path to a hex file or the hex itself.

    The subject says -g "receives as argument a hexadecimal key" but its
    example passes a file (key.hex). Accepting both avoids surprises.
    """
    if os.path.isfile(arg):
        try:
            with open(arg, "rb") as f:
                raw = f.read()
        except OSError as e:
            raise InvalidKeyError(f"cannot read '{arg}': {e.strerror}.") from e
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            # Binary junk can't be hex: same message as any other bad key.
            raise InvalidKeyError("key must be 64 hexadecimal characters.") from None
        return parse_hex_key(text)

    return parse_hex_key(arg)

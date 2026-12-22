"""HOTP (RFC 4226) and TOTP (RFC 6238), written by hand.

The subject forbids TOTP/HOTP libraries, so the only building blocks used
here are HMAC-SHA1 (hmac + hashlib) and the system clock (time).
"""

import hashlib
import hmac
import struct
import time

TIME_STEP = 30  # seconds per TOTP window (RFC 6238 default, same as oathtool)
DIGITS = 6      # the subject requires 6-digit codes


def hotp(key: bytes, counter: int, digits: int = DIGITS) -> str:
    """Return the HOTP code for `key` at `counter` (RFC 4226, section 5)."""
    # 1. The counter is an 8-byte unsigned integer in big-endian
    #    ("network") byte order. ">Q" = big-endian, unsigned 64-bit.
    msg = struct.pack(">Q", counter)

    # 2. HMAC-SHA1(key, counter) -> 20 raw bytes.
    digest = hmac.new(key, msg, hashlib.sha1).digest()

    # 3. Dynamic truncation (RFC 4226, section 5.3):
    #    the low 4 bits of the last byte pick where to read (0..15),
    #    then we read 4 bytes from there as a big-endian integer
    #    and clear the top bit so the result is a positive 31-bit number.
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF

    # 4. Keep the last `digits` decimal digits and pad with leading zeros,
    #    so 12345 becomes "012345" and the format is always 6 characters.
    return str(code % 10 ** digits).zfill(digits)


def totp(key: bytes, at: float | None = None, step: int = TIME_STEP,
         digits: int = DIGITS) -> str:
    """Return the TOTP code for `key` at Unix time `at` (default: now).

    TOTP is just HOTP where the counter is the number of `step`-second
    windows since the Unix epoch (RFC 6238, section 4).
    """
    if at is None:
        at = time.time()
    counter = int(at // step)
    return hotp(key, counter, digits)

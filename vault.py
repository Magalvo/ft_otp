"""Store the master key encrypted on disk (ft_otp.key) and read it back.

How it works:
  passphrase --scrypt(salt)--> 32-byte encryption key --Fernet--> ciphertext

- scrypt turns a human passphrase into a strong key. It is deliberately slow
  and memory-hungry, so guessing passphrases by brute force is expensive.
- The salt is 16 random bytes, different for every file, so two files with
  the same passphrase don't share a key (and precomputed tables don't work).
- Fernet (AES-128-CBC + HMAC-SHA256) encrypts AND authenticates: a wrong
  passphrase or a tampered file is detected instead of decrypting to junk.

File layout:  MAGIC (6 bytes) | salt (16 bytes) | Fernet token
"""

import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"FTOTP1"   # identifies our file format (and its version)
SALT_SIZE = 16
SCRYPT_N = 2 ** 15  # CPU/memory cost: ~32 MiB and a fraction of a second
SCRYPT_R = 8
SCRYPT_P = 1


class VaultError(Exception):
    """Raised when ft_otp.key can't be written, read or decrypted."""


def derive_fernet_key(passphrase: str, salt: bytes) -> bytes:
    """Turn a passphrase + salt into a key in the format Fernet expects."""
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    raw = kdf.derive(passphrase.encode("utf-8"))
    # Fernet wants its 32-byte key encoded as URL-safe base64.
    return base64.urlsafe_b64encode(raw)


def encrypt_key(key: bytes, passphrase: str) -> bytes:
    """Return the bytes of an encrypted key file holding `key`."""
    salt = os.urandom(SALT_SIZE)
    token = Fernet(derive_fernet_key(passphrase, salt)).encrypt(key)
    return MAGIC + salt + token


def decrypt_key(blob: bytes, passphrase: str) -> bytes:
    """Return the master key stored in an encrypted key file's bytes."""
    if not blob.startswith(MAGIC) or len(blob) <= len(MAGIC) + SALT_SIZE:
        raise VaultError("not a valid ft_otp key file.")
    salt = blob[len(MAGIC):len(MAGIC) + SALT_SIZE]
    token = blob[len(MAGIC) + SALT_SIZE:]
    try:
        return Fernet(derive_fernet_key(passphrase, salt)).decrypt(token)
    except InvalidToken:
        # Fernet can't tell these apart, and neither should we:
        # saying which one it was would help an attacker.
        raise VaultError("wrong passphrase or corrupted key file.") from None


def save_key(path: str, key: bytes, passphrase: str) -> None:
    """Encrypt `key` and write it to `path`, readable only by its owner."""
    blob = encrypt_key(key, passphrase)
    try:
        # 0o600 = read/write for the owner only (ignored on Windows).
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
    except OSError as e:
        raise VaultError(f"cannot write '{path}': {e.strerror}.") from e


def load_key(path: str, passphrase: str) -> bytes:
    """Read the encrypted file at `path` and return the master key."""
    try:
        with open(path, "rb") as f:
            blob = f.read()
    except OSError as e:
        raise VaultError(f"cannot read '{path}': {e.strerror}.") from e
    return decrypt_key(blob, passphrase)

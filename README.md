# ft_otp

A TOTP (RFC 6238) generator built on a hand-written HOTP (RFC 4226).
It stores a hexadecimal master key encrypted in `ft_otp.key` and prints a
6-digit one-time password from it, compatible with `oathtool --totp`.

## Build

```sh
make            # creates .venv, installs `cryptography`, chmod +x ft_otp
make test       # runs the unit tests (RFC test vectors included)
make clean      # removes ft_otp.key and caches
make fclean     # also removes .venv
```

Requires Python 3.10+. `./ft_otp` uses `.venv` automatically when it exists.

## Usage

```sh
$ ./ft_otp -g key.hex           # key.hex: at least 64 hex characters
Passphrase:
Confirm passphrase:
Key was successfully saved in ft_otp.key.

$ ./ft_otp -k ft_otp.key
Passphrase:
836492
```

`-g` also accepts the hex key directly instead of a file name.
For scripts, the passphrase can be given in `FT_OTP_PASSPHRASE` instead of
being typed.

## Bonus: seed generation and QR code

```sh
$ ./ft_otp -s seed.hex          # new random 64-char hex key
New seed saved in seed.hex. Store it with: ./ft_otp -g seed.hex
$ ./ft_otp -g seed.hex
$ ./ft_otp -q ft_otp.key        # QR code in the terminal + ft_otp_qr.png
```

Scan the QR code with an authenticator app (Google Authenticator, Authy,
FreeOTP...): the app shows the same codes as `./ft_otp -k`. The QR code
holds an `otpauth://totp/...` URI with the key in base32, so delete
`ft_otp_qr.png` after scanning it.

Check against the reference tool:

```sh
oathtool --totp $(cat key.hex)
```

## How it works

| File | Role |
|---|---|
| `otp.py` | `hotp()`: HMAC-SHA1 of the 8-byte big-endian counter, dynamic truncation, `% 10^6`. `totp()`: HOTP with `counter = unix_time // 30`. |
| `keyfile.py` | Reads and validates the hex key (≥ 64 chars, hex only, even length). |
| `vault.py` | Encrypts the key: passphrase → scrypt (random 16-byte salt) → Fernet (AES + HMAC). File: `FTOTP1` + salt + token. |
| `qr.py` | Bonus: random seed (`secrets`), `otpauth://` URI (base32 secret), QR code as PNG and terminal text. |
| `ft_otp` | Command line: `-g` / `-k` (and bonus `-s` / `-q`), passphrase prompt, error messages. |

No TOTP/HOTP library is used: only `hmac`, `hashlib`, `struct`, `time` and
`cryptography` (for the key file encryption), plus `qrcode` for the bonus.

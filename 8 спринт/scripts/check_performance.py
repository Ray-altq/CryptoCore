from __future__ import annotations

import argparse
import sys
from time import monotonic

from cryptocore.hashes.sha256 import SHA256
from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256
from cryptocore.mac.hmac import HMAC
from cryptocore.modes.cbc import decrypt_cbc, encrypt_cbc
from cryptocore.modes.ctr import crypt_ctr


AES_KEY = bytes.fromhex("a13f994e207bc81672d50a61ee38b745")
IV = bytes.fromhex("00112233445566778899aabbccddeeff")
PBKDF2_ITERATIONS = 1_000


def measure(label: str, operation, data: bytes) -> float:
    started = monotonic()
    operation(data)
    elapsed = monotonic() - started
    speed = len(data) / elapsed / 1_000_000 if elapsed else 0.0
    print(f"[OK] {label}: {elapsed:.3f} s, {speed:.2f} MB/s", flush=True)
    return elapsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure AES, SHA-256, HMAC and PBKDF2 performance."
    )
    parser.add_argument(
        "--size-mb",
        type=int,
        default=1,
        help="Data size in decimal MB (default: 1).",
    )
    args = parser.parse_args(argv)

    if args.size_mb <= 0:
        parser.error("--size-mb must be greater than zero.")

    data = bytes(range(256)) * (args.size_mb * 1_000_000 // 256)
    data += b"\x00" * (args.size_mb * 1_000_000 - len(data))

    try:
        ciphertext = encrypt_cbc(data, AES_KEY, IV)
        measure("AES-128-CBC encrypt", lambda _: encrypt_cbc(data, AES_KEY, IV), data)
        measure(
            "AES-128-CBC decrypt",
            lambda _: decrypt_cbc(ciphertext, AES_KEY, IV),
            data,
        )
        measure("AES-128-CTR", lambda _: crypt_ctr(data, AES_KEY, IV), data)
        measure("SHA-256", lambda _: SHA256().update(data).digest(), data)
        measure("HMAC-SHA256", lambda _: HMAC(AES_KEY).update(data).digest(), data)

        started = monotonic()
        pbkdf2_hmac_sha256(b"password", IV, PBKDF2_ITERATIONS, 32)
        elapsed = monotonic() - started
        print(
            f"[OK] PBKDF2-HMAC-SHA256: {elapsed:.3f} s "
            f"for {PBKDF2_ITERATIONS} iterations",
            flush=True,
        )
    except (OSError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nMeasurement interrupted.", file=sys.stderr)
        return 130

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

import argparse
import hashlib
import sys
from time import monotonic

from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256


DEFAULT_ITERATIONS = [10_000, 100_000, 1_000_000]
DEFAULT_LENGTH = 32
DEFAULT_PASSWORD = "password"
DEFAULT_SALT = "73616c74"


def measure(
    iterations: int,
    length: int,
    password: bytes,
    salt: bytes,
) -> float:
    started = monotonic()
    result = pbkdf2_hmac_sha256(password, salt, iterations, length)
    elapsed = monotonic() - started

    #эталон из hashlib работает на C и служит только для проверки результата
    expected = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, length)
    if result != expected:
        raise ValueError(f"PBKDF2 result does not match hashlib at {iterations} iterations.")

    print(
        f"[OK] iterations={iterations} length={length} "
        f"time={elapsed:.2f}s key={result.hex()}",
        flush=True,
    )
    return elapsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure PBKDF2-HMAC-SHA256 performance and check it against hashlib."
    )
    parser.add_argument(
        "--iterations",
        type=int,
        action="append",
        dest="iterations",
        help="Iteration count to measure; can be repeated (default: 10000, 100000, 1000000).",
    )
    parser.add_argument("--length", type=int, default=DEFAULT_LENGTH, help="Key length in bytes.")
    parser.add_argument("--password", default=DEFAULT_PASSWORD, help="Password string.")
    parser.add_argument("--salt", default=DEFAULT_SALT, help="Salt as a hexadecimal string.")
    args = parser.parse_args(argv)

    counts = args.iterations or DEFAULT_ITERATIONS
    if any(count < 1 for count in counts):
        parser.error("--iterations must contain only positive integers.")
    if args.length < 1:
        parser.error("--length must be a positive integer.")

    try:
        salt = bytes.fromhex(args.salt)
    except ValueError:
        parser.error("--salt must be a valid hexadecimal string.")

    password = args.password.encode("utf-8")
    print("PBKDF2-HMAC-SHA256 on pure Python; hashlib is used only as a reference.", flush=True)

    try:
        for iterations in counts:
            measure(iterations, args.length, password, salt)
    except (OSError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nMeasurement interrupted.", file=sys.stderr)
        return 130

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

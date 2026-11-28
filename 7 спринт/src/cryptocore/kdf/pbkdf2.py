from __future__ import annotations

from cryptocore.mac.hmac import HMAC


HASH_SIZE = 32
DEFAULT_ITERATIONS = 100_000
MAX_DKLEN = ((1 << 32) - 1) * HASH_SIZE


def as_bytes(value: str | bytes | bytearray | memoryview, name: str) -> bytes:
    #строки трактуются как UTF-8; hex при необходимости разбирает CLI
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)

    raise TypeError(f"{name} must be str or bytes-like.")


def prf_sha256(password: bytes, data: bytes) -> bytes:
    #PRF для PBKDF2 — HMAC-SHA256 из пятого спринта
    return HMAC(password).update(data).digest()


def pbkdf2_hmac_sha256(
    password: str | bytes | bytearray | memoryview,
    salt: str | bytes | bytearray | memoryview,
    iterations: int,
    dklen: int,
) -> bytes:
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 1:
        raise ValueError("iterations must be a positive integer.")
    if not isinstance(dklen, int) or isinstance(dklen, bool) or dklen < 1:
        raise ValueError("dklen must be a positive integer.")
    if dklen > MAX_DKLEN:
        raise ValueError("dklen is too large.")

    password_bytes = as_bytes(password, "password")
    salt_bytes = as_bytes(salt, "salt")
    blocks_needed = (dklen + HASH_SIZE - 1) // HASH_SIZE
    derived = bytearray()
    base = HMAC(password_bytes)

    for block_index in range(1, blocks_needed + 1):
        #U1 = PRF(password, salt || INT_32_BE(index))
        current = base.copy().update(salt_bytes + block_index.to_bytes(4, "big")).digest()
        block = int.from_bytes(current, "big")

        #Ti = U1 xor U2 xor ... xor Uc
        for _ in range(iterations - 1):
            current = base.copy().update(current).digest()
            block ^= int.from_bytes(current, "big")

        derived.extend(block.to_bytes(HASH_SIZE, "big"))

    return bytes(derived[:dklen])

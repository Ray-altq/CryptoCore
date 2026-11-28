from __future__ import annotations

from cryptocore.kdf.pbkdf2 import HASH_SIZE, as_bytes
from cryptocore.mac.hmac import HMAC


MAX_LENGTH = ((1 << 32) - 1) * HASH_SIZE


def derive_key(
    master_key: str | bytes | bytearray | memoryview,
    context: str | bytes | bytearray | memoryview,
    length: int = 32,
) -> bytes:
    if not isinstance(length, int) or isinstance(length, bool) or length < 1:
        raise ValueError("length must be a positive integer.")
    if length > MAX_LENGTH:
        raise ValueError("length is too large.")

    master_bytes = as_bytes(master_key, "master_key")
    context_bytes = as_bytes(context, "context")
    derived = bytearray()
    counter = 1

    #блоки выводятся детерминированно: HMAC(master, context || counter)
    while len(derived) < length:
        block = HMAC(master_bytes).update(
            context_bytes + counter.to_bytes(4, "big")
        ).digest()
        derived.extend(block)
        counter += 1

    return bytes(derived[:length])

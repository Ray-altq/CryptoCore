from __future__ import annotations

from hmac import compare_digest

from Crypto.Cipher import AES

from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.ecb import BLOCK_SIZE


NONCE_BYTES = 12
TAG_BYTES = 16
#многочлен x^128 + x^7 + x^2 + x + 1 в представлении GCM
_R = 0xE1000000000000000000000000000000


class AuthenticationError(ValueError):
    """Raised when the GCM authentication tag does not match."""


def check_key(key: bytes) -> None:
    if len(key) != BLOCK_SIZE:
        raise ValueError("key must be exactly 16 bytes for AES-128.")


def check_nonce(nonce: bytes) -> None:
    if not nonce:
        raise ValueError("nonce must not be empty.")


def xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def gf_multiply(x: int, y: int) -> int:
    #умножение в GF(2^128) по правилам GCM, старший бит обрабатывается первым
    result = 0
    value = y

    for bit in range(127, -1, -1):
        if (x >> bit) & 1:
            result ^= value
        if value & 1:
            value = (value >> 1) ^ _R
        else:
            value >>= 1

    return result


def ghash(h: int, data: bytes) -> int:
    #ghash принимает данные, уже дополненные до целых 16-байтовых блоков
    if len(data) % BLOCK_SIZE != 0:
        raise ValueError("ghash input length must be a multiple of 16 bytes.")

    result = 0
    for offset in range(0, len(data), BLOCK_SIZE):
        block = int.from_bytes(data[offset : offset + BLOCK_SIZE], "big")
        result = gf_multiply(result ^ block, h)

    return result


def pad_blocks(data: bytes) -> bytes:
    remainder = len(data) % BLOCK_SIZE
    if remainder == 0:
        return data

    return data + b"\x00" * (BLOCK_SIZE - remainder)


def inc32(block: bytes) -> bytes:
    #в GCM увеличивается только младшее 32-битное слово счетчика
    if len(block) != BLOCK_SIZE:
        raise ValueError("counter block must be exactly 16 bytes.")

    counter = (int.from_bytes(block[12:], "big") + 1) % (1 << 32)
    return block[:12] + counter.to_bytes(4, "big")


def derive_j0(h: int, nonce: bytes) -> bytes:
    #для 96-битного nonce начальный счетчик задается напрямую
    if len(nonce) == NONCE_BYTES:
        return nonce + b"\x00\x00\x00\x01"

    #для остальных длин J0 вычисляется через GHASH
    lengths = b"\x00" * 8 + (len(nonce) * 8).to_bytes(8, "big")
    return ghash(h, pad_blocks(nonce) + lengths).to_bytes(BLOCK_SIZE, "big")


def gctr(key: bytes, initial_counter: bytes, data: bytes) -> bytes:
    if not data:
        return b""

    cipher = AES.new(key, AES.MODE_ECB)
    result = bytearray()
    counter = initial_counter

    #каждый блок шифруется отдельно, счетчик увеличивается на единицу
    for offset in range(0, len(data), BLOCK_SIZE):
        gamma = cipher.encrypt(counter)
        result.extend(xor_bytes(data[offset : offset + BLOCK_SIZE], gamma))
        counter = inc32(counter)

    return bytes(result)


def compute_tag(key: bytes, h: int, j0: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    s = ghash(h, pad_blocks(aad) + pad_blocks(ciphertext) + lengths)
    return gctr(key, j0, s.to_bytes(BLOCK_SIZE, "big"))


def split_tag(data: bytes) -> tuple[bytes, bytes]:
    if len(data) < TAG_BYTES:
        raise ValueError("ciphertext is too short to contain a GCM tag.")

    return data[:-TAG_BYTES], data[-TAG_BYTES:]


def encrypt_gcm(plaintext: bytes, key: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    check_key(key)
    check_nonce(nonce)

    cipher = AES.new(key, AES.MODE_ECB)
    h = int.from_bytes(cipher.encrypt(b"\x00" * BLOCK_SIZE), "big")
    j0 = derive_j0(h, nonce)
    ciphertext = gctr(key, inc32(j0), plaintext)
    tag = compute_tag(key, h, j0, aad, ciphertext)

    return ciphertext + tag


def decrypt_gcm(data: bytes, key: bytes, nonce: bytes, aad: bytes = b"") -> bytes:
    check_key(key)
    check_nonce(nonce)

    ciphertext, tag = split_tag(data)
    cipher = AES.new(key, AES.MODE_ECB)
    h = int.from_bytes(cipher.encrypt(b"\x00" * BLOCK_SIZE), "big")
    j0 = derive_j0(h, nonce)
    expected_tag = compute_tag(key, h, j0, aad, ciphertext)

    #проверяем тег до расшифрования, чтобы не выдать поврежденные данные
    if not compare_digest(tag, expected_tag):
        raise AuthenticationError("authentication failed: AAD mismatch or ciphertext tampered")

    return gctr(key, inc32(j0), ciphertext)


class GCM:
    def __init__(self, key: bytes, nonce: bytes | None = None) -> None:
        check_key(key)
        self.key = bytes(key)

        if nonce is None:
            nonce = generate_random_bytes(NONCE_BYTES)
        if len(nonce) != NONCE_BYTES:
            raise ValueError("nonce must be exactly 12 bytes.")

        self.nonce = bytes(nonce)

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        return self.nonce + encrypt_gcm(plaintext, self.key, self.nonce, aad)

    def decrypt(self, data: bytes, aad: bytes = b"") -> bytes:
        if len(data) < NONCE_BYTES + TAG_BYTES:
            raise ValueError("data is too short to contain a nonce and a GCM tag.")

        return decrypt_gcm(data[NONCE_BYTES:], self.key, data[:NONCE_BYTES], aad)

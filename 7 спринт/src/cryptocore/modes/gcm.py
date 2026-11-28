from __future__ import annotations

from collections.abc import Iterable
from hmac import compare_digest

from Crypto.Cipher import AES

from cryptocore.aead.errors import AuthenticationError
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.ecb import BLOCK_SIZE


NONCE_BYTES = 12
TAG_BYTES = 16
AADInput = bytes | bytearray | memoryview | Iterable[bytes]
#многочлен x^128 + x^7 + x^2 + x + 1 в представлении GCM
_R = 0xE1000000000000000000000000000000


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


class GHASH:
    def __init__(self, h: int) -> None:
        self.h = h
        self._state = 0
        self._buffer = b""
        self._table = self._build_table(h)

    @staticmethod
    def _build_table(h: int) -> list[int]:
        #предвычисляем вклад каждого бита входа: это ускоряет умножение
        table = [0] * 128
        value = h

        for bit in range(127, -1, -1):
            table[bit] = value
            if value & 1:
                value = (value >> 1) ^ _R
            else:
                value >>= 1

        return table

    def _multiply(self, value: int) -> int:
        result = 0

        while value:
            lowest = value & -value
            result ^= self._table[lowest.bit_length() - 1]
            value ^= lowest

        return result

    def update(self, data: bytes) -> GHASH:
        #данные можно передавать частями: неполный блок остается в буфере
        if not data:
            return self

        if self._buffer:
            data = self._buffer + data
            self._buffer = b""

        full_size = len(data) - (len(data) % BLOCK_SIZE)
        view = memoryview(data)

        for offset in range(0, full_size, BLOCK_SIZE):
            block = int.from_bytes(view[offset : offset + BLOCK_SIZE], "big")
            self._state = self._multiply(self._state ^ block)

        self._buffer = bytes(view[full_size:])
        return self

    def pad(self) -> GHASH:
        #завершает текущий раздел данных, дополняя неполный блок нулями
        if self._buffer:
            block = int.from_bytes(self._buffer.ljust(BLOCK_SIZE, b"\x00"), "big")
            self._state = self._multiply(self._state ^ block)
            self._buffer = b""

        return self

    def digest(self) -> int:
        self.pad()
        return self._state


def ghash(h: int, data: bytes) -> int:
    #ghash принимает данные, уже дополненные до целых 16-байтовых блоков
    if len(data) % BLOCK_SIZE != 0:
        raise ValueError("ghash input length must be a multiple of 16 bytes.")

    return GHASH(h).update(data).digest()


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
    state = GHASH(h).update(nonce).pad().update(lengths)
    return state.digest().to_bytes(BLOCK_SIZE, "big")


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


def feed_aad(state: GHASH, aad: AADInput) -> int:
    #AAD может быть одним буфером или последовательностью частей
    if isinstance(aad, (bytes, bytearray, memoryview)):
        state.update(aad)
        total = len(aad)
    else:
        total = 0
        for chunk in aad:
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise TypeError("AAD chunks must be bytes-like.")
            total += len(chunk)
            state.update(chunk)

    state.pad()
    return total


def compute_tag(
    key: bytes,
    h: int,
    j0: bytes,
    aad: AADInput,
    ciphertext: bytes,
) -> bytes:
    #AAD и шифротекст подаются в GHASH отдельными разделами без склейки в память
    state = GHASH(h)
    aad_size = feed_aad(state, aad)
    state.update(ciphertext).pad()
    lengths = (aad_size * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    state.update(lengths)
    s = state.digest()

    return gctr(key, j0, s.to_bytes(BLOCK_SIZE, "big"))


def split_tag(data: bytes) -> tuple[bytes, bytes]:
    if len(data) < TAG_BYTES:
        raise ValueError("ciphertext is too short to contain a GCM tag.")

    return data[:-TAG_BYTES], data[-TAG_BYTES:]


def encrypt_gcm(
    plaintext: bytes,
    key: bytes,
    nonce: bytes,
    aad: AADInput = b"",
) -> bytes:
    check_key(key)
    check_nonce(nonce)

    cipher = AES.new(key, AES.MODE_ECB)
    h = int.from_bytes(cipher.encrypt(b"\x00" * BLOCK_SIZE), "big")
    j0 = derive_j0(h, nonce)
    ciphertext = gctr(key, inc32(j0), plaintext)
    tag = compute_tag(key, h, j0, aad, ciphertext)

    return ciphertext + tag


def decrypt_gcm(
    data: bytes,
    key: bytes,
    nonce: bytes,
    aad: AADInput = b"",
) -> bytes:
    check_key(key)
    check_nonce(nonce)

    ciphertext, tag = split_tag(data)
    cipher = AES.new(key, AES.MODE_ECB)
    h = int.from_bytes(cipher.encrypt(b"\x00" * BLOCK_SIZE), "big")
    j0 = derive_j0(h, nonce)
    expected_tag = compute_tag(key, h, j0, aad, ciphertext)

    #проверяем тег до расшифрования, чтобы не выдать поврежденные данные
    if not compare_digest(tag, expected_tag):
        raise AuthenticationError("AAD mismatch or ciphertext tampered")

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

    def encrypt(self, plaintext: bytes, aad: AADInput = b"") -> bytes:
        return self.nonce + encrypt_gcm(plaintext, self.key, self.nonce, aad)

    def decrypt(self, data: bytes, aad: AADInput = b"") -> bytes:
        if len(data) < NONCE_BYTES + TAG_BYTES:
            raise ValueError("data is too short to contain a nonce and a GCM tag.")

        return decrypt_gcm(data[NONCE_BYTES:], self.key, data[:NONCE_BYTES], aad)

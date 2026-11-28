from __future__ import annotations

from Crypto.Cipher import AES

from cryptocore.modes.ecb import BLOCK_SIZE


#многочлен для генерации подключей CMAC, младшие 7 бит
RB = 0x87
MASK_128 = (1 << 128) - 1


def xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def shift_subkey(value: int) -> int:
    #сдвиг влево на один бит с редукцией по многочлену x^128 + x^7 + x^2 + x + 1
    carry = value >> 127
    value = (value << 1) & MASK_128
    if carry:
        value ^= RB

    return value


def check_key(key: bytes) -> None:
    if len(key) != BLOCK_SIZE:
        raise ValueError("key must be exactly 16 bytes for AES-128.")


def generate_subkeys(key: bytes) -> tuple[bytes, bytes]:
    check_key(key)
    cipher = AES.new(key, AES.MODE_ECB)
    value = int.from_bytes(cipher.encrypt(bytes(BLOCK_SIZE)), "big")
    subkey1 = shift_subkey(value)
    subkey2 = shift_subkey(subkey1)

    return subkey1.to_bytes(BLOCK_SIZE, "big"), subkey2.to_bytes(BLOCK_SIZE, "big")


class CMAC:
    def __init__(self, key: bytes | bytearray | memoryview) -> None:
        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise TypeError("CMAC requires a bytes-like key")

        key_bytes = bytes(key)
        check_key(key_bytes)
        self._cipher = AES.new(key_bytes, AES.MODE_ECB)
        self._subkey1, self._subkey2 = generate_subkeys(key_bytes)
        self._state = bytes(BLOCK_SIZE)
        self._buffer = b""

    def update(self, data: bytes | bytearray | memoryview) -> CMAC:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("CMAC.update() requires a bytes-like object")

        data = self._buffer + bytes(data)

        #последний блок всегда остается в буфере для финального шага
        while len(data) > BLOCK_SIZE:
            block, data = data[:BLOCK_SIZE], data[BLOCK_SIZE:]
            self._state = self._cipher.encrypt(xor_bytes(self._state, block))

        self._buffer = data
        return self

    def digest(self) -> bytes:
        if len(self._buffer) == BLOCK_SIZE:
            last_block = xor_bytes(self._buffer, self._subkey1)
        else:
            #неполный блок дополняется 10* до 16 байт
            padded = self._buffer + b"\x80" + b"\x00" * (BLOCK_SIZE - len(self._buffer) - 1)
            last_block = xor_bytes(padded, self._subkey2)

        return self._cipher.encrypt(xor_bytes(self._state, last_block))

    def hexdigest(self) -> str:
        return self.digest().hex()


def aes_cmac(key: bytes | bytearray | memoryview, data: bytes | bytearray | memoryview) -> str:
    return CMAC(key).update(data).hexdigest()

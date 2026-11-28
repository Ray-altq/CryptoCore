from __future__ import annotations

from hmac import compare_digest

from cryptocore.aead.errors import AuthenticationError
from cryptocore.csprng import generate_random_bytes
from cryptocore.mac.hmac import HMAC
from cryptocore.modes.ctr import decrypt_ctr, encrypt_ctr
from cryptocore.modes.ecb import BLOCK_SIZE


NONCE_BYTES = 16
TAG_BYTES = 32
_ENCRYPTION_CONTEXT = b"CryptoCore encrypt-then-mac encryption key"
_AUTHENTICATION_CONTEXT = b"CryptoCore encrypt-then-mac authentication key"


def derive_keys(master_key: bytes) -> tuple[bytes, bytes]:
    #из общего ключа получаем независимые ключи для шифрования и MAC
    key = bytes(master_key)
    if len(key) != BLOCK_SIZE:
        raise ValueError("master key must be exactly 16 bytes.")

    encryption_key = HMAC(key).update(_ENCRYPTION_CONTEXT).digest()[:BLOCK_SIZE]
    mac_key = HMAC(key).update(_AUTHENTICATION_CONTEXT).digest()

    return encryption_key, mac_key


def compute_tag(mac_key: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    #по схеме Encrypt-then-MAC тег покрывает шифротекст и AAD
    return HMAC(mac_key).update(ciphertext).update(aad).digest()


def encrypt_then_mac(
    plaintext: bytes,
    master_key: bytes,
    nonce: bytes,
    aad: bytes = b"",
) -> bytes:
    encryption_key, mac_key = derive_keys(master_key)
    ciphertext = encrypt_ctr(plaintext, encryption_key, nonce)
    tag = compute_tag(mac_key, ciphertext, aad)

    return ciphertext + tag


def decrypt_then_mac(
    data: bytes,
    master_key: bytes,
    nonce: bytes,
    aad: bytes = b"",
) -> bytes:
    if len(data) < TAG_BYTES:
        raise ValueError("ciphertext is too short to contain an authentication tag.")

    ciphertext, tag = data[:-TAG_BYTES], data[-TAG_BYTES:]
    encryption_key, mac_key = derive_keys(master_key)
    expected_tag = compute_tag(mac_key, ciphertext, aad)

    #сначала проверяем тег и только потом расшифровываем
    if not compare_digest(tag, expected_tag):
        raise AuthenticationError("AAD mismatch or ciphertext tampered")

    return decrypt_ctr(ciphertext, encryption_key, nonce)


class EncryptThenMAC:
    def __init__(self, master_key: bytes, nonce: bytes | None = None) -> None:
        derive_keys(master_key)
        self.master_key = bytes(master_key)

        if nonce is None:
            nonce = generate_random_bytes(NONCE_BYTES)
        if len(nonce) != NONCE_BYTES:
            raise ValueError("nonce must be exactly 16 bytes.")

        self.nonce = bytes(nonce)

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        return self.nonce + encrypt_then_mac(plaintext, self.master_key, self.nonce, aad)

    def decrypt(self, data: bytes, aad: bytes = b"") -> bytes:
        if len(data) < NONCE_BYTES + TAG_BYTES:
            raise ValueError("data is too short to contain a nonce and an authentication tag.")

        return decrypt_then_mac(
            data[NONCE_BYTES:],
            self.master_key,
            data[:NONCE_BYTES],
            aad,
        )

import hashlib
import hmac

import pytest
from Crypto.Cipher import AES

from cryptocore.aead.encrypt_then_mac import (
    NONCE_BYTES,
    TAG_BYTES,
    EncryptThenMAC,
    decrypt_then_mac,
    derive_keys,
    encrypt_then_mac,
)
from cryptocore.aead.errors import AuthenticationError


MASTER_KEY = bytes.fromhex("a13f994e207bc81672d50a61ee38b745")
NONCE = bytes(range(16))


def reference_ctr(plaintext: bytes, key: bytes, nonce: bytes) -> bytes:
    cipher = AES.new(
        key,
        AES.MODE_CTR,
        nonce=b"",
        initial_value=int.from_bytes(nonce, "big"),
    )
    return cipher.encrypt(plaintext)


def test_roundtrip():  #тест для полного цикла Encrypt-then-MAC
    plaintext = b"encrypt then mac"
    aad = b"header"

    data = encrypt_then_mac(plaintext, MASTER_KEY, NONCE, aad)

    assert decrypt_then_mac(data, MASTER_KEY, NONCE, aad) == plaintext


def test_output_format():  #тест для формата шифротекст || тег
    plaintext = bytes(range(64))

    data = encrypt_then_mac(plaintext, MASTER_KEY, NONCE)

    assert len(data) == len(plaintext) + TAG_BYTES
    assert data[:len(plaintext)] == reference_ctr(
        plaintext, derive_keys(MASTER_KEY)[0], NONCE
    )


def test_matches_manual_construction():  #тест для ручной сборки схемы
    plaintext = b"manual check"
    aad = bytes.fromhex("aabbccdd")
    encryption_key, mac_key = derive_keys(MASTER_KEY)

    ciphertext = reference_ctr(plaintext, encryption_key, NONCE)
    tag = hmac.new(mac_key, ciphertext + aad, hashlib.sha256).digest()

    assert encrypt_then_mac(plaintext, MASTER_KEY, NONCE, aad) == ciphertext + tag


def test_key_separation():  #тест для разделения ключей
    encryption_key, mac_key = derive_keys(MASTER_KEY)

    assert encryption_key != mac_key
    assert encryption_key != MASTER_KEY
    assert mac_key != MASTER_KEY
    assert derive_keys(MASTER_KEY) == (encryption_key, mac_key)
    assert derive_keys(bytes(16)) != (encryption_key, mac_key)


def test_deterministic():  #тест для повторяемого результата
    first = encrypt_then_mac(b"data", MASTER_KEY, NONCE, b"aad")
    second = encrypt_then_mac(b"data", MASTER_KEY, NONCE, b"aad")

    assert first == second


def test_aad_mismatch():  #тест для неверного AAD
    data = encrypt_then_mac(b"payload", MASTER_KEY, NONCE, b"correct")

    with pytest.raises(AuthenticationError):
        decrypt_then_mac(data, MASTER_KEY, NONCE, b"wrong")


def test_ciphertext_tamper():  #тест для измененного шифротекста
    data = bytearray(encrypt_then_mac(b"payload", MASTER_KEY, NONCE))
    data[0] ^= 0x01

    with pytest.raises(AuthenticationError):
        decrypt_then_mac(bytes(data), MASTER_KEY, NONCE)


def test_tag_tamper():  #тест для измененного тега
    data = bytearray(encrypt_then_mac(b"payload", MASTER_KEY, NONCE))
    data[-1] ^= 0x01

    with pytest.raises(AuthenticationError):
        decrypt_then_mac(bytes(data), MASTER_KEY, NONCE)


def test_wrong_master_key():  #тест для неверного мастер-ключа
    data = encrypt_then_mac(b"payload", MASTER_KEY, NONCE)

    with pytest.raises(AuthenticationError):
        decrypt_then_mac(data, bytes(range(16)), NONCE)


def test_empty_plaintext():  #тест для пустого сообщения
    data = encrypt_then_mac(b"", MASTER_KEY, NONCE, b"aad")

    assert len(data) == TAG_BYTES
    assert decrypt_then_mac(data, MASTER_KEY, NONCE, b"aad") == b""


def test_empty_aad():  #тест для пустого AAD
    data = encrypt_then_mac(b"payload", MASTER_KEY, NONCE)

    assert decrypt_then_mac(data, MASTER_KEY, NONCE) == b"payload"


def test_large_aad():  #тест для большого AAD
    aad = bytes(range(256)) * 400
    data = encrypt_then_mac(b"payload", MASTER_KEY, NONCE, aad)

    assert decrypt_then_mac(data, MASTER_KEY, NONCE, aad) == b"payload"


def test_too_short():  #тест для слишком коротких данных
    with pytest.raises(ValueError):
        decrypt_then_mac(bytes(TAG_BYTES - 1), MASTER_KEY, NONCE)


def test_bad_master_key():  #тест для мастер-ключа неверной длины
    with pytest.raises(ValueError):
        derive_keys(bytes(15))

    with pytest.raises(ValueError):
        encrypt_then_mac(b"data", bytes(32), NONCE)


def test_bad_nonce():  #тест для nonce неверной длины
    with pytest.raises(ValueError):
        encrypt_then_mac(b"data", MASTER_KEY, bytes(15))


def test_class_roundtrip():  #тест для класса EncryptThenMAC
    plaintext = b"class based"
    aad = b"metadata"

    encryptor = EncryptThenMAC(MASTER_KEY)
    data = encryptor.encrypt(plaintext, aad)

    assert len(data) == NONCE_BYTES + len(plaintext) + TAG_BYTES
    assert EncryptThenMAC(MASTER_KEY).decrypt(data, aad) == plaintext


def test_class_nonce_uniqueness():  #тест для уникальности 1000 nonce
    nonces = {EncryptThenMAC(MASTER_KEY).nonce for _ in range(1000)}

    assert len(nonces) == 1000


def test_class_short_data():  #тест для слишком коротких данных в классе
    with pytest.raises(ValueError):
        EncryptThenMAC(MASTER_KEY).decrypt(bytes(NONCE_BYTES + TAG_BYTES - 1))


def test_class_bad_nonce():  #тест для nonce неверной длины в классе
    with pytest.raises(ValueError):
        EncryptThenMAC(MASTER_KEY, bytes(12))

import pytest

cryptography = pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptocore.modes.gcm import decrypt_gcm, encrypt_gcm


@pytest.mark.parametrize("nonce_size", [8, 12, 16, 60])
@pytest.mark.parametrize("aad_size", [0, 1, 20, 1000])
@pytest.mark.parametrize("plaintext_size", [0, 1, 16, 100])
def test_matches_openssl_backend(
    nonce_size: int,
    aad_size: int,
    plaintext_size: int,
):  #тест совместимости с AES-GCM из OpenSSL
    key = bytes(range(16))
    nonce = bytes(range(nonce_size))
    plaintext = (bytes(range(256)) * 2)[:plaintext_size]
    aad = (bytes(range(256)) * 8)[:aad_size]

    expected = AESGCM(key).encrypt(nonce, plaintext, aad)

    assert encrypt_gcm(plaintext, key, nonce, aad) == expected
    assert decrypt_gcm(expected, key, nonce, aad) == plaintext

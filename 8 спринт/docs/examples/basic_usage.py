"""Короткий пример использования библиотеки CryptoCore."""

from __future__ import annotations

from cryptocore.aead import EncryptThenMAC
from cryptocore.hashes import sha256
from cryptocore.kdf import derive_key, pbkdf2_hmac_sha256
from cryptocore.mac import aes_cmac
from cryptocore.modes.gcm import GCM


AES_KEY = bytes.fromhex("a13f994e207bc81672d50a61ee38b745")
CMAC_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


def main() -> None:
    #хеш
    assert sha256(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    #GCM с AAD: класс сам хранит nonce в начале результата
    gcm = GCM(AES_KEY)
    encrypted = gcm.encrypt(b"message", b"metadata")
    assert gcm.decrypt(encrypted, b"metadata") == b"message"

    #Encrypt-then-MAC
    etm = EncryptThenMAC(AES_KEY)
    protected = etm.encrypt(b"message", b"metadata")
    assert etm.decrypt(protected, b"metadata") == b"message"

    #CMAC
    assert len(aes_cmac(CMAC_KEY, b"message")) == 32

    #PBKDF2 и иерархия ключей
    password_key = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)
    encryption_key = derive_key(password_key, "encryption", 32)
    authentication_key = derive_key(password_key, "authentication", 32)
    assert encryption_key != authentication_key

    print("basic usage ok")


if __name__ == "__main__":
    main()

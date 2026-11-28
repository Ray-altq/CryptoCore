import pytest
from Crypto.Cipher import AES
from Crypto.Hash import CMAC as ReferenceCMAC

from cryptocore.mac.cmac import CMAC, aes_cmac, generate_subkeys


KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
NIST_VECTORS = [
    (b"", "bb1d6929e95937287fa37d129b756746"),
    (
        bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "070a16b46b4d4144f79bdd9dd04a287c",
    ),
    (
        bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411"
        ),
        "dfa66747de9ae63030ca32611497c827",
    ),
    (
        bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172a"
            "ae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52ef"
            "f69f2445df4f9b17ad2b417be66c3710"
        ),
        "51f0bebf7e3b9d92fc49741779363cfe",
    ),
]


def reference_cmac(data: bytes) -> str:
    mac = ReferenceCMAC.new(KEY, ciphermod=AES)
    mac.update(data)
    return mac.hexdigest()


@pytest.mark.parametrize(("message", "expected"), NIST_VECTORS)
def test_nist_vectors(message: bytes, expected: str):  #тест на векторах NIST SP 800-38B
    assert aes_cmac(KEY, message) == expected


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 33, 64, 100])
def test_matches_reference(size: int):  #сверка с эталонной библиотекой
    message = bytes(range(256))[:size]

    assert aes_cmac(KEY, message) == reference_cmac(message)


@pytest.mark.parametrize("chunk_size", [1, 15, 16, 17, 8192])
def test_chunks(chunk_size: int):  #тест для обновления CMAC частями
    message = bytes(range(256)) * 2
    mac = CMAC(KEY)

    for offset in range(0, len(message), chunk_size):
        mac.update(message[offset : offset + chunk_size])

    assert mac.digest() == bytes.fromhex(reference_cmac(message))


def test_after_digest():  #тест для повторного digest и продолжения обновления
    mac = CMAC(KEY).update(b"ab")
    expected = bytes.fromhex(reference_cmac(b"ab"))

    assert mac.digest() == mac.digest() == expected
    mac.update(b"c")

    assert mac.hexdigest() == reference_cmac(b"abc")


def test_generate_subkeys():  #тест для подключей CMAC
    first, second = generate_subkeys(KEY)

    assert len(first) == len(second) == 16
    assert first != second


@pytest.mark.parametrize("size", [0, 15, 17, 32])
def test_bad_key_length(size: int):  #тест для ключа неверной длины
    with pytest.raises(ValueError):
        CMAC(bytes(size))


@pytest.mark.parametrize("value", ["key", 16, None])
def test_bad_key_type(value):  #тест для неверного типа ключа
    with pytest.raises(TypeError):
        CMAC(value)


def test_bad_data_type():  #тест для неверного типа сообщения
    with pytest.raises(TypeError):
        CMAC(KEY).update("abc")


def test_bytes_like():  #тест для изменяемых буферов
    assert aes_cmac(bytearray(KEY), memoryview(b"abc")) == reference_cmac(b"abc")

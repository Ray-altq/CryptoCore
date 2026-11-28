import hashlib
import hmac

import pytest

from cryptocore.kdf.hkdf import MAX_LENGTH, derive_key


def reference_derive(master_key: bytes, context: bytes, length: int) -> bytes:
    derived = b""
    counter = 1

    while len(derived) < length:
        derived += hmac.new(
            master_key,
            context + counter.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        counter += 1

    return derived[:length]


@pytest.mark.parametrize("master_size", [0, 1, 16, 32, 64, 100])
@pytest.mark.parametrize("length", [1, 16, 31, 32, 33, 64, 100])
def test_matches_reference(master_size: int, length: int):  #сверка с эталонной схемой
    master_key = bytes(range(256))[:master_size]
    context = b"encryption"

    assert derive_key(master_key, context, length) == reference_derive(
        master_key, context, length
    )


def test_deterministic():  #тест для повторяемого результата
    master_key = bytes(32)

    assert derive_key(master_key, "encryption", 32) == derive_key(
        master_key, "encryption", 32
    )


def test_context_separation():  #тест для разделения по контексту
    master_key = bytes(32)

    encryption_key = derive_key(master_key, "encryption", 32)
    authentication_key = derive_key(master_key, "authentication", 32)

    assert encryption_key != authentication_key


def test_context_types():  #тест для строкового и байтового контекста
    master_key = bytes(32)

    assert derive_key(master_key, "encryption", 32) == derive_key(
        master_key, b"encryption", 32
    )


def test_utf8_context():  #тест для контекста в UTF-8
    context = "шифрование"

    assert derive_key(b"master", context, 32) == reference_derive(
        b"master", context.encode(), 32
    )


def test_bytes_like():  #тест для изменяемых буферов
    master_key = bytearray(b"master key")
    context = memoryview(b"context")

    assert derive_key(master_key, context, 32) == reference_derive(
        bytes(master_key), bytes(context), 32
    )


@pytest.mark.parametrize("length", [1, 15, 16, 17, 32, 33, 65, 100])
def test_exact_length(length: int):  #тест для точной длины результата
    result = derive_key(b"master", b"context", length)

    assert isinstance(result, bytes)
    assert len(result) == length


@pytest.mark.parametrize("length", [0, -1, 1.5, "32", True])
def test_bad_length(length):  #тест для неверной длины
    with pytest.raises(ValueError):
        derive_key(b"master", b"context", length)


def test_too_large_length():  #тест для слишком большой длины
    with pytest.raises(ValueError):
        derive_key(b"master", b"context", MAX_LENGTH + 1)


def test_bad_types():  #тест для неверных типов ключа и контекста
    with pytest.raises(TypeError):
        derive_key(123, b"context", 32)

    with pytest.raises(TypeError):
        derive_key(b"master", 123, 32)

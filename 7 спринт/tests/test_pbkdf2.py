import hashlib

import pytest

from cryptocore.kdf.pbkdf2 import MAX_DKLEN, pbkdf2_hmac_sha256


SHA256_VECTORS = [
    (
        b"password",
        b"salt",
        1,
        32,
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
    ),
    (
        b"password",
        b"salt",
        2,
        32,
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
    ),
    (
        b"password",
        b"salt",
        4096,
        32,
        "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
    ),
    (
        b"passwordPASSWORDpassword",
        b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
        4096,
        40,
        "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1"
        "c635518c7dac47e9",
    ),
]


@pytest.mark.parametrize(
    ("password", "salt", "iterations", "dklen", "expected"),
    SHA256_VECTORS,
)
def test_sha256_vectors(
    password: bytes,
    salt: bytes,
    iterations: int,
    dklen: int,
    expected: str,
):  #тест на известных векторах PBKDF2-HMAC-SHA256
    assert pbkdf2_hmac_sha256(password, salt, iterations, dklen).hex() == expected


@pytest.mark.parametrize("iterations", [1, 2, 3])
@pytest.mark.parametrize("dklen", [1, 16, 31, 32, 33, 64, 100])
def test_matches_hashlib(iterations: int, dklen: int):  #сверка с эталонной библиотекой
    password = b"correct horse battery staple"
    salt = bytes(range(16))

    expected = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen)

    assert pbkdf2_hmac_sha256(password, salt, iterations, dklen) == expected


@pytest.mark.parametrize("size", [0, 1, 63, 64, 65, 100])
def test_password_lengths(size: int):  #тест для паролей разной длины
    password = bytes(range(256))[:size]
    salt = b"salt"

    expected = hashlib.pbkdf2_hmac("sha256", password, salt, 2, 32)

    assert pbkdf2_hmac_sha256(password, salt, 2, 32) == expected


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 64])
def test_salt_lengths(size: int):  #тест для солей разной длины
    password = b"password"
    salt = bytes(range(256))[:size]

    expected = hashlib.pbkdf2_hmac("sha256", password, salt, 2, 32)

    assert pbkdf2_hmac_sha256(password, salt, 2, 32) == expected


def test_empty_password_and_salt():  #тест для пустых пароля и соли
    expected = hashlib.pbkdf2_hmac("sha256", b"", b"", 1, 32)

    assert pbkdf2_hmac_sha256(b"", b"", 1, 32) == expected


def test_str_input():  #тест для строк в UTF-8
    password = "пароль"
    salt = "соль"

    expected = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 2, 32)

    assert pbkdf2_hmac_sha256(password, salt, 2, 32) == expected


def test_bytes_like():  #тест для изменяемых буферов
    password = bytearray(b"password")
    salt = memoryview(b"salt")

    expected = hashlib.pbkdf2_hmac("sha256", bytes(password), bytes(salt), 2, 32)

    assert pbkdf2_hmac_sha256(password, salt, 2, 32) == expected


def test_deterministic():  #тест для повторяемого результата
    first = pbkdf2_hmac_sha256(b"password", b"salt", 10, 32)
    second = pbkdf2_hmac_sha256(b"password", b"salt", 10, 32)

    assert first == second


def test_iterations_change_output():  #тест для влияния числа итераций
    first = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)
    second = pbkdf2_hmac_sha256(b"password", b"salt", 2, 32)

    assert first != second


@pytest.mark.parametrize("iterations", [0, -1, 1.5, "3", True])
def test_bad_iterations(iterations):  #тест для неверного числа итераций
    with pytest.raises(ValueError):
        pbkdf2_hmac_sha256(b"password", b"salt", iterations, 32)


@pytest.mark.parametrize("dklen", [0, -1, 1.5, "32", True])
def test_bad_length(dklen):  #тест для неверной длины ключа
    with pytest.raises(ValueError):
        pbkdf2_hmac_sha256(b"password", b"salt", 1, dklen)


def test_too_large_length():  #тест для слишком большой длины ключа
    with pytest.raises(ValueError):
        pbkdf2_hmac_sha256(b"password", b"salt", 1, MAX_DKLEN + 1)


def test_bad_types():  #тест для неверных типов пароля и соли
    with pytest.raises(TypeError):
        pbkdf2_hmac_sha256(123, b"salt", 1, 32)

    with pytest.raises(TypeError):
        pbkdf2_hmac_sha256(b"password", 123, 1, 32)


@pytest.mark.parametrize("dklen", [1, 20, 32, 40, 100])
def test_exact_length(dklen: int):  #тест для точной длины результата
    result = pbkdf2_hmac_sha256(b"password", b"salt", 1, dklen)

    assert isinstance(result, bytes)
    assert len(result) == dklen

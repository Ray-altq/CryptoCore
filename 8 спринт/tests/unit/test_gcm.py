import pytest
from Crypto.Cipher import AES

from cryptocore.modes.gcm import (
    GCM,
    GHASH,
    TAG_BYTES,
    AuthenticationError,
    decrypt_gcm,
    encrypt_gcm,
    gf_multiply,
    ghash,
    inc32,
)


NIST_VECTORS = [
    (
        "test case 1",
        "00" * 16,
        "",
        "00" * 12,
        "",
        "",
        "58e2fccefa7e3061367f1d57a4e7455a",
    ),
    (
        "test case 2",
        "00" * 16,
        "00" * 16,
        "00" * 12,
        "",
        "0388dace60b6a392f328c2b971b2fe78",
        "ab6e47d42cec13bdf53a67b21257bddf",
    ),
    (
        "test case 3",
        "feffe9928665731c6d6a8f9467308308",
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b391aafd255",
        "cafebabefacedbaddecaf888",
        "",
        "42831ec2217774244b7221b784d0d49c"
        "e3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa05"
        "1ba30b396a0aac973d58e091473f5985",
        "4d5c2af327cd64a62cf35abd2ba6fab4",
    ),
    (
        "test case 4",
        "feffe9928665731c6d6a8f9467308308",
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b39",
        "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "42831ec2217774244b7221b784d0d49c"
        "e3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa05"
        "1ba30b396a0aac973d58e091",
        "5bc94fbc3221a5db94fae95ae7121a47",
    ),
    (
        "test case 5",
        "feffe9928665731c6d6a8f9467308308",
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b39",
        "cafebabefacedbad",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "61353b4c2806934a777ff51fa22a4755"
        "699b2a714fcdc6f83766e5f97b6c7423"
        "73806900e49f24b22b097544d4896b42"
        "4989b5e1ebac0f07c23f4598",
        "3612d2e79e3b0785561be14aaca2fccb",
    ),
]


def reference_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return ciphertext + tag


@pytest.mark.parametrize(
    ("name", "key", "plaintext", "nonce", "aad", "ciphertext", "tag"),
    NIST_VECTORS,
    ids=[vector[0] for vector in NIST_VECTORS],
)
def test_nist_vectors(
    name: str,
    key: str,
    plaintext: str,
    nonce: str,
    aad: str,
    ciphertext: str,
    tag: str,
):  #тест на официальных векторах GCM
    key_bytes = bytes.fromhex(key)
    plaintext_bytes = bytes.fromhex(plaintext)
    nonce_bytes = bytes.fromhex(nonce)
    aad_bytes = bytes.fromhex(aad)
    expected = bytes.fromhex(ciphertext + tag)

    assert encrypt_gcm(plaintext_bytes, key_bytes, nonce_bytes, aad_bytes) == expected
    assert decrypt_gcm(expected, key_bytes, nonce_bytes, aad_bytes) == plaintext_bytes


@pytest.mark.parametrize("nonce_size", [8, 12, 16, 60])
@pytest.mark.parametrize("plaintext_size", [0, 1, 15, 16, 17, 100])
def test_matches_reference(nonce_size: int, plaintext_size: int):  #сверка с эталонной библиотекой
    key = bytes(range(16))
    nonce = bytes(range(nonce_size))
    plaintext = bytes(range(256))[:plaintext_size]
    aad = b"associated data"

    expected = reference_encrypt(key, nonce, plaintext, aad)

    assert encrypt_gcm(plaintext, key, nonce, aad) == expected
    assert decrypt_gcm(expected, key, nonce, aad) == plaintext


def test_empty_data():  #тест для пустых AAD и сообщения
    key = bytes(16)
    nonce = bytes(12)

    result = encrypt_gcm(b"", key, nonce)

    assert len(result) == TAG_BYTES
    assert decrypt_gcm(result, key, nonce) == b""


def test_large_aad():  #тест для большого объема AAD
    key = bytes(range(16))
    nonce = bytes(range(12))
    plaintext = b"secret"
    aad = bytes(range(256)) * 400

    result = encrypt_gcm(plaintext, key, nonce, aad)

    assert result == reference_encrypt(key, nonce, plaintext, aad)
    assert decrypt_gcm(result, key, nonce, aad) == plaintext


def test_large_unaligned_aad():  #тест для большого AAD некратной длины
    key = bytes(range(16))
    nonce = bytes(range(12))
    plaintext = bytes(range(32))
    aad = (bytes(range(256)) * 391)[:100_001]

    result = encrypt_gcm(plaintext, key, nonce, aad)

    assert result == reference_encrypt(key, nonce, plaintext, aad)
    assert decrypt_gcm(result, key, nonce, aad) == plaintext


def test_ghash_chunks():  #тест для GHASH по одному байту
    key = bytes(range(16))
    h = int.from_bytes(AES.new(key, AES.MODE_ECB).encrypt(bytes(16)), "big")
    data = bytes(range(256)) * 16
    state = GHASH(h)

    for value in data:
        state.update(bytes([value]))

    assert state.digest() == ghash(h, data)


def test_ghash_mixed_chunks():  #тест для GHASH с разными размерами частей
    key = bytes(range(16))
    h = int.from_bytes(AES.new(key, AES.MODE_ECB).encrypt(bytes(16)), "big")
    data = (bytes(range(256)) * 400)[:100_000]
    expected = GHASH(h).update(data).digest()
    state = GHASH(h)
    sizes = [1, 3, 15, 16, 17, 4096]
    offset = 0

    while offset < len(data):
        size = sizes[offset % len(sizes)]
        state.update(data[offset : offset + size])
        offset += size

    assert state.digest() == expected


def test_ghash_table_matches_bitwise():  #тест для предвычисленной таблицы
    key = bytes(range(16))
    h = int.from_bytes(AES.new(key, AES.MODE_ECB).encrypt(bytes(16)), "big")
    state = GHASH(h)

    for value in [0, 1, 2, 3, 0x80000000000000000000000000000000, (1 << 127) - 1, (1 << 128) - 1]:
        assert state._multiply(value) == gf_multiply(value, h)


def test_aad_chunks():  #тест для AAD, переданного частями
    key = bytes(range(16))
    nonce = bytes(range(12))
    plaintext = b"payload"
    aad = bytes(range(256)) * 400
    chunks = [aad[index : index + 777] for index in range(0, len(aad), 777)]

    result = encrypt_gcm(plaintext, key, nonce, chunks)

    assert result == reference_encrypt(key, nonce, plaintext, aad)
    assert decrypt_gcm(result, key, nonce, chunks) == plaintext


def test_aad_generator():  #тест для AAD из генератора
    key = bytes(range(16))
    nonce = bytes(range(12))
    aad = bytes(range(256)) * 40

    result = encrypt_gcm(b"data", key, nonce, (bytes([value]) for value in aad))

    assert result == reference_encrypt(key, nonce, b"data", aad)


def test_aad_bad_chunk():  #тест для неверного типа части AAD
    with pytest.raises(TypeError):
        encrypt_gcm(b"data", bytes(16), bytes(12), [b"ok", 123])


def test_class_roundtrip():  #тест для класса GCM
    key = bytes(range(16))
    aad = b"header"
    plaintext = b"message for GCM"

    encryptor = GCM(key)
    data = encryptor.encrypt(plaintext, aad)

    assert len(data) == 12 + len(plaintext) + TAG_BYTES
    assert GCM(key).decrypt(data, aad) == plaintext


def test_nonce_uniqueness():  #тест для уникальности 1000 nonce
    key = bytes(16)
    nonces = {GCM(key).nonce for _ in range(1000)}

    assert len(nonces) == 1000


def test_nonce_reuse_detected_by_tag():  #тест для расшифрования с другим nonce
    key = bytes(range(16))
    plaintext = b"data"
    aad = b"aad"
    data = GCM(key, bytes(12)).encrypt(plaintext, aad)

    with pytest.raises(AuthenticationError):
        decrypt_gcm(data[12:], key, bytes(12)[:-1] + b"\x01", aad)


def test_aad_mismatch():  #тест для неверного AAD
    key = bytes(range(16))
    nonce = bytes(range(12))
    data = encrypt_gcm(b"payload", key, nonce, b"correct")

    with pytest.raises(AuthenticationError):
        decrypt_gcm(data, key, nonce, b"wrong")


def test_tag_tamper():  #тест для измененного тега
    key = bytes(range(16))
    nonce = bytes(range(12))
    data = bytearray(encrypt_gcm(b"payload", key, nonce))
    data[-1] ^= 0x01

    with pytest.raises(AuthenticationError):
        decrypt_gcm(bytes(data), key, nonce)


def test_ciphertext_tamper():  #тест для измененного шифротекста
    key = bytes(range(16))
    nonce = bytes(range(12))
    data = bytearray(encrypt_gcm(b"payload", key, nonce))
    data[0] ^= 0x01

    with pytest.raises(AuthenticationError):
        decrypt_gcm(bytes(data), key, nonce)


def test_wrong_key():  #тест для неверного ключа
    nonce = bytes(range(12))
    data = encrypt_gcm(b"payload", bytes(range(16)), nonce)

    with pytest.raises(AuthenticationError):
        decrypt_gcm(data, bytes(range(1, 17)), nonce)


def test_inc32_wrap():  #тест для переполнения младшего счетчика
    block = b"\xff" * 12 + b"\xff\xff\xff\xff"

    assert inc32(block) == b"\xff" * 12 + b"\x00\x00\x00\x00"


@pytest.mark.parametrize("data", [b"", b"\x00" * 15])
def test_too_short(data: bytes):  #тест для слишком короткого шифротекста
    with pytest.raises(ValueError):
        decrypt_gcm(data, bytes(16), bytes(12))


def test_bad_key():  #тест для ключа неверной длины
    with pytest.raises(ValueError):
        encrypt_gcm(b"data", bytes(15), bytes(12))


def test_empty_nonce():  #тест для пустого nonce
    with pytest.raises(ValueError):
        encrypt_gcm(b"data", bytes(16), b"")


def test_class_bad_nonce():  #тест для nonce неверной длины в классе
    with pytest.raises(ValueError):
        GCM(bytes(16), bytes(16))


def test_class_short_data():  #тест для слишком коротких данных в классе
    with pytest.raises(ValueError):
        GCM(bytes(16)).decrypt(bytes(27))

from pathlib import Path

import pytest
from Crypto.Cipher import AES

from cryptocore.cli import CliError, main, parse_options


KEY = "a13f994e207bc81672d50a61ee38b745"
AAD = "aabbccddeeff"
NONCE_BYTES = 12
TAG_BYTES = 16


def reference_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return ciphertext + tag


def encrypt_file(tmp_path: Path, capsys, data: bytes, aad: str = AAD) -> tuple[Path, bytes]:
    source = tmp_path / "plain.bin"
    result = tmp_path / "cipher.bin"
    source.write_bytes(data)

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
            "--input", str(source), "--output", str(result), "--aad", aad,
        ]
    )
    output = capsys.readouterr()

    assert code == 0
    assert output.out == ""
    assert output.err == ""
    return result, result.read_bytes()


def test_gcm_args():  #тест для аргументов GCM
    options = parse_options(
        [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
            "--input", "plain.txt", "--output", "cipher.bin", "--aad", AAD,
        ]
    )

    assert options.mode == "gcm"
    assert options.iv is None
    assert options.aad == bytes.fromhex(AAD)


def test_gcm_nonce_arg():  #тест для параметра --nonce
    nonce = bytes(range(12))
    options = parse_options(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--nonce", nonce.hex(), "--input", "cipher.bin", "--output", "plain.txt",
        ]
    )

    assert options.iv == nonce


def test_gcm_roundtrip(tmp_path: Path, capsys):  #тест для полного цикла GCM
    data = b"GCM round trip data"
    cipher, encrypted = encrypt_file(tmp_path, capsys, data)
    output = tmp_path / "decrypted.bin"

    assert len(encrypted) == NONCE_BYTES + len(data) + TAG_BYTES

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(cipher), "--output", str(output), "--aad", AAD,
        ]
    )
    captured = capsys.readouterr()

    assert code == 0
    assert captured.out == ""
    assert captured.err == ""
    assert output.read_bytes() == data


def test_gcm_matches_reference(tmp_path: Path, capsys):  #тест для сверки CLI с эталоном
    data = bytes(range(256)) * 3
    cipher, encrypted = encrypt_file(tmp_path, capsys, data)
    nonce = encrypted[:NONCE_BYTES]
    expected = reference_encrypt(bytes.fromhex(KEY), nonce, data, bytes.fromhex(AAD))

    assert encrypted[NONCE_BYTES:] == expected
    assert cipher.exists()


def test_gcm_empty_plaintext(tmp_path: Path, capsys):  #тест для пустого файла
    cipher, encrypted = encrypt_file(tmp_path, capsys, b"")
    output = tmp_path / "decrypted.bin"

    assert len(encrypted) == NONCE_BYTES + TAG_BYTES

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(cipher), "--output", str(output), "--aad", AAD,
        ]
    )

    assert code == 0
    assert output.read_bytes() == b""


def test_gcm_decrypt_with_iv(tmp_path: Path, capsys):  #тест для nonce из --iv
    data = b"nonce from argument"
    _, encrypted = encrypt_file(tmp_path, capsys, data)
    nonce = encrypted[:NONCE_BYTES]
    payload = tmp_path / "payload.bin"
    payload.write_bytes(encrypted[NONCE_BYTES:])
    output = tmp_path / "decrypted.bin"

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--iv", nonce.hex(), "--input", str(payload), "--output", str(output),
            "--aad", AAD,
        ]
    )

    assert code == 0
    assert output.read_bytes() == data


def test_gcm_decrypt_with_nonce_alias(tmp_path: Path, capsys):  #тест для alias --nonce
    data = b"nonce alias"
    _, encrypted = encrypt_file(tmp_path, capsys, data)
    nonce = encrypted[:NONCE_BYTES]
    payload = tmp_path / "payload.bin"
    payload.write_bytes(encrypted[NONCE_BYTES:])
    output = tmp_path / "decrypted.bin"

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--nonce", nonce.hex(), "--input", str(payload), "--output", str(output),
            "--aad", AAD,
        ]
    )

    assert code == 0
    assert output.read_bytes() == data


def test_gcm_unique_nonce(tmp_path: Path, capsys):  #тест для уникального nonce при шифровании
    data = b"same plaintext"
    _, first = encrypt_file(tmp_path, capsys, data)
    source = tmp_path / "second.bin"
    result = tmp_path / "second.enc"
    source.write_bytes(data)

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
            "--input", str(source), "--output", str(result), "--aad", AAD,
        ]
    )
    second = result.read_bytes()

    assert code == 0
    assert first[:NONCE_BYTES] != second[:NONCE_BYTES]
    assert first[NONCE_BYTES:] != second[NONCE_BYTES:]


def test_gcm_wrong_aad(tmp_path: Path, capsys):  #тест для неверного AAD
    cipher, _ = encrypt_file(tmp_path, capsys, b"secret")
    output = tmp_path / "decrypted.bin"

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(cipher), "--output", str(output), "--aad", "00112233",
        ]
    )
    captured = capsys.readouterr()

    assert code == 1
    assert captured.out == ""
    assert "[ERROR] Authentication failed" in captured.err
    assert not output.exists()


def test_gcm_tampered_ciphertext(tmp_path: Path, capsys):  #тест для измененного шифротекста
    cipher, encrypted = encrypt_file(tmp_path, capsys, b"payload")
    tampered = tmp_path / "tampered.bin"
    data = bytearray(encrypted)
    data[NONCE_BYTES] ^= 0x01
    tampered.write_bytes(bytes(data))
    output = tmp_path / "decrypted.bin"

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(tampered), "--output", str(output), "--aad", AAD,
        ]
    )

    assert code == 1
    assert not output.exists()


def test_gcm_tampered_tag(tmp_path: Path, capsys):  #тест для измененного тега
    cipher, encrypted = encrypt_file(tmp_path, capsys, b"payload")
    tampered = tmp_path / "tampered.bin"
    data = bytearray(encrypted)
    data[-1] ^= 0x01
    tampered.write_bytes(bytes(data))
    output = tmp_path / "decrypted.bin"

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(tampered), "--output", str(output), "--aad", AAD,
        ]
    )

    assert code == 1
    assert not output.exists()


def test_gcm_keeps_existing_output(tmp_path: Path, capsys):  #тест для сохранения старого выходного файла
    cipher, encrypted = encrypt_file(tmp_path, capsys, b"payload")
    tampered = tmp_path / "tampered.bin"
    data = bytearray(encrypted)
    data[-1] ^= 0x01
    tampered.write_bytes(bytes(data))
    output = tmp_path / "decrypted.bin"
    output.write_bytes(b"old data")

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(tampered), "--output", str(output), "--aad", AAD,
        ]
    )

    assert code == 1
    assert output.read_bytes() == b"old data"


def test_gcm_wrong_key(tmp_path: Path, capsys):  #тест для неверного ключа
    cipher, _ = encrypt_file(tmp_path, capsys, b"payload")
    output = tmp_path / "decrypted.bin"

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt",
            "--key", "00112233445566778899aabbccddeeff",
            "--input", str(cipher), "--output", str(output), "--aad", AAD,
        ]
    )

    assert code == 1
    assert not output.exists()


def test_gcm_bad_aad_hex(tmp_path: Path, capsys):  #тест для неверной hex-строки AAD
    source = tmp_path / "plain.bin"
    source.write_bytes(b"data")

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
            "--input", str(source), "--output", str(tmp_path / "cipher.bin"),
            "--aad", "not-hex",
        ]
    )
    captured = capsys.readouterr()

    assert code == 1
    assert "--aad must be a valid hexadecimal string" in captured.err


def test_gcm_aad_other_mode():  #тест для запрета AAD в других режимах
    with pytest.raises(CliError):
        parse_options(
            [
                "--algorithm", "aes", "--mode", "cbc", "--encrypt", "--key", KEY,
                "--input", "plain.txt", "--output", "cipher.bin", "--aad", AAD,
            ]
        )


def test_gcm_iv_encrypt_error():  #тест для запрета nonce при шифровании
    with pytest.raises(CliError):
        parse_options(
            [
                "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
                "--iv", "00112233445566778899aabb", "--input", "plain.txt",
                "--output", "cipher.bin",
            ]
        )


def test_gcm_bad_nonce_length():  #тест для nonce неверной длины
    with pytest.raises(CliError):
        parse_options(
            [
                "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
                "--iv", "00112233445566778899aabbccddeeff", "--input", "cipher.bin",
                "--output", "plain.txt",
            ]
        )


def test_gcm_short_nonce_file(tmp_path: Path, capsys):  #тест для файла короче nonce
    source = tmp_path / "short.bin"
    source.write_bytes(bytes(5))

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(source), "--output", str(tmp_path / "out.bin"),
        ]
    )
    captured = capsys.readouterr()

    assert code == 1
    assert "too short to contain GCM nonce" in captured.err


def test_gcm_short_tag_file(tmp_path: Path, capsys):  #тест для файла короче тега
    source = tmp_path / "short.bin"
    source.write_bytes(bytes(12) + bytes(8))

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(source), "--output", str(tmp_path / "out.bin"),
        ]
    )
    captured = capsys.readouterr()

    assert code == 1
    assert "too short to contain a GCM tag" in captured.err


def test_gcm_generated_key(tmp_path: Path, capsys):  #тест для автоматически созданного ключа
    data = b"generated key"
    source = tmp_path / "plain.bin"
    cipher = tmp_path / "cipher.bin"
    output = tmp_path / "decrypted.bin"
    source.write_bytes(data)

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt",
            "--input", str(source), "--output", str(cipher), "--aad", AAD,
        ]
    )
    generated = capsys.readouterr()

    assert code == 0
    assert "[INFO] Generated random key: " in generated.out
    key = generated.out.split(": ")[-1].strip()

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", key,
            "--input", str(cipher), "--output", str(output), "--aad", AAD,
        ]
    )

    assert code == 0
    assert output.read_bytes() == data


def test_gcm_aad_file_roundtrip(tmp_path: Path, capsys):  #тест для AAD из файла
    data = bytes(range(256)) * 20
    aad = bytes(range(256)) * 800
    source = tmp_path / "plain.bin"
    aad_file = tmp_path / "aad.bin"
    cipher = tmp_path / "cipher.bin"
    output = tmp_path / "decrypted.bin"
    source.write_bytes(data)
    aad_file.write_bytes(aad)

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
            "--input", str(source), "--output", str(cipher), "--aad-file", str(aad_file),
        ]
    )
    assert code == 0

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(cipher), "--output", str(output), "--aad-file", str(aad_file),
        ]
    )
    captured = capsys.readouterr()

    assert code == 0
    assert captured.err == ""
    assert output.read_bytes() == data


def test_gcm_aad_file_matches_hex(tmp_path: Path, capsys):  #тест для совпадения --aad и --aad-file
    data = b"same aad"
    aad = bytes(range(256)) * 20
    source = tmp_path / "plain.bin"
    aad_file = tmp_path / "aad.bin"
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"
    first_plain = tmp_path / "first.txt"
    second_plain = tmp_path / "second.txt"
    source.write_bytes(data)
    aad_file.write_bytes(aad)

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
            "--input", str(source), "--output", str(first), "--aad", aad.hex(),
        ]
    )
    assert code == 0

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
            "--input", str(source), "--output", str(second), "--aad-file", str(aad_file),
        ]
    )
    assert code == 0

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(first), "--output", str(first_plain), "--aad", aad.hex(),
        ]
    )
    assert code == 0

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", KEY,
            "--input", str(second), "--output", str(second_plain), "--aad-file", str(aad_file),
        ]
    )
    assert code == 0
    assert first_plain.read_bytes() == second_plain.read_bytes() == data


def test_gcm_aad_file_conflict(tmp_path: Path):  #тест для конфликта --aad и --aad-file
    with pytest.raises(SystemExit):
        parse_options(
            [
                "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
                "--input", "plain.bin", "--output", "cipher.bin",
                "--aad", AAD, "--aad-file", str(tmp_path / "aad.bin"),
            ]
        )


def test_gcm_aad_file_other_mode(tmp_path: Path):  #тест для AAD-файла вне GCM
    with pytest.raises(CliError):
        parse_options(
            [
                "--algorithm", "aes", "--mode", "cbc", "--encrypt", "--key", KEY,
                "--input", "plain.bin", "--output", "cipher.bin",
                "--aad-file", str(tmp_path / "aad.bin"),
            ]
        )


def test_gcm_aad_file_missing(tmp_path: Path, capsys):  #тест для отсутствующего AAD-файла
    data = b"payload"
    source = tmp_path / "plain.bin"
    source.write_bytes(data)

    code = main(
        [
            "--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
            "--input", str(source), "--output", str(tmp_path / "cipher.bin"),
            "--aad-file", str(tmp_path / "missing.bin"),
        ]
    )
    captured = capsys.readouterr()

    assert code == 1
    assert "failed to read AAD file" in captured.err


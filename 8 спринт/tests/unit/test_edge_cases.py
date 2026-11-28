from pathlib import Path

import pytest

from cryptocore.cli import CliError, CliOptions, DgstOptions, encrypt_mode, decrypt_mode, run, run_digest
from cryptocore.file_io import add_nonce, write_binary_file
from cryptocore.kdf.pbkdf2 import DEFAULT_ITERATIONS, as_bytes, prf_sha256
from cryptocore.mac.file_mac import cmac_file
from cryptocore.mac.hmac import hmac_sha256
from cryptocore.modes.ecb import pkcs7_pad, pkcs7_unpad
from cryptocore.modes.gcm import ghash, inc32


def test_add_nonce_bad_length():  #тест для неверной длины nonce
    with pytest.raises(ValueError):
        add_nonce(b"short", b"data")


def test_write_binary_file_error(tmp_path: Path):  #тест для ошибки записи
    directory = tmp_path / "directory"
    directory.mkdir()

    with pytest.raises(OSError):
        write_binary_file(directory, b"data")


@pytest.mark.parametrize("block_size", [0, -1, 256])
def test_pkcs7_pad_bad_block_size(block_size: int):  #тест для неверного размера блока
    with pytest.raises(ValueError):
        pkcs7_pad(b"data", block_size)


def test_pkcs7_unpad_empty():  #тест для пустого входа
    with pytest.raises(ValueError):
        pkcs7_unpad(b"")


def test_pkcs7_unpad_not_aligned():  #тест для некратной длины
    with pytest.raises(ValueError):
        pkcs7_unpad(b"abc")


def test_pkcs7_unpad_bad_length():  #тест для нулевой длины padding
    with pytest.raises(ValueError):
        pkcs7_unpad(bytes(16))


def test_pkcs7_unpad_bad_bytes():  #тест для неверных байтов padding
    with pytest.raises(ValueError):
        pkcs7_unpad(b"\x01" * 15 + b"\x02")


def test_ghash_bad_length():  #тест для GHASH с некратной длиной
    with pytest.raises(ValueError):
        ghash(0, b"abc")


def test_inc32_bad_length():  #тест для счетчика неверной длины
    with pytest.raises(ValueError):
        inc32(b"abc")


def test_as_bytes_bad_type():  #тест для неверного типа
    with pytest.raises(TypeError):
        as_bytes(123, "value")


def test_prf_sha256():  #тест для PRF PBKDF2
    assert prf_sha256(b"key", b"data") == bytes.fromhex(
        hmac_sha256(b"key", b"data")
    )


def test_cmac_file_missing(tmp_path: Path):  #тест для отсутствующего файла CMAC
    with pytest.raises(OSError):
        cmac_file(tmp_path / "missing.bin", bytes(16))


def test_mode_dispatch_error():  #тест для неизвестного режима
    with pytest.raises(CliError):
        encrypt_mode("bad", b"data", bytes(16), bytes(16))
    with pytest.raises(CliError):
        decrypt_mode("bad", b"data", bytes(16), bytes(16))


def test_run_missing_key(tmp_path: Path):  #тест для отсутствующего ключа
    options = CliOptions(
        algorithm="aes",
        mode="cbc",
        encrypt=False,
        decrypt=True,
        key=None,
        iv=None,
        input_file=tmp_path / "input.bin",
        output_file=tmp_path / "output.bin",
    )

    with pytest.raises(CliError):
        run(options)


def test_run_digest_missing_hmac_key(tmp_path: Path):  #тест для HMAC без ключа
    options = DgstOptions(
        algorithm="sha256",
        input_file=tmp_path / "input.bin",
        output_file=None,
        hmac=True,
    )

    with pytest.raises(CliError):
        run_digest(options)


def test_run_digest_missing_cmac_key(tmp_path: Path):  #тест для CMAC без ключа
    options = DgstOptions(
        algorithm="aes",
        input_file=tmp_path / "input.bin",
        output_file=None,
        cmac=True,
    )

    with pytest.raises(CliError):
        run_digest(options)


def test_default_iterations():  #тест для значения по умолчанию
    assert DEFAULT_ITERATIONS == 100_000

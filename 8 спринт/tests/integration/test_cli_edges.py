from pathlib import Path

import pytest

from cryptocore.cli import (
    CliError,
    parse_aad,
    parse_derive_options,
    parse_iv,
    parse_salt,
    read_password_file,
)
from cryptocore.kdf.pbkdf2 import MAX_DKLEN


def test_parse_iv_bad_hex():  #тест для неверного hex IV
    with pytest.raises(CliError):
        parse_iv("not-hex")


def test_parse_aad_bad_hex():  #тест для неверного hex AAD
    with pytest.raises(CliError):
        parse_aad("not-hex")


def test_parse_salt_bad_hex():  #тест для неверного hex соли
    with pytest.raises(CliError):
        parse_salt("not-hex")


def test_derive_length_too_large():  #тест для слишком большой длины ключа
    with pytest.raises(CliError):
        parse_derive_options(["--password", "test", "--length", str(MAX_DKLEN + 1)])


def test_read_password_file_missing(tmp_path: Path):  #тест для отсутствующего файла пароля
    with pytest.raises(OSError):
        read_password_file(tmp_path / "missing.txt")

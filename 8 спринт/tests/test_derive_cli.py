import hashlib
from pathlib import Path

import pytest

from cryptocore.cli import DeriveOptions, main, parse_derive_options
from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256


PASSWORD = "password"
SALT = bytes.fromhex("00112233445566778899aabbccddeeff")


def expected_key(password: str, salt: bytes, iterations: int, length: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        length,
    )


def test_derive_args_defaults():  #тест для значений по умолчанию
    options = parse_derive_options(["--password", PASSWORD])

    assert options == DeriveOptions(
        algorithm="pbkdf2",
        password=PASSWORD,
        salt=None,
        iterations=100_000,
        length=32,
        output_file=None,
    )


def test_derive_args_salt():  #тест для соли из аргумента
    options = parse_derive_options(
        ["--password", PASSWORD, "--salt", SALT.hex(), "--iterations", "2", "--length", "16"]
    )

    assert options.salt == SALT
    assert options.iterations == 2
    assert options.length == 16


def test_derive_stdout(capsys):  #тест для вывода ключа и соли
    code = main(
        [
            "derive", "--password", PASSWORD, "--salt", SALT.hex(),
            "--iterations", "2", "--length", "32",
        ]
    )
    output = capsys.readouterr()

    key = expected_key(PASSWORD, SALT, 2, 32)
    assert code == 0
    assert output.out == f"{key.hex()} {SALT.hex()}\n"
    assert output.err == ""


def test_derive_generated_salt(capsys):  #тест для автоматической соли
    code = main(
        ["derive", "--password", PASSWORD, "--iterations", "1", "--length", "16"]
    )
    output = capsys.readouterr()

    key_hex, salt_hex = output.out.split()
    salt = bytes.fromhex(salt_hex)
    assert code == 0
    assert len(salt) == 16
    assert bytes.fromhex(key_hex) == expected_key(PASSWORD, salt, 1, 16)


def test_derive_unique_salt(capsys):  #тест для уникальных солей
    main(["derive", "--password", PASSWORD, "--iterations", "1", "--length", "16"])
    first = capsys.readouterr().out.split()[1]
    main(["derive", "--password", PASSWORD, "--iterations", "1", "--length", "16"])
    second = capsys.readouterr().out.split()[1]

    assert first != second


def test_salt_uniqueness():  #тест для 1000 уникальных солей
    salts = {generate_random_bytes(16) for _ in range(1000)}

    assert len(salts) == 1000


def test_derive_output_file(tmp_path: Path, capsys):  #тест для записи ключа в файл
    output = tmp_path / "key.bin"

    code = main(
        [
            "derive", "--password", PASSWORD, "--salt", SALT.hex(),
            "--iterations", "2", "--length", "32", "--output", str(output),
        ]
    )
    captured = capsys.readouterr()

    key = expected_key(PASSWORD, SALT, 2, 32)
    assert code == 0
    assert output.read_bytes() == key
    assert captured.out == f"{key.hex()} {SALT.hex()}\n"


def test_derive_output_parents(tmp_path: Path):  #тест для создания папки выходного файла
    output = tmp_path / "nested" / "folder" / "key.bin"

    code = main(
        [
            "derive", "--password", PASSWORD, "--salt", SALT.hex(),
            "--iterations", "1", "--length", "16", "--output", str(output),
        ]
    )

    assert code == 0
    assert len(output.read_bytes()) == 16


def test_derive_deterministic(capsys):  #тест для повторяемого результата
    arguments = [
        "derive", "--password", PASSWORD, "--salt", SALT.hex(),
        "--iterations", "2", "--length", "32",
    ]

    main(arguments)
    first = capsys.readouterr().out
    main(arguments)
    second = capsys.readouterr().out

    assert first == second


def test_derive_utf8_password(capsys):  #тест для пароля в UTF-8
    password = "пароль с пробелами"

    code = main(
        [
            "derive", "--password", password, "--salt", SALT.hex(),
            "--iterations", "2", "--length", "32",
        ]
    )
    output = capsys.readouterr()

    assert code == 0
    assert output.out.split()[0] == expected_key(password, SALT, 2, 32).hex()


def test_derive_empty_salt(capsys):  #тест для пустой соли
    code = main(
        [
            "derive", "--password", PASSWORD, "--salt", "",
            "--iterations", "1", "--length", "16",
        ]
    )
    output = capsys.readouterr()

    assert code == 0
    assert output.out == f"{expected_key(PASSWORD, b'', 1, 16).hex()} \n"


def test_derive_special_password(capsys):  #тест для спецсимволов в пароле
    password = "MySecurePassword123!"

    code = main(
        [
            "derive", "--password", password, "--salt", SALT.hex(),
            "--iterations", "1", "--length", "32",
        ]
    )
    output = capsys.readouterr()

    assert code == 0
    assert output.out.split()[0] == expected_key(password, SALT, 1, 32).hex()


def test_derive_bad_salt(capsys):  #тест для неверной hex-строки соли
    code = main(["derive", "--password", PASSWORD, "--salt", "not-hex"])
    output = capsys.readouterr()

    assert code == 1
    assert output.out == ""
    assert "--salt must be a valid hexadecimal string" in output.err


@pytest.mark.parametrize("iterations", ["0", "-1"])
def test_derive_bad_iterations(iterations: str, capsys):  #тест для неверного числа итераций
    code = main(
        ["derive", "--password", PASSWORD, "--iterations", iterations]
    )
    output = capsys.readouterr()

    assert code == 1
    assert output.out == ""
    assert "--iterations must be a positive integer" in output.err


@pytest.mark.parametrize("length", ["0", "-1"])
def test_derive_bad_length(length: str, capsys):  #тест для неверной длины ключа
    code = main(
        ["derive", "--password", PASSWORD, "--length", length]
    )
    output = capsys.readouterr()

    assert code == 1
    assert output.out == ""
    assert "--length must be a positive integer" in output.err


def test_derive_unknown_algorithm():  #тест для неизвестного алгоритма
    with pytest.raises(SystemExit):
        parse_derive_options(
            ["--password", PASSWORD, "--algorithm", "scrypt"]
        )


def test_derive_missing_password(monkeypatch, capsys):  #тест для отсутствующего пароля
    monkeypatch.delenv("CRYPTOCORE_PASSWORD", raising=False)

    code = main(["derive"])
    output = capsys.readouterr()

    assert code == 1
    assert output.out == ""
    assert "provide --password, --password-file, or CRYPTOCORE_PASSWORD" in output.err


def test_derive_password_file(tmp_path: Path, capsys):  #тест для пароля из файла
    password_file = tmp_path / "password.txt"
    password_file.write_text(PASSWORD + "\n", encoding="utf-8")

    code = main(
        [
            "derive", "--password-file", str(password_file), "--salt", SALT.hex(),
            "--iterations", "2", "--length", "16",
        ]
    )
    output = capsys.readouterr()

    assert code == 0
    assert output.out.split()[0] == expected_key(PASSWORD, SALT, 2, 16).hex()


def test_derive_password_env(monkeypatch, capsys):  #тест для пароля из переменной окружения
    monkeypatch.setenv("CRYPTOCORE_PASSWORD", PASSWORD)

    code = main(
        ["derive", "--salt", SALT.hex(), "--iterations", "2", "--length", "16"]
    )
    output = capsys.readouterr()

    assert code == 0
    assert output.out.split()[0] == expected_key(PASSWORD, SALT, 2, 16).hex()


def test_derive_password_arg_over_env(monkeypatch, capsys):  #тест для приоритета --password
    monkeypatch.setenv("CRYPTOCORE_PASSWORD", "wrong password")

    code = main(
        [
            "derive", "--password", PASSWORD, "--salt", SALT.hex(),
            "--iterations", "2", "--length", "16",
        ]
    )
    output = capsys.readouterr()

    assert code == 0
    assert output.out.split()[0] == expected_key(PASSWORD, SALT, 2, 16).hex()


def test_derive_missing_password_file(tmp_path: Path, capsys):  #тест для отсутствующего файла пароля
    code = main(
        ["derive", "--password-file", str(tmp_path / "missing.txt")]
    )
    output = capsys.readouterr()

    assert code == 1
    assert "failed to read password file" in output.err


def test_derive_password_conflict():  #тест для конфликта источников пароля
    with pytest.raises(SystemExit):
        parse_derive_options(
            ["--password", PASSWORD, "--password-file", "password.txt"]
        )


def test_derive_matches_module(capsys):  #тест для совпадения CLI и модуля
    code = main(
        [
            "derive", "--password", PASSWORD, "--salt", SALT.hex(),
            "--iterations", "3", "--length", "40",
        ]
    )
    output = capsys.readouterr()

    key = pbkdf2_hmac_sha256(PASSWORD, SALT, 3, 40)
    assert code == 0
    assert output.out.split()[0] == key.hex()

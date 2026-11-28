import io
from pathlib import Path

import pytest

from cryptocore.cli import CliError, DgstOptions, main, parse_digest_options
from cryptocore.mac.cmac import aes_cmac


KEY = "2b7e151628aed2a6abf7158809cf4f3c"
MESSAGE = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
EXPECTED = "070a16b46b4d4144f79bdd9dd04a287c"


def test_cmac_args():  #тест для аргументов dgst с CMAC
    options = parse_digest_options(
        ["--cmac", "--key", KEY, "--input", "message.txt"]
    )

    assert options == DgstOptions(
        algorithm="aes",
        input_file=Path("message.txt"),
        output_file=None,
        hmac=False,
        key=bytes.fromhex(KEY),
        verify_file=None,
        cmac=True,
    )


def test_cmac_aes_algorithm():  #тест для явного --algorithm aes
    options = parse_digest_options(
        ["--algorithm", "aes", "--cmac", "--key", KEY, "--input", "message.txt"]
    )

    assert options.algorithm == "aes"
    assert options.cmac is True


def test_cmac_stdout(tmp_path: Path, capsys):  #тест для CMAC в консоль
    source = tmp_path / "message.bin"
    source.write_bytes(MESSAGE)

    code = main(["dgst", "--cmac", "--key", KEY, "--input", str(source)])
    output = capsys.readouterr()

    assert code == 0
    assert output.out == f"{EXPECTED}  {source}\n"
    assert output.err == ""


def test_cmac_output(tmp_path: Path, capsys):  #тест для записи CMAC в файл
    source = tmp_path / "message.bin"
    result = tmp_path / "message.cmac"
    source.write_bytes(MESSAGE)

    code = main(
        [
            "dgst", "--cmac", "--key", KEY, "--input", str(source),
            "--output", str(result),
        ]
    )
    output = capsys.readouterr()

    assert code == 0
    assert output.out == ""
    assert result.read_text(encoding="utf-8") == f"{EXPECTED}  {source}\n"


def test_cmac_stdin(monkeypatch, capsys):  #тест для чтения из stdin
    fake_stdin = io.TextIOWrapper(io.BytesIO(MESSAGE), encoding="utf-8")
    monkeypatch.setattr("sys.stdin", fake_stdin)

    code = main(["dgst", "--cmac", "--key", KEY, "--input", "-"])
    output = capsys.readouterr()

    assert code == 0
    assert output.out == f"{EXPECTED}  -\n"


def test_cmac_verify_success(tmp_path: Path, capsys):  #тест для успешной проверки CMAC
    source = tmp_path / "message.bin"
    expected = tmp_path / "message.cmac"
    source.write_bytes(MESSAGE)
    expected.write_text(f"{EXPECTED}  {source}\n", encoding="utf-8")

    code = main(
        [
            "dgst", "--cmac", "--key", KEY, "--input", str(source),
            "--verify", str(expected),
        ]
    )
    output = capsys.readouterr()

    assert code == 0
    assert output.out == "[OK] CMAC verification successful\n"


def test_cmac_verify_tampered(tmp_path: Path, capsys):  #тест для измененного файла
    source = tmp_path / "message.bin"
    expected = tmp_path / "message.cmac"
    source.write_bytes(MESSAGE)
    expected.write_text(f"{EXPECTED}  {source}\n", encoding="utf-8")
    source.write_bytes(MESSAGE + b"x")

    code = main(
        [
            "dgst", "--cmac", "--key", KEY, "--input", str(source),
            "--verify", str(expected),
        ]
    )
    output = capsys.readouterr()

    assert code == 1
    assert output.err == "[ERROR] CMAC verification failed\n"


def test_cmac_wrong_key(tmp_path: Path, capsys):  #тест для неверного ключа
    source = tmp_path / "message.bin"
    expected = tmp_path / "message.cmac"
    source.write_bytes(MESSAGE)
    expected.write_text(f"{EXPECTED}  {source}\n", encoding="utf-8")

    code = main(
        [
            "dgst", "--cmac", "--key", "00" * 16, "--input", str(source),
            "--verify", str(expected),
        ]
    )

    assert code == 1


def test_cmac_missing_key(tmp_path: Path, capsys):  #тест для обязательного ключа
    source = tmp_path / "message.bin"
    source.write_bytes(MESSAGE)

    code = main(["dgst", "--cmac", "--input", str(source)])
    output = capsys.readouterr()

    assert code == 1
    assert "--key is required with --cmac" in output.err


def test_cmac_bad_key(tmp_path: Path, capsys):  #тест для ключа неверной длины
    source = tmp_path / "message.bin"
    source.write_bytes(MESSAGE)

    code = main(["dgst", "--cmac", "--key", "00", "--input", str(source)])
    output = capsys.readouterr()

    assert code == 1
    assert "exactly 16 bytes" in output.err


def test_cmac_with_hash_algorithm(tmp_path: Path, capsys):  #тест для несовместимого алгоритма
    source = tmp_path / "message.bin"
    source.write_bytes(MESSAGE)

    code = main(
        ["dgst", "--algorithm", "sha256", "--cmac", "--key", KEY, "--input", str(source)]
    )
    output = capsys.readouterr()

    assert code == 1
    assert "--cmac does not use a hash algorithm" in output.err


def test_hmac_and_cmac_conflict():  #тест для одновременных --hmac и --cmac
    with pytest.raises(SystemExit):
        parse_digest_options(
            ["--hmac", "--cmac", "--key", KEY, "--input", "message.txt"]
        )


def test_aes_algorithm_requires_cmac():  #тест для --algorithm aes без CMAC
    with pytest.raises(CliError):
        parse_digest_options(
            ["--algorithm", "aes", "--input", "message.txt"]
        )


def test_plain_digest_requires_algorithm():  #тест для обычного хеша без алгоритма
    with pytest.raises(CliError):
        parse_digest_options(["--input", "message.txt"])


def test_cmac_module_agrees():  #тест для совпадения CLI и модуля
    assert aes_cmac(bytes.fromhex(KEY), MESSAGE) == EXPECTED

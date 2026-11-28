from __future__ import annotations

from pathlib import Path

from cryptocore.csprng import generate_random_bytes


IV_BYTES = 16
NONCE_BYTES = 12


def read_binary_file(path: Path) -> bytes:
    #читаем входной файл только как байты
    try:
        return path.read_bytes()
    except OSError as exc:
        raise OSError(f"failed to read input file '{path}': {exc.strerror}") from exc


def write_binary_file(path: Path, data: bytes) -> None:
    #создаем папки для выходного файла и записываем байты без перекодирования
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    except OSError as exc:
        raise OSError(f"failed to write output file '{path}': {exc.strerror}") from exc


def make_iv() -> bytes:
    #iv теперь создается через общий модуль csprng
    return generate_random_bytes(IV_BYTES)


def add_iv(iv: bytes, data: bytes) -> bytes:
    #iv хранится в первых 16 байтах файла
    if len(iv) != IV_BYTES:
        raise ValueError("IV must be exactly 16 bytes.")

    return iv + data


def split_iv(data: bytes) -> tuple[bytes, bytes]:
    if len(data) < IV_BYTES:
        raise ValueError("input file is too short to contain IV.")

    return data[:IV_BYTES], data[IV_BYTES:]


def make_nonce() -> bytes:
    #в gcm вместо iv используется 12-байтовый nonce
    return generate_random_bytes(NONCE_BYTES)


def add_nonce(nonce: bytes, data: bytes) -> bytes:
    if len(nonce) != NONCE_BYTES:
        raise ValueError("nonce must be exactly 12 bytes.")

    return nonce + data


def split_nonce(data: bytes) -> tuple[bytes, bytes]:
    if len(data) < NONCE_BYTES:
        raise ValueError("input file is too short to contain GCM nonce.")

    return data[:NONCE_BYTES], data[NONCE_BYTES:]

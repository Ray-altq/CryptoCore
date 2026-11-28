from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from cryptocore.csprng import generate_random_bytes
from cryptocore.file_io import (
    IV_BYTES,
    NONCE_BYTES,
    add_iv,
    add_nonce,
    make_iv,
    make_nonce,
    read_binary_file,
    split_iv,
    split_nonce,
    write_binary_file,
)
from cryptocore.hashes.file_hash import CHUNK_SIZE, hash_file, hash_stream
from cryptocore.kdf.pbkdf2 import DEFAULT_ITERATIONS, MAX_DKLEN, pbkdf2_hmac_sha256
from cryptocore.mac.file_mac import (
    cmac_file,
    cmac_stream,
    hmac_file,
    hmac_stream,
    read_expected_hmac,
    verify_hmac,
)
from cryptocore.modes.cbc import decrypt_cbc, encrypt_cbc
from cryptocore.modes.cfb import decrypt_cfb, encrypt_cfb
from cryptocore.modes.ctr import decrypt_ctr, encrypt_ctr
from cryptocore.modes.ecb import decrypt_ecb, encrypt_ecb
from cryptocore.modes.gcm import AuthenticationError, decrypt_gcm, encrypt_gcm
from cryptocore.modes.ofb import decrypt_ofb, encrypt_ofb


AES_128_KEY_BYTES = 16
SALT_BYTES = 16
MODES = ["ecb", "cbc", "cfb", "ofb", "ctr", "gcm"]


class CliError(Exception):
    """User-facing command-line error."""


@dataclass(frozen=True)
class CliOptions:
    algorithm: str
    mode: str
    encrypt: bool
    decrypt: bool
    key: bytes | None
    iv: bytes | None
    input_file: Path
    output_file: Path
    aad: bytes = b""
    aad_file: Path | None = None


@dataclass(frozen=True)
class DgstOptions:
    algorithm: str
    input_file: Path
    output_file: Path | None
    hmac: bool = False
    key: bytes | None = None
    verify_file: Path | None = None
    cmac: bool = False


@dataclass(frozen=True)
class DeriveOptions:
    algorithm: str
    password: str
    salt: bytes | None
    iterations: int
    length: int
    output_file: Path | None


def build_parser() -> argparse.ArgumentParser:
    #основной набор аргументов для второго спринта
    parser = argparse.ArgumentParser(
        prog="cryptocore",
        description="Minimalist cryptographic CLI provider.",
    )
    parser.add_argument(
        "--algorithm",
        required=True,
        choices=["aes"],
        help="Cipher algorithm. Sprint 1 supports only 'aes'.",
    )
    parser.add_argument(
        "--mode",
        required=True,
        choices=MODES,
        help="Cipher mode: ecb, cbc, cfb, ofb, ctr, gcm.",
    )

    #операция должна быть выбрана ровно одна
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--encrypt", action="store_true", help="Encrypt the input file.")
    operation.add_argument("--decrypt", action="store_true", help="Decrypt the input file.")

    parser.add_argument(
        "--key",
        help="AES-128 key as a 32-character hexadecimal string. Required for decryption.",
    )
    parser.add_argument(
        "--iv",
        "--nonce",
        dest="iv",
        help="IV (16 bytes) or GCM nonce (12 bytes) as a hexadecimal string for decryption.",
    )
    aad_group = parser.add_mutually_exclusive_group()
    aad_group.add_argument(
        "--aad",
        help="GCM associated data as a hexadecimal string. Optional.",
    )
    aad_group.add_argument(
        "--aad-file",
        dest="aad_file",
        help="Read GCM associated data from this file in chunks.",
    )
    parser.add_argument("--input", required=True, dest="input_file", help="Input file path.")
    parser.add_argument("--output", required=True, dest="output_file", help="Output file path.")
    return parser


def build_digest_parser() -> argparse.ArgumentParser:
    #у dgst отдельный набор параметров без настроек шифрования
    parser = argparse.ArgumentParser(
        prog="cryptocore dgst",
        description="Compute a message digest for a file.",
    )
    parser.add_argument(
        "--algorithm",
        choices=["sha256", "sha3-256", "aes"],
        help="Hash algorithm: sha256 or sha3-256; aes for --cmac.",
    )
    parser.add_argument("--input", required=True, dest="input_file", help="Input file path or '-' for stdin.")
    parser.add_argument("--output", dest="output_file", help="Write the digest to this file.")

    mac = parser.add_mutually_exclusive_group()
    mac.add_argument(
        "--hmac",
        action="store_true",
        help="Compute HMAC-SHA256 instead of a plain digest.",
    )
    mac.add_argument(
        "--cmac",
        action="store_true",
        help="Compute AES-CMAC instead of a plain digest.",
    )
    parser.add_argument(
        "--key",
        help="MAC key as a hexadecimal string. Required with --hmac or --cmac.",
    )
    parser.add_argument(
        "--verify",
        dest="verify_file",
        help="Compare the computed MAC with the value in this file.",
    )
    return parser


def build_derive_parser() -> argparse.ArgumentParser:
    #у derive отдельный набор параметров для вывода ключа из пароля
    parser = argparse.ArgumentParser(
        prog="cryptocore derive",
        description="Derive a key from a password.",
    )
    parser.add_argument(
        "--algorithm",
        choices=["pbkdf2"],
        default="pbkdf2",
        help="Key derivation algorithm: pbkdf2.",
    )
    password_group = parser.add_mutually_exclusive_group()
    password_group.add_argument("--password", help="Password string.")
    password_group.add_argument(
        "--password-file",
        dest="password_file",
        help="Read the password from this file. CRYPTOCORE_PASSWORD is used as fallback.",
    )
    parser.add_argument("--salt", help="Salt as a hexadecimal string. Random 16 bytes if omitted.")
    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"PBKDF2 iteration count (default: {DEFAULT_ITERATIONS}).",
    )
    parser.add_argument(
        "--length",
        type=int,
        default=32,
        help="Derived key length in bytes (default: 32).",
    )
    parser.add_argument("--output", dest="output_file", help="Write the raw key bytes to this file.")
    return parser


def parse_key(hex_key: str) -> bytes:
    #ключ принимается как hex-строка и превращается в байты
    try:
        key = bytes.fromhex(hex_key)
    except ValueError as exc:
        raise CliError("--key must be a valid hexadecimal string.") from exc

    if len(key) != AES_128_KEY_BYTES:
        raise CliError("--key must encode exactly 16 bytes for AES-128.")

    return key


def parse_hmac_key(hex_key: str) -> bytes:
    #hmac принимает ключ произвольной длины, поэтому проверяем только hex
    try:
        return bytes.fromhex(hex_key)
    except ValueError as exc:
        raise CliError("--key must be a valid hexadecimal string.") from exc


def is_weak_key(key: bytes) -> bool:
    #одинаковые и последовательные байты легко угадываются
    same_bytes = len(set(key)) == 1
    sequential = all(value == (key[0] + index) % 256 for index, value in enumerate(key))
    return same_bytes or sequential


def parse_iv(hex_iv: str | None, iv_bytes: int = IV_BYTES) -> bytes | None:
    if hex_iv is None:
        return None

    #iv тоже приходит в hex, как и ключ
    try:
        iv = bytes.fromhex(hex_iv)
    except ValueError as exc:
        raise CliError("--iv must be a valid hexadecimal string.") from exc

    if len(iv) != iv_bytes:
        raise CliError(f"--iv must encode exactly {iv_bytes} bytes.")

    return iv


def parse_aad(hex_aad: str | None) -> bytes:
    if hex_aad is None:
        return b""

    #aad передается как hex-строка и может быть пустым
    try:
        return bytes.fromhex(hex_aad)
    except ValueError as exc:
        raise CliError("--aad must be a valid hexadecimal string.") from exc


def parse_salt(hex_salt: str | None) -> bytes | None:
    if hex_salt is None:
        return None

    #соль задается hex-строкой; при отсутствии параметра создается случайная
    try:
        return bytes.fromhex(hex_salt)
    except ValueError as exc:
        raise CliError("--salt must be a valid hexadecimal string.") from exc


def read_password_file(path: Path) -> str:
    try:
        #завершающий перевод строки не является частью пароля
        return path.read_text(encoding="utf-8").rstrip("\r\n")
    except OSError as exc:
        raise OSError(f"failed to read password file '{path}': {exc.strerror}") from exc


def parse_options(argv: list[str] | None = None) -> CliOptions:
    args = build_parser().parse_args(argv)
    iv_size = NONCE_BYTES if args.mode == "gcm" else IV_BYTES
    iv = parse_iv(args.iv, iv_size)
    aad = parse_aad(args.aad)
    aad_file = Path(args.aad_file) if args.aad_file is not None else None

    #при шифровании ключ можно не передавать, при расшифровании он обязателен
    if args.decrypt and args.key is None:
        raise CliError("--key is required for decryption.")

    key = parse_key(args.key) if args.key is not None else None

    if args.encrypt and iv is not None:
        raise CliError("--iv cannot be used during encryption.")
    if args.mode == "ecb" and iv is not None:
        raise CliError("--iv cannot be used with ECB mode.")
    if (aad or aad_file is not None) and args.mode != "gcm":
        raise CliError("--aad and --aad-file can only be used with GCM mode.")

    return CliOptions(
        algorithm=args.algorithm,
        mode=args.mode,
        encrypt=args.encrypt,
        decrypt=args.decrypt,
        key=key,
        iv=iv,
        input_file=Path(args.input_file),
        output_file=Path(args.output_file),
        aad=aad,
        aad_file=aad_file,
    )


def parse_digest_options(argv: list[str] | None = None) -> DgstOptions:
    args = build_digest_parser().parse_args(argv)
    output_file = Path(args.output_file) if args.output_file is not None else None
    verify_file = Path(args.verify_file) if args.verify_file is not None else None
    key = None
    algorithm = args.algorithm

    #ключ относится только к MAC, для обычного хеша он не нужен
    if args.hmac:
        if args.key is None:
            raise CliError("--key is required with --hmac.")
        if algorithm not in (None, "sha256"):
            raise CliError("--hmac supports only sha256.")
        algorithm = "sha256"
        key = parse_hmac_key(args.key)
    elif args.cmac:
        if args.key is None:
            raise CliError("--key is required with --cmac.")
        if algorithm not in (None, "aes"):
            raise CliError("--cmac does not use a hash algorithm; omit --algorithm or use aes.")
        algorithm = "aes"
        key = parse_key(args.key)
    elif args.key is not None:
        raise CliError("--key can only be used with --hmac or --cmac.")
    elif algorithm == "aes":
        raise CliError("--algorithm aes is only valid with --cmac.")
    elif algorithm not in ("sha256", "sha3-256"):
        raise CliError("--algorithm is required for a plain digest: sha256 or sha3-256.")

    if verify_file is not None:
        if not (args.hmac or args.cmac):
            raise CliError("--verify can only be used with --hmac or --cmac.")
        if output_file is not None:
            raise CliError("--output cannot be used with --verify.")

    return DgstOptions(
        algorithm=algorithm,
        input_file=Path(args.input_file),
        output_file=output_file,
        hmac=args.hmac,
        key=key,
        verify_file=verify_file,
        cmac=args.cmac,
    )


def parse_derive_options(argv: list[str] | None = None) -> DeriveOptions:
    args = build_derive_parser().parse_args(argv)
    if args.iterations < 1:
        raise CliError("--iterations must be a positive integer.")
    if args.length < 1:
        raise CliError("--length must be a positive integer.")
    if args.length > MAX_DKLEN:
        raise CliError("--length is too large.")

    password = args.password
    if password is None and args.password_file is not None:
        password = read_password_file(Path(args.password_file))
    if password is None:
        password = os.environ.get("CRYPTOCORE_PASSWORD")
    if password is None:
        raise CliError("provide --password, --password-file, or CRYPTOCORE_PASSWORD.")

    return DeriveOptions(
        algorithm=args.algorithm,
        password=password,
        salt=parse_salt(args.salt),
        iterations=args.iterations,
        length=args.length,
        output_file=Path(args.output_file) if args.output_file is not None else None,
    )


def encrypt_mode(mode: str, data: bytes, key: bytes, iv: bytes) -> bytes:
    #выбираем нужную реализацию режима
    if mode == "cbc":
        return encrypt_cbc(data, key, iv)
    if mode == "cfb":
        return encrypt_cfb(data, key, iv)
    if mode == "ofb":
        return encrypt_ofb(data, key, iv)
    if mode == "ctr":
        return encrypt_ctr(data, key, iv)
    raise CliError(f"unsupported mode: {mode}")


def decrypt_mode(mode: str, data: bytes, key: bytes, iv: bytes) -> bytes:
    if mode == "cbc":
        return decrypt_cbc(data, key, iv)
    if mode == "cfb":
        return decrypt_cfb(data, key, iv)
    if mode == "ofb":
        return decrypt_ofb(data, key, iv)
    if mode == "ctr":
        return decrypt_ctr(data, key, iv)
    raise CliError(f"unsupported mode: {mode}")


def run(options: CliOptions) -> None:
    key = options.key

    #предупреждаем только о ключе, который ввел пользователь
    if key is not None and is_weak_key(key):
        print("[WARNING] Weak key detected.", file=sys.stderr)

    #генерируем ключ только для шифрования и выводим его один раз
    if options.encrypt and key is None:
        key = generate_random_bytes(AES_128_KEY_BYTES)
        print(f"[INFO] Generated random key: {key.hex()}")

    if key is None:
        raise CliError("--key is required for decryption.")

    data = read_binary_file(options.input_file)

    #gcm хранит nonce в начале файла и проверяет тег перед расшифрованием
    if options.mode == "gcm":
        aad_file = None
        aad_input = options.aad

        #aad-file читается частями и не загружается в память целиком
        if options.aad_file is not None:
            try:
                aad_file = options.aad_file.open("rb")
            except OSError as exc:
                raise OSError(f"failed to read AAD file '{options.aad_file}': {exc.strerror}") from exc
            aad_input = iter(lambda: aad_file.read(CHUNK_SIZE), b"")

        try:
            if options.encrypt:
                nonce = make_nonce()
                encrypted = encrypt_gcm(data, key, nonce, aad_input)
                result = add_nonce(nonce, encrypted)
            else:
                #при переданном --iv/--nonce весь файл считается шифротекстом с тегом
                if options.iv is not None:
                    nonce = options.iv
                    payload = data
                else:
                    nonce, payload = split_nonce(data)
                result = decrypt_gcm(payload, key, nonce, aad_input)
        finally:
            if aad_file is not None:
                aad_file.close()

        #файл создается только после успешной проверки тега
        write_binary_file(options.output_file, result)
        return

    #ecb работает по старому формату, без iv в начале файла
    if options.mode == "ecb":
        if options.encrypt:
            result = encrypt_ecb(data, key)
        else:
            result = decrypt_ecb(data, key)
        write_binary_file(options.output_file, result)
        return

    if options.encrypt:
        iv = make_iv()
        encrypted = encrypt_mode(options.mode, data, key, iv)
        result = add_iv(iv, encrypted)
    else:
        #при переданном --iv весь файл считается шифротекстом
        if options.iv is not None:
            iv = options.iv
            encrypted = data
        else:
            iv, encrypted = split_iv(data)
        result = decrypt_mode(options.mode, encrypted, key, iv)

    write_binary_file(options.output_file, result)


def run_digest(options: DgstOptions) -> int:
    if options.hmac:
        if options.key is None:
            raise CliError("--key is required with --hmac.")
        if str(options.input_file) == "-":
            digest_value = hmac_stream(sys.stdin.buffer, options.key)
        else:
            digest_value = hmac_file(options.input_file, options.key)
    elif options.cmac:
        if options.key is None:
            raise CliError("--key is required with --cmac.")
        if str(options.input_file) == "-":
            digest_value = cmac_stream(sys.stdin.buffer, options.key)
        else:
            digest_value = cmac_file(options.input_file, options.key)
    elif str(options.input_file) == "-":
        digest_value = hash_stream(sys.stdin.buffer, options.algorithm)
    else:
        digest_value = hash_file(options.input_file, options.algorithm)

    #при проверке сравниваем с сохраненным значением и не пишем новый файл
    if options.verify_file is not None:
        expected = read_expected_hmac(options.verify_file)
        label = "CMAC" if options.cmac else "HMAC"
        if verify_hmac(expected, digest_value):
            print(f"[OK] {label} verification successful")
            return 0

        print(f"[ERROR] {label} verification failed", file=sys.stderr)
        return 1

    result = f"{digest_value}  {options.input_file}\n"
    if options.output_file is None:
        print(result, end="")
    else:
        options.output_file.write_text(result, encoding="utf-8")

    return 0


def run_derive(options: DeriveOptions) -> int:
    salt = options.salt if options.salt is not None else generate_random_bytes(SALT_BYTES)
    password_bytes = bytearray(options.password.encode("utf-8"))

    try:
        key = pbkdf2_hmac_sha256(
            password_bytes,
            salt,
            options.iterations,
            options.length,
        )
    finally:
        #best-effort очистка изменяемого буфера; строки Python затереть нельзя
        password_bytes[:] = b"\x00" * len(password_bytes)

    #в файл записывается только сырой ключ, соль остается в выводе команды
    if options.output_file is not None:
        write_binary_file(options.output_file, key)

    print(f"{key.hex()} {salt.hex()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)

    try:
        if arguments[:1] == ["derive"]:
            derive_options = parse_derive_options(arguments[1:])
            return run_derive(derive_options)
        if arguments[:1] == ["dgst"]:
            digest_options = parse_digest_options(arguments[1:])
            return run_digest(digest_options)
        else:
            options = parse_options(arguments)
            run(options)
    except AuthenticationError as exc:
        print(f"[ERROR] Authentication failed: {exc}", file=sys.stderr)
        return 1
    except (CliError, OSError, RuntimeError, ValueError) as exc:
        print(f"cryptocore: error: {exc}", file=sys.stderr)
        return 1

    return 0

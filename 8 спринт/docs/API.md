# CryptoCore API

Версия: **0.1.0**. Требуется Python 3.10+.

Документ описывает публичные модули, классы и функции библиотеки. Командный интерфейс описан в `USERGUIDE.md`, внутреннее устройство и правила разработки — в `DEVELOPMENT.md`.

## Общие соглашения

- Байтовые аргументы принимаются как `bytes`, `bytearray` или `memoryview`, если в описании не сказано иное.
- Ключ AES-128 всегда занимает 16 байт.
- Размер блока AES — 16 байт.
- Исключения:
  - `ValueError` — неверная длина, формат или состояние данных;
  - `TypeError` — неподходящий тип аргумента;
  - `OSError` — ошибка чтения или записи файла;
  - `cryptocore.aead.errors.AuthenticationError` — несовпадение тега GCM/Encrypt-then-MAC.
- Функции не печатают данные и не завершают процесс. Вывод и коды возврата — ответственность CLI.
- Реализации хешей, HMAC, CMAC, GCM и PBKDF2 учебные и не являются постоянными по времени.

## Граф зависимостей

```text
cryptocore.csprng
    └── file_io, modes.gcm, cli

cryptocore.modes.ecb
    ├── modes.cbc, modes.cfb, modes.ofb, modes.ctr
    ├── modes.gcm
    └── mac.cmac

cryptocore.hashes.sha256
    ├── mac.hmac
    └── kdf.pbkdf2

cryptocore.hashes.sha3_256
    └── hashes.file_hash

mac.hmac
    ├── mac.file_mac
    ├── aead.encrypt_then_mac
    └── kdf.pbkdf2

mac.cmac
    └── mac.file_mac

kdf.pbkdf2
    └── kdf.hkdf

cli
    └── все публичные модули
```

## Модуль `cryptocore`

```python
import cryptocore

cryptocore.__version__  # "0.1.0"
```

Пакет не выполняет криптографических операций сам по себе; он только предоставляет версию.

## Модуль `cryptocore.csprng`

### `generate_random_bytes(num_bytes: int) -> bytes`

Возвращает `num_bytes` криптографически стойких случайных байт из `os.urandom`.

- **Параметры:** `num_bytes` — неотрицательное целое.
- **Возвращает:** `bytes` длины `num_bytes`.
- **Ошибки:** `ValueError` при отрицательном размере; `RuntimeError`, если системный источник случайности недоступен.
- **Безопасность:** используется для ключей и IV/nonce. Не заменять на `random`.

```python
from cryptocore.csprng import generate_random_bytes

key = generate_random_bytes(16)
```

## Модуль `cryptocore.modes`

### Общие элементы

- `cryptocore.modes.ecb.BLOCK_SIZE` — 16.
- `check_iv(iv)` — проверяет, что IV занимает ровно 16 байт; иначе `ValueError`.
- `xor_blocks(first, second)` — побайтовый XOR двух блоков, длина результата равна длине короткого аргумента.
- `xor_data(data, gamma)` — побайтовый XOR данных с гаммой.
- `crypt_ofb(data, key, iv)` — общая операция OFB для шифрования и расшифрования.
- `crypt_ctr(data, key, iv)` — общая операция CTR; `MAX_COUNTER = 1 << 128`.
- Функции режимов не добавляют IV/nonce в результат. Формат файла собирает `file_io` или CLI.

```python
check_iv(iv: bytes) -> None
xor_blocks(first: bytes, second: bytes) -> bytes
xor_data(data: bytes, gamma: bytes) -> bytes
crypt_ofb(data: bytes, key: bytes, iv: bytes) -> bytes
crypt_ctr(data: bytes, key: bytes, iv: bytes) -> bytes
```

### ECB

```python
pkcs7_pad(data: bytes, block_size: int = 16) -> bytes
pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes
encrypt_ecb(plaintext: bytes, key: bytes) -> bytes
decrypt_ecb(ciphertext: bytes, key: bytes) -> bytes
```

- `pkcs7_pad` добавляет PKCS#7 padding, даже если длина уже кратна блоку.
- `pkcs7_unpad` проверяет padding; при пустом/некратном входе или неверных байтах — `ValueError`.
- `encrypt_ecb` возвращает дополненный шифротекст.
- `decrypt_ecb` требует непустой шифротекст, кратный 16 байтам.
- **Безопасность:** ECB не скрывает повторяющиеся блоки. Используйте только в учебных целях или для одного блока.

```python
from cryptocore.modes.ecb import decrypt_ecb, encrypt_ecb

key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
ciphertext = encrypt_ecb(b"hello", key)
assert decrypt_ecb(ciphertext, key) == b"hello"
```

### CBC

```python
encrypt_cbc(plaintext: bytes, key: bytes, iv: bytes) -> bytes
decrypt_cbc(ciphertext: bytes, key: bytes, iv: bytes) -> bytes
```

- Требует IV ровно 16 байт.
- Использует PKCS#7.
- `decrypt_cbc` требует непустой шифротекст, кратный 16 байтам.
- **Ошибки:** `ValueError` при неверной длине IV, ключа или шифротекста, а также при повреждённом padding.
- **Безопасность:** CBC без MAC не обеспечивает целостность.

### CFB

```python
encrypt_cfb(plaintext: bytes, key: bytes, iv: bytes) -> bytes
decrypt_cfb(ciphertext: bytes, key: bytes, iv: bytes) -> bytes
```

- Полный сегмент 128 бит, без padding.
- Длина результата равна длине входа.
- **Ошибки:** `ValueError` при неверной длине IV или ключа.

### OFB

```python
encrypt_ofb(plaintext: bytes, key: bytes, iv: bytes) -> bytes
decrypt_ofb(ciphertext: bytes, key: bytes, iv: bytes) -> bytes
crypt_ofb(data: bytes, key: bytes, iv: bytes) -> bytes
```

- Потоковый режим, гамма не зависит от данных, padding не нужен.
- `encrypt_ofb` и `decrypt_ofb` — одна и та же операция.
- **Ошибки:** `ValueError` при неверной длине IV или ключа.

### CTR

```python
crypt_ctr(data: bytes, key: bytes, iv: bytes) -> bytes
encrypt_ctr(plaintext: bytes, key: bytes, iv: bytes) -> bytes
decrypt_ctr(ciphertext: bytes, key: bytes, iv: bytes) -> bytes
```

- IV используется как начальное значение 128-битного счётчика.
- Счётчик увеличивается на единицу после каждого блока и переполняется по модулю `2**128`.
- Padding не нужен; результат совпадает по длине с входом.
- **Ошибки:** `ValueError` при неверной длине IV или ключа.

### GCM

```python
NONCE_BYTES = 12
TAG_BYTES = 16
AADInput = bytes | bytearray | memoryview | Iterable[bytes]

class AuthenticationError(ValueError): ...

check_key(key: bytes) -> None
check_nonce(nonce: bytes) -> None
gf_multiply(x: int, y: int) -> int
class GHASH:
    def __init__(self, h: int) -> None
    def update(self, data: bytes) -> GHASH
    def pad(self) -> GHASH
    def digest(self) -> int
ghash(h: int, data: bytes) -> int
inc32(block: bytes) -> bytes
derive_j0(h: int, nonce: bytes) -> bytes
gctr(key: bytes, initial_counter: bytes, data: bytes) -> bytes
feed_aad(state: GHASH, aad: AADInput) -> int
compute_tag(key: bytes, h: int, j0: bytes, aad: AADInput, ciphertext: bytes) -> bytes
split_tag(data: bytes) -> tuple[bytes, bytes]
encrypt_gcm(plaintext: bytes, key: bytes, nonce: bytes, aad: AADInput = b"") -> bytes
decrypt_gcm(data: bytes, key: bytes, nonce: bytes, aad: AADInput = b"") -> bytes

class GCM:
    def __init__(self, key: bytes, nonce: bytes | None = None)
    def encrypt(self, plaintext: bytes, aad: AADInput = b"") -> bytes
    def decrypt(self, data: bytes, aad: AADInput = b"") -> bytes
```

- `check_key` требует 16 байт; `check_nonce` — непустой nonce.
- `gf_multiply` выполняет умножение в GF(2¹²⁸) по правилам GCM.
- `GHASH` обрабатывает данные частями; `pad` завершает раздел, `digest` возвращает 128-битное состояние как `int`.
- `ghash` требует длину, кратную 16 байтам.
- `inc32` увеличивает младшие 32 бита блока с переполнением.
- `derive_j0` поддерживает 96-битный nonce напрямую и остальные длины через GHASH.
- `gctr` шифрует данные в режиме CTR с заданным начальным счётчиком.
- `feed_aad` принимает один буфер или итератор частей и возвращает суммарную длину AAD.
- `compute_tag` вычисляет тег по `AAD`, шифротексту и длинам.
- `split_tag` отделяет последние 16 байт; слишком короткий вход — `ValueError`.
- `encrypt_gcm` возвращает `шифротекст || тег` (без nonce).
- `decrypt_gcm` проверяет тег **до** расшифрования; при несовпадении — `AuthenticationError`.
- `GCM` — высокоуровневая обёртка с 12-байтовым nonce: `encrypt` возвращает `nonce || шифротекст || тег`, `decrypt` читает nonce из начала.
- **Ошибки:** `ValueError` при неверной длине ключа, пустом nonce, неверной длине счётчика/тега; `AuthenticationError` при подмене AAD, nonce, шифротекста, тега или неверном ключе.
- **Безопасность:** nonce должен быть уникальным для каждого сообщения с одним ключом. Повторное использование nonce в GCM катастрофично. Тег проверяется через `compare_digest`.

```python
from cryptocore.modes.gcm import GCM, decrypt_gcm, encrypt_gcm

key = bytes.fromhex("a13f994e207bc81672d50a61ee38b745")
nonce = bytes.fromhex("00112233445566778899aabb")
aad = b"header"

data = encrypt_gcm(b"message", key, nonce, aad)
assert decrypt_gcm(data, key, nonce, aad) == b"message"

gcm = GCM(key)
data = gcm.encrypt(b"message", aad)
assert gcm.decrypt(data, aad) == b"message"
```

## Модуль `cryptocore.hashes`

### `SHA256`

```python
class SHA256:
    def __init__(self)
    def update(self, data: bytes | bytearray | memoryview) -> SHA256
    def digest(self) -> bytes
    def hexdigest(self) -> str
    def copy(self) -> SHA256
```

- `update` принимает bytes-like данные и возвращает `self`; при другом типе — `TypeError`.
- `digest` возвращает 32 байта и не изменяет объект; после него можно продолжать `update`.
- `hexdigest` возвращает 64 строчных hex-символа.
- `copy` создаёт независимую копию состояния.

### `sha256(data) -> str`

Удобная функция: hex-дайджест SHA-256 для bytes-like данных.

### `SHA3_256`

```python
class SHA3_256:
    def __init__(self)
    def update(self, data: bytes | bytearray | memoryview) -> SHA3_256
    def digest(self) -> bytes
    def hexdigest(self) -> str
```

- Конструкция Keccak, скорость поглощения 136 байт, суффикс SHA-3 `0x06`.
- `digest` возвращает 32 байта и не изменяет объект.
- `update` с неподходящим типом — `TypeError`.

### `sha3_256(data) -> str`

Hex-дайджест SHA3-256.

### Файловое хеширование

```python
CHUNK_SIZE = 8192
create_hasher(algorithm: str) -> SHA256 | SHA3_256
hash_stream(stream: BinaryIO, algorithm: str) -> str
hash_file(path: Path, algorithm: str) -> str
```

- `algorithm`: `"sha256"` или `"sha3-256"`; иначе `ValueError`.
- `hash_stream` читает поток частями по 8192 байта.
- `hash_file` открывает файл в бинарном режиме; отсутствующий файл — `OSError`.
- **Безопасность:** хеш без ключа обнаруживает случайное изменение, но не подтверждает отправителя.

```python
from cryptocore.hashes import sha256, sha3_256

assert len(sha256(b"abc")) == 64
assert len(sha3_256(b"abc")) == 64
```

## Модуль `cryptocore.mac`

### HMAC

```python
class HMAC:
    def __init__(self, key: bytes | bytearray | memoryview)
    def update(self, data: bytes | bytearray | memoryview) -> HMAC
    def digest(self) -> bytes
    def hexdigest(self) -> str
    def copy(self) -> HMAC

hmac_sha256(key, data) -> str
```

- Ключ и данные — bytes-like; иначе `TypeError`.
- Ключ длиннее 64 байт сначала хешируется SHA-256, короткий дополняется нулями.
- `digest` возвращает 32 байта и не изменяет объект.
- `copy` копирует предвычисленные состояния HMAC, что ускоряет PBKDF2.
- **Безопасность:** HMAC не шифрует данные; используйте случайный секретный ключ.

### CMAC

```python
RB = 0x87
MASK_128 = (1 << 128) - 1

xor_bytes(left: bytes, right: bytes) -> bytes
shift_subkey(value: int) -> int
check_key(key: bytes) -> None
generate_subkeys(key: bytes) -> tuple[bytes, bytes]

class CMAC:
    def __init__(self, key: bytes | bytearray | memoryview)
    def update(self, data: bytes | bytearray | memoryview) -> CMAC
    def digest(self) -> bytes
    def hexdigest(self) -> str

aes_cmac(key, data) -> str
```

- AES-CMAC по NIST SP 800-38B, ключ ровно 16 байт.
- `generate_subkeys` возвращает `(K1, K2)`.
- `CMAC.update` можно вызывать частями; `digest` возвращает 16 байт и не изменяет объект.
- `aes_cmac` возвращает 32 hex-символа.
- **Ошибки:** `ValueError` при неверной длине ключа, `TypeError` при неверном типе.
- **Безопасность:** как и HMAC, требует секретный ключ; не заменяет шифрование.

### Файловые MAC

```python
CHUNK_SIZE = 8192
hmac_stream(stream: BinaryIO, key: bytes) -> str
hmac_file(path: Path, key: bytes) -> str
cmac_stream(stream: BinaryIO, key: bytes) -> str
cmac_file(path: Path, key: bytes) -> str
read_expected_hmac(path: Path) -> str
verify_hmac(expected: str, actual: str) -> bool
```

- `hmac_stream`/`cmac_stream` читают поток частями и возвращают hex-значение.
- `hmac_file`/`cmac_file` открывают файл в бинарном режиме; отсутствующий файл — `OSError`.
- `read_expected_hmac` берёт первый токен из файла (значение), игнорируя имя файла и пробелы; пустой файл — `ValueError`.
- `verify_hmac` валидирует hex и сравнивает байты через `hmac.compare_digest`.
- **Безопасность:** сравнение постоянное по времени; не сравнивайте теги обычным `==`.

## Модуль `cryptocore.aead`

### `AuthenticationError`

Общий класс ошибок аутентификации, наследуется от `ValueError`.

### Encrypt-then-MAC

```python
NONCE_BYTES = 16
TAG_BYTES = 32

derive_keys(master_key: bytes) -> tuple[bytes, bytes]
compute_tag(mac_key: bytes, ciphertext: bytes, aad: bytes) -> bytes
encrypt_then_mac(plaintext: bytes, master_key: bytes, nonce: bytes, aad: bytes = b"") -> bytes
decrypt_then_mac(data: bytes, master_key: bytes, nonce: bytes, aad: bytes = b"") -> bytes

class EncryptThenMAC:
    def __init__(self, master_key: bytes, nonce: bytes | None = None)
    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes
    def decrypt(self, data: bytes, aad: bytes = b"") -> bytes
```

- `derive_keys` выводит независимые ключи шифрования и MAC из 16-байтового мастер-ключа через HMAC-SHA256 с разными контекстами.
- `compute_tag` считает `HMAC-SHA256(mac_key, ciphertext || aad)`.
- `encrypt_then_mac` возвращает `шифротекст || тег`; `decrypt_then_mac` проверяет тег до расшифрования.
- `EncryptThenMAC` использует 16-байтовый nonce, `encrypt` возвращает `nonce || C || T`.
- **Ошибки:** `ValueError` при неверной длине мастер-ключа, nonce или слишком коротких данных; `AuthenticationError` при неверном AAD, ключе, шифротексте или теге.
- **Безопасность:** тег покрывает `C || AAD`, но не nonce; nonce нужно передавать отдельно и защищать от подмены. Не используйте один nonce дважды.

```python
from cryptocore.aead import EncryptThenMAC

key = bytes.fromhex("a13f994e207bc81672d50a61ee38b745")
etm = EncryptThenMAC(key)
data = etm.encrypt(b"message", b"metadata")
assert etm.decrypt(data, b"metadata") == b"message"
```

## Модуль `cryptocore.kdf`

### PBKDF2

```python
HASH_SIZE = 32
DEFAULT_ITERATIONS = 100_000
MAX_DKLEN = ((1 << 32) - 1) * 32

as_bytes(value, name: str) -> bytes
prf_sha256(password: bytes, data: bytes) -> bytes
pbkdf2_hmac_sha256(password, salt, iterations: int, dklen: int) -> bytes
```

- `as_bytes` принимает str (UTF-8) или bytes-like; иначе `TypeError`.
- `prf_sha256` — HMAC-SHA256 как PRF.
- `pbkdf2_hmac_sha256` реализует RFC 2898: `DK = T1 || T2 || ...`, `Ti = U1 xor ... xor Uc`.
- `iterations` и `dklen` — положительные целые; иначе `ValueError`.
- `dklen` больше `MAX_DKLEN` — `ValueError`.
- **Безопасность:** соль должна быть уникальной и случайной; храните её вместе с ключом; число итераций задаёт стоимость перебора. PBKDF2 не шифрует данные.

### Иерархия ключей

```python
MAX_LENGTH = ((1 << 32) - 1) * 32

derive_key(master_key, context, length: int = 32) -> bytes
```

- Выводит блоки `HMAC-SHA256(master_key, context || counter)` и обрезает до `length`.
- `context` — str (UTF-8) или bytes-like; разные контексты дают разные ключи.
- **Ошибки:** `ValueError` при неположительной или слишком большой длине; `TypeError` при неверных типах.
- **Безопасность:** функция детерминирована; используйте уникальные контексты для разных назначений ключа.

```python
from cryptocore.kdf import derive_key, pbkdf2_hmac_sha256

key = pbkdf2_hmac_sha256("password", b"salt", 100_000, 32)
encryption_key = derive_key(bytes(32), "encryption", 32)
```

## Модуль `cryptocore.file_io`

```python
IV_BYTES = 16
NONCE_BYTES = 12

read_binary_file(path: Path) -> bytes
write_binary_file(path: Path, data: bytes) -> None
make_iv() -> bytes
add_iv(iv: bytes, data: bytes) -> bytes
split_iv(data: bytes) -> tuple[bytes, bytes]
make_nonce() -> bytes
add_nonce(nonce: bytes, data: bytes) -> bytes
split_nonce(data: bytes) -> tuple[bytes, bytes]
```

- `read_binary_file`/`write_binary_file` работают с бинарными данными; ошибки файловой системы — `OSError`.
- `write_binary_file` создаёт родительские папки.
- `make_iv` возвращает 16 случайных байт, `make_nonce` — 12.
- `add_iv`/`add_nonce` проверяют длину и добавляют префикс.
- `split_iv`/`split_nonce` отделяют префикс; слишком короткий вход — `ValueError`.

## Модуль `cryptocore.cli`

### Исключение и структуры

```python
class CliError(Exception): ...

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
```

### Разбор аргументов

```python
build_parser() -> argparse.ArgumentParser
build_digest_parser() -> argparse.ArgumentParser
build_derive_parser() -> argparse.ArgumentParser

parse_key(hex_key: str) -> bytes
parse_hmac_key(hex_key: str) -> bytes
is_weak_key(key: bytes) -> bool
parse_iv(hex_iv: str | None, iv_bytes: int = 16) -> bytes | None
parse_aad(hex_aad: str | None) -> bytes
parse_salt(hex_salt: str | None) -> bytes | None
read_password_file(path: Path) -> str

parse_options(argv: list[str] | None = None) -> CliOptions
parse_digest_options(argv: list[str] | None = None) -> DgstOptions
parse_derive_options(argv: list[str] | None = None) -> DeriveOptions
```

- `parse_key` требует 16 байт AES-128; `parse_hmac_key` принимает произвольную длину.
- `is_weak_key` определяет повторяющиеся или последовательные байты.
- `parse_iv` проверяет 16 байт для IV или 12 для GCM nonce в зависимости от `iv_bytes`.
- `parse_aad`/`parse_salt` разбирают hex; `None` означает отсутствие параметра.
- `read_password_file` читает UTF-8 и отбрасывает завершающий `\r\n`.
- `parse_*_options` выполняют семантическую проверку; ошибки — `CliError` или `SystemExit` от argparse.
- **Безопасность:** пароль из `--password` остаётся в `argv` и истории оболочки; используйте `--password-file` или `CRYPTOCORE_PASSWORD`.

### Выполнение

```python
encrypt_mode(mode: str, data: bytes, key: bytes, iv: bytes) -> bytes
decrypt_mode(mode: str, data: bytes, key: bytes, iv: bytes) -> bytes
run(options: CliOptions) -> None
run_digest(options: DgstOptions) -> int
run_derive(options: DeriveOptions) -> int
main(argv: list[str] | None = None) -> int
```

- `encrypt_mode`/`decrypt_mode` поддерживают `cbc`, `cfb`, `ofb`, `ctr`; ECB и GCM обрабатываются в `run` отдельно.
- `run` выполняет шифрование/расшифрование, генерирует ключ при необходимости и записывает файл.
- `run_digest` возвращает 0 при успехе и 1 при неудачной проверке MAC.
- `run_derive` выводит `KEY_HEX SALT_HEX` и при необходимости пишет сырой ключ.
- `main` разбирает `argv`, вызывает нужную команду и обрабатывает ошибки, возвращая код процесса.

```python
from cryptocore.cli import main

assert main(["derive", "--password", "test", "--salt", "73616c74", "--iterations", "1"]) == 0
```

## Форматы файлов

| Режим | Формат |
|---|---|
| ECB | `padding(plaintext)` после шифрования, без префикса |
| CBC, CFB, OFB, CTR | `<16 байт IV><шифротекст>` |
| GCM | `<12 байт nonce><шифротекст><16 байт тег>` |
| Encrypt-then-MAC (класс) | `<16 байт nonce><шифротекст><32 байт тег>` |
| `derive --output` | сырые байты ключа, без соли |

## Совместимость

- Python 3.10+.
- `pycryptodome` 3.20+ — только AES-примитив.
- `pytest` 8.x — тесты.
- `cryptography` 42+ — дополнительная проверка GCM через бэкенд OpenSSL.
- OpenSSL 3.x — интероп PBKDF2 и проверка симметричных режимов.
- Версия API — `0.1.0`; обратная совместимость внутри учебного проекта не гарантируется.

## Безопасность

- ECB не использовать для данных больше одного блока.
- CBC/CFB/OFB/CTR не обеспечивают аутентификацию; для целостности используйте GCM или Encrypt-then-MAC.
- В GCM никогда не повторяйте nonce с одним ключом.
- В Encrypt-then-MAC nonce не покрыт тегом; передавайте его отдельно и защищайте от подмены.
- HMAC/CMAC ключи должны быть случайными и достаточной длины.
- PBKDF2: уникальная случайная соль и достаточное число итераций; храните соль.
- Учебные реализации на Python не являются постоянными по времени и не проходили внешний аудит.

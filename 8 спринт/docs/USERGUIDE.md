# Руководство пользователя CryptoCore

CryptoCore — учебный криптографический CLI-провайдер. Поддерживает AES-128 в режимах ECB, CBC, CFB, OFB, CTR и GCM, хеши SHA-256/SHA3-256, HMAC-SHA256, AES-CMAC, PBKDF2-HMAC-SHA256 и иерархию ключей.

Версия: **0.1.0**. Требуется Python 3.10+.

> Проект учебный. Он не проходил внешний аудит и не предназначен для защиты реальных секретов без дополнительной проверки.

## Установка

### Зависимости

- Python 3.10+;
- `pycryptodome` 3.20+ — AES-примитив;
- `pytest` 8.x — тесты;
- `cryptography` 42+ — дополнительная проверка GCM через бэкенд OpenSSL;
- OpenSSL 3.x — интероперабельность и `openssl kdf`.

### Linux и macOS

Из папки `8 спринт`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

После установки доступна команда `cryptocore`:

```bash
cryptocore --help
```

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
cryptocore --help
```

### Запуск без установки

Если не хочется устанавливать пакет, можно запускать модуль напрямую из папки `8 спринт`:

```bash
PYTHONPATH=src python -m cryptocore --help
```

В PowerShell:

```powershell
$env:PYTHONPATH = "src"
python -m cryptocore --help
```

## Быстрый старт

Зашифруем файл в CBC и расшифруем обратно:

```bash
printf 'secret text' > plain.txt
cryptocore --algorithm aes --mode cbc --encrypt \
  --key a13f994e207bc81672d50a61ee38b745 \
  --input plain.txt --output cipher.bin

cryptocore --algorithm aes --mode cbc --decrypt \
  --key a13f994e207bc81672d50a61ee38b745 \
  --input cipher.bin --output decrypted.txt

diff plain.txt decrypted.txt
```

Если `diff` не вывел ничего — файлы совпали.

Можно не указывать ключ при шифровании:

```bash
cryptocore --algorithm aes --mode ctr --encrypt --input plain.txt --output cipher.bin
```

Программа создаст случайный 16-байтовый ключ и один раз напечатает его:

```text
[INFO] Generated random key: 52c4c8e92ee9f8667b5e1d187ffb881a
```

Ключ нужно сохранить: в файл он не записывается. Для расшифрования он обязателен.

## Общие правила

- Ключ AES-128 — **32 hex-символа** (16 байт), например `a13f994e207bc81672d50a61ee38b745`.
- IV для CBC/CFB/OFB/CTR — **32 hex-символа** (16 байт).
- Nonce для GCM — **24 hex-символа** (12 байт).
- Соль для PBKDF2 — hex-строка произвольной длины; если не указана, создаётся 16 случайных байт.
- `--input` и `--output` — пути к файлам; `--input -` в `dgst` читает stdin.
- При шифровании IV/nonce генерируется автоматически и записывается в начало файла. Передавать `--iv`/`--nonce` при шифровании нельзя.
- При расшифровании IV/nonce читается из начала файла; `--iv`/`--nonce` нужен, только если шифротекст хранится отдельно.
- Слабый ключ (нулевой или последовательный) вызывает предупреждение в `stderr`, но не блокирует работу.

## Шифрование и расшифрование

### ECB

```bash
cryptocore --algorithm aes --mode ecb --encrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input plain.txt --output cipher.bin
cryptocore --algorithm aes --mode ecb --decrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input cipher.bin --output decrypted.txt
```

ECB не использует IV и PKCS#7 padding. **Не используйте ECB для данных больше одного блока**: одинаковые блоки дают одинаковый шифротекст.

### CBC

```bash
cryptocore --algorithm aes --mode cbc --encrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input plain.txt --output cipher.bin
cryptocore --algorithm aes --mode cbc --decrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input cipher.bin --output decrypted.txt
```

CBC использует PKCS#7 padding и 16-байтовый IV в начале файла.

### CFB, OFB, CTR

```bash
cryptocore --algorithm aes --mode cfb --encrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input plain.txt --output cipher.bin
cryptocore --algorithm aes --mode ofb --encrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input plain.txt --output cipher.bin
cryptocore --algorithm aes --mode ctr --encrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input plain.txt --output cipher.bin
```

CFB, OFB и CTR — потоковые режимы: padding не используется, длина результата равна длине исходных данных. Формат файла: `<16 байт IV><шифротекст>`.

Расшифрование с явным IV, если IV был отделён от шифротекста:

```bash
cryptocore --algorithm aes --mode ctr --decrypt --key a13f994e207bc81672d50a61ee38b745 \
  --iv 00112233445566778899aabbccddeeff --input cipher.raw --output decrypted.txt
```

### GCM с AAD

GCM одновременно шифрует и проверяет целостность. Формат файла: `<12 байт nonce><шифротекст><16 байт тег>`.

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input plain.txt --output cipher.bin --aad aabbccddeeff

cryptocore --algorithm aes --mode gcm --decrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input cipher.bin --output decrypted.txt --aad aabbccddeeff
```

AAD необязателен; без него используется пустое значение. AAD не шифруется, но участвует в теге: при расшифровании нужно передать тот же AAD.

Если AAD большой и хранится в файле, используйте `--aad-file` — файл читается частями:

```bash
cryptocore --algorithm aes --mode gcm --encrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input plain.txt --output cipher.bin --aad-file aad.bin
cryptocore --algorithm aes --mode gcm --decrypt --key a13f994e207bc81672d50a61ee38b745 \
  --input cipher.bin --output decrypted.txt --aad-file aad.bin
```

`--aad` и `--aad-file` взаимоисключающие. При ошибке аутентификации программа печатает:

```text
[ERROR] Authentication failed: AAD mismatch or ciphertext tampered
```

и возвращает код 1. Выходной файл не создаётся; существующий файл не изменяется.

Если nonce хранится отдельно от шифротекста, его можно передать через `--nonce` (алиас `--iv`):

```bash
cryptocore --algorithm aes --mode gcm --decrypt --key a13f994e207bc81672d50a61ee38b745 \
  --nonce 00112233445566778899aabb --input cipher.raw --output decrypted.txt
```

В этом случае `cipher.raw` должен содержать `шифротекст || тег` без nonce.

### Encrypt-then-MAC

Композитная схема CTR + HMAC-SHA256 доступна через Python API; в CLI пока не подключена:

```python
from cryptocore.aead import EncryptThenMAC

master_key = bytes.fromhex("a13f994e207bc81672d50a61ee38b745")
etm = EncryptThenMAC(master_key)
data = etm.encrypt(b"message", b"metadata")
assert etm.decrypt(data, b"metadata") == b"message"
```

Формат: `<16 байт nonce><шифротекст><32 байта тег>`. Nonce не покрыт тегом, поэтому его нужно передавать отдельно и защищать от подмены.

## Хеширование

### SHA-256 и SHA3-256

```bash
cryptocore dgst --algorithm sha256 --input document.pdf
cryptocore dgst --algorithm sha3-256 --input document.pdf
```

Вывод в формате `HASH  путь_к_файлу`, как у `sha256sum`:

```text
5d5b09f6...  document.pdf
```

Запись в файл:

```bash
cryptocore dgst --algorithm sha256 --input document.pdf --output document.sha256
```

Чтение из stdin:

```bash
printf 'abc' | cryptocore dgst --algorithm sha256 --input -
```

Сравнение с системной утилитой:

```bash
cryptocore dgst --algorithm sha256 --input document.pdf > my.sha256
sha256sum document.pdf > system.sha256
diff my.sha256 system.sha256
```

Для SHA3-256 значение можно сравнить с `openssl dgst -sha3-256 document.pdf` (формат вывода отличается, сравнивайте сами хеши).

## HMAC-SHA256

HMAC подтверждает целостность и знание ключа, но не шифрует данные. Ключ — hex-строка произвольной длины.

```bash
cryptocore dgst --algorithm sha256 --hmac --key a13f994e207bc81672d50a61ee38b745 \
  --input message.txt
```

Вывод:

```text
<64 hex-символа>  message.txt
```

Сохранение и проверка:

```bash
cryptocore dgst --algorithm sha256 --hmac --key a13f994e207bc81672d50a61ee38b745 \
  --input message.txt --output message.hmac

cryptocore dgst --algorithm sha256 --hmac --key a13f994e207bc81672d50a61ee38b745 \
  --input message.txt --verify message.hmac
> [OK] HMAC verification successful
```

При изменении файла или неверном ключе:

```text
[ERROR] HMAC verification failed
```

и код возврата 1. `--verify` понимает как отдельное hex-значение, так и строку `значение  имя_файла`; регистр и лишние пробелы не важны.

Данные из stdin:

```bash
printf 'abc' | cryptocore dgst --algorithm sha256 --hmac \
  --key a13f994e207bc81672d50a61ee38b745 --input -
```

## AES-CMAC

AES-CMAC использует AES-128 и ключ ровно 16 байт (32 hex-символа). `--algorithm` можно не указывать или указать `aes`.

```bash
cryptocore dgst --cmac --key 2b7e151628aed2a6abf7158809cf4f3c --input message.txt
cryptocore dgst --cmac --key 2b7e151628aed2a6abf7158809cf4f3c --input message.txt --output message.cmac
cryptocore dgst --cmac --key 2b7e151628aed2a6abf7158809cf4f3c --input message.txt --verify message.cmac
```

`--hmac` и `--cmac` взаимоисключающие. `--verify` работает так же, как для HMAC.

## Вывод ключей из паролей

### PBKDF2

```bash
cryptocore derive --password "MySecurePassword123!" --salt 00112233445566778899aabbccddeeff
```

Вывод:

```text
KEY_HEX SALT_HEX
```

Параметры:

| Параметр | По умолчанию | Назначение |
|---|---:|---|
| `--algorithm` | `pbkdf2` | алгоритм вывода |
| `--password` | — | пароль строкой |
| `--password-file` | — | файл с паролем, перевод строки отбрасывается |
| `CRYPTOCORE_PASSWORD` | — | пароль из переменной окружения |
| `--salt` | случайные 16 байт | соль в hex |
| `--iterations` | `100000` | число итераций PBKDF2 |
| `--length` | `32` | длина ключа в байтах |
| `--output` | — | записать сырой ключ в файл |

Если не указаны ни `--password`, ни `--password-file`, используется `CRYPTOCORE_PASSWORD`. `--password` имеет приоритет над переменной окружения.

Пример с автоматической солью:

```bash
cryptocore derive --password "AnotherPassword" --iterations 10000 --length 16
```

Без пароля в истории оболочки:

```bash
cryptocore derive --password-file password.txt --iterations 10000 --length 32
```

```bash
CRYPTOCORE_PASSWORD='MySecurePassword123!' cryptocore derive --iterations 10000
```

Запись ключа в файл:

```bash
cryptocore derive --password "app_key" --salt 00112233445566778899aabbccddeeff \
  --iterations 10000 --length 32 --output app.key
```

В файл записываются только сырые байты ключа; соль в файл не попадает. Команда по-прежнему печатает `KEY_HEX SALT_HEX`, поэтому соль нужно сохранить.

> PBKDF2 на чистом Python работает медленно: 10 000 итераций — около 3 секунд, 100 000 — около 28 секунд, 1 000 000 — около 278 секунд на тестовой машине.

### Иерархия ключей

```python
from cryptocore.kdf import derive_key

master = bytes(32)
encryption_key = derive_key(master, "encryption", 32)
authentication_key = derive_key(master, "authentication", 32)

assert encryption_key != authentication_key
```

## Диагностика ошибок

| Сообщение / ситуация | Причина | Что делать |
|---|---|---|
| `--key is required for decryption` | не указан ключ при расшифровании | передайте `--key` |
| `--key must encode exactly 16 bytes for AES-128` | ключ не 32 hex-символа | проверьте длину ключа |
| `--key must be a valid hexadecimal string` | в ключе не hex | используйте только `0-9a-f` |
| `--iv must encode exactly 16 bytes` | IV неверной длины | для CBC/CFB/OFB/CTR нужен 16-байтовый IV |
| `--iv must encode exactly 12 bytes` | nonce GCM неверной длины | для GCM нужен 12-байтовый nonce |
| `--iv cannot be used during encryption` | IV передан при шифровании | IV генерируется автоматически |
| `input file is too short to contain IV` | файл короче 16 байт | проверьте, что это шифротекст с IV |
| `input file is too short to contain GCM nonce` | файл короче 12 байт | проверьте формат GCM |
| `Authentication failed: AAD mismatch or ciphertext tampered` | неверный AAD/ключ/nonce или подмена | проверьте AAD, ключ, nonce и файл |
| `HMAC verification failed` / `CMAC verification failed` | неверный ключ или изменённый файл | пересоздайте MAC |
| `--salt must be a valid hexadecimal string` | соль не hex | передайте hex или не указывайте `--salt` |
| `provide --password, --password-file, or CRYPTOCORE_PASSWORD` | не указан источник пароля | добавьте один из них |
| `failed to read input file` / `failed to read AAD file` | файл не найден или нет доступа | проверьте путь и права |
| `Weak key detected` | ключ нулевой/последовательный | используйте случайный ключ |

Коды возврата: `0` — успех, `1` — ошибка выполнения, `2` — ошибка аргументов argparse.

## Рекомендации по безопасности

- **Не используйте ECB** для данных больше одного блока.
- Для новых данных выбирайте **GCM** (или Encrypt-then-MAC через API).
- В GCM **никогда не повторяйте nonce** с одним ключом.
- IV/nonce должны быть случайными; не задавайте их вручную без необходимости.
- HMAC/CMAC ключи — случайные и достаточной длины; не переиспользуйте ключи разных назначений.
- Для паролей используйте уникальную случайную соль и достаточное число итераций (минимум 100 000 для PBKDF2).
- Не передавайте ключи и пароли в командной строке, если её история сохраняется: используйте `--password-file` или `CRYPTOCORE_PASSWORD`.
- Проверяйте `--verify` для HMAC/CMAC и тег GCM; не сравнивайте MAC обычным `==`.
- Учебные реализации на Python не являются постоянными по времени и не заменяют аудит.

## Шпаргалка

```text
# Шифрование/расшифрование
cryptocore --algorithm aes --mode <ecb|cbc|cfb|ofb|ctr|gcm> --encrypt --key <hex> --input <in> --output <out>
cryptocore --algorithm aes --mode <ecb|cbc|cfb|ofb|ctr> --decrypt --key <hex> [--iv <hex>] --input <in> --output <out>
cryptocore --algorithm aes --mode gcm --decrypt --key <hex> [--nonce <hex>] [--aad <hex>|--aad-file <file>] --input <in> --output <out>

# Хеши
cryptocore dgst --algorithm <sha256|sha3-256> --input <file> [--output <file>]

# HMAC
cryptocore dgst --algorithm sha256 --hmac --key <hex> --input <file> [--output <file>|--verify <file>]

# CMAC
cryptocore dgst --cmac --key <32 hex> --input <file> [--output <file>|--verify <file>]

# KDF
cryptocore derive [--algorithm pbkdf2] [--password <str>|--password-file <file>] [--salt <hex>] [--iterations N] [--length N] [--output <file>]
```

## Сравнение с OpenSSL и GPG

| Задача | CryptoCore | OpenSSL | GPG |
|---|---|---|---|
| AES-CBC файл | `--mode cbc` | `openssl enc -aes-128-cbc` | `gpg -c` (другой формат) |
| AES-CTR файл | `--mode ctr` | `openssl enc -aes-128-ctr` | `gpg -c` |
| GCM | `--mode gcm` | `openssl enc` не поддерживает AEAD | `gpg` использует собственный формат |
| SHA-256 | `dgst --algorithm sha256` | `openssl dgst -sha256` / `sha256sum` | `gpg --print-md sha256` |
| HMAC | `dgst --hmac` | `openssl dgst -sha256 -hmac` | `gpg --print-mds` не HMAC |
| PBKDF2 | `derive` | `openssl kdf ... PBKDF2` | нет прямой команды |

OpenSSL и GPG — зрелые инструменты с другими форматами контейнеров и политиками. CryptoCore не совместим с их контейнерами целиком: совпадают только отдельные примитивы и форматы, описанные в README.

## Тесты

```bash
pytest
python tests/run_tests.py
```

Подробности и результаты проверок — в `TESTING.md`.

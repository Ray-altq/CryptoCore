# CryptoCore

Минималистический криптографический провайдер с консольным интерфейсом.

Шестой спринт подготовлен на основе пятого: сохранены AES-128 в режимах ECB, CBC, CFB, OFB и CTR, SHA-256, SHA3-256, генерация ключей и IV через системный CSPRNG, а также HMAC-SHA256 и AES-CMAC в команде `dgst`. Добавлен режим GCM с поддержкой AAD и композитная схема Encrypt-then-MAC на основе CTR и HMAC-SHA256 с разделением ключей.

## Зависимости

- Python 3.10+
- pycryptodome
- pytest
- cryptography для проверки GCM через бэкенд OpenSSL
- OpenSSL для дополнительной проверки совместимости
- NIST Statistical Test Suite для статистической проверки случайных данных

## Установка

Команды нужно выполнять из папки `6 спринт`.

Для Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

Для Linux и macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Если нужна только основная зависимость без установки пакета:

```powershell
python -m pip install -r requirements.txt
```

## Использование

Ключ при шифровании можно не указывать:

```powershell
cryptocore --algorithm aes --mode ctr --encrypt --input plaintext.txt --output ciphertext.bin
```

Программа создаст случайный ключ длиной 16 байт и один раз напечатает его в стандартный вывод:

```text
[INFO] Generated random key: 52c4c8e92ee9f8667b5e1d187ffb881a
```

Ключ нужно сохранить для последующего расшифрования. В выходной файл он не записывается. При расшифровании параметр `--key` обязателен:

```powershell
cryptocore --algorithm aes --mode ctr --decrypt --key 52c4c8e92ee9f8667b5e1d187ffb881a --input ciphertext.bin --output decrypted.txt
```

Свой ключ можно передать и при шифровании:

```powershell
cryptocore --algorithm aes --mode cbc --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
```

Вместо `cbc` можно передать `ecb`, `cfb`, `ofb`, `ctr` или `gcm`. Ключ задаётся hex-строкой длиной 32 символа, то есть 16 байт AES-128. Для GCM используются 12-байтовый nonce, 16-байтовый тег и необязательный AAD; подробности в разделе «GCM».

Если пользователь передал явно слабый ключ, например нулевой или последовательный, программа выведет предупреждение в `stderr`, но не прервёт работу:

```text
[WARNING] Weak key detected.
```

## Генерация случайных данных

Функция `generate_random_bytes()` находится в отдельном модуле `csprng.py` и использует `os.urandom`. Обычный модуль `random` для криптографических данных не используется.

Системный CSPRNG применяется для автоматически созданных ключей и всех IV. Для CBC, CFB, OFB и CTR при шифровании создаётся IV длиной 16 байт. Формат выходного файла не изменился:

```text
<16 байт IV><шифротекст>
```

При расшифровании IV читается из начала файла. Если шифротекст хранится отдельно, IV можно передать явно:

```powershell
cryptocore --algorithm aes --mode ctr --decrypt --key 000102030405060708090a0b0c0d0e0f --iv 101112131415161718191a1b1c1d1e1f --input cipher.raw --output decrypted.txt
```

Параметр `--iv` нельзя использовать при шифровании и в режиме ECB. В GCM вместо IV используется 12-байтовый nonce: для расшифрования его можно передать через `--nonce` или `--iv`.

## Дополнение данных

CBC использует PKCS#7. В CFB используется полный сегмент 128 бит. CFB, OFB и CTR работают без padding и сохраняют исходную длину данных. GCM также не использует padding: длина шифротекста равна длине исходных данных, а тег добавляется отдельно.

## Совместимость с OpenSSL

Чтобы расшифровать файл CryptoCore через OpenSSL, сначала отделите IV от шифротекста:

```powershell
$data = [IO.File]::ReadAllBytes("ciphertext.bin")
$iv = ($data[0..15] | ForEach-Object { $_.ToString("x2") }) -join ""
[IO.File]::WriteAllBytes("cipher.raw", $data[16..($data.Length - 1)])
```

Затем выберите ту же команду режима:

```powershell
openssl enc -d -aes-128-cbc -K 000102030405060708090a0b0c0d0e0f -iv $iv -nosalt -in cipher.raw -out openssl-result.txt
openssl enc -d -aes-128-cfb -K 000102030405060708090a0b0c0d0e0f -iv $iv -nosalt -in cipher.raw -out openssl-result.txt
openssl enc -d -aes-128-ofb -K 000102030405060708090a0b0c0d0e0f -iv $iv -nosalt -in cipher.raw -out openssl-result.txt
openssl enc -d -aes-128-ctr -K 000102030405060708090a0b0c0d0e0f -iv $iv -nosalt -in cipher.raw -out openssl-result.txt
```

Для проверки в обратную сторону сначала зашифруйте файл в OpenSSL, затем передайте тот же IV в CryptoCore:

```powershell
$iv = "101112131415161718191a1b1c1d1e1f"
openssl enc -aes-128-ctr -K 000102030405060708090a0b0c0d0e0f -iv $iv -nosalt -in plaintext.txt -out openssl.bin
cryptocore --algorithm aes --mode ctr --decrypt --key 000102030405060708090a0b0c0d0e0f --iv $iv --input openssl.bin --output result.txt
```

## Вычисление хешей

Для хеширования используется отдельная команда `dgst`. Поддерживаются алгоритмы `sha256` и `sha3-256`:

```powershell
cryptocore dgst --algorithm sha256 --input plaintext.txt
cryptocore dgst --algorithm sha3-256 --input plaintext.txt
```

Результат выводится в формате `хеш  путь_к_файлу`. Хеш записывается строчными шестнадцатеричными символами. Чтобы сохранить результат в файл, передайте `--output`:

```powershell
cryptocore dgst --algorithm sha3-256 --input plaintext.txt --output plaintext.sha3
```

Вместо пути можно указать `-` для чтения из стандартного ввода. Например, в Linux и macOS:

```bash
printf 'abc' | cryptocore dgst --algorithm sha256 --input -
```

SHA-256 использует блоки по 64 байта, SHA3-256 основан на конструкции губки Keccak с блоками поглощения по 136 байт. Оба алгоритма формируют хеш длиной 256 бит. Файлы читаются в бинарном режиме частями по 8192 байта, поэтому при хешировании не требуется загружать файл целиком в память.

Хеш позволяет обнаружить изменение данных при сравнении с доверенным значением. Без секретного ключа он не подтверждает подлинность отправителя. Параметры шифрования `--mode`, `--iv`, `--encrypt` и `--decrypt` для `dgst` не принимаются. Параметр `--key` используется только вместе с `--hmac`.

Для проверки результата SHA-256 в Linux:

```bash
cryptocore dgst --algorithm sha256 --input plaintext.txt > computed.sha256
sha256sum plaintext.txt > expected.sha256
diff computed.sha256 expected.sha256
```

Хеш SHA3-256 можно сравнить со значением OpenSSL:

```bash
cryptocore dgst --algorithm sha3-256 --input plaintext.txt
openssl dgst -sha3-256 plaintext.txt
```

Формат вывода OpenSSL отличается, поэтому сравнивать нужно сами значения хешей.

## HMAC-SHA256

HMAC использует секретный ключ и хеширование для проверки целостности и подлинности сообщения. Он не шифрует данные. Реализация находится в `mac/hmac.py` и использует собственный SHA-256 проекта, без библиотечной реализации HMAC. Файлы читаются частями через `mac/file_mac.py`, поэтому большой файл не загружается в память целиком.

Конструкция следует RFC 2104: `HMAC(K, m) = H((K ⊕ opad) || H((K ⊕ ipad) || m))`, где `ipad` — повторяющийся байт `0x36`, `opad` — повторяющийся байт `0x5c`, а `H` — SHA-256. Ключ длиннее 64 байт сначала хешируется, более короткий дополняется нулями. HMAC подтверждает целостность и знание ключа, но не скрывает содержимое сообщения.

Ключ передаётся в `--key` как hex-строка произвольной длины. HMAC в этой версии работает только с `sha256`.

Создание HMAC и вывод в консоль:

```powershell
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt
```

Результат выводится в формате `значение_hmac  путь_к_файлу`:

```text
a1b2c3d4e5f6012345678901234567890123456789012345678901234567890123  message.txt
```

Чтобы сохранить значение в файл, добавьте `--output`:

```powershell
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --output message.hmac
```

Проверка сохранённого HMAC:

```powershell
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --verify message.hmac
```

При совпадении выводится `[OK] HMAC verification successful` и код возврата 0. Если файл или ключ изменились, выводится `[ERROR] HMAC verification failed`, код возврата 1, а новый файл не создаётся. Значение в файле можно хранить как отдельный hex, так и в формате `значение  имя_файла`; регистр hex-символов и лишние пробелы не важны. Сравнение выполняется через `hmac.compare_digest`, чтобы не раскрывать время совпадения посимвольно. Параметры `--verify` и `--output` вместе не используются.

Данные можно читать из стандартного ввода:

```bash
printf 'abc' | cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input -
```

HMAC также доступен через Python API:

```python
from cryptocore.mac import HMAC, hmac_sha256

key = bytes.fromhex("00112233445566778899aabbccddeeff")
value = hmac_sha256(key, b"message")

mac = HMAC(key)
mac.update(b"mes")
mac.update(b"sage")
assert mac.hexdigest() == value
```

Ключи длиннее 64 байт сначала хешируются, короткие дополняются нулями. `digest()` возвращает 32 байта, `hexdigest()` — 64 строчных hex-символа. Повторное получение результата не мешает дальнейшему `update()`. Для практического использования выбирайте случайный секретный ключ достаточной длины; возможность обработать пустой ключ нужна для корректности API, но не является рекомендацией.

## AES-CMAC

AES-CMAC реализован по NIST SP 800-38B на AES-128. Он, как и HMAC, подтверждает целостность и знание ключа, но использует блочный шифр вместо хеша. Ключ должен быть ровно 16 байт.

```powershell
cryptocore dgst --cmac --key 2b7e151628aed2a6abf7158809cf4f3c --input message.txt
```

Результат выводится в том же формате `CMAC_VALUE  путь_к_файлу`. Параметр `--algorithm` для CMAC не нужен; можно указать `--algorithm aes`, но не `sha256`/`sha3-256`.

Проверка сохранённого значения и запись в файл работают так же, как для HMAC:

```powershell
cryptocore dgst --cmac --key 2b7e151628aed2a6abf7158809cf4f3c --input message.txt --verify message.cmac
cryptocore dgst --cmac --key 2b7e151628aed2a6abf7158809cf4f3c --input message.txt --output message.cmac
```

Файлы читаются частями, поэтому большой файл не загружается в память целиком. При неверном ключе или изменённом файле проверка завершается кодом 1 и сообщением `[ERROR] CMAC verification failed`.

CMAC также доступен через Python API:

```python
from cryptocore.mac import CMAC, aes_cmac

key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
assert aes_cmac(key, b"message") == CMAC(key).update(b"message").hexdigest()
```

## GCM

GCM одновременно шифрует данные и проверяет их целостность. Реализация находится в `modes/gcm.py` и следует NIST SP 800-38D: используются умножение в GF(2¹²⁸), GHASH, счетчик CTR и 16-байтовый тег. Для GCM применяется 12-байтовый nonce. GHASH использует предвычисленную таблицу для умножения и обрабатывает AAD и шифротекст отдельными разделами, не создавая общую копию данных. AAD можно передать одним буфером, последовательностью частей или файлом через `--aad-file`. Формат выходного файла:

```text
<12 байт nonce><шифротекст><16 байт тег>
```

Шифрование с AAD:

```powershell
cryptocore --algorithm aes --mode gcm --encrypt --key a13f994e207bc81672d50a61ee38b745 --input plaintext.txt --output ciphertext.bin --aad aabbccddeeff
```

AAD необязателен: если параметр не указан, используется пустое значение. AAD задаётся hex-строкой и не шифруется, но участвует в вычислении тега. При шифровании nonce генерируется автоматически и записывается в начало файла.

Если AAD хранится в файле, используйте `--aad-file`. Файл читается частями по 8192 байта и не загружается в память целиком:

```powershell
cryptocore --algorithm aes --mode gcm --encrypt --key a13f994e207bc81672d50a61ee38b745 --input plaintext.txt --output ciphertext.bin --aad-file aad.bin
```

При расшифровании нужно передать тот же AAD или тот же файл AAD.

Расшифрование с тем же AAD:

```powershell
cryptocore --algorithm aes --mode gcm --decrypt --key a13f994e207bc81672d50a61ee38b745 --input ciphertext.bin --output decrypted.txt --aad aabbccddeeff
```

Nonce читается из первых 12 байт файла. Если шифротекст с тегом хранится отдельно, nonce можно передать через `--nonce` (или `--iv`):

```powershell
cryptocore --algorithm aes --mode gcm --decrypt --key a13f994e207bc81672d50a61ee38b745 --nonce 00112233445566778899aabb --input ciphertext.raw --output decrypted.txt --aad aabbccddeeff
```

Если AAD, ключ, nonce или шифротекст не совпадают, выводится `[ERROR] Authentication failed: AAD mismatch or ciphertext tampered`, код возврата равен 1, а выходной файл не создаётся. Существующий выходной файл при ошибке не изменяется. Проверка тега выполняется до расшифрования, поэтому повреждённые данные не попадают в результат.

Параметр `--aad` нельзя использовать с другими режимами. Параметр `--iv`/`--nonce` нельзя использовать при шифровании; для GCM он должен содержать ровно 12 байт.

Стандартная команда `openssl enc` не поддерживает AEAD и завершается сообщением `AEAD ciphers not supported`. Поэтому GCM дополнительно проверяется через AES-GCM из библиотеки `cryptography`, которая использует бэкенд OpenSSL; `pycryptodome` остаётся эталоном для остальных тестов.

GCM также доступен через Python API:

```python
from cryptocore.modes.gcm import GCM, decrypt_gcm, encrypt_gcm

key = bytes.fromhex("a13f994e207bc81672d50a61ee38b745")
nonce = bytes.fromhex("00112233445566778899aabb")
aad = bytes.fromhex("aabbccddeeff")

data = encrypt_gcm(b"message", key, nonce, aad)
assert decrypt_gcm(data, key, nonce, aad) == b"message"

gcm = GCM(key)
data_with_nonce = gcm.encrypt(b"message", aad)
assert gcm.decrypt(data_with_nonce, aad) == b"message"
```

## Encrypt-then-MAC

В `aead/encrypt_then_mac.py` реализована композитная схема Encrypt-then-MAC на основе CTR и HMAC-SHA256. Из 16-байтового мастер-ключа выводятся два независимых ключа: ключ шифрования и ключ MAC. Для разделения используются разные контекстные строки и HMAC-SHA256. Схема следует формуле:

```text
C = E(K_e, P)
T = HMAC-SHA256(K_m, C || AAD)
результат = C || T
```

Длина тега — 32 байта. Тег проверяется до расшифрования. При неверном AAD, измененном шифротексте, теге или мастер-ключе вызывается `AuthenticationError`, и открытый текст не возвращается.

```python
from cryptocore.aead import EncryptThenMAC, decrypt_then_mac, encrypt_then_mac

master_key = bytes.fromhex("a13f994e207bc81672d50a61ee38b745")
nonce = bytes.fromhex("00112233445566778899aabbccddeeff")
aad = b"metadata"

data = encrypt_then_mac(b"message", master_key, nonce, aad)
assert decrypt_then_mac(data, master_key, nonce, aad) == b"message"

etm = EncryptThenMAC(master_key)
data_with_nonce = etm.encrypt(b"message", aad)
assert etm.decrypt(data_with_nonce, aad) == b"message"
```

Функции принимают 16-байтовый nonce отдельно; класс `EncryptThenMAC` генерирует nonce сам и добавляет его в начало результата. В CLI схема пока не подключена: для аутентифицированного шифрования из командной строки используется `--mode gcm`, а Encrypt-then-MAC доступен через Python API.

По формуле тег покрывает шифротекст и AAD, но не nonce. Поэтому nonce должен быть уникальным для каждого сообщения и передаваться отдельно по доверенному каналу: при подмене nonce расшифрование даст другой открытый текст без ошибки тега.

## Тесты

```powershell
pytest
```

Тесты проверяют все режимы AES, совместимость с OpenSSL, уникальность 1000 ключей и распределение нулевых и единичных битов. Для SHA-256 и SHA3-256 проверяются известные векторы, пустые данные, миллион символов `a` и обновление хеша частями. Отдельные тесты проверяют команду `dgst`, чтение из stdin и запись результата в файл. Для HMAC дополнительно проверяются векторы RFC 4231, ключи разной длины, пустой файл, чтение потока частями, успешная проверка `--verify`, изменение файла, неверный ключ и повреждённый файл с ожидаемым значением. Для CMAC проверяются векторы NIST SP 800-38B, обновление частями, `--verify`, неверный ключ и изменённый файл. Для GCM проверяются официальные векторы, сверка с эталонной библиотекой для разных длин nonce, пустые и большие AAD, уникальность 1000 nonce, изменение тега, шифротекста, AAD и ключа. Тесты CLI дополнительно проверяют режим `gcm`, параметры `--aad` и `--nonce`, формат `nonce || шифротекст || тег`, уникальность nonce при каждом шифровании и отсутствие выходного файла при ошибке аутентификации. Для Encrypt-then-MAC проверяются ручная сборка схемы, разделение ключей, детерминированность, пустые и большие AAD, подмена AAD, шифротекста, тега и неверный мастер-ключ. Для GHASH дополнительно проверяется пофрагментная обработка по одному байту и смешанными частями, а также AAD некратной длины. Для отдельной проверки файла больше 1 ГБ добавлены скрипты `scripts/check_large_hash.py` и `scripts/check_large_hmac.py`; команды запуска описаны в `TESTING.md`. Статистические проверки дополняют использование системного CSPRNG, но сами по себе не доказывают криптографическую стойкость.

Тесты совместимости запускаются автоматически, если команда `openssl` доступна в `PATH`. Без OpenSSL эти восемь проверок будут пропущены.

Для подготовки бинарного файла объёмом 10 МБ для NIST STS:

```powershell
python scripts/generate_nist_data.py --size-mb 10 --output nist_random.bin
```

Все 15 тестов NIST STS были запущены на 80 последовательностях по 1 000 000 бит. Пропорции прошли допустимые границы, а три значения равномерности P-value оказались ниже `0.01`. Точная процедура и разбор результатов находятся в `TESTING.md`, полный отчёт сохранён в `nist_results/finalAnalysisReport.txt`.

## Структура

```text
6 спринт/
├── scripts/
│   ├── generate_nist_data.py
│   ├── check_large_hash.py
│   └── check_large_hmac.py
├── src/
│   └── cryptocore/
│       ├── aead/
│       │   ├── __init__.py
│       │   ├── encrypt_then_mac.py
│       │   └── errors.py
│       ├── cli.py
│       ├── csprng.py
│       ├── file_io.py
│       ├── mac/
│       │   ├── __init__.py
│       │   ├── cmac.py
│       │   ├── file_mac.py
│       │   └── hmac.py
│       ├── hashes/
│       │   ├── file_hash.py
│       │   ├── sha256.py
│       │   └── sha3_256.py
│       └── modes/
│           ├── ecb.py
│           ├── cbc.py
│           ├── cfb.py
│           ├── ofb.py
│           ├── ctr.py
│           └── gcm.py
├── nist_results/
│   └── finalAnalysisReport.txt
├── tests/
├── TESTING.md
├── pyproject.toml
├── requirements.txt
└── README.md
```

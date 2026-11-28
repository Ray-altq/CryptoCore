# Разработка CryptoCore

Документ для разработчиков: структура проекта, тесты, добавление модулей и требования к изменениям.

## Требования

- Python 3.10+.
- `pycryptodome` 3.20+ — AES-примитив.
- `pytest` 8.x — тесты.
- `coverage` 7.x / `pytest-cov` 5.x — покрытие.
- `cryptography` 42+ — проверка GCM через бэкенд OpenSSL.
- OpenSSL 3.x — интероперабельность AES и `openssl kdf`.
- Опционально NIST STS для статистических проверок CSPRNG.

## Установка для разработки

Из папки `8 спринт`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

После установки доступны команда `cryptocore` и пакет `cryptocore` в editable-режиме.

## Структура проекта

```text
8 спринт/
├── docs/                  # API, руководство пользователя, разработка, примеры
├── scripts/               # NIST STS, большие файлы, производительность PBKDF2
├── src/cryptocore/
│   ├── aead/              # Encrypt-then-MAC и общие ошибки аутентификации
│   ├── hashes/            # SHA-256, SHA3-256, файловое хеширование
│   ├── kdf/               # PBKDF2 и иерархия ключей
│   ├── mac/               # HMAC, CMAC и файловые MAC
│   ├── modes/             # ECB, CBC, CFB, OFB, CTR, GCM
│   ├── cli.py             # argparse, команды, обработка ошибок
│   ├── csprng.py          # os.urandom
│   └── file_io.py         # бинарный ввод-вывод, IV и nonce
├── tests/
│   ├── unit/              # алгоритмы и модули
│   ├── integration/       # CLI, OpenSSL, сквозные сценарии
│   ├── vectors/           # NIST-векторы
│   └── run_tests.py       # единый runner
├── TESTING.md             # методика и результаты проверок
└── pyproject.toml
```

Граф зависимостей модулей описан в `docs/API.md`.

## Запуск тестов

Полный набор:

```bash
pytest
```

То же через runner:

```bash
python tests/run_tests.py
```

Только unit- или integration-тесты:

```bash
pytest tests/unit -q
pytest tests/integration -q
```

Покрытие:

```bash
coverage run --branch --source=src/cryptocore -m pytest -q
coverage report -m
```

Отдельные проверки:

```bash
pytest tests/unit/test_gcm.py -q
pytest tests/integration/test_gcm_cli.py -q
```

Тесты OpenSSL и `cryptography` автоматически пропускаются, если соответствующий инструмент или пакет недоступен.

### Большие файлы и производительность

Эти проверки не входят в `pytest`, потому что занимают десятки минут:

```bash
python scripts/check_large_hash.py
python scripts/check_large_hmac.py
python scripts/check_pbkdf2_perf.py --iterations 10000 --iterations 100000
python scripts/check_performance.py --size-mb 1
```

Результаты фиксируются в `TESTING.md`.

## Организация тестов

- `tests/unit` — алгоритмы, режимы, хеши, MAC, KDF, файловый ввод-вывод. Здесь допустимы эталонные библиотеки (`hashlib`, `hmac`, `pycryptodome`) для сравнения.
- `tests/integration` — CLI-команды, коды возврата, форматы файлов, OpenSSL и `cryptography`.
- `tests/vectors` — официальные `.rsp`-файлы NIST и описание источников.
- Имена файлов: `test_<модуль>.py`; тесты должны быть детерминированными и не требовать сети.
- `pytest` не должен писать секреты в вывод. Временные файлы создаются через `tmp_path`.

## Добавление нового режима шифрования

1. Создайте модуль в `src/cryptocore/modes/`.
2. Реализуйте `encrypt_<mode>` и `decrypt_<mode>`; используйте AES-примитив из `Crypto.Cipher.AES`, не пишите AES с нуля.
3. Проверяйте длину ключа, IV и входных данных; для ошибок используйте `ValueError`.
4. Если режим потоковый, не добавляйте padding; если блочный — используйте PKCS#7 из `modes.ecb`.
5. Подключите режим:
   - добавьте имя в `MODES` в `cli.py`;
   - для обычного режима — в `encrypt_mode`/`decrypt_mode`;
   - для особого формата (как GCM) — отдельную ветку в `run`.
6. Определите формат файла: где хранится IV/nonce, есть ли тег.
7. Добавьте unit-тесты с эталонными векторами и integration-тесты CLI.
8. Обновите `README.md`, `docs/API.md`, `docs/USERGUIDE.md`, `TESTING.md` и `CHANGELOG.md`.

## Добавление хеша

1. Создайте класс с `update(data)`, `digest()`, `hexdigest()`; `digest` не должен менять состояние.
2. Добавьте удобную функцию `<hash>(data) -> str`.
3. Подключите алгоритм в `hashes/file_hash.py:create_hasher` и в `choices` команды `dgst`.
4. Проверьте пустой вход, границы блоков, обновление частями и официальные векторы.
5. Сравните с системной утилитой или `hashlib` в тестах, но не используйте библиотеку в рабочей реализации.

## Добавление MAC

1. Для MAC на основе хеша используйте собственный `SHA256` и RFC 2104 (HMAC).
2. Для CMAC используйте AES-примитив и NIST SP 800-38B; не реализуйте AES заново.
3. Поддержите `update()` частями и неразрушающий `digest()`.
4. Сравнение тегов выполняйте через `hmac.compare_digest`.
5. Добавьте CLI-флаг, проверку длины ключа, `--verify`, тесты подмены файла/ключа/тега и документацию.

## Добавление KDF

1. Реализуйте функцию с явными `iterations`/`length` и проверкой положительных значений.
2. Используйте собственный HMAC-SHA256 для PBKDF2.
3. Обеспечьте точную длину результата и детерминированность.
4. Не храните пароль дольше необходимого; в CLI используйте `bytearray` и `--password-file`/`CRYPTOCORE_PASSWORD`.
5. Добавьте векторы RFC/OpenSSL, проверки длины, соли и негативные тесты.

## Стиль кода

- Python 3.10+, аннотации типов, `from __future__ import annotations`.
- Комментарии — по-русски, кратко, по существу; в проекте принят стиль `#комментарий` без пробела после решётки.
- Библиотечные функции не печатают и не завершают процесс; вывод и коды возврата — только в CLI.
- Ошибки: `ValueError` для данных, `TypeError` для типов, `OSError` для файлов, `CliError` для пользовательских ошибок CLI.
- Не добавляйте зависимости без необходимости; фиксируйте версии в `pyproject.toml`.
- Не коммитьте ключи, пароли, `.venv`, `__pycache__`, `*.egg-info`.

## Правила безопасности при изменениях

- Случайные ключи, IV и nonce — только через `csprng.generate_random_bytes`.
- Не используйте `random` для криптографии.
- Проверяйте длины ключей, IV, nonce и тегов до операций.
- Аутентификацию выполняйте до расшифрования и выдачи открытого текста.
- Сравнивайте теги только через `compare_digest`.
- Не логируйте секреты; автогенерируемый ключ печатается один раз по требованию CLI.
- Для GCM не допускайте повторного nonce с одним ключом.
- Для EtM помните, что nonce не покрыт тегом.
- Не обещайте постоянство по времени для Python-реализаций.

## Версионирование

Текущая версия — `0.1.0`. Изменения описываются в `CHANGELOG.md`. Обратная совместимость API внутри учебного проекта не гарантируется; форматы файлов и CLI меняются только с записью в changelog.

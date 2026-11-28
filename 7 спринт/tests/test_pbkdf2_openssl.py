import shutil
import subprocess

import pytest

from cryptocore.kdf.pbkdf2 import pbkdf2_hmac_sha256


OPENSSL = shutil.which("openssl")
pytestmark = pytest.mark.skipif(OPENSSL is None, reason="openssl is not available")


def openssl_pbkdf2(
    password: bytes,
    salt: bytes,
    iterations: int,
    length: int,
) -> bytes:
    command = [
        OPENSSL,
        "kdf",
        "-keylen", str(length),
        "-kdfopt", f"pass:{password.decode('utf-8')}",
        "-kdfopt", f"hexsalt:{salt.hex()}",
        "-kdfopt", f"iter:{iterations}",
        "-kdfopt", "digest:SHA256",
        "PBKDF2",
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=True)

    return bytes.fromhex(result.stdout.strip().replace(":", ""))


@pytest.mark.parametrize(
    ("password", "salt", "iterations", "length"),
    [
        (b"password", b"salt", 1, 32),
        (b"password", b"salt", 2, 32),
        (b"password", b"salt", 4096, 32),
        (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 40),
        (b"test", bytes.fromhex("73616c74"), 1000, 32),
    ],
)
def test_openssl_interop(
    password: bytes,
    salt: bytes,
    iterations: int,
    length: int,
):  #тест совместимости с openssl kdf
    expected = openssl_pbkdf2(password, salt, iterations, length)

    assert pbkdf2_hmac_sha256(password, salt, iterations, length) == expected

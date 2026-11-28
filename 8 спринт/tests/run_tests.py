from __future__ import annotations

import sys

import pytest


def main() -> int:
    #запускает unit- и integration-тесты из корня проекта
    return int(pytest.main(["-q", "tests"]))


if __name__ == "__main__":
    raise SystemExit(main())

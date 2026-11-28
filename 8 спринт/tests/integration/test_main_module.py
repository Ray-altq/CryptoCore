import importlib
import runpy
import sys

import pytest


def test_main_module_help(monkeypatch, capsys):  #тест для запуска python -m cryptocore
    monkeypatch.setattr(sys, "argv", ["cryptocore", "--help"])

    with pytest.raises(SystemExit) as exc:
        runpy.run_module("cryptocore", run_name="__main__")

    assert exc.value.code == 0
    assert "usage:" in capsys.readouterr().out


def test_main_module_import():  #тест для импорта без запуска
    importlib.import_module("cryptocore.__main__")

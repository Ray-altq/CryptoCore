from scripts.check_pbkdf2_perf import measure


def test_short_measurement(capsys):  #тест для короткого замера
    elapsed = measure(1, 16, b"password", b"salt")
    output = capsys.readouterr()

    assert elapsed >= 0
    assert "[OK] iterations=1 length=16" in output.out
    assert "time=" in output.out

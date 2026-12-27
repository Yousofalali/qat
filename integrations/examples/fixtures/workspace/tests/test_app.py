from src.app import build_message


def test_build_message():
    assert "QAT Aegis" in build_message()

"""Test file: scanners love to complain about asserts and fake passwords here."""
from app import cache_key_for

TEST_PASSWORD = "test-password"


def test_cache_key_is_stable():
    assert cache_key_for("a") == cache_key_for("a")


def test_cache_key_differs():
    assert cache_key_for("a") != cache_key_for("b")

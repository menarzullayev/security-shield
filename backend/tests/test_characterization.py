"""Characterization: values captured from the pre-L3 code (origin/main). Runs on old and new code.

Imports go through the `app` names, which are aliases of the moved modules, so this file is the
same on both trees.
"""

import importlib
from typing import Any

import pytest

# Static analysers cannot see through the sys.modules aliases, so the modules are loaded by name.
network: Any = importlib.import_module("app.network")
passwords: Any = importlib.import_module("app.passwords")
models: Any = importlib.import_module("app.models")
Base: Any = importlib.import_module("app.database").Base


@pytest.mark.parametrize(
    ("raw", "items"),
    [(" a , ,b ,, c ", ["a", "b", "c"])],
)
def test_comma_items(raw: str, items: list[str]) -> None:
    assert network._items(raw) == items


def test_trusted_proxies_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8, 192.168.1.5")
    assert [str(x) for x in network.load_trusted_proxies()] == ["10.0.0.0/8", "192.168.1.5/32"]


def test_empty_trusted_proxies_trust_nobody(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTED_PROXIES", "")
    assert network.load_trusted_proxies() == []


@pytest.mark.parametrize(
    ("peer", "forwarded", "expected"),
    [
        ("1.2.3.4", [], "1.2.3.4"),
        ("10.1.1.1", ["5.6.7.8"], "5.6.7.8"),
        ("10.1.1.1", ["5.6.7.8, 10.2.2.2"], "5.6.7.8"),
        ("10.1.1.1", ["garbage"], "10.1.1.1"),
        ("::ffff:10.1.1.1", ["9.9.9.9"], "9.9.9.9"),
        ("10.1.1.1", [], "10.1.1.1"),
    ],
)
def test_client_ip_only_believes_trusted_proxies(
    peer: str, forwarded: list[str], expected: str
) -> None:
    trusted = [network.ipaddress.ip_network("10.0.0.0/8")]
    assert network.client_ip(peer, forwarded, trusted) == expected


@pytest.mark.parametrize(
    ("password", "problem"),
    [
        ("", "Password must be at least 12 characters"),
        ("short", "Password must be at least 12 characters"),
        ("elevenchars", "Password must be at least 12 characters"),
        ("twelvechars1", None),
        ("ппппппппппппп", None),
        ("a" * 80, "Password must be at most 72 bytes"),
        ("good password 42", None),
    ],
)
def test_password_rules(password: str, problem: str | None) -> None:
    assert passwords.password_problem(password) == problem


def test_hash_round_trip() -> None:
    hashed = passwords.get_password_hash("good password 42")
    assert passwords.verify_password("good password 42", hashed) is True
    assert passwords.verify_password("nope nope nope", hashed) is False


def test_persisted_tables_are_registered_on_base() -> None:
    # The models module registers every table on Base; the import above is what does it.
    assert models is not None
    assert {"admins", "login_logs", "blacklist", "settings"} <= set(Base.metadata.tables)

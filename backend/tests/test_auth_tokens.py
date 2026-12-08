"""Characterization of the admin token and password paths. Must pass unchanged before and after a library swap."""

import base64
import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from app import admin, security
from fastapi import HTTPException


class _Admin:
    username = "root"


@pytest.fixture(autouse=True)
def _fake_admin_table(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        admin.crud,
        "get_admin_by_username",
        lambda db, username: _Admin() if username == "root" else None,
    )


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _forge(payload: dict[str, Any], key: str, alg: str = "HS256") -> str:
    """Sign with the standard library, so the test does not depend on the library under test."""
    import hashlib
    import hmac

    head = _b64(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    if alg == "none":
        return f"{head}.{body}."
    digest = {"HS256": hashlib.sha256, "HS512": hashlib.sha512}[alg]
    return f"{head}.{body}." + _b64(
        hmac.new(key.encode(), f"{head}.{body}".encode(), digest).digest()
    )


def _rejected(token: str) -> None:
    with pytest.raises(HTTPException) as err:
        admin.get_current_admin(token=token, db=None)  # type: ignore[arg-type]  # no session: token only
    assert err.value.status_code == 401
    assert err.value.headers == {"WWW-Authenticate": "Bearer"}
    assert err.value.detail == "Could not validate credentials"


def _later() -> int:
    return int(time.time()) + 600


def test_issued_token_shape() -> None:
    before = datetime.now(UTC)
    token = security.create_access_token({"sub": "root", "role": "x"})
    assert isinstance(token, str)
    head, body, _sig = token.split(".")
    assert json.loads(_unb64(head)) == {"alg": "HS256", "typ": "JWT"}
    claims = json.loads(_unb64(body))
    assert (
        claims["sub"] == "root" and claims["role"] == "x" and set(claims) == {"sub", "role", "exp"}
    )
    expected = (before + timedelta(minutes=30)).timestamp()
    assert abs(claims["exp"] - expected) <= 2


def test_input_dict_is_not_mutated() -> None:
    data = {"sub": "root"}
    security.create_access_token(data)
    assert data == {"sub": "root"}


def test_issued_token_is_accepted() -> None:
    token = security.create_access_token({"sub": "root"})
    assert admin.get_current_admin(token=token, db=None)  # type: ignore[arg-type]  # no session: token only.username == "root"


def test_token_signed_elsewhere_with_the_same_key_is_accepted() -> None:
    # tokens issued before the deploy must stay valid after it
    token = _forge({"sub": "root", "exp": _later()}, security.SECRET_KEY)
    assert admin.get_current_admin(token=token, db=None)  # type: ignore[arg-type]  # no session: token only.username == "root"


def test_token_without_exp_is_accepted() -> None:
    assert (
        admin.get_current_admin(
            token=_forge({"sub": "root"}, security.SECRET_KEY),
            db=None,  # type: ignore[arg-type]  # no session: token only
        ).username
        == "root"
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"sub": "root", "exp": 1},
        {"exp": 4_000_000_000},
        {"sub": None, "exp": 4_000_000_000},
        {"sub": 42, "exp": 4_000_000_000},
        {"sub": "ghost", "exp": 4_000_000_000},
        {"sub": "root", "exp": "soon"},
        {"sub": "root", "nbf": 4_000_000_000},
    ],
)
def test_bad_claims_are_rejected(payload: Any) -> None:
    _rejected(_forge(payload, security.SECRET_KEY))


def test_wrong_key_is_rejected() -> None:
    _rejected(_forge({"sub": "root", "exp": _later()}, "another-key-" * 4))


def test_unsigned_token_is_rejected() -> None:
    _rejected(_forge({"sub": "root", "exp": _later()}, "", alg="none"))


def test_other_hmac_algorithm_is_rejected() -> None:
    _rejected(_forge({"sub": "root", "exp": _later()}, security.SECRET_KEY, alg="HS512"))


def test_tampered_payload_is_rejected() -> None:
    head, _body, sig = security.create_access_token({"sub": "ghost"}).split(".")
    _rejected(f"{head}.{_b64(json.dumps({'sub': 'root'}).encode())}.{sig}")


@pytest.mark.parametrize("token", ["", "abc", "a.b.c", "...."])
def test_garbage_is_rejected(token: Any) -> None:
    _rejected(token)


def test_password_hash_round_trip() -> None:
    hashed = security.get_password_hash("correct horse")
    assert hashed.startswith("$2")
    assert security.verify_password("correct horse", hashed)
    assert not security.verify_password("wrong horse", hashed)

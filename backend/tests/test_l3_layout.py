"""The L3 package: every module imports, models register their tables, and Alembic sees them."""

import importlib
import os
import pkgutil
import subprocess
import sys
from pathlib import Path

import pytest

import security_shield

BACKEND = Path(__file__).resolve().parents[1]
MODULES = sorted(
    m.name for m in pkgutil.walk_packages(security_shield.__path__, "security_shield.")
)


@pytest.mark.parametrize("name", MODULES)
def test_module_imports(name: str) -> None:
    importlib.import_module(name)


def test_persistence_package_registers_every_table() -> None:
    from security_shield.infrastructure.database import Base

    importlib.import_module("security_shield.infrastructure.persistence")
    assert {"admins", "login_logs", "blacklist", "settings"} <= set(Base.metadata.tables)


def test_alembic_migrations_match_the_models(tmp_path: Path) -> None:
    """`alembic check` fails if env.py does not see the models (it would drop every table)."""
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{tmp_path / 'check.db'}"}
    for args in (["upgrade", "head"], ["check"]):
        result = subprocess.run(  # shortcut: fixed argv, this interpreter
            [sys.executable, "-m", "alembic", "-c", "alembic.ini", *args],
            cwd=BACKEND,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr

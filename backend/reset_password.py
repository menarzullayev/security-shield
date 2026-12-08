"""Check for, or replace, weak admin passwords directly in a SQLite database.

    python reset_password.py --db sql_app.db --check       # read-only
    python reset_password.py --db sql_app.db USERNAME      # prompts for the new password

The new password is typed at a hidden prompt: it is never taken from the command line
or the environment, and never printed. Only that admin's password hash changes.
"""

import argparse
import getpass
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from security_shield.infrastructure.persistence.published import (
    users_with_published_password,
)
from security_shield.modules.auth.domain import passwords

# The password create_admin.py used to set; it is in the git history.


def connect(path: str, mode: str) -> sqlite3.Connection:
    """Open an existing database. A mistyped path must not create an empty one."""
    file = Path(path).resolve()
    if not file.is_file():
        sys.exit(f"No database file at {file}")
    return sqlite3.connect(f"{file.as_uri()}?mode={mode}", uri=True)


def admins_with_published_password(db: sqlite3.Connection) -> list[str]:
    rows = db.execute("SELECT username, hashed_password FROM admins ORDER BY id").fetchall()
    return users_with_published_password(rows)


def set_password(db: sqlite3.Connection, username: str, new_password: str) -> None:
    problem = passwords.password_problem(new_password)
    if problem:
        sys.exit(problem)
    with db:
        changed = db.execute(
            "UPDATE admins SET hashed_password = ? WHERE username = ?",
            (passwords.get_password_hash(new_password), username),
        ).rowcount
    if changed != 1:
        sys.exit("No admin with that username; nothing changed")


def main(argv: Any = None) -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--db", required=True, help="path to the SQLite database file")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--check", action="store_true", help="list admins that still use the published password"
    )
    action.add_argument("username", nargs="?", help="admin whose password to replace")
    args = parser.parse_args(argv)

    db = connect(args.db, "ro" if args.check else "rw")
    try:
        if args.check:
            names = admins_with_published_password(db)
            print(f"Admins using the published default password: {len(names)}")
            for name in names:
                print(f"  {name}")
            return
        if not db.execute("SELECT 1 FROM admins WHERE username = ?", (args.username,)).fetchone():
            sys.exit("No admin with that username; nothing changed")
        if not sys.stdin.isatty():
            sys.exit("Run this in an interactive terminal; the password is typed at a prompt")
        new_password = getpass.getpass("New password: ")
        if getpass.getpass("Repeat new password: ") != new_password:
            sys.exit("Passwords do not match; nothing changed")
        set_password(db, args.username, new_password)
        print("Password changed")
    finally:
        db.close()


if __name__ == "__main__":
    main()

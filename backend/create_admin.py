"""Create the first admin. The password comes from ADMIN_PASSWORD or an interactive prompt."""

import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from app import crud, security
from app.database import SessionLocal


def read_password() -> str:
    password = os.getenv("ADMIN_PASSWORD")
    if password is None:
        if not sys.stdin.isatty():
            sys.exit("ADMIN_PASSWORD is not set and there is no terminal to prompt on")
        password = getpass.getpass("Password for 'admin': ")
        if getpass.getpass("Repeat password: ") != password:
            sys.exit("Passwords do not match")
    problem = security.password_problem(password)
    if problem:
        sys.exit(problem)
    return password


def main() -> None:
    db = SessionLocal()
    try:
        if crud.get_admin_by_username(db, "admin"):
            print("Admin already exists")
            return
        crud.create_admin(db, "admin", read_password())
        print("Admin user created (username: admin)")
    finally:
        db.close()


if __name__ == "__main__":
    main()

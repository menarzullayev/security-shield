"""Create the first admin. The password comes from ADMIN_PASSWORD or an interactive prompt."""
import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from app.database import SessionLocal
from app import crud, security

MIN_PASSWORD_CHARS = 12


def read_password() -> str:
    password = os.getenv("ADMIN_PASSWORD")
    if password is None:
        if not sys.stdin.isatty():
            sys.exit("ADMIN_PASSWORD is not set and there is no terminal to prompt on")
        password = getpass.getpass("Password for 'admin': ")
        if getpass.getpass("Repeat password: ") != password:
            sys.exit("Passwords do not match")
    if len(password.strip()) < MIN_PASSWORD_CHARS:
        sys.exit(f"Password must be at least {MIN_PASSWORD_CHARS} characters")
    if security.password_too_long(password):
        sys.exit(f"Password must be at most {security.MAX_PASSWORD_BYTES} bytes")
    return password


def main():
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

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from app.database import SessionLocal
from app import crud

def main():
    db = SessionLocal()
    admin = crud.get_admin_by_username(db, "admin")
    if not admin:
        crud.create_admin(db, "admin", "admin123")
        print("Admin user created (username: admin, password: admin123)")
    else:
        print("Admin already exists")
    db.close()

if __name__ == "__main__":
    main()

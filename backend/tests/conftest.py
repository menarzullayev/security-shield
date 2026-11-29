import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# app.security refuses to import without a key; never sign test tokens with a real one.
os.environ["SECRET_KEY"] = secrets.token_hex(32)

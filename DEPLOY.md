# Deployment

Settings are listed in `.env.example`. Copy it to `.env`, fill it in, then:

```sh
docker compose up -d --build
docker compose exec backend python create_admin.py   # first install only; prompts
```

Database migrations run every time the backend starts.

## Moving from the old layout

The old compose file mounted `./backend_data` over `/app`. That hid the code in the image,
so the container ran whatever code was in `backend_data`, and rebuilding changed nothing.
Now only data is mounted, at `/data`.

1. `docker compose down`, then copy the whole `backend_data` folder somewhere safe.
2. The database stays at `./backend_data/sql_app.db`; the backend now sees it as
   `/data/sql_app.db`. If yours was elsewhere (another `DATABASE_URL`), copy that file there.
   Without a file at this path the backend starts with a new, empty database.
3. `docker compose up -d --build`.
   If the backend stops with `table ... already exists`, the database predates Alembic
   tracking. Compare its tables with `backend/alembic/versions`, then record the matching
   revision before starting again:
   `docker compose run --rm backend alembic stamp <revision>`
4. The old code, virtualenv and `.env` left in `backend_data` are no longer used. Settings
   now come from the compose environment. Remove them once the new deployment works.

`app.log` is now written to `./backend_data/app.log`.

## Default admin passwords

Older versions created `admin` with a password that is written in the git history.
Check every database you keep, and replace the password of each admin it lists.
Passwords are typed at a hidden prompt (12 characters or more, at most 72 bytes).

In a running deployment:

```sh
docker compose exec backend python reset_password.py --db /data/sql_app.db --check
docker compose exec backend python reset_password.py --db /data/sql_app.db USERNAME
```

For a local database, run these in the `backend` folder (Windows PowerShell). Use a fresh
virtualenv: an old one with `passlib` 1.7.4 and a current `bcrypt` cannot check passwords.

```powershell
py -3.12 -m venv .venv
```

```powershell
.venv\Scripts\python -m pip install -r requirements.txt
```

```powershell
.venv\Scripts\python reset_password.py --db sql_app.db --check
```

```powershell
.venv\Scripts\python reset_password.py --db sql_app.db USERNAME
```

A signed-in admin can also change their own password with `PUT /api/admin/password` and the
body `{"current_password": "...", "new_password": "..."}`.

Changing a password does not revoke tokens already issued; they expire within 30 minutes.
To end all sessions at once, change `SECRET_KEY` and restart the backend.

## Browser access and proxies

- The bundled panel (port 80) calls the API on port 8000, which is a different origin.
  Set `CORS_ALLOW_ORIGINS` to the exact address you open the panel at, such as
  `http://localhost`, or the panel cannot sign in.
- Leave `TRUSTED_PROXIES` empty unless a reverse proxy you run sits in front of the API.
  The proxy must set or append `X-Forwarded-For`. With Docker's published ports, the
  backend may see every direct client as the same gateway address; never trust that one
  if clients can reach port 8000 without going through your proxy.

# security-shield

Login attack detector: counts failed logins per IP address, blocks an address after the threshold,
keeps a log, and lets admins manage the block list, settings and admin accounts from a web panel.
A Telegram message is sent when an address is blocked (if a bot token and chat are set).

## Run with Docker

```sh
cp .env.example .env        # set SECRET_KEY (see the file for how to generate it)
docker compose up -d --build
docker compose exec backend python create_admin.py   # first install only; prompts for the password
```

- Panel: http://localhost (port 80). API: http://localhost:8000 (`/api/health`).
- Data (database and log) is in `./backend_data`. The code comes from the image.
- The backend runs as uid 10001. On a Linux host give it the data folder once:
  `sudo chown -R 10001:10001 backend_data`.
- Deployment details and upgrades: [DEPLOY.md](DEPLOY.md).

## Develop

```sh
cd backend
uv sync --frozen --all-groups
uv run pytest
uv run ruff format --check . && uv run ruff check . && uv run mypy
uv run uvicorn app.main:app --reload    # needs SECRET_KEY in the environment
```

The package is in `backend/src/security_shield`; see [AGENTS.md](AGENTS.md) for the layout and the
rules.

## API (summary)

| Method and path | Who | What |
|---|---|---|
| `POST /api/login` | anyone | admin login, returns a bearer token |
| `GET /api/health` | anyone | liveness |
| `GET /api/admin/stats`, `GET /api/admin/logs` | admin | counters, login log |
| `GET/POST/DELETE /api/admin/blacklist...` | admin | list, block, unblock addresses |
| `GET/PUT /api/admin/settings` | admin | threshold and Telegram alert settings |
| `GET/POST /api/admin/users`, `PUT /api/admin/password` | admin | admin accounts, own password |

Configuration: see `.env.example`. Monitoring (Healthchecks.io heartbeat, Sentry) is off unless
`HC_PING_KEY` or `SENTRY_DSN` is set.

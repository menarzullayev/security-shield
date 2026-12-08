# security-shield: rules for people and agents

## Delivery

- `main` changes only through a pull request with green CI. Never push to `main` directly
  (`git config core.hooksPath .githooks` enables the guard; the repository has no server rule).
- Conventional Commits.
- Before a pull request, in `backend/`: `uv run ruff format --check .`, `uv run ruff check .`,
  `uv run mypy`, `uv run pytest`. New or changed lines need 80% test coverage (CI gate).
- Dependencies are exact pins plus `uv.lock`. Shared libraries follow the central version policy.

## Layout

- `backend/src/security_shield/`: the L3 package. `infrastructure/` (database, persistence
  models and crud, network, Telegram alert, observability), `modules/auth/` (domain: passwords;
  application: tokens), `modules/blacklist/` (application: guard), `presentation/api/` (routes,
  schemas, FastAPI app), `i18n/` (Fluent texts).
- `backend/app/`: one-line compatibility aliases for the old names. Do not add code there.
- `backend/alembic/`: migrations. `env.py` imports the persistence package so that every table is
  seen; `tests/test_l3_layout.py` checks it with `alembic check`.
- `frontend/`: the admin panel, static files served by nginx.

## Data and behaviour

- Settings and the admin accounts live in the database (`DATABASE_URL`). Environment variables
  hold only secrets and deployment values (`.env.example`).
- Never add a feature the code does not have: this file and the README describe what exists.
- Tests: `tests/test_characterization*.py` run on the pre-L3 tree too (origin/main); keep them
  importing through the `app` names.

## Safety

- Never commit `.env` or plain secrets. Encrypted files go in `secrets/` as `*.enc.*` (sops; the
  shared public key is in `.sops.yaml`).
- Never log tokens, passwords or client credentials. Sentry and Healthchecks receive no message
  text and no user data.

FROM python:3.14-slim

# Defaults write the SQLite file and app.log into /app; compose points both at /data.
RUN useradd --system --uid 10001 --create-home app && mkdir /data && chown app /data
WORKDIR /app
RUN chown app /app

COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/usr/local UV_PYTHON_DOWNLOADS=never UV_COMPILE_BYTECODE=1 PYTHONPATH=/app/src
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-cache --no-install-project

COPY . .

# Migrate on start, when the data directory is mounted.
# --no-proxy-headers: only the app decides, from TRUSTED_PROXIES, whether to believe X-Forwarded-For.
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3     CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"]
USER app
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-proxy-headers"]

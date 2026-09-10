FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
 && pip install --no-cache-dir -r requirements.txt \
 && pip install bcrypt==3.2.0 \
 && apt-get purge -y --auto-remove build-essential \
 && rm -rf /var/lib/apt/lists/*

COPY . .

# Initialize DB on start
RUN alembic upgrade head || true
RUN python create_admin.py || true

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM python:3.12-slim AS base
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 XDG_CACHE_HOME=/tmp/.cache
# Pango and fonts for PDF generation (WeasyPrint). Liberation Sans is metric-compatible with Arial.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 \
      fonts-liberation fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -r -u 10001 fwaudit && mkdir -p /data && chown fwaudit /data
USER fwaudit

# Tests: docker compose --profile test run --rm --build test
FROM base AS test
USER root
COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt
USER fwaudit
ENV DATA_DIR=/tmp/fwaudit-test
CMD ["pytest", "-q", "-p", "no:cacheprovider"]

FROM base AS runtime
EXPOSE 8000
# One worker: audits live in memory and must be shared. Threads handle concurrent users.
# Long timeout, because free AI models can take several minutes.
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "1", "--threads", "8", "--timeout", "300", "app:app"]

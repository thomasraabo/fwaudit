FROM python:3.12-slim AS base
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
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
# Én worker: audits ligger i hukommelsen og skal deles. Tråde klarer samtidige brugere.
# Lang timeout, fordi gratis AI-modeller kan bruge flere minutter.
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "1", "--threads", "8", "--timeout", "300", "app:app"]

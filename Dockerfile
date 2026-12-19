# syntax=docker/dockerfile:1

# Etape 1 : installation des dependances dans un dossier isole
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS build
WORKDIR /src
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.txt

# Etape 2 : image finale minimale, sans outils de build
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

LABEL org.opencontainers.image.title="SecuNotes" \
      org.opencontainers.image.description="Application de demonstration du PFA DevSecOps" \
      org.opencontainers.image.source="https://github.com/hamzaoudghiri/devsecops-flask" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Correctifs de securite Debian publies apres la construction de l'image de base
# (sinon Trivy bloque sur les CVE hautes deja corrigees : glibc, OpenSSL, zstd...)
# hadolint ignore=DL3005
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Utilisateur systeme sans privileges, UID fixe (utile pour Kubernetes runAsUser)
RUN useradd --system --no-log-init --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser

WORKDIR /app
COPY --from=build /install /usr/local
COPY --chown=root:root app/ ./app/

USER 10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "--preload", "--access-logfile", "-", "app:create_app()"]

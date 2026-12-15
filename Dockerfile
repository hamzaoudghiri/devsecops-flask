# Etape 1 : installation des dependances
FROM python:3.12-slim AS build
WORKDIR /src
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# Etape 2 : image finale, minimale
FROM python:3.12-slim
RUN useradd --system --uid 10001 appuser
WORKDIR /app
COPY --from=build /install /usr/local
COPY app/ ./app/
USER appuser
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "app:create_app()"]

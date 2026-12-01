FROM ghcr.io/evaneonf/caddy-anytls:latest AS caddy
FROM python:3.12-slim
WORKDIR /app
COPY --from=caddy /usr/bin/caddy /tmp/local/bin/caddy
COPY app.py .
ENV ENV_BASE_DIR=/tmp CADDY_BIN=/tmp/local/bin/caddy PYTHONUNBUFFERED=1
CMD ["python", "app.py"]

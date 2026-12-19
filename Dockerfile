FROM ghcr.io/evaneonf/caddy-anytls:latest AS caddy
FROM python:3.12-slim
WORKDIR /app
COPY --from=caddy /usr/bin/caddy /usr/local/bin/caddy
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
ENV CADDY_BIN=/usr/local/bin/caddy PYTHONUNBUFFERED=1
CMD ["python", "app.py"]

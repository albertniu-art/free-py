FROM ghcr.io/evaneonf/caddy-anytls:latest AS caddy
FROM python:3.12-slim
WORKDIR /app
COPY --from=caddy /usr/bin/caddy /usr/local/bin/caddy
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
ENV CADDY_BIN=/usr/local/bin/caddy PYTHONUNBUFFERED=1
CMD ["sh", "-c", "case ${START_FILE:-auto} in auto) if [ -f app.py ]; then exec python app.py; else exec python main.py; fi ;; main.py|app.py) exec python \"$START_FILE\" ;; *) echo 'START_FILE must be app.py or main.py' >&2; exit 1 ;; esac"]

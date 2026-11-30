# Build Caddy with the AnyTLS listener wrapper.
FROM caddy:2-builder AS caddy_builder
RUN xcaddy build --with github.com/evaneonf/caddy-anytls

# Python runtime + the custom Caddy binary.
FROM python:3.12-slim
WORKDIR /app
COPY --from=caddy_builder /usr/bin/caddy /usr/bin/caddy
COPY Caddyfile /app/Caddyfile
COPY app.py /app/app.py
RUN chmod 755 /usr/bin/caddy /app/app.py
ENV LISTEN_HOST=0.0.0.0 \
    WEB_HOST=127.0.0.1 \
    WEB_PORT=8080 \
    CERT_DIR=/app/certs
EXPOSE 8443/tcp
CMD ["python", "/app/app.py"]

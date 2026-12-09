FROM python:3.12-slim
RUN useradd -r -u 10001 sentinela && mkdir -p /data /app && chown sentinela /data
WORKDIR /app
COPY pyproject.toml ./
COPY sentinela ./sentinela
COPY config ./config
RUN pip install --no-cache-dir ".[server]"
USER sentinela
ENV SENTINELA_SERVER_CONFIG=/app/config/server.yaml SENTINELA_DB=/data/sentinela.db SENTINELA_LOG_DIR=/data/logs
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,ssl,os;u='https' if os.environ.get('SENTINELA_TLS_CERT') else 'http';urllib.request.urlopen(f'{u}://127.0.0.1:8443/healthz',context=ssl._create_unverified_context())"
CMD ["sentinela-server"]

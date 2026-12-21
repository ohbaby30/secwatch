# Official Python image, using the Debian Bookworm slim baseline.
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECWATCH_DB_PATH=/data/secwatch.db

RUN useradd --system --uid 10001 --user-group --no-create-home secwatch \
    && mkdir -p /app /data \
    && chown secwatch:secwatch /data

WORKDIR /app
COPY --chown=root:root hub/ /app/hub/
COPY --chown=root:root LICENSE /app/LICENSE
RUN chmod -R a-w /app

USER secwatch
EXPOSE 8780

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8780/healthz', timeout=3)" || exit 1

CMD ["python3", "-m", "hub.app"]

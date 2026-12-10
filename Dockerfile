FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home loglens

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=loglens:loglens . .

USER loglens

EXPOSE 8600

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD curl -fsS http://localhost:8600/api/health -o /dev/null || exit 1

# Analyses, the context cache and the login rate limiter are kept in process memory,
# so a single worker keeps every request on the same state.
ENV LOGS_PORTAL_WORKERS=1
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port 8600 --workers ${LOGS_PORTAL_WORKERS} --proxy-headers --forwarded-allow-ips ${LOGS_PORTAL_TRUSTED_PROXIES:-127.0.0.1}"]

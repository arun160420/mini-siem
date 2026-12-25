FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SIEM_HOST=0.0.0.0 \
    SIEM_PORT=8080

RUN addgroup -S siem && adduser -S -G siem siem

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY config ./config
COPY rules ./rules
COPY siem ./siem
COPY sample_logs ./sample_logs
COPY shippers ./shippers
COPY run.py .

RUN mkdir -p /app/data /app/logs && chown -R siem:siem /app/data /app/logs
USER siem

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)" || exit 1

CMD ["python", "run.py", "serve"]

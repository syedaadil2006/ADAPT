FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SRDP_HOST=0.0.0.0 SRDP_PORT=8000 SRDP_DB=/var/lib/srdp/srdp.db SRDP_VAULT_KEY_FILE=/var/lib/srdp/vault.key

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./
COPY models/ ./models/
RUN useradd --system --uid 10001 srdp && mkdir -p /var/lib/srdp /datasets && chown srdp /var/lib/srdp
USER srdp

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/ready',timeout=2).status==200 else 1)"
CMD ["python", "server.py"]

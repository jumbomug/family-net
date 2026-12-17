FROM python:3.13-slim

# iproute2 gives `ip neigh`, which tells us which devices are active right now.
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY familynet ./familynet

ENV FN_DATA_DIR=/data \
    PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8080

HEALTHCHECK --interval=1m --timeout=10s \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('FN_LISTEN_PORT', '8080'), timeout=5)"

CMD ["python", "-m", "familynet"]

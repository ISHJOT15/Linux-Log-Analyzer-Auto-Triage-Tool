FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    cron \
    procps \
    python3 \
    python3-pip \
    python3-venv \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip3 install --no-cache-dir --break-system-packages -r requirements.txt

COPY . .
RUN chmod +x scripts/*.sh

ENV PYTHONPATH=/app/src
CMD ["bash", "-c", "python3 -m log_analyzer.cli init-db && ./scripts/run_pipeline.sh --report && cron -f"]

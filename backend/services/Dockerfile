# One image for every Python service (ingest, processor, writer, ai, collectors, demo, agent demo).
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends dpkg ca-certificates gpgv debian-archive-keyring ubuntu-keyring && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY backend/services/requirements.txt .
RUN pip install -r requirements.txt
COPY backend/services/common /srv/common
RUN pip install /srv/common
COPY backend/services/ingest /srv/ingest
COPY backend/services/processor /srv/processor
COPY backend/services/feeds /srv/feeds
COPY backend/services/writer /srv/writer
COPY backend/services/ai /srv/ai
COPY backend/services/collectors /srv/collectors
COPY backend/services/demo /srv/demo
COPY backend/schemas /srv/schemas
COPY backend/ruleset /srv/ruleset
COPY backend/data /srv/data
COPY backend/agent /srv/agent
COPY backend/tests /srv/tests
RUN useradd -r -u 10001 -m siem && mkdir -p /data && chown siem /data
USER siem

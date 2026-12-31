# Response-command signer, local / docker-compose build (docs/response-channel-design.md). Its own small image on purpose: the shared Python image does not carry the signing library,
# and the signing key must not be reachable from any other service's container.  Build context = the repository root (the compose file does this).
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
COPY backend/services/signer/requirements.txt .
RUN pip install -r requirements.txt
COPY backend/services/common /srv/common
RUN pip install /srv/common
COPY backend/services/signer /srv/signer
RUN useradd -r -u 10001 -m siem && mkdir -p /var/lib/signer && chown siem /var/lib/signer
USER siem
WORKDIR /srv/signer
EXPOSE 8095
CMD ["python", "signer_app.py"]

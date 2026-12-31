# syntax=docker/dockerfile:1
# Registry URL (Tag): registry.example.com/utility/kavach/kavach-backend
# Build (needs BuildKit; the key is read from your machine and never stored in the image): docker build --secret id=gitkey,src=system-files/id_rsa -t registry.example.com/utility/kavach/kavach-backend:<tag> .
# Python services (ingest, processor, writer, collectors). Each Deployment sets workingDir + command,
# e.g. workingDir: /srv/processor  command: ["python","main.py"]
FROM ubuntu:24.04
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/srv \
    PIP_NO_CACHE_DIR=1
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        python3 \
        python3-pip \
        git \
        openssh-client \
        ca-certificates \
        dpkg \
        gpgv \
        debian-archive-keyring \
        ubuntu-keyring && \
    rm -rf /var/lib/apt/lists/*
# the Ubuntu base image only has python3; give the services a plain `python` too
RUN ln -sf "$(command -v python3)" /usr/local/bin/python
RUN mkdir -p /root/.ssh && \
    chmod 700 /root/.ssh && \
    touch /root/.ssh/known_hosts && \
    ssh-keyscan -T 10 bitbucket.org ssh.bitbucket.org >> /root/.ssh/known_hosts && \
    chmod 600 /root/.ssh/known_hosts
WORKDIR /srv
COPY dev-files/requirements.txt /srv/requirements.txt
# python3 -m pip: install into the SAME interpreter that runs the services (a bare `pip` can belong to a different Python)
RUN python3 -m pip install --no-cache-dir --break-system-packages -r /srv/requirements.txt
# Changing this value forces a fresh clone (without it Docker reuses the cached clone and the image keeps OLD code):
#   docker build --build-arg CACHEBUST=$(date +%s) ...
ARG CACHEBUST=1
# The key is mounted for this ONE step as a BuildKit secret: it is not written to any image layer.
RUN --mount=type=secret,id=gitkey,required=true \
    GIT_SSH_COMMAND="ssh -i /run/secrets/gitkey -o IdentitiesOnly=yes" \
    git clone --depth 1 --branch beta \
    git@ssh.bitbucket.org:CHANGE-ME/kavach-backend.git \
    /tmp/kavach-backend
RUN cp -r /tmp/kavach-backend/services/common /srv/common && \
    python3 -m pip install --no-cache-dir --break-system-packages /srv/common && \
    for d in ingest processor writer collectors feeds; do cp -r /tmp/kavach-backend/services/$d /srv/$d; done && \
    cp -r /tmp/kavach-backend/schemas /srv/schemas && \
    cp -r /tmp/kavach-backend/ruleset /srv/ruleset && \
    cp -r /tmp/kavach-backend/data /srv/data && \
    rm -rf /tmp/kavach-backend
RUN useradd --system --uid 10001 --no-create-home sentinel && \
    mkdir -p /data && \
    chown -R sentinel:sentinel /srv /data
USER sentinel
CMD ["python", "-c", "print('set workingDir and command in the Deployment')"]

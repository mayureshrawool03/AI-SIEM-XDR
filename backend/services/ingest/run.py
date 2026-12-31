"""Runs two listeners for the same app: TLS :8482 for agents/collectors, plain :8483 (docker-internal, never published) for admin."""
import asyncio
import os

import uvicorn

from app import app

TLS_PORT = int(os.environ.get("INGEST_PORT", "8482"))
ADMIN_PORT = int(os.environ.get("INGEST_ADMIN_PORT", "8483"))


async def main():
    tls = uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=TLS_PORT, ssl_certfile=os.environ.get("INGEST_CERT", "/certs/ingest.pem"),
                                        ssl_keyfile=os.environ.get("INGEST_KEY", "/certs/ingest.key"), log_level="warning",
                                        server_header=False, access_log=False))
    admin = uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=ADMIN_PORT, log_level="warning", server_header=False, access_log=False))
    await asyncio.gather(tls.serve(), admin.serve())


if __name__ == "__main__":
    asyncio.run(main())

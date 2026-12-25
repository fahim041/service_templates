import os
import socket
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi.responses import JSONResponse

app = FastAPI()

STARTED_AT = datetime.now(timezone.utc)

# In Kubernetes the pod hostname is the pod name, so every replica reports
# a different instance id.
INSTANCE_ID = os.environ.get("INSTANCE_ID") or socket.gethostname()

@app.get("/livez")
async def liveness() -> dict[str, str]:
    return {"status": "alive", "instance": INSTANCE_ID}


@app.get("/readyz")
async def readiness() -> JSONResponse:
    now = datetime.now(timezone.utc)
    uptime_seconds = (now - STARTED_AT).total_seconds()
    body = {
        "status": "ready",
        "instance": INSTANCE_ID,
        "uptime_seconds": round(uptime_seconds, 3),
        "timestamp": now.isoformat(),
    }
    return JSONResponse(content=body)


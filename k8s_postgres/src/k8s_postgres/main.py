import asyncio
import os
import socket
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import asyncpg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from k8s_postgres.db import Database

STARTED_AT = datetime.now(timezone.utc)

# In Kubernetes the pod hostname is the pod name, so every replica reports
# a different instance id.
INSTANCE_ID = os.environ.get("INSTANCE_ID") or socket.gethostname()


class Product(BaseModel):
    id: int
    name: str
    category: str
    price_cents: int
    in_stock: bool
    created_at: datetime


class ProductList(BaseModel):
    served_by: str
    count: int
    products: list[Product]


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.db = Database()
    try:
        yield
    finally:
        await app.state.db.close()


app = FastAPI(title="k8s-postgres", lifespan=lifespan)


@app.get("/livez")
async def liveness() -> dict[str, str]:
    return {"status": "alive", "instance": INSTANCE_ID}


@app.get("/readyz")
async def readiness(request: Request) -> JSONResponse:
    now = datetime.now(timezone.utc)
    body = {
        "status": "ready",
        "instance": INSTANCE_ID,
        "uptime_seconds": round((now - STARTED_AT).total_seconds(), 3),
        "timestamp": now.isoformat(),
    }
    try:
        await request.app.state.db.ping()
    except (OSError, asyncpg.PostgresError, asyncio.TimeoutError) as exc:
        body["status"] = "not ready"
        body["error"] = str(exc)
        return JSONResponse(status_code=503, content=body)
    return JSONResponse(content=body)


@app.get("/")
async def root() -> dict[str, object]:
    return {
        "service": "k8s-postgres",
        "instance": INSTANCE_ID,
        "endpoints": ["/products", "/products/{id}", "/livez", "/readyz"],
    }


@app.get("/products", response_model=ProductList)
async def list_products(request: Request) -> ProductList:
    pool = await request.app.state.db.pool()
    rows = await pool.fetch(
        "SELECT id, name, category, price_cents, in_stock, created_at "
        "FROM products ORDER BY id"
    )
    products = [Product(**dict(row)) for row in rows]
    return ProductList(served_by=INSTANCE_ID, count=len(products), products=products)


@app.get("/products/{product_id}", response_model=Product)
async def get_product(product_id: int, request: Request) -> Product:
    pool = await request.app.state.db.pool()
    row = await pool.fetchrow(
        "SELECT id, name, category, price_cents, in_stock, created_at "
        "FROM products WHERE id = $1",
        product_id,
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Product not found")
    return Product(**dict(row))

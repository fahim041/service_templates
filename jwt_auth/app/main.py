import logging

from fastapi import FastAPI
from contextlib import asynccontextmanager
from app.core.config import settings
from app.db.database import get_database_pool, close_database_pool
from app.api.auth import router as auth_router
from app.api.users import router as users_router

log_level = logging.INFO if settings.ENV == "development" else logging.WARNING
logging.basicConfig(level=log_level)
logging.getLogger().setLevel(log_level)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.SECRET_KEY is None:
        raise RuntimeError("SECRET_KEY must be set in the environment")
    app.state.db_pool = await get_database_pool()
    try:
        yield
    finally:
        await close_database_pool(app.state.db_pool)


app = FastAPI(lifespan=lifespan)

app.include_router(auth_router)
app.include_router(users_router)


@app.get("/health")
async def health():
    return {"status": "up"}

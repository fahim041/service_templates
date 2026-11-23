import logging

import asyncpg
from app.core.config import settings

logger = logging.getLogger(__name__)


async def get_database_pool() -> asyncpg.Pool:
    pool = await asyncpg.create_pool(
        dsn=str(settings.DATABASE_URL) if settings.DATABASE_URL is not None else None,
        min_size=settings.DB_POOL_MIN_SIZE,
        max_size=settings.DB_POOL_MAX_SIZE,
    )
    logger.info("Database connection pool established")
    return pool


async def close_database_pool(pool: asyncpg.Pool):
    await pool.close()

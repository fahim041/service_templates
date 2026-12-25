import asyncio
import os

import asyncpg


def _connect_kwargs() -> dict[str, object]:
    return {
        "host": os.getenv("PGHOST", "localhost"),
        "port": int(os.getenv("PGPORT", "5432")),
        "user": os.getenv("PGUSER", "app"),
        "password": os.getenv("PGPASSWORD", "app_password"),
        "database": os.getenv("PGDATABASE", "appdb"),
    }


class Database:
    """Lazily creates the asyncpg pool so startup never blocks on Postgres.

    The app starts (and /livez passes) even while Postgres is unavailable;
    /readyz reports 503 until a query succeeds, so Kubernetes keeps the pod
    out of the Service endpoints instead of killing it.
    """

    def __init__(self) -> None:
        self._pool: asyncpg.Pool | None = None
        self._lock = asyncio.Lock()

    async def pool(self) -> asyncpg.Pool:
        if self._pool is not None:
            return self._pool
        async with self._lock:
            if self._pool is None:
                self._pool = await asyncpg.create_pool(
                    min_size=1, max_size=10, timeout=5, **_connect_kwargs()
                )
            return self._pool

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    async def ping(self) -> None:
        pool = await self.pool()
        await pool.fetchval("SELECT 1", timeout=2)

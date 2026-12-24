import asyncpg

from app.schemas.user import User


class UserRepository:
    def __init__(self, pool: asyncpg.Pool) -> None:
        self.pool = pool

    async def create(self, user: User) -> User:
        async with self.pool.acquire() as connection:
            result = await connection.fetchrow(
                "INSERT INTO users (name, email, password, role) VALUES ($1, $2, $3, $4) RETURNING id, name, email, password, role",
                user.name,
                user.email,
                user.password,
                user.role.value,
            )
            return User(**result)

    async def get_by_id(self, user_id: int) -> User | None:
        async with self.pool.acquire() as connection:
            result = await connection.fetchrow(
                "SELECT id, name, email, password, role FROM users WHERE id = $1",
                user_id,
            )
            return User(**result) if result else None

    async def get_by_email(self, email: str) -> User | None:
        async with self.pool.acquire() as connection:
            result = await connection.fetchrow(
                "SELECT id, name, email, password, role FROM users WHERE email = $1",
                email,
            )
            return User(**result) if result else None

    async def delete(self, user_id: int) -> None:
        async with self.pool.acquire() as connection:
            await connection.execute(
                "DELETE FROM users WHERE id = $1",
                user_id,
            )

from typing import Annotated
from fastapi import Depends, Request
from pwdlib import PasswordHash
from app.repository.user_repository import UserRepository
from app.schemas.user import Role, UserCreate, User

password_hasher = PasswordHash.recommended()


class UserNotFoundError(Exception):
    pass


class UserService:
    def __init__(self, repository: UserRepository):
        self.repository = repository

    async def create_user(self, data: UserCreate) -> User:
        existing = await self.repository.get_by_email(data.email)

        if existing:
            raise ValueError("User with this email already exists")
        user = User(
            id=0,
            email=data.email,
            name=data.name,
            password=password_hasher.hash(data.password),
            role=Role.USER,
        )
        return await self.repository.create(user)

    async def get_user_by_id(self, user_id: int) -> User:
        user = await self.repository.get_by_id(user_id)
        if user is None:
            raise UserNotFoundError("User not found")
        return user

    async def get_user_by_email(self, email: str) -> User | None:
        return await self.repository.get_by_email(email)

    async def authenticate_user(self, email: str, password: str) -> User | None:
        user = await self.repository.get_by_email(email)
        if user is None:
            return None
        if not password_hasher.verify(password, user.password):
            return None
        return user

    async def delete_user(self, user_id: int) -> None:
        await self.get_user_by_id(user_id)
        await self.repository.delete(user_id)


async def get_user_service(request: Request) -> UserService:
    pool = request.app.state.db_pool
    repository = UserRepository(pool)
    return UserService(repository)


UserServiceDep = Annotated[UserService, Depends(get_user_service)]

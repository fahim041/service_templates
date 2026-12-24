from enum import StrEnum

from pydantic import BaseModel, EmailStr, Field


class Role(StrEnum):
    USER = "user"
    ADMIN = "admin"


class User(BaseModel):
    id: int
    name: str
    email: EmailStr
    password: str
    role: Role = Role.USER


class UserCreate(BaseModel):
    name: str = Field(min_length=2, max_length=50)
    email: EmailStr
    password: str = Field(min_length=8, max_length=20)


class UserResponse(BaseModel):
    id: int
    name: str
    email: EmailStr
    role: Role = Role.USER

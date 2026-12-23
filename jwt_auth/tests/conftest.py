import pytest

from app.core.config import settings

if settings.TEST_DATABASE_URL is None:
    raise pytest.UsageError(
        "TEST_DATABASE_URL must be set so tests never run against the development database"
    )

settings.DATABASE_URL = settings.TEST_DATABASE_URL

# main.py: the FastAPI app. On start-up it checks the login secret is configured and
# creates the database tables, then plugs in the auth routes and the (protected) scan routes.
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI

from app.auth.auth_routes import router as auth_router
from app.auth.tokens import check_auth_configuration
from app.database import create_tables
from app.scan_routes import router as scan_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Run once when the server starts: refuse to start without a login secret, create the tables."""
    check_auth_configuration()
    create_tables()
    yield


app = FastAPI(title="Supply Chain Attack Analysis API", lifespan=lifespan)
app.include_router(auth_router)
app.include_router(scan_router)


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Tell the caller the server is alive.

    Returns: {"status": "ok"}
    """
    return {"status": "ok"}

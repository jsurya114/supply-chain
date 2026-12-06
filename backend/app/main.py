# main.py: the FastAPI app. It creates the database tables on start-up and
# plugs in the scan routes. Authentication (Step 6) will protect those routes.
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI

from app.database import create_tables
from app.scan_routes import router as scan_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Run once when the server starts: make sure the database tables exist."""
    create_tables()
    yield


app = FastAPI(title="Supply Chain Attack Analysis API", lifespan=lifespan)
app.include_router(scan_router)


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Tell the caller the server is alive.

    Returns: {"status": "ok"}
    """
    return {"status": "ok"}

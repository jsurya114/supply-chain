# main.py: the FastAPI app. On start-up it checks the login secret and CORS origin are configured and
# creates the database tables, then plugs in the auth routes and the (protected) scan routes.
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import config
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
# CORS lets the browser call this API from the frontend's address WITH cookies.
# allow_credentials=True requires an exact origin: "*" is not allowed (and is refused at start-up).
app.add_middleware(
    CORSMiddleware,
    allow_origins=[config.FRONTEND_ORIGIN],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["Content-Disposition"],  # so the page can read the download's file name
)
app.include_router(auth_router)
app.include_router(scan_router)


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Tell the caller the server is alive.

    Returns: {"status": "ok"}
    """
    return {"status": "ok"}

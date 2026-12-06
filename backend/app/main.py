# main.py: the FastAPI app and its routes.
# For Step 0 it only has a health check so we can prove the server runs.
# The scan endpoints are added in Step 5.
from fastapi import FastAPI

app = FastAPI(title="Supply Chain Attack Analysis API")


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Tell the caller the server is alive.

    Returns: {"status": "ok"}
    """
    return {"status": "ok"}

# scan_routes.py: the three scan endpoints (Part 1).
#   POST /api/scan          upload package.json or package-lock.json
#   POST /api/scan/github   scan a public GitHub repository
#   GET  /api/scan/{id}     scan status and, once finished, the full result
# Both POSTs return a scan id at once; the scan runs in the background and the
# dashboard polls the GET endpoint.
# Every route needs a login token, and a user can only see their own scans.
import sqlite3

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, UploadFile
from pydantic import BaseModel

from app import scan_repository
from app.auth.dependencies import get_current_user
from app.config import MAX_UPLOAD_BYTES, STATUS_QUEUED
from app.database import get_db
from app.ingestion.errors import IngestionError
from app.ingestion.file_upload import read_uploaded_file
from app.ingestion.github_fetcher import validate_github_url
from app.models import User
from app.scan_runner import run_scan

router = APIRouter(prefix="/api")


class GithubScanRequest(BaseModel):
    """Body of POST /api/scan/github. Example: {"url": "https://github.com/lodash/lodash"}"""

    url: str


@router.post("/scan", status_code=202)
def scan_uploaded_file(
    file: UploadFile,
    background_tasks: BackgroundTasks,
    connection: sqlite3.Connection = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    """Start a scan from an uploaded package.json or package-lock.json.

    Returns: {"scan_id": 1, "status": "queued"}. Bad files get a 400 with a clear message.
    """
    content = file.file.read(MAX_UPLOAD_BYTES + 1)  # read one byte extra to detect "too big"
    try:
        dependency_files = read_uploaded_file(file.filename, content)
    except IngestionError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    scan_id = scan_repository.create_scan(connection, source=file.filename or "upload", user_id=user.id)
    background_tasks.add_task(run_scan, scan_id, uploaded_files=dependency_files)
    return {"scan_id": scan_id, "status": STATUS_QUEUED}


@router.post("/scan/github", status_code=202)
def scan_github_repository(
    request: GithubScanRequest,
    background_tasks: BackgroundTasks,
    connection: sqlite3.Connection = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    """Start a scan from a public GitHub link.

    The link is checked now (bad link -> 400). The download happens in the background,
    and a missing package.json or failed download is reported on the scan itself.
    """
    try:
        clean_url = validate_github_url(request.url)
    except IngestionError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error

    scan_id = scan_repository.create_scan(connection, source=clean_url, user_id=user.id)
    background_tasks.add_task(run_scan, scan_id, github_url=clean_url)
    return {"scan_id": scan_id, "status": STATUS_QUEUED}


@router.get("/scan/{scan_id}")
def get_scan_result(
    scan_id: int,
    connection: sqlite3.Connection = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    """Return the scan's status, and the full results once it has completed.

    Someone else's scan gives 404, exactly like a scan that does not exist.
    """
    scan = scan_repository.get_scan_owned_by(connection, scan_id, user.id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan

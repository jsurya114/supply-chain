# scan_routes.py: the scan endpoints.
#   POST   /api/scan          upload package.json or package-lock.json
#   POST   /api/scan/github   scan a public GitHub repository
#   GET    /api/scan/{id}     scan status and, once finished, the full result
#   GET    /api/scan/{id}/report.pdf   the finished scan as a PDF download (owner only)
#   GET    /api/scans         your scan history, newest first
#   DELETE /api/scan/{id}     delete one of your scans
# Both POSTs return a scan id at once; the scan runs in the background and the
# dashboard polls the GET endpoint.
# Every route needs a login token, and a user can only see their own scans.
import sqlite3
import threading

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel

from app import scan_repository
from app.auth.dependencies import get_current_user
from app.config import (
    HISTORY_DEFAULT_LIMIT,
    HISTORY_MAX_LIMIT,
    HISTORY_MAX_OFFSET,
    PDF_MAX_CONCURRENT_REPORTS,
    MAX_UPLOAD_BYTES,
    STATUS_QUEUED,
)
from app.database import get_db
from app.ingestion.errors import IngestionError
from app.ingestion.file_upload import read_uploaded_file
from app.ingestion.github_fetcher import validate_github_url
from app.models import User
from app.pdf_report.pdf_writer import render_pdf
from app.pdf_report.report_data import build_report, report_file_name
from app.scan_runner import run_scan

router = APIRouter(prefix="/api")

# Making a PDF takes CPU. Only a few at the same moment; a request beyond that is told to try again in a moment.
report_slots = threading.BoundedSemaphore(PDF_MAX_CONCURRENT_REPORTS)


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


@router.get("/scan/{scan_id}/report.pdf")
def download_scan_report(
    scan_id: int,
    connection: sqlite3.Connection = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Response:
    """The finished scan as a PDF file. Someone else's scan gives 404, exactly like one that does not exist.

    A scan that is still running (or failed) has no report yet: 409 with a plain message.
    """
    scan = scan_repository.get_scan_owned_by(connection, scan_id, user.id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan["status"] != "completed":
        raise HTTPException(status_code=409, detail="This scan has not finished, so there is no report yet.")
    if not report_slots.acquire(blocking=False):
        raise HTTPException(status_code=503, detail="Several reports are being made right now. Please try again in a moment.", headers={"Retry-After": "5"})
    try:
        pdf_bytes = render_pdf(build_report(scan))
    except ValueError as error:
        raise HTTPException(status_code=413, detail="This report is too large to create.") from error
    finally:
        report_slots.release()
    file_name = report_file_name(scan.get("project_name"), scan_id)  # letters, digits and dashes only, so the header is safe
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{file_name}"',
            "Cache-Control": "no-store",  # a private report: do not keep a copy in shared caches
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/scans")
def list_my_scans(
    limit: int = Query(HISTORY_DEFAULT_LIMIT, ge=1, le=HISTORY_MAX_LIMIT),
    offset: int = Query(0, ge=0, le=HISTORY_MAX_OFFSET),
    connection: sqlite3.Connection = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    """Your scan history, newest first.

    Example: GET /api/scans?limit=20&offset=20 -> the second page: {"scans": [...], "total": 45}
    The user comes from the login token, never from the address, so you only ever get your own.
    """
    return scan_repository.list_scans_for_user(connection, user.id, limit, offset)


@router.delete("/scan/{scan_id}", status_code=204)
def delete_my_scan(
    scan_id: int,
    connection: sqlite3.Connection = Depends(get_db),
    user: User = Depends(get_current_user),
) -> None:
    """Delete one of your scans. Someone else's scan gives 404, like one that does not exist."""
    outcome = scan_repository.delete_scan_owned_by(connection, scan_id, user.id)
    if outcome == "not_found":
        raise HTTPException(status_code=404, detail="Scan not found.")
    if outcome == "still_running":
        raise HTTPException(status_code=409, detail="This scan is still running. Delete it once it has finished.")

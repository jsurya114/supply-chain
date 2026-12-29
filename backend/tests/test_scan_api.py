# test_scan_api.py: Step 5 end to end through the real FastAPI app.
# Only the internet is faked (OSV/EPSS/GitHub); parsing, scoring, the database and
# the routes are all real. TestClient runs the background scan before it returns.
# The client is already signed in as a test user (scan routes need a login token).
import pytest
from fastapi.testclient import TestClient

from app import scan_runner
from app.database import connect
from app.ingestion.errors import IngestionError
from app.ingestion.file_upload import DependencyFiles
from app.main import app
from app.vulnerabilities.errors import VulnerabilityLookupError
from tests.auth_helpers import register_and_get_headers
from tests.scoring_helpers import SAMPLE_FINDINGS, SAMPLE_LOCKFILE_TEXT


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch):
    """The app with a pretend OSV that finds the sample vulnerabilities and a pretend EPSS."""
    monkeypatch.setattr(scan_runner, "find_vulnerabilities", lambda packages: SAMPLE_FINDINGS)
    monkeypatch.setattr(scan_runner, "add_epss_scores", lambda findings: None)
    with TestClient(app) as test_client:  # "with" runs start-up (creates the tables)
        test_client.headers.update(register_and_get_headers(test_client))
        yield test_client


def upload(client: TestClient, name: str, content: str | bytes):
    return client.post("/api/scan", files={"file": (name, content, "application/json")})


def test_upload_lockfile_then_fetch_the_finished_result(client: TestClient) -> None:
    response = upload(client, "package-lock.json", SAMPLE_LOCKFILE_TEXT)
    assert response.status_code == 202
    scan_id = response.json()["scan_id"]

    scan = client.get(f"/api/scan/{scan_id}").json()
    assert scan["status"] == "completed"
    assert scan["summary"] == {
        "project_score": 63, "project_label": "High", "total_packages": 9,
        "vulnerable_packages": 2, "critical_issues": 1,
        "signals_checked": True, "malware_packages": 0, "incomplete_packages": 0, "unchecked_count": 0,
        "skipped_for_time_count": 0, "unavailable_count": 0, "partial_count": 0,  # the Part 2 checks ran and found nothing (offline fakes)
    }
    assert scan["warning"] is None
    assert len(scan["packages"]) == 9
    assert scan["fixes"][0]["action"].startswith("Upgrade ms from 2.0.0 to 2.1.3.")


def test_every_vulnerability_field_from_the_brief_is_returned(client: TestClient) -> None:
    scan_id = upload(client, "package-lock.json", SAMPLE_LOCKFILE_TEXT).json()["scan_id"]
    lodash_issue = next(item for item in client.get(f"/api/scan/{scan_id}").json()["vulnerabilities"] if item["package_name"] == "lodash")
    for field in (
        "package_name", "package_version", "id", "summary", "description", "cvss_score",
        "epss_score", "fixed_version", "is_direct", "introduced_via", "severity_label",
    ):
        assert field in lodash_issue
    assert lodash_issue["is_direct"] is True


def test_the_scan_is_saved_with_its_owner(client: TestClient) -> None:
    upload(client, "package-lock.json", SAMPLE_LOCKFILE_TEXT)
    connection = connect()
    owner = connection.execute("SELECT users.email FROM scans JOIN users ON users.id = scans.user_id").fetchone()
    connection.close()
    assert owner["email"] == "asha@example.com"


def test_unknown_scan_is_404_and_bad_id_is_422(client: TestClient) -> None:
    response = client.get("/api/scan/999")
    assert (response.status_code, response.json()["detail"]) == (404, "Scan not found.")
    assert client.get("/api/scan/abc").status_code == 422


@pytest.mark.parametrize(
    "name, content, message",
    [
        ("notes.txt", b"hello", "package.json or package-lock.json"),
        ("package.json", b"", "is empty"),
    ],
)
def test_bad_uploads_get_a_400_with_a_clear_message(client: TestClient, name: str, content: bytes, message: str) -> None:
    response = upload(client, name, content)
    assert response.status_code == 400
    assert message in response.json()["detail"]


def test_missing_file_field_is_422(client: TestClient) -> None:
    assert client.post("/api/scan").status_code == 422


def test_a_broken_json_file_makes_the_scan_fail_with_a_friendly_message(client: TestClient) -> None:
    scan_id = upload(client, "package-lock.json", "{ not json").json()["scan_id"]
    scan = client.get(f"/api/scan/{scan_id}").json()
    assert scan["status"] == "failed"
    assert "not valid JSON" in scan["error_message"]
    assert scan["summary"] is None


def test_osv_being_down_fails_the_scan_with_its_message(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def osv_down(packages):
        raise VulnerabilityLookupError("OSV.dev is rate limiting us. Please wait a minute and scan again.")

    monkeypatch.setattr(scan_runner, "find_vulnerabilities", osv_down)
    scan_id = upload(client, "package-lock.json", SAMPLE_LOCKFILE_TEXT).json()["scan_id"]
    scan = client.get(f"/api/scan/{scan_id}").json()
    assert (scan["status"], scan["error_message"]) == ("failed", "OSV.dev is rate limiting us. Please wait a minute and scan again.")


def test_epss_being_down_still_finishes_with_a_warning(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def epss_down(findings):
        raise VulnerabilityLookupError("EPSS (FIRST.org) took too long to answer.")

    monkeypatch.setattr(scan_runner, "add_epss_scores", epss_down)
    scan_id = upload(client, "package-lock.json", SAMPLE_LOCKFILE_TEXT).json()["scan_id"]
    scan = client.get(f"/api/scan/{scan_id}").json()
    assert scan["status"] == "completed"
    assert "severity (CVSS) only" in scan["warning"]


def test_an_unexpected_crash_shows_a_generic_message_not_the_details(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def crash(packages):
        raise RuntimeError("secret internal detail: /home/server/db.password")

    monkeypatch.setattr(scan_runner, "find_vulnerabilities", crash)
    scan_id = upload(client, "package-lock.json", SAMPLE_LOCKFILE_TEXT).json()["scan_id"]
    scan = client.get(f"/api/scan/{scan_id}").json()
    assert scan["status"] == "failed"
    assert "Something went wrong on our side" in scan["error_message"]
    assert "secret" not in scan["error_message"]


def test_github_scan_end_to_end(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan_runner, "fetch_dependency_files", lambda url: DependencyFiles(lockfile_text=SAMPLE_LOCKFILE_TEXT))
    response = client.post("/api/scan/github", json={"url": "https://github.com/lodash/lodash.git"})
    assert response.status_code == 202
    scan = client.get(f"/api/scan/{response.json()['scan_id']}").json()
    assert scan["status"] == "completed"
    assert scan["source"] == "https://github.com/lodash/lodash"  # cleaned link, ".git" removed
    assert scan["project_name"] == "lodash/lodash"  # owner/repo, whatever the files call themselves


@pytest.mark.parametrize("url", ["https://evil.example/a/b", "http://github.com/a/b", "file:///etc/passwd", ""])
def test_invalid_github_links_get_a_400(client: TestClient, url: str) -> None:
    response = client.post("/api/scan/github", json={"url": url})
    assert response.status_code == 400
    assert "GitHub repository link" in response.json()["detail"]


def test_github_body_without_url_is_422(client: TestClient) -> None:
    assert client.post("/api/scan/github", json={}).status_code == 422


def test_github_repo_without_package_json_fails_with_a_clear_message(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_npm_files(url):
        raise IngestionError("This repository has no package.json or package-lock.json in its top folder, so there is nothing to scan.")

    monkeypatch.setattr(scan_runner, "fetch_dependency_files", no_npm_files)
    scan_id = client.post("/api/scan/github", json={"url": "https://github.com/a/python-only"}).json()["scan_id"]
    scan = client.get(f"/api/scan/{scan_id}").json()
    assert scan["status"] == "failed"
    assert "no package.json" in scan["error_message"]


def test_health_check_still_works(client: TestClient) -> None:
    assert client.get("/api/health").json() == {"status": "ok"}

# test_scan_history.py: GET /api/scans (your history) and DELETE /api/scan/{id}.
# Two users, Asha and Ben, check that nobody ever sees or deletes the other's scans.
import pytest
from fastapi.testclient import TestClient

from app import scan_repository, scan_runner
from app.database import connect
from app.main import app
from tests.auth_helpers import register_and_get_headers
from tests.scoring_helpers import SAMPLE_FINDINGS, SAMPLE_LOCKFILE_TEXT


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch):
    """The app with a pretend OSV and EPSS. Nobody is signed in until a test says who."""
    monkeypatch.setattr(scan_runner, "find_vulnerabilities", lambda packages: SAMPLE_FINDINGS)
    monkeypatch.setattr(scan_runner, "add_epss_scores", lambda findings: None)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def asha(client: TestClient) -> dict[str, str]:
    return register_and_get_headers(client)


@pytest.fixture
def ben(client: TestClient) -> dict[str, str]:
    return register_and_get_headers(client, email="ben@example.com", name="Ben")


def upload_scan(client: TestClient, headers: dict[str, str]) -> int:
    """Run a real scan of the sample lockfile and return its id."""
    files = {"file": ("package-lock.json", SAMPLE_LOCKFILE_TEXT, "application/json")}
    return client.post("/api/scan", files=files, headers=headers).json()["scan_id"]


def add_scan(email: str, source: str = "package.json", created_at: str | None = None) -> int:
    """Put an unfinished ("queued") scan straight into the database, optionally with an old date."""
    connection = connect()
    user_id = connection.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()["id"]
    scan_id = scan_repository.create_scan(connection, source=source, user_id=user_id)
    if created_at:
        connection.execute("UPDATE scans SET created_at = ? WHERE id = ?", (created_at, scan_id))
        connection.commit()
    connection.close()
    return scan_id


def history(client: TestClient, headers: dict[str, str], query: str = "") -> dict:
    return client.get(f"/api/scans{query}", headers=headers).json()


def ids(page: dict) -> list[int]:
    return [scan["id"] for scan in page["scans"]]


# ---------- the list ----------

def test_a_new_user_has_an_empty_history(client: TestClient, asha: dict) -> None:
    assert history(client, asha) == {"scans": [], "total": 0}


def test_a_finished_scan_appears_with_everything_the_list_shows(client: TestClient, asha: dict) -> None:
    scan_id = upload_scan(client, asha)

    [scan] = history(client, asha)["scans"]

    assert scan.pop("created_at")
    assert scan == {
        "id": scan_id, "project_name": "sample-app", "source": "package-lock.json", "source_type": "upload",
        "status": "completed", "project_score": 63, "project_label": "High", "vulnerable_packages": 2,
        "signals_checked": True, "malware_packages": 0, "incomplete_packages": 0,  # the Part 2 checks ran (offline fakes) and found nothing
    }


def test_a_github_scan_is_marked_as_github_and_named_after_its_source_until_it_finishes(
    client: TestClient, asha: dict
) -> None:
    add_scan("asha@example.com", source="https://github.com/chalk/chalk")

    [scan] = history(client, asha)["scans"]

    assert scan["source_type"] == "github"
    assert scan["project_name"] == "https://github.com/chalk/chalk"
    assert (scan["status"], scan["project_score"]) == ("queued", None)


def test_you_only_see_your_own_scans(client: TestClient, asha: dict, ben: dict) -> None:
    ashas_scan = upload_scan(client, asha)
    bens_scan = upload_scan(client, ben)

    assert ids(history(client, asha)) == [ashas_scan]
    assert ids(history(client, ben)) == [bens_scan]
    assert history(client, ben)["total"] == 1  # Asha's scan is not even counted


def test_newest_scans_come_first(client: TestClient, asha: dict) -> None:
    middle = add_scan("asha@example.com", created_at="2026-05-01T10:00:00+00:00")
    newest = add_scan("asha@example.com", created_at="2026-09-01T10:00:00+00:00")
    oldest = add_scan("asha@example.com", created_at="2026-01-01T10:00:00+00:00")

    assert ids(history(client, asha)) == [newest, middle, oldest]


def test_scans_made_in_the_same_second_still_come_newest_first(client: TestClient, asha: dict) -> None:
    first = add_scan("asha@example.com", created_at="2026-05-01T10:00:00+00:00")
    second = add_scan("asha@example.com", created_at="2026-05-01T10:00:00+00:00")

    assert ids(history(client, asha)) == [second, first]


def test_paging_with_limit_and_offset(client: TestClient, asha: dict) -> None:
    made = [add_scan("asha@example.com") for _ in range(5)]
    newest_first = made[::-1]

    assert ids(history(client, asha, "?limit=2")) == newest_first[:2]
    assert ids(history(client, asha, "?limit=2&offset=2")) == newest_first[2:4]
    assert ids(history(client, asha, "?limit=2&offset=4")) == newest_first[4:]
    assert ids(history(client, asha, "?offset=99")) == []
    assert history(client, asha, "?limit=2")["total"] == 5


def test_twenty_scans_per_page_by_default(client: TestClient, asha: dict) -> None:
    for _ in range(23):
        add_scan("asha@example.com")

    page = history(client, asha)

    assert (len(page["scans"]), page["total"]) == (20, 23)


@pytest.mark.parametrize("query", ["?limit=0", "?limit=101", "?limit=abc", "?offset=-1", "?offset=99999999999999999999"])
def test_silly_paging_values_are_refused(client: TestClient, asha: dict, query: str) -> None:
    assert client.get(f"/api/scans{query}", headers=asha).status_code == 422


def test_history_needs_a_token(client: TestClient) -> None:
    assert client.get("/api/scans").status_code == 401


# ---------- delete ----------

def test_you_can_delete_your_own_scan_and_its_details_go_too(client: TestClient, asha: dict) -> None:
    scan_id = upload_scan(client, asha)

    response = client.delete(f"/api/scan/{scan_id}", headers=asha)

    assert response.status_code == 204
    assert history(client, asha)["total"] == 0
    assert client.get(f"/api/scan/{scan_id}", headers=asha).status_code == 404
    connection = connect()
    for table in ("packages", "findings"):
        assert connection.execute(f"SELECT COUNT(*) FROM {table} WHERE scan_id = ?", (scan_id,)).fetchone()[0] == 0
    connection.close()


def test_you_cannot_delete_someone_elses_scan(client: TestClient, asha: dict, ben: dict) -> None:
    ashas_scan = upload_scan(client, asha)

    response = client.delete(f"/api/scan/{ashas_scan}", headers=ben)

    assert (response.status_code, response.json()["detail"]) == (404, "Scan not found.")
    assert ids(history(client, asha)) == [ashas_scan]  # still there


def test_deleting_a_scan_that_does_not_exist_is_404(client: TestClient, asha: dict) -> None:
    assert client.delete("/api/scan/999", headers=asha).status_code == 404


def test_deleting_needs_a_token(client: TestClient, asha: dict) -> None:
    scan_id = upload_scan(client, asha)

    assert client.delete(f"/api/scan/{scan_id}").status_code == 401
    assert history(client, asha)["total"] == 1


def test_a_running_scan_cannot_be_deleted(client: TestClient, asha: dict) -> None:
    scan_id = add_scan("asha@example.com")

    response = client.delete(f"/api/scan/{scan_id}", headers=asha)

    assert response.status_code == 409
    assert history(client, asha)["total"] == 1


def test_a_stuck_scan_can_be_deleted(client: TestClient, asha: dict) -> None:
    scan_id = add_scan("asha@example.com", created_at="2026-01-01T10:00:00+00:00")  # "running" since January

    assert client.delete(f"/api/scan/{scan_id}", headers=asha).status_code == 204


def test_the_browser_is_allowed_to_send_delete_from_the_frontend(client: TestClient) -> None:
    response = client.options(
        "/api/scan/1",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "DELETE"},
    )

    assert response.status_code == 200
    assert "DELETE" in response.headers["access-control-allow-methods"]

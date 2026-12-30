# test_pdf_report.py: the PDF itself (made from made-up scans) and GET /api/scan/{id}/report.pdf.
import json
import re
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import scan_repository, scan_runner
from app.database import connect
from app.main import app
from app.pdf_report.pdf_writer import render_pdf
from app.pdf_report.report_data import build_report
from tests.auth_helpers import register_and_get_headers
from tests.pdf_helpers import big_scan, old_scan, package, scan, summary, vulnerability
from tests.scoring_helpers import SAMPLE_FINDINGS, SAMPLE_LOCKFILE_TEXT

REAL_SAMPLE = Path(__file__).resolve().parents[2] / "frontend" / "scripts" / "sample-scans" / "real-sample.json"
TEXT_PIECE = re.compile(rb"\((?P<text>(?:\\.|[^\\()])*)\) ?Tj")


def readable_pdf(made_up_scan: dict) -> bytes:
    """The PDF with its page streams NOT compressed, so the tests can look for words inside it."""
    return render_pdf(build_report(made_up_scan), compress=False)


def pdf_text(data: bytes) -> str:
    """All the text drawn in an uncompressed PDF, lines joined by a space (a rough reader, enough for 'does it say ...')."""
    pieces = [match.group("text").replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\") for match in TEXT_PIECE.finditer(data)]
    return re.sub(r"\s+", " ", b" ".join(pieces).decode("latin-1"))


def squash(text: str) -> str:
    """The text without any spaces. A long unbroken word (or escape) can be wrapped onto the next line, so exact
    phrases are compared with the spaces left out."""
    return re.sub(r"\s+", "", text)


def page_count(data: bytes) -> int:
    return len(re.findall(rb"/Type /Page\b", data))


# ---------------------------------------------------------------- the file
def test_a_pdf_is_created_and_it_is_a_real_pdf() -> None:
    data = render_pdf(build_report(json.loads(REAL_SAMPLE.read_text())))
    assert data.startswith(b"%PDF-") and data.rstrip().endswith(b"%%EOF")
    assert b"/Type /Catalog" in data and page_count(data) >= 1
    assert len(data) > 2000


def test_the_pdf_says_the_important_things_and_malware_comes_first() -> None:
    text = pdf_text(readable_pdf(json.loads(REAL_SAMPLE.read_text())))
    assert text.index("Malware reports") < text.index("Project risk score") < text.index("Vulnerabilities (7)")
    for phrase in ("flatmap-stream@0.1.1", "MAL-2025-20690", "100 (Critical)", "not a clean result", "Fix suggestions", "Shortest route", "risk estimates", "not proof"):
        assert phrase in text, phrase


def test_page_numbers_and_the_footer_are_on_every_page() -> None:
    data = readable_pdf(big_scan(120))
    text = pdf_text(data)
    pages = page_count(data)
    assert pages > 2
    for number in range(1, pages + 1):
        assert f"Page {number} of {pages}" in text
    assert text.count("Scan 500") == pages  # the scan id and date are in each footer
    assert text.count("Risk estimates, not proof") == pages


def test_the_vulnerability_table_header_repeats_on_every_page_it_covers() -> None:
    data = readable_pdf(big_scan(120))
    # "Exploit chance" appears in the table header: once for each page the table spans, so more than once here.
    assert pdf_text(data).count("Exploit chance") > 1


# ---------------------------------------------------------------- honesty
def test_a_zero_findings_report_still_explains_what_was_not_checked_and_that_scores_are_estimates() -> None:
    text = pdf_text(readable_pdf(scan()))
    assert "A package that is not fully checked is never shown as clean" in text
    assert "not a guarantee" in text and "risk estimates" in text and "not proof" in text
    assert "No known vulnerabilities were found in the packages that could be checked." in text


def test_an_older_scan_report_has_the_note_and_no_warning_sign_claims() -> None:
    text = pdf_text(readable_pdf(old_scan()))
    assert "This is an older scan" in text and "were not run for it" in text
    assert "No warning signs found" not in text and "Looking good" not in text


def test_an_incomplete_scan_report_lists_the_counts_and_reasons() -> None:
    stuck = package("slow", incomplete=True, registry_status="unavailable", incomplete_reasons=["The registry did not answer."])
    text = pdf_text(readable_pdf(scan(packages=[stuck], summary=summary(total_packages=1, incomplete_packages=1, unavailable_count=1))))
    assert "Registry unavailable for 1 package" in text and "The registry did not answer." in text
    assert "1 package could not be fully checked, so this is not a clean result." in text


# ---------------------------------------------------------------- hostile and non-Latin text
HOSTILE = "evil<img src=x onerror=alert(1)>\u202Eexe.txt\u200B(unbalanced ) \\ <b>bold & <font size=99999>"


def hostile_scan() -> dict:
    bad = package(
        HOSTILE, malicious={"ids": ["MAL-1", HOSTILE], "summary": HOSTILE, "urls": [], "message": HOSTILE}, vulnerability_count=1,
        flags=[{"signal_id": "install_script_dangerous", "category": "behaviour", "points": 1, "reason": HOSTILE}],
        incomplete=True, incomplete_reasons=[HOSTILE],
    )
    return scan(
        project_name=HOSTILE, source=HOSTILE, packages=[bad], vulnerabilities=[vulnerability(HOSTILE, summary=HOSTILE, description=HOSTILE)],
        fixes=[{"package_name": HOSTILE, "current_version": "1.0.0", "fixed_version": "1.0.1", "action": "", "is_direct": True,
                "introduced_via": [HOSTILE], "vulnerability_ids": ["x"], "unfixed_vulnerability_ids": [], "risk_score": 90, "priority": 1}],
        summary=summary(project_score=100, project_label="Critical", total_packages=1, vulnerable_packages=1, malware_packages=1, incomplete_packages=1),
    )


def test_hostile_package_text_does_not_break_the_pdf_and_is_printed_as_text() -> None:
    data = readable_pdf(hostile_scan())
    assert data.startswith(b"%PDF-") and page_count(data) >= 1
    text = pdf_text(data)
    flat = squash(text)
    assert squash("<img src=x onerror=alert(1)>") in flat      # printed as plain text, not read as markup
    assert squash("<b>bold & <font size=99999>") in flat
    assert squash("\\u202eexe.txt\\u200b") in flat             # hidden and right-to-left characters are visible escapes
    assert "Some characters are shown as escapes" in text
    assert "npm install" not in text                   # no command for an odd-looking name


def test_a_very_long_unbroken_name_wraps_and_a_huge_text_is_shortened_visibly() -> None:
    long_name = "a" * 400
    huge = "word " * 5000
    data = readable_pdf(scan(packages=[package(long_name, flags=[{"signal_id": "health_abandoned", "category": "health", "points": 0.1, "reason": huge}])]))
    assert page_count(data) >= 1
    assert "(shortened)" in pdf_text(data)


def test_a_non_latin_description_is_shown_as_escapes_with_the_one_line_note() -> None:
    cyrillic_and_chinese = "Уязвимость 中文 описание"
    text = pdf_text(readable_pdf(scan(
        packages=[package("lib", vulnerability_count=1)], vulnerabilities=[vulnerability("lib", summary=cyrillic_and_chinese)],
        summary=summary(total_packages=1, vulnerable_packages=1, project_score=40, project_label="Medium"),
    )))
    assert squash("\\u0423\\u044f\\u0437\\u0432\\u0438\\u043c\\u043e\\u0441\\u0442\\u044c \\u4e2d\\u6587") in squash(text)
    assert "Some characters are shown as escapes" in text


def test_the_note_about_escapes_is_not_printed_when_there_were_none() -> None:
    assert "Some characters are shown as escapes" not in pdf_text(readable_pdf(scan()))


def test_the_pdf_holds_no_secrets() -> None:
    data = render_pdf(build_report(json.loads(REAL_SAMPLE.read_text())), compress=False)
    for forbidden in (b"asha@example.com", b"Bearer", b"access_token", b"JWT_SECRET", b"password_hash", b"refresh"):
        assert forbidden not in data


# ---------------------------------------------------------------- size and speed
def test_a_500_package_scan_finishes_quickly_and_says_how_many_are_not_shown() -> None:
    started = time.perf_counter()
    data = render_pdf(build_report(big_scan(500)))
    assert time.perf_counter() - started < 10
    assert len(data) < 2_000_000
    text = pdf_text(readable_pdf(big_scan(500)))
    assert "200 more vulnerabilities not shown" in text
    assert "450 more fix suggestions not shown" in text
    assert "450 more routes not shown" in text


# ---------------------------------------------------------------- the endpoint
@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(scan_runner, "find_vulnerabilities", lambda packages: SAMPLE_FINDINGS)
    monkeypatch.setattr(scan_runner, "add_epss_scores", lambda findings: None)
    with TestClient(app) as test_client:
        yield test_client


def upload_scan(client: TestClient, headers: dict[str, str]) -> int:
    files = {"file": ("package-lock.json", SAMPLE_LOCKFILE_TEXT, "application/json")}
    return client.post("/api/scan", files=files, headers=headers).json()["scan_id"]


def test_the_owner_downloads_a_pdf_with_a_safe_file_name(client: TestClient) -> None:
    headers = register_and_get_headers(client)
    scan_id = upload_scan(client, headers)
    response = client.get(f"/api/scan/{scan_id}/report.pdf", headers=headers)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert re.fullmatch(r'attachment; filename="report-[A-Za-z0-9-]*%d\.pdf"' % scan_id, response.headers["content-disposition"])
    assert response.headers["cache-control"] == "no-store" and response.headers["x-content-type-options"] == "nosniff"
    assert response.content.startswith(b"%PDF-") and page_count(response.content) >= 1


def test_another_user_gets_404_and_no_token_gets_401(client: TestClient) -> None:
    asha = register_and_get_headers(client)
    ben = register_and_get_headers(client, email="ben@example.com", name="Ben")
    scan_id = upload_scan(client, asha)
    assert client.get(f"/api/scan/{scan_id}/report.pdf", headers=ben).status_code == 404
    assert client.get(f"/api/scan/{scan_id}/report.pdf").status_code == 401
    assert client.get("/api/scan/999999/report.pdf", headers=asha).status_code == 404  # same answer as someone else's scan


def test_a_scan_that_has_not_finished_has_no_report_yet(client: TestClient) -> None:
    headers = register_and_get_headers(client)
    me = client.get("/api/auth/me", headers=headers).json()
    connection = connect()
    try:
        scan_id = scan_repository.create_scan(connection, source="package.json", user_id=me["id"])
    finally:
        connection.close()
    response = client.get(f"/api/scan/{scan_id}/report.pdf", headers=headers)
    assert response.status_code == 409 and "not finished" in response.json()["detail"]


def test_a_huge_number_of_malware_findings_is_limited_and_says_how_many_are_not_shown() -> None:
    flagged = [package(f"bad-{index}", malicious={"ids": [f"MAL-{index}"], "summary": "bad", "urls": [], "message": "Remove it."}) for index in range(300)]
    text = pdf_text(readable_pdf(scan(packages=flagged, summary=summary(total_packages=300, malware_packages=300, project_score=100, project_label="Critical"))))
    assert "Malware reports (300)" in text and "200 more malware reports not shown" in text


def test_a_report_that_would_run_past_the_page_limit_is_refused_while_it_is_laid_out(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.pdf_report import pdf_writer

    monkeypatch.setattr(pdf_writer, "PDF_MAX_PAGES", 2)
    with pytest.raises(ValueError):
        render_pdf(build_report(big_scan(200)))


def test_the_endpoint_answers_413_for_a_report_that_is_too_large(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.pdf_report import pdf_writer

    monkeypatch.setattr(pdf_writer, "PDF_MAX_PAGES", 1)
    monkeypatch.setattr(pdf_writer, "PDF_MAX_FILE_BYTES", 10)
    headers = register_and_get_headers(client)
    scan_id = upload_scan(client, headers)
    assert client.get(f"/api/scan/{scan_id}/report.pdf", headers=headers).status_code == 413


def test_too_many_reports_at_once_are_told_to_try_again(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    from app import scan_routes

    monkeypatch.setattr(scan_routes, "report_slots", threading.BoundedSemaphore(1))
    headers = register_and_get_headers(client)
    scan_id = upload_scan(client, headers)
    scan_routes.report_slots.acquire()  # someone else is making a report right now
    busy = client.get(f"/api/scan/{scan_id}/report.pdf", headers=headers)
    assert busy.status_code == 503 and busy.headers["retry-after"] == "5"
    scan_routes.report_slots.release()
    assert client.get(f"/api/scan/{scan_id}/report.pdf", headers=headers).status_code == 200  # and the slot is given back after use
    assert client.get(f"/api/scan/{scan_id}/report.pdf", headers=headers).status_code == 200

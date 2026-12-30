# case_study_support.py: run the REAL scan pipeline on a case-study fixture, with every network answer coming from a file.
#
# Used by scripts/record_case_studies.py (records the answers once, with the internet) and by tests/test_case_studies.py
# (replays them, offline). Nothing from a scanned package is ever installed, imported or run: a fixture is lockfile TEXT, and
# the network answers are plain JSON (OSV, npm registry metadata, EPSS). See tests/case_study_fixtures/README-DO-NOT-INSTALL.md.
import json
import threading
from contextlib import ExitStack
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx

from app import scan_repository, supply_chain_checks
from app.database import connect
from app.ingestion.file_upload import DependencyFiles
from app.malicious import find_malicious as real_find_malicious
from app.npm_registry import find_package_metadata as real_find_package_metadata
from app.scan_runner import run_scan
from app.vulnerabilities.cache import shared_cache

FIXTURES = Path(__file__).parent / "case_study_fixtures"
RECORDED_FILE = "recorded/exchanges.json"
REAL_CLIENT = httpx.Client  # taken now, before anything replaces it


def canonical_body(request: httpx.Request) -> str | None:
    """The request body in one fixed form, so the same question always has the same key."""
    content = request.content
    if not content:
        return None
    try:
        return json.dumps(json.loads(content), sort_keys=True)
    except ValueError:
        return content.decode("utf-8", errors="replace")


def exchange_key(method: str, url: str, body: str | None) -> str:
    return f"{method} {url} {body or ''}"


class RecordingTransport(httpx.BaseTransport):
    """Passes every request to the real internet and writes down the question and the answer."""

    def __init__(self, trim_registry_history=None) -> None:
        self.inner = httpx.HTTPTransport()
        self.exchanges: list[dict[str, Any]] = []
        self.trim_registry_history = trim_registry_history
        self._lock = threading.Lock()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        response = self.inner.handle_request(request)
        response.read()
        body_text = response.content.decode("utf-8", errors="replace")
        trimmed = False
        if self.trim_registry_history and request.url.host == "registry.npmjs.org" and response.status_code == 200:
            try:
                document = json.loads(body_text)
            except ValueError:
                document = None
            if isinstance(document, dict) and isinstance(document.get("versions"), dict) and "dist-tags" in document:
                body_text = json.dumps(self.trim_registry_history(document))
                trimmed = True
        record = {
            "method": request.method, "url": str(request.url), "request_body": canonical_body(request),
            "status": response.status_code, "content_type": response.headers.get("content-type", "application/json"),
            "retry_after": response.headers.get("retry-after"), "body": body_text, "trimmed_to_parser_fields": trimmed,
        }
        with self._lock:
            self.exchanges.append(record)
        return httpx.Response(response.status_code, headers=_replay_headers(record), content=body_text.encode("utf-8"), request=request)


def _replay_headers(record: dict[str, Any]) -> dict[str, str]:
    headers = {"content-type": record["content_type"]}
    if record.get("retry_after"):
        headers["retry-after"] = record["retry_after"]
    return headers


class ReplayTransport(httpx.BaseTransport):
    """Answers from the recorded file only. A question that was never recorded is written down in `misses` and fails like an outage."""

    def __init__(self, exchanges: list[dict[str, Any]]) -> None:
        self.by_key = {exchange_key(e["method"], e["url"], e["request_body"]): e for e in exchanges}
        self.misses: list[str] = []
        self.asked: list[str] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        key = exchange_key(request.method, str(request.url), canonical_body(request))
        self.asked.append(key)
        record = self.by_key.get(key)
        if record is None:
            self.misses.append(key)
            raise httpx.ConnectError("This question was not recorded for the case study.", request=request)
        return httpx.Response(record["status"], headers=_replay_headers(record), content=record["body"].encode("utf-8"), request=request)


def load_recorded(case_folder: str) -> list[dict[str, Any]]:
    return json.loads((FIXTURES / case_folder / RECORDED_FILE).read_text())["exchanges"]


def scan_case(case_folder: str, transport: httpx.BaseTransport) -> dict[str, Any]:
    """Run the real pipeline (run_scan) on the fixture's two files and return the scan exactly as GET /api/scan/{id} shows it.

    The database must already exist (tests: the temporary one; the recorder: a throwaway file).
    """
    folder = FIXTURES / case_folder
    files = DependencyFiles(
        package_json_text=(folder / "package.json").read_text(encoding="utf-8"),
        lockfile_text=(folder / "package-lock.json").read_text(encoding="utf-8"),
    )

    def client_with_transport(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs["transport"] = transport
        return REAL_CLIENT(*args, **kwargs)

    with ExitStack() as stack:
        stack.enter_context(patch.object(httpx, "Client", client_with_transport))
        # The test setup replaces these two with "find nothing"; the case studies need the real ones.
        stack.enter_context(patch.object(supply_chain_checks, "find_malicious", real_find_malicious))
        stack.enter_context(patch.object(supply_chain_checks, "find_package_metadata", real_find_package_metadata))
        shared_cache._entries.clear()  # nothing remembered from an earlier scan
        connection = connect()
        try:
            scan_id = scan_repository.create_scan(connection, source="package-lock.json")
            run_scan(scan_id, uploaded_files=files)
            scan = scan_repository.get_scan(connection, scan_id)
        finally:
            connection.close()
    return scan


def summarise(scan: dict[str, Any]) -> dict[str, Any]:
    """The parts of a scan the case studies talk about, in a stable shape that is easy to compare and to read."""
    packages = {}
    for package in scan["packages"]:
        packages[package["key"]] = {
            "score": package["score"], "label": package["label"], "is_direct": package["is_direct"],
            "vulnerabilities": sorted(v["id"] for v in scan["vulnerabilities"] if v["package_key"] == package["key"]),
            "highest_cvss": package["highest_cvss"], "highest_epss": package["highest_epss"],
            "malware_ids": list(package["malicious"]["ids"]) if package["malicious"] else [],
            "flags": [{"signal_id": flag["signal_id"], "reason": flag["reason"]} for flag in package["flags"] or []],
            "incomplete": package["incomplete"], "incomplete_reasons": package["incomplete_reasons"],
            "registry_status": package["registry_status"], "malware_checked": package["malware_checked"],
            "introduced_via": package["introduced_via"],
        }
    return {
        "status": scan["status"], "error": scan["error_message"], "warning": scan["warning"],
        "project_score": scan["summary"]["project_score"] if scan["summary"] else None,
        "project_label": scan["summary"]["project_label"] if scan["summary"] else None,
        "summary": scan["summary"], "packages": packages,
    }


def scan_simulation(case_folder: str) -> dict[str, Any]:
    """The XZ-style SIMULATION: a made-up registry card goes through the real warning signs and the real scoring.

    No network, no scan record. The card is data we wrote ourselves (simulated-registry-card.json), not a real package.
    """
    from datetime import datetime

    from app.models import PackageMetadata, SignalChecks
    from app.parsing.dependency_resolver import resolve_dependencies
    from app.scoring.risk_report import build_risk_report
    from app.signals import run_signals_reporting_failures

    folder = FIXTURES / case_folder
    fields = json.loads((folder / "simulated-registry-card.json").read_text())
    fields = {name: value for name, value in fields.items() if not name.startswith("_")}
    for name in ("fetched_at", "first_published", "last_release"):
        fields[name] = datetime.fromisoformat(fields[name])
    card = PackageMetadata(**fields)
    dependencies = resolve_dependencies((folder / "package.json").read_text(), (folder / "package-lock.json").read_text())
    flags, failed = run_signals_reporting_failures(card)
    key = f"{card.name}@{card.version}"
    report = build_risk_report(
        dependencies, {key: []}, {key: flags}, {}, {key: SignalChecks(malware_checked=True, registry="complete", signals_failed=tuple(failed))}
    )
    package = report.package_risks[0]
    return {
        "project_score": report.project_score, "project_label": report.project_label, "failed_signals": failed,
        "package": {
            "key": package.key, "score": package.score, "label": package.label, "incomplete": package.incomplete,
            "flags": [{"signal_id": flag.signal_id, "reason": flag.reason} for flag in package.flags],
            "score_parts": [{"label": part.label, "points": part.points} for part in package.score_parts],
        },
    }

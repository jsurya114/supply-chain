# test_scan_supply_chain.py: Phase 2, Step 8. The Part 2 checks inside a real scan, through the real FastAPI app.
# Only the internet is faked: OSV (malware and advisories) and the npm registry. Everything else is real.
import json

import pytest
from fastapi.testclient import TestClient

from app import scan_runner, supply_chain_checks
from app.malicious import MaliciousLookup, find_malicious
from app.main import app
from app.models import MaliciousFinding, Package, PackageMetadata
from app.npm_registry import RegistryLookup
from app.vulnerabilities.cache import LookupCache
from app.vulnerabilities.vulnerability_finder import find_vulnerabilities
from tests.auth_helpers import register_and_get_headers
from tests.test_malicious import FakeOsv
from tests.signal_helpers import event_stream_metadata

LOCKFILE = json.dumps({
    "name": "demo-app", "version": "1.0.0", "lockfileVersion": 3,
    "packages": {
        "": {"name": "demo-app", "version": "1.0.0", "dependencies": {"flatmap-stream": "0.1.1", "lodahs": "1.0.0", "left-pad": "1.3.0"}},
        "node_modules/flatmap-stream": {"version": "0.1.1"},
        "node_modules/lodahs": {"version": "1.0.0"},
        "node_modules/left-pad": {"version": "1.3.0"},
    },
})
FLATMAP_KEY, LODAHS_KEY, LEFTPAD_KEY = "flatmap-stream@0.1.1", "lodahs@1.0.0", "left-pad@1.3.0"


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch):
    """The app with a pretend OSV (one cache and one fake server shared by the advisory and malware checks, like the real app)."""
    osv = FakeOsv()
    cache = LookupCache()
    monkeypatch.setattr(scan_runner, "find_vulnerabilities", lambda packages: find_vulnerabilities(packages, cache=cache, http_client=osv.client()))
    monkeypatch.setattr(scan_runner, "add_epss_scores", lambda findings: None)
    monkeypatch.setattr(supply_chain_checks, "find_malicious", lambda packages: find_malicious(packages, cache=cache, http_client=osv.client()))
    with TestClient(app) as test_client:
        test_client.headers.update(register_and_get_headers(test_client))
        test_client.osv = osv
        yield test_client


def registry(unavailable=(), partial=(), skipped=(), cards=None):
    """A pretend npm registry answer for these packages. Blank cards, except the ones given."""
    def lookup(packages: list[Package]) -> RegistryLookup:
        metadata = {package.key: PackageMetadata(name=package.name, version=package.version) for package in packages}
        metadata.update(cards or {})
        return RegistryLookup(metadata=metadata, unavailable=[*unavailable, *skipped], partial=list(partial), skipped_for_time=list(skipped))

    return lookup


def scan(client: TestClient, lockfile: str = LOCKFILE) -> dict:
    response = client.post("/api/scan", files={"file": ("package-lock.json", lockfile, "application/json")})
    assert response.status_code == 202
    return client.get(f"/api/scan/{response.json()['scan_id']}").json()


def package_of(result: dict, key: str) -> dict:
    return next(package for package in result["packages"] if package["key"] == key)


# ---------- a real MAL- package ----------

def test_a_malware_report_is_shown_as_a_malware_finding_and_not_as_a_vulnerability(client: TestClient) -> None:
    result = scan(client)

    flatmap = package_of(result, FLATMAP_KEY)
    assert flatmap["malicious"]["ids"] == ["MAL-2025-20690"]
    assert flatmap["malicious"]["urls"] == ["https://osv.dev/vulnerability/MAL-2025-20690"]
    assert (flatmap["score"], flatmap["label"]) == (100, "Critical")
    assert flatmap["score_parts"][-1]["label"] == "Confirmed malware report"

    advisory_ids = [item["id"] for item in result["vulnerabilities"] if item["package_key"] == FLATMAP_KEY]
    assert "MAL-2025-20690" not in advisory_ids and "GHSA-mh6f-8j2x-4483" in advisory_ids  # the malware report appears once, as malware
    assert result["summary"]["malware_packages"] == 1
    assert (result["summary"]["project_score"], result["summary"]["project_label"]) == (100, "Critical")


def test_the_scan_makes_progress_through_the_new_stages_in_order(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    stages: list[str] = []
    from app import scan_repository

    real_update_stage = scan_repository.update_stage
    monkeypatch.setattr(scan_repository, "update_stage", lambda connection, scan_id, stage: (stages.append(stage), real_update_stage(connection, scan_id, stage)))

    scan(client)

    assert stages == ["reading_dependencies", "checking_vulnerabilities", "checking_malware", "reading_package_facts", "looking_for_warning_signs", "scoring"]


# ---------- checks that could not be done are never clean ----------

def test_a_failed_malware_check_marks_the_package_unchecked_and_is_counted(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(supply_chain_checks, "find_malicious", lambda packages: MaliciousLookup(unchecked=[FLATMAP_KEY]))

    result = scan(client)

    flatmap = package_of(result, FLATMAP_KEY)
    assert flatmap["malicious"] is None and flatmap["malware_checked"] is False and flatmap["incomplete"] is True
    assert "malware check could not be done" in flatmap["incomplete_reasons"][0]
    assert result["summary"]["unchecked_count"] == 1 and result["summary"]["malware_packages"] == 0
    assert result["summary"]["incomplete_packages"] >= 1  # never shown as a clean result


def test_registry_outage_skips_and_partial_data_are_counted_separately_and_marked_incomplete(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(supply_chain_checks, "find_package_metadata", registry(unavailable=[LEFTPAD_KEY], partial=[FLATMAP_KEY], skipped=[LODAHS_KEY]))

    result = scan(client)

    assert package_of(result, LEFTPAD_KEY)["registry_status"] == "unavailable"
    assert package_of(result, FLATMAP_KEY)["registry_status"] == "partial"
    assert package_of(result, LODAHS_KEY)["registry_status"] == "skipped"
    summary = result["summary"]
    assert (summary["unavailable_count"], summary["partial_count"], summary["skipped_for_time_count"]) == (1, 1, 1)
    assert summary["incomplete_packages"] == 3
    assert all(package_of(result, key)["incomplete"] is True for key in (LEFTPAD_KEY, FLATMAP_KEY, LODAHS_KEY))


def test_the_name_check_still_works_when_the_registry_is_down(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(supply_chain_checks, "find_package_metadata", registry(unavailable=[LODAHS_KEY]))

    lodahs = package_of(scan(client), LODAHS_KEY)

    assert [flag["signal_id"] for flag in lodahs["flags"]] == ["typosquat_lookalike_name"]
    assert lodahs["registry_status"] == "unavailable" and lodahs["incomplete"] is True
    assert lodahs["score"] == 14  # 0.9 x 0.15 x 100 = 13.5


def test_registry_facts_become_flags_with_a_reason_and_points(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    card = event_stream_metadata()
    card.name, card.version = "left-pad", "1.3.0"  # the event-stream facts, put on a package of this lockfile
    monkeypatch.setattr(supply_chain_checks, "find_package_metadata", registry(cards={LEFTPAD_KEY: card}))

    left_pad = package_of(scan(client), LEFTPAD_KEY)

    [flag] = [flag for flag in left_pad["flags"] if flag["signal_id"] == "health_publisher_changed"]
    assert flag["category"] == "health" and flag["points"] == 0.35 and "check this is expected" in flag["reason"]
    assert left_pad["score"] >= 5


def test_a_crash_in_every_supply_chain_check_still_finishes_the_scan_but_marks_everything_unchecked(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(packages):
        raise RuntimeError("something unexpected")

    monkeypatch.setattr(supply_chain_checks, "find_malicious", boom)
    monkeypatch.setattr(supply_chain_checks, "find_package_metadata", boom)

    result = scan(client)

    assert result["status"] == "completed" and "could not be completed" in result["warning"]
    assert result["summary"]["incomplete_packages"] == len(result["packages"]) == 3
    assert all(package["malware_checked"] is False and package["incomplete"] is True for package in result["packages"])
    assert all(package["registry_status"] == "unavailable" for package in result["packages"])
    assert result["summary"]["unchecked_count"] == 3  # the "0 malware packages" is shown next to "3 unchecked", never alone


# ---------- the helper on its own ----------


def test_run_supply_chain_checks_reports_stages_flags_and_statuses(monkeypatch: pytest.MonkeyPatch) -> None:
    stages: list[str] = []
    finding = MaliciousFinding("flatmap-stream", "0.1.1", ("MAL-2025-20690",), None, (), "bad")
    packages = [Package("flatmap-stream", "0.1.1", True), Package("left-pad", "1.3.0", True), Package("lodahs", "1.0.0", True)]
    monkeypatch.setattr(supply_chain_checks, "find_malicious", lambda items: MaliciousLookup(findings={"flatmap-stream@0.1.1": finding}, unchecked=["left-pad@1.3.0"]))
    monkeypatch.setattr(supply_chain_checks, "find_package_metadata", registry(partial=["lodahs@1.0.0"]))

    results = supply_chain_checks.run_supply_chain_checks(packages, stages.append)

    assert stages == ["checking_malware", "reading_package_facts", "looking_for_warning_signs"]
    assert results.malicious_by_key == {"flatmap-stream@0.1.1": finding}
    assert results.checks_by_key["left-pad@1.3.0"].malware_checked is False
    assert results.checks_by_key["flatmap-stream@0.1.1"].malware_checked is True
    assert results.checks_by_key["lodahs@1.0.0"].registry == "partial"
    assert [flag.signal_id for flag in results.flags_by_key["lodahs@1.0.0"]] == ["typosquat_lookalike_name"]
    assert results.warning is None


# ---------- one stage failing must not hide another stage's answer (found by review) ----------

def test_a_registry_crash_keeps_the_malware_finding_that_was_already_found(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(packages):
        raise RuntimeError("registry code crashed")

    monkeypatch.setattr(supply_chain_checks, "find_package_metadata", boom)

    result = scan(client)

    flatmap = package_of(result, FLATMAP_KEY)
    assert flatmap["malicious"]["ids"] == ["MAL-2025-20690"] and flatmap["score"] == 100  # NOT thrown away
    assert flatmap["malware_checked"] is True and flatmap["registry_status"] == "unavailable" and flatmap["incomplete"] is True
    assert result["summary"]["malware_packages"] == 1 and "could not be completed" in result["warning"]


def test_a_malware_check_crash_marks_every_package_unchecked_but_still_reads_the_registry(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(packages):
        raise RuntimeError("malware code crashed")

    monkeypatch.setattr(supply_chain_checks, "find_malicious", boom)

    result = scan(client)

    assert all(package["malware_checked"] is False and package["incomplete"] is True for package in result["packages"])
    assert all(package["registry_status"] == "complete" for package in result["packages"])
    assert result["summary"]["unchecked_count"] == 3 and result["summary"]["malware_packages"] == 0
    assert [flag["signal_id"] for flag in package_of(result, LODAHS_KEY)["flags"]] == ["typosquat_lookalike_name"]


def test_a_progress_message_that_cannot_be_saved_does_not_stop_the_checks() -> None:
    def failing_stage_recorder(stage: str) -> None:
        raise RuntimeError("database is locked")

    results = supply_chain_checks.run_supply_chain_checks([Package("lodahs", "1.0.0", True)], failing_stage_recorder)

    assert results.checks_by_key["lodahs@1.0.0"].malware_checked is True
    assert [flag.signal_id for flag in results.flags_by_key["lodahs@1.0.0"]] == ["typosquat_lookalike_name"]


def test_a_signal_that_crashes_on_a_package_marks_that_package_incomplete_not_complete(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.signals import registry as signal_registry

    original = signal_registry._signals["health_new_package"]
    broken = type(original)(original.signal_id, original.category, lambda metadata: 1 / 0)
    monkeypatch.setitem(signal_registry._signals, "health_new_package", broken)

    result = scan(client)

    lodahs = package_of(result, LODAHS_KEY)
    assert lodahs["incomplete"] is True and lodahs["registry_status"] == "complete" and lodahs["malware_checked"] is True
    assert "health_new_package" in " ".join(lodahs["incomplete_reasons"])
    assert [flag["signal_id"] for flag in lodahs["flags"]] == ["typosquat_lookalike_name"]  # the other signals still ran

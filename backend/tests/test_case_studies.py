# test_case_studies.py: the RECORDED case studies, replayed offline.
#
# Each test runs the real scan pipeline on a hand-written lockfile, with the recorded OSV, npm registry and EPSS answers, and
# asserts what the tool REALLY reports today, MISSES INCLUDED. These numbers were NOT tuned to look good. If a later change to a
# signal, a weight or a threshold alters one of them, a test here fails: the change must be noticed and explained in
# docs/case-studies.md, not quietly "fixed" by editing the expectation.
#
# Safety: nothing is installed, imported or run. A fixture is text, and the network answers are plain JSON files.
import json
import re
from collections import deque
from pathlib import Path

import pytest

from tests.case_study_support import FIXTURES, ReplayTransport, load_recorded, scan_case, scan_simulation, summarise

ALL_FIXTURE_FOLDERS = sorted(path for path in FIXTURES.iterdir() if path.is_dir())


def replay(case: str) -> tuple[dict, ReplayTransport]:
    transport = ReplayTransport(load_recorded(case))
    result = summarise(scan_case(case, transport))
    return result, transport


def recorded_npm_audit(case: str) -> dict:
    (path,) = (FIXTURES / case / "recorded").glob("npm-audit-*.json")
    return json.loads(path.read_text())


# ---------------------------------------------------------------- safety of the fixtures themselves
@pytest.mark.parametrize("folder", ALL_FIXTURE_FOLDERS, ids=lambda path: path.name)
def test_every_fixture_is_private_guarded_and_labelled_do_not_install(folder: Path) -> None:
    manifest = json.loads((folder / "package.json").read_text())
    assert manifest["private"] is True
    assert manifest["name"].startswith("case-study-") and manifest["name"].endswith("-DO-NOT-INSTALL")
    # The guard is ONE plain message and a failing exit: no network use, no other code. An accidental `npm install` stops here.
    assert re.fullmatch(r"echo DO NOT INSTALL[A-Za-z0-9 .:,'-]* && exit 1", manifest["scripts"]["preinstall"])
    assert list(manifest["scripts"]) == ["preinstall"]
    assert (folder / "README-DO-NOT-INSTALL.md").is_file()
    assert "DO NOT INSTALL" in (folder / "README-DO-NOT-INSTALL.md").read_text()


def test_the_fixture_folder_has_a_warning_file_and_holds_only_text_and_json() -> None:
    assert "Do **not** run `npm install`" in (FIXTURES / "README-DO-NOT-INSTALL.md").read_text()
    allowed = {".json", ".md"}
    stray = [str(path) for path in FIXTURES.rglob("*") if path.is_file() and path.suffix not in allowed]
    assert stray == []  # no script, no archive, nothing that could be run
    assert not list(FIXTURES.rglob("node_modules"))


def test_no_workspace_or_build_file_points_at_the_fixtures() -> None:
    project = Path(__file__).resolve().parents[2]
    for config_file in (project / "frontend" / "package.json", project / "frontend" / "vite.config.js"):
        assert "case_study_fixtures" not in config_file.read_text()
    assert not (project / "package.json").exists()  # no root package.json, so no npm workspace can include the fixtures


# ---------------------------------------------------------------- case 1: event-stream (2018)
def test_case_1_event_stream_flatmap_stream_is_found_by_its_malware_report() -> None:
    result, transport = replay("event-stream")
    assert transport.misses == []
    flatmap = result["packages"]["flatmap-stream@0.1.1"]
    assert flatmap["malware_ids"] == ["MAL-2025-20690"]            # DETECTED: a confirmed malware report
    assert (flatmap["score"], flatmap["label"]) == (100, "Critical")
    assert flatmap["vulnerabilities"] == ["GHSA-9x64-5r7x-2q53", "GHSA-mh6f-8j2x-4483"]
    assert result["summary"]["malware_packages"] == 1
    assert (result["project_score"], result["project_label"]) == (100, "Critical")


def test_case_1_event_stream_itself_is_only_partly_detected_and_the_publisher_signal_did_not_fire() -> None:
    result, _ = replay("event-stream")
    event_stream = result["packages"]["event-stream@3.3.6"]
    assert event_stream["vulnerabilities"] == ["GHSA-mh6f-8j2x-4483"]   # found only through the advisory
    assert event_stream["malware_ids"] == []                            # OSV has no MAL- id for event-stream itself
    assert (event_stream["score"], event_stream["label"]) == (59, "Medium")
    # MISS, recorded on purpose: the registry no longer holds version 3.3.6, so there is no "who published it" fact, and the
    # publisher-change signal (which the case was expected to fire) never fired. The package is marked not fully checked.
    assert event_stream["flags"] == []
    assert event_stream["registry_status"] == "partial" and event_stream["incomplete"] is True
    assert event_stream["incomplete_reasons"] == ["Only part of the registry facts could be read, so some health and install-script checks were skipped."]


def test_case_1_event_stream_signals_that_fired_on_flatmap_stream_and_the_clean_rest() -> None:
    result, _ = replay("event-stream")
    flatmap = result["packages"]["flatmap-stream@0.1.1"]
    assert [flag["signal_id"] for flag in flatmap["flags"]] == ["health_abandoned", "health_minor_signs"]
    assert flatmap["flags"][0]["reason"] == "No new release for 8 years and only 169 downloads a week."
    assert flatmap["incomplete"] is True and flatmap["registry_status"] == "partial"
    for key, package in result["packages"].items():
        if key not in ("flatmap-stream@0.1.1", "event-stream@3.3.6"):
            assert (package["score"], package["label"], package["flags"], package["incomplete"]) == (0, "Low", [], False)
    assert result["summary"]["incomplete_packages"] == 2 and result["summary"]["partial_count"] == 2


def test_case_1_npm_audit_said_critical_for_both_packages() -> None:
    audit = recorded_npm_audit("event-stream")
    assert audit["output"]["metadata"]["vulnerabilities"]["critical"] == 2
    assert set(audit["output"]["vulnerabilities"]) == {"event-stream", "flatmap-stream"}
    assert audit["ran_on"] == "2026-12-30" and audit["command"] == "npm audit --json"


# ---------------------------------------------------------------- case 2: ua-parser-js (2021)
HIJACKED = {
    "ua-parser-js-0.7.29": ("ua-parser-js@0.7.29", ["GHSA-pjwm-rvh2-c87w", "GHSA-xmcr-vgrj-vxj8"], 53, 63),
    "ua-parser-js-0.8.0": ("ua-parser-js@0.8.0", ["GHSA-fhg7-m89q-25r3", "GHSA-pjwm-rvh2-c87w"], 54, 64),
    "ua-parser-js-1.0.0": ("ua-parser-js@1.0.0", ["GHSA-fhg7-m89q-25r3", "GHSA-pjwm-rvh2-c87w", "GHSA-xmcr-vgrj-vxj8"], 54, 64),
}


@pytest.mark.parametrize("case", HIJACKED)
def test_case_2_ua_parser_js_is_partly_detected_as_a_vulnerability_not_as_confirmed_malware(case: str) -> None:
    key, advisories, package_score, project_score = HIJACKED[case]
    result, transport = replay(case)
    assert transport.misses == []
    package = result["packages"][key]
    assert package["vulnerabilities"] == advisories      # includes GHSA-pjwm-rvh2-c87w, "Embedded malware in ua-parser-js"
    assert package["malware_ids"] == []                   # MISS: OSV has no MAL- report for these versions, so NOT "confirmed malware"
    assert result["summary"]["malware_packages"] == 0
    assert (package["score"], package["label"]) == (package_score, "Medium")
    assert (result["project_score"], result["project_label"]) == (project_score, "High")
    assert package["highest_cvss"] == 8.8


@pytest.mark.parametrize("case", HIJACKED)
def test_case_2_the_install_script_could_not_be_checked_because_the_registry_removed_these_versions(case: str) -> None:
    key = HIJACKED[case][0]
    package = replay(case)[0]["packages"][key]
    assert package["flags"] == []                                  # MISS: no install-script flag, because the versions are gone
    assert package["registry_status"] == "partial" and package["incomplete"] is True
    assert package["incomplete_reasons"] == ["Only part of the registry facts could be read, so some health and install-script checks were skipped."]


@pytest.mark.parametrize("case", HIJACKED)
def test_case_2_npm_audit_said_high_with_the_embedded_malware_advisory(case: str) -> None:
    audit = recorded_npm_audit(case)
    assert audit["output"]["metadata"]["vulnerabilities"]["high"] == 1
    titles = [via["title"] for via in audit["output"]["vulnerabilities"]["ua-parser-js"]["via"]]
    assert "Embedded malware in ua-parser-js" in titles


# ---------------------------------------------------------------- case 4: XZ-style SIMULATION (not a detection)
def test_case_4_the_xz_style_simulation_only_shows_what_the_signals_say_about_the_pattern() -> None:
    result = scan_simulation("xz-simulation")
    package = result["package"]
    assert [flag["signal_id"] for flag in package["flags"]] == ["health_publisher_changed", "health_minor_signs"]
    assert "Published by new-co-maintainer; the previous version was published by longtime-maintainer." in package["flags"][0]["reason"]
    assert (package["score"], package["label"]) == (6, "Low")   # a publisher change alone is only information, so the score stays Low
    assert (result["project_score"], result["project_label"]) == (6, "Low")
    assert result["failed_signals"] == [] and package["incomplete"] is False


def test_case_4_the_simulation_file_says_it_is_a_simulation_and_not_real_data() -> None:
    card = json.loads((FIXTURES / "xz-simulation" / "simulated-registry-card.json").read_text())
    assert card["_label"].startswith("SIMULATION") and "NOT evidence" in card["_label"]
    assert card["repository_url"].endswith(".invalid/xz-style-demo-package")


# ---------------------------------------------------------------- case 3: Log4Shell-style, npm analogue (NOT Log4Shell)
ANALOGUE = "log4shell-style-npm-analogue"
CHAIN = ["request@2.88.2", "http-signature@1.2.0", "jsprim@1.4.1", "json-schema@0.2.3"]


def shortest_route_in_the_lockfile(target: str) -> list[str]:
    """The shortest dependency route from the project to `target`, read from the fixture's own package-lock.json (breadth first)."""
    lock = json.loads((FIXTURES / ANALOGUE / "package-lock.json").read_text())["packages"]

    def entry_of(name: str) -> tuple[str, dict]:
        return f"{name}@{lock[f'node_modules/{name}']['version']}", lock[f"node_modules/{name}"]

    queue = deque([([], lock[""]["dependencies"])])
    while queue:
        route, dependencies = queue.popleft()
        for name in sorted(dependencies):
            key, entry = entry_of(name)
            if key == target:
                return [*route, key]
            queue.append(([*route, key], entry.get("dependencies", {})))
    raise AssertionError(f"{target} is not reachable")


def test_case_3_the_analogue_lockfile_is_a_hand_pinned_2021_era_lockfile_with_no_made_up_fields() -> None:
    lock = json.loads((FIXTURES / ANALOGUE / "package-lock.json").read_text())["packages"]
    assert lock["node_modules/jsprim"]["version"] == "1.4.1" and lock["node_modules/json-schema"]["version"] == "0.2.3"
    assert lock["node_modules/jsprim"]["dependencies"]["json-schema"] == "0.2.3"
    for path, entry in lock.items():
        if path:  # every package has the registry's own tarball address and integrity hash, or the lockfile would say nothing
            assert entry["resolved"].startswith("https://registry.npmjs.org/") and entry["integrity"].startswith("sha512-"), path


def test_case_3_the_route_has_four_hops_in_the_lockfile_and_the_tools_own_route_says_the_same() -> None:
    assert shortest_route_in_the_lockfile("json-schema@0.2.3") == CHAIN       # from the fixture lockfile, not from the registry
    result, transport = replay(ANALOGUE)
    assert transport.misses == []
    json_schema = result["packages"]["json-schema@0.2.3"]
    assert json_schema["introduced_via"] == CHAIN                              # from the tool's own route output
    assert json_schema["is_direct"] is False
    assert [key for key, package in result["packages"].items() if package["is_direct"]] == ["request@2.88.2"]


def test_case_3_the_buried_critical_vulnerability_is_found_but_scores_high_not_critical() -> None:
    result, _ = replay(ANALOGUE)
    json_schema = result["packages"]["json-schema@0.2.3"]
    assert json_schema["vulnerabilities"] == ["GHSA-896r-f27r-55mw"]
    assert json_schema["highest_cvss"] == 9.8 and json_schema["highest_epss"] == 0.0383
    assert (json_schema["score"], json_schema["label"]) == (60, "High")   # CVSS 9.8, but a low exploit chance (EPSS 3.8%) holds it at High
    assert (result["project_score"], result["project_label"]) == (61, "High")
    assert result["summary"]["critical_issues"] == 2 and result["summary"]["vulnerable_packages"] == 6
    assert result["summary"]["incomplete_packages"] == 0 and result["summary"]["malware_packages"] == 0


def test_case_3_the_other_findings_in_the_same_lockfile_are_what_the_tool_really_reports() -> None:
    result, _ = replay(ANALOGUE)
    scores = {key: (package["score"], package["label"]) for key, package in result["packages"].items() if package["score"]}
    assert scores == {
        "json-schema@0.2.3": (60, "High"), "form-data@2.3.3": (58, "Medium"), "uuid@3.4.0": (51, "Medium"),
        "tough-cookie@2.5.0": (40, "Medium"), "request@2.88.2": (37, "Medium"), "qs@6.5.6": (32, "Medium"),
        "asn1@0.2.6": (6, "Low"), "ecc-jsbn@0.1.2": (6, "Low"), "forever-agent@0.6.1": (6, "Low"),
    }
    fired = {key for key, package in result["packages"].items() if package["flags"]}
    assert fired == {"uuid@3.4.0", "asn1@0.2.6", "ecc-jsbn@0.1.2", "forever-agent@0.6.1"}   # publisher change and a weak fact: information only


def test_case_3_npm_audit_said_four_critical_and_three_moderate_on_the_same_lockfile() -> None:
    audit = recorded_npm_audit(ANALOGUE)
    assert audit["output"]["metadata"]["vulnerabilities"] == {"info": 0, "low": 0, "moderate": 3, "high": 0, "critical": 4, "total": 7}
    assert audit["output"]["vulnerabilities"]["json-schema"]["severity"] == "critical"
    assert audit["ran_on"] == "2026-12-30"

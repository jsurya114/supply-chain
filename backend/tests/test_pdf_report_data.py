# test_pdf_report_data.py: the CONTENT of the PDF report (no PDF is made here), and the text-safety rules.
import json
from pathlib import Path

import pytest

from app.config import PDF_MAX_ALERTS_PER_GROUP, PDF_MAX_FIXES, PDF_MAX_ROUTES, PDF_MAX_VULNERABILITIES
from app.pdf_report.report_data import (
    CLOSING_STATEMENT,
    OLDER_SCAN_NOTE,
    build_fix_command,
    build_report,
    report_file_name,
)
from app.pdf_report.text_safety import TextCleaner
from tests.pdf_helpers import big_scan, old_scan, package, scan, summary, vulnerability

REAL_SAMPLE = Path(__file__).resolve().parents[2] / "frontend" / "scripts" / "sample-scans" / "real-sample.json"


def all_text(report) -> str:
    """Every sentence of the report in one string, for 'does it say ...' checks."""
    parts = [report.project_name, report.score_text, *report.verdict, *report.checks, *report.notes]
    parts += [f"{label} {value}" for label, value in report.counts]
    for item in [*report.malware, *report.check_counts, *report.fixes, *report.routes]:
        parts += [item.title, *item.lines]
    for group in report.alert_groups:
        parts += [group.title, group.intro]
        for item in group.items:
            parts += [item.title, *item.lines]
    return "\n".join(parts)


def test_real_sample_has_malware_first_and_the_counts() -> None:
    report = build_report(json.loads(REAL_SAMPLE.read_text()))
    assert report.malware[0].title.startswith("flatmap-stream@0.1.1")
    assert "MAL-2025-20690" in " ".join(report.malware[0].lines)
    assert report.score_text == "100 (Critical)"
    assert dict(report.counts)["Fixes available"].startswith("1 ")
    assert len(report.vulnerabilities) == 7 and report.vulnerabilities_hidden == 0
    assert report.fixes[0].title == "No fix yet for flatmap-stream 0.1.1"
    assert "npm install lodash@4.18.0" in " ".join(report.fixes[1].lines)
    assert report.routes[0].lines == ["Your project > flatmap-stream@0.1.1"]
    assert [group.title for group in report.alert_groups] == ["Not fully checked (1)"]


def test_a_scan_with_zero_findings_never_reads_as_a_clean_bill_of_health() -> None:
    report = build_report(scan())
    text = all_text(report)
    assert "not a guarantee" in text
    assert "A package that is not fully checked is never shown as clean" in text  # the explanation is always printed
    assert report.closing == CLOSING_STATEMENT and "not proof" in report.closing
    assert "Every package was fully checked" in text


def test_an_incomplete_scan_says_how_many_and_why_and_never_looks_clean() -> None:
    stuck = package("slow", incomplete=True, registry_status="unavailable", incomplete_reasons=["The registry did not answer."])
    report = build_report(scan(packages=[stuck], summary=summary(total_packages=1, incomplete_packages=1, unavailable_count=1)))
    text = all_text(report)
    assert "1 package could not be fully checked, so this is not a clean result." in text
    assert "Registry unavailable for 1 package" in text
    assert "The registry did not answer." in text
    assert "No known vulnerabilities, malware reports or warning signs were found" not in text
    assert "Looking good" not in text
    assert "Not fully checked (1)" in [group.title for group in report.alert_groups]


def test_an_older_scan_carries_the_note_and_makes_no_claims_about_warning_signs() -> None:
    report = build_report(old_scan())
    text = all_text(report)
    assert OLDER_SCAN_NOTE in report.notes
    assert "Warning-sign checks were not run for this older scan." in text
    assert "Not checked (older scan, checks not run)" in text
    assert report.malware == [] and report.alert_groups == [] and report.check_counts == []
    assert "No warning signs found" not in text
    assert "Looking good" not in text
    assert len(report.vulnerabilities) == 1  # the vulnerabilities are still there


def test_looking_good_is_only_said_when_everything_was_checked() -> None:
    assert "Looking good" in " ".join(build_report(scan()).verdict)
    flagged = package("odd", flags=[{"signal_id": "install_script_dangerous", "category": "behaviour", "points": 1, "reason": "curl | sh"}])
    verdict = " ".join(build_report(scan(packages=[flagged])).verdict)
    assert "Looking good" not in verdict and "Check the Alerts section." in verdict


def test_alerts_are_grouped_like_the_screen() -> None:
    def flag(signal: str) -> dict:
        return {"signal_id": signal, "category": "health", "points": 0.2, "reason": f"because {signal}"}

    packages = [
        package("strong", flags=[flag("install_script_dangerous")]),
        package("weak", flags=[flag("health_abandoned")]),
        package("handed", flags=[flag("health_publisher_changed")]),
        package("both", flags=[flag("health_publisher_changed"), flag("health_low_downloads")]),
    ]
    titles = [group.title for group in build_report(scan(packages=packages)).alert_groups]
    assert titles == ["Needs attention (1)", "Worth a look (2)", "Information (1)"]


def test_vulnerability_rows_are_worst_first_as_given_and_describe_the_problem() -> None:
    rows = build_report(scan(vulnerabilities=[vulnerability("a", cvss_score=9.8, severity_label="Critical", epss_score=0.2, fixed_version=None)])).vulnerabilities
    assert rows[0].severity == "Critical (9.8)" and rows[0].exploit_chance == "20.0%" and rows[0].fixed_in == "None yet"
    assert rows[0].description == "A made-up problem"


def test_a_long_description_is_shortened_and_says_so() -> None:
    row = build_report(scan(vulnerabilities=[vulnerability("a", summary=None, description="word " * 200)])).vulnerabilities[0]
    assert row.description.endswith("... (shortened)")


def test_row_limits_say_how_many_are_not_shown_never_cut_silently() -> None:
    report = build_report(big_scan(500))
    assert len(report.vulnerabilities) == PDF_MAX_VULNERABILITIES
    assert report.vulnerabilities_hidden == 500 - PDF_MAX_VULNERABILITIES and report.vulnerabilities_total == 500
    assert len(report.fixes) == PDF_MAX_FIXES and report.fixes_hidden == 500 - PDF_MAX_FIXES
    assert len(report.routes) == PDF_MAX_ROUTES and report.routes_hidden == 500 - PDF_MAX_ROUTES
    assert all(len(group.items) <= PDF_MAX_ALERTS_PER_GROUP for group in report.alert_groups)
    assert sum(len(group.items) + group.hidden for group in report.alert_groups) == len([
        p for p in big_scan(500)["packages"] if p["flags"] or p["incomplete"]
    ])


def test_a_scan_that_is_not_finished_has_no_report() -> None:
    with pytest.raises(ValueError):
        build_report(scan(status="running", summary=None))


def test_fix_commands_are_only_built_for_normal_looking_names() -> None:
    assert build_fix_command({"package_name": "lodash", "fixed_version": "4.17.21", "is_direct": True}) == "npm install lodash@4.17.21"
    assert build_fix_command({"package_name": "@a/b", "fixed_version": "1.2.3", "is_direct": False}) == "npm pkg set 'overrides[@a/b]=1.2.3' && npm install"
    assert build_fix_command({"package_name": "x; rm -rf ~", "fixed_version": "1.0.0", "is_direct": True}) is None
    assert build_fix_command({"package_name": "x", "fixed_version": "1.0.0; reboot", "is_direct": True}) is None
    assert build_fix_command({"package_name": "x", "fixed_version": None, "is_direct": True}) is None


@pytest.mark.parametrize("name", ["../../etc/passwd", 'a"b\r\nSet-Cookie: x=1', "😀 ünïcode 中文", "", None, "x" * 500])
def test_the_download_name_is_only_letters_digits_and_dashes(name: str | None) -> None:
    file_name = report_file_name(name, 12)
    assert file_name.startswith("report-") and file_name.endswith("-12.pdf") or file_name == "report-12.pdf"
    assert all(character.isascii() and (character.isalnum() or character in "-.") for character in file_name)
    assert len(file_name) < 70 and ".." not in file_name


# ---------------------------------------------------------------- text safety
def test_hidden_and_right_to_left_characters_become_visible_escapes() -> None:
    cleaner = TextCleaner()
    assert cleaner.plain("evil\u202Eexe\u200Bname") == "evil\\u202eexe\\u200bname"
    assert cleaner.used_escapes is True


def test_characters_the_font_cannot_draw_become_escapes_and_are_reported() -> None:
    cleaner = TextCleaner()
    assert cleaner.plain("Привет 中文 😀") == "\\u041f\\u0440\\u0438\\u0432\\u0435\\u0442 \\u4e2d\\u6587 \\U0001f600"
    assert cleaner.used_escapes is True


def test_plain_latin_text_is_left_alone_and_no_escape_is_reported() -> None:
    cleaner = TextCleaner()
    assert cleaner.plain("café, naïve – “quoted” €5") == "café, naïve – “quoted” €5"  # all drawable by the standard font
    assert cleaner.plain(None) == "" and cleaner.plain("a\nb\tc") == "a b c"
    assert cleaner.used_escapes is False


def test_markup_in_text_is_printed_as_text() -> None:
    assert TextCleaner().markup("<b>bold</b> & <img src=x onerror=1>") == "&lt;b&gt;bold&lt;/b&gt; &amp; &lt;img src=x onerror=1&gt;"

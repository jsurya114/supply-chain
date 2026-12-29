# test_malicious_live.py: Phase 2, Step 3, against the REAL OSV.dev. Skipped by default. Run with:  pytest -m live -s
# flatmap-stream 0.1.1 is the package that carried the event-stream attack, and OSV lists it with a MAL- id.
# event-stream 3.3.6 itself is listed only with a GHSA advisory, so it is NOT found. That is the documented limit:
# only MAL- ids count as confirmed, and we never guess from the words in an advisory.
import pytest

from app.malicious import find_malicious
from app.models import Package
from app.vulnerabilities.cache import LookupCache

pytestmark = pytest.mark.live


def test_real_osv_malware_reports() -> None:
    packages = [
        Package("flatmap-stream", "0.1.1", False),
        Package("event-stream", "3.3.6", True),
        Package("lodash", "4.17.21", True),
    ]

    result = find_malicious(packages, cache=LookupCache())

    assert result.unchecked == []
    finding = result.findings["flatmap-stream@0.1.1"]
    assert all(report_id.startswith("MAL-") for report_id in finding.ids)
    assert finding.summary and "flatmap-stream" in finding.summary
    assert finding.urls[0].startswith("https://osv.dev/vulnerability/MAL-")
    assert "event-stream@3.3.6" not in result.findings  # the known limit
    assert "lodash@4.17.21" not in result.findings

# test_cvss.py: checks the CVSS v3 maths against scores published for real vulnerabilities.
import pytest

from app.vulnerabilities.cvss import calculate_cvss3_score


@pytest.mark.parametrize(
    "vector, expected_score",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),  # lodash CVE-2021-23337
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),  # Log4Shell CVE-2021-44228
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),  # typical "critical"
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", 7.4),  # lodash CVE-2020-8203
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", 5.3),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),  # v3.0 works too
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),  # no impact at all
    ],
)
def test_scores_match_published_values(vector: str, expected_score: float) -> None:
    assert calculate_cvss3_score(vector) == expected_score


@pytest.mark.parametrize(
    "vector",
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "not a vector", "", "CVSS:3.1/AV:N"],
)
def test_unreadable_or_unsupported_vectors_give_none(vector: str) -> None:
    assert calculate_cvss3_score(vector) is None

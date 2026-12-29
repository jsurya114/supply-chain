# test_npm_registry_live.py: Phase 2, Step 2, against the REAL npm registry.
# Checks facts that do not change (a package's birth date, an install script that exists in an old version),
# never today's download numbers or the newest version. Skipped by default. Run with:  pytest -m live -s
import time
from pathlib import Path

import pytest

from app import config
from app.models import Package
from app.npm_registry import find_package_metadata
from app.parsing.dependency_resolver import resolve_dependencies
from app.vulnerabilities.cache import LookupCache

SAMPLE_PROJECT = Path(__file__).resolve().parents[2] / "sample-project"

pytestmark = pytest.mark.live


def test_a_few_real_packages() -> None:
    packages = [
        Package("lodash", "4.17.21", True),
        Package("core-js", "2.6.11", True),               # has a postinstall script that runs "node -e"
        Package("@babel/core", "7.29.13", True),          # a scoped name; published with provenance
        Package("this-package-does-not-exist-chain-inspector-xyz", "1.0.0", True),
    ]

    result = find_package_metadata(packages, cache=LookupCache())

    assert result.unavailable == []
    lodash = result.metadata["lodash@4.17.21"]
    assert (lodash.first_published.year, lodash.first_published.month) == (2012, 4)
    assert lodash.release_count > 100
    assert lodash.weekly_downloads > 1_000_000
    assert "lodash/lodash" in lodash.repository_url
    assert lodash.publisher and lodash.previous_publisher and lodash.maintainers
    assert lodash.fetched_at is not None

    assert "node -e" in result.metadata["core-js@2.6.11"].install_scripts["postinstall"]

    babel = result.metadata["@babel/core@7.29.13"]
    assert babel.has_provenance is True
    assert babel.weekly_downloads > 1_000_000

    missing = result.metadata["this-package-does-not-exist-chain-inspector-xyz@1.0.0"]
    assert (missing.first_published, missing.release_count, missing.weekly_downloads) == (None, None, None)


def test_the_whole_sample_project_is_looked_up_within_the_time_budget(capsys: pytest.CaptureFixture[str]) -> None:
    packages = resolve_dependencies(lockfile_text=(SAMPLE_PROJECT / "package-lock.json").read_text()).packages

    started = time.monotonic()
    result = find_package_metadata(packages, cache=LookupCache())
    seconds = time.monotonic() - started

    with capsys.disabled():
        known = sum(1 for card in result.metadata.values() if card.first_published is not None)
        print(f"\n   registry lookup: {len(packages)} packages in {seconds:.1f}s, "
              f"{known} with history, {len(result.unavailable)} unavailable "
              f"(budget {config.REGISTRY_TOTAL_BUDGET_SECONDS}s)")
    assert result.unavailable == []
    assert known >= len(packages) * 0.95   # a few may be removed from the registry
    assert seconds < config.REGISTRY_TOTAL_BUDGET_SECONDS

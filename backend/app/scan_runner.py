# scan_runner.py: runs the whole pipeline for one scan, in the background.
#   fetch (GitHub only) -> read dependencies -> check vulnerabilities (+EPSS) -> malware reports -> package facts
#   -> warning signs -> score -> save
# After each stage it updates the scan's status so the dashboard can show progress.
# Any failure is turned into a friendly message saved on the scan (never a crash trace).
import logging

from app import scan_repository
from app.config import (
    STAGE_CHECKING_VULNERABILITIES,
    STAGE_FETCHING_REPOSITORY,
    STAGE_READING_DEPENDENCIES,
    STAGE_SCORING,
)
from app.database import connect
from app.ingestion.errors import IngestionError
from app.ingestion.file_upload import DependencyFiles
from app.ingestion.github_fetcher import fetch_dependency_files, repository_name
from app.parsing.dependency_resolver import resolve_dependencies
from app.parsing.errors import DependencyParseError
from app.scoring.risk_report import build_risk_report
from app.supply_chain_checks import run_supply_chain_checks
from app.vulnerabilities.epss_finder import add_epss_scores
from app.vulnerabilities.errors import VulnerabilityLookupError
from app.vulnerabilities.vulnerability_finder import find_vulnerabilities

logger = logging.getLogger(__name__)

EPSS_UNAVAILABLE_WARNING = (
    "Exploit-probability data (EPSS) could not be loaded, so these scores use severity (CVSS) only."
)
UNEXPECTED_ERROR_MESSAGE = "Something went wrong on our side while scanning. Please try again."


def run_scan(scan_id: int, uploaded_files: DependencyFiles | None = None, github_url: str | None = None) -> None:
    """Run one scan from start to finish and save the outcome.

    Give either `uploaded_files` (file upload) or `github_url` (clone first).
    Never raises: problems are saved on the scan as status "failed" with a message.
    """
    connection = connect()
    try:
        files = uploaded_files
        if github_url is not None:
            scan_repository.update_stage(connection, scan_id, STAGE_FETCHING_REPOSITORY)
            files = fetch_dependency_files(github_url)

        scan_repository.update_stage(connection, scan_id, STAGE_READING_DEPENDENCIES)
        dependencies = resolve_dependencies(files.package_json_text, files.lockfile_text)
        if github_url is not None:
            dependencies.project_name = repository_name(github_url)  # "owner/repo"

        scan_repository.update_stage(connection, scan_id, STAGE_CHECKING_VULNERABILITIES)
        findings = find_vulnerabilities(dependencies.packages)
        warning = try_to_add_epss_scores(findings)

        checks = run_supply_chain_checks(dependencies.packages, lambda stage: scan_repository.update_stage(connection, scan_id, stage))
        warning = " ".join(note for note in (warning, checks.warning) if note) or None

        scan_repository.update_stage(connection, scan_id, STAGE_SCORING)
        report = build_risk_report(dependencies, findings, checks.flags_by_key, checks.malicious_by_key, checks.checks_by_key)

        scan_repository.save_completed_scan(connection, scan_id, report, findings, warning, signals_checked=True)
    except (IngestionError, DependencyParseError, VulnerabilityLookupError) as error:
        scan_repository.mark_failed(connection, scan_id, str(error))
    except Exception:  # noqa: BLE001 - last safety net; details go to the log, not to the user
        logger.exception("Scan %s crashed", scan_id)
        scan_repository.mark_failed(connection, scan_id, UNEXPECTED_ERROR_MESSAGE)
    finally:
        connection.close()


def try_to_add_epss_scores(findings: dict) -> str | None:
    """Add EPSS scores; if that service is down, carry on without it and return a warning.

    Why carry on: EPSS is a bonus signal. Severity (CVSS) alone is still useful, and
    the user is told clearly that the scores are based on severity only.
    """
    try:
        add_epss_scores(findings)
    except VulnerabilityLookupError:
        return EPSS_UNAVAILABLE_WARNING
    return None

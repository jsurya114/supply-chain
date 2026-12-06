# lockfile_generator.py: when we only have package.json, ask npm to work out the
# full list of exact versions (the lockfile) without downloading any packages.
#
# Why --package-lock-only: npm only talks to the registry and writes package-lock.json.
# Why --ignore-scripts: package.json comes from a stranger, so never run its scripts.
# Why sanitize + fixed registry: a stranger's package.json could point npm at internal
# addresses (SSRF), so npm only ever sees plain registry versions and one fixed registry.
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from app.config import NPM_REGISTRY_URL, NPM_TIMEOUT_SECONDS
from app.parsing.errors import DependencyParseError
from app.parsing.package_json_sanitizer import build_safe_package_json


def generate_lockfile_from_package_json(package_json_text: str) -> str:
    """Run npm in a throwaway folder and return the package-lock.json text it creates.

    Takes: the text of a package.json (untrusted; it is sanitized first).
    Returns: the text of the generated package-lock.json.
    Raises DependencyParseError (friendly message) if a dependency is not a plain
    registry version, npm is missing, times out, or fails.
    The temp folder is always deleted afterwards.
    """
    safe_package_json_text = build_safe_package_json(package_json_text)

    npm_path = shutil.which("npm")
    if npm_path is None:
        raise DependencyParseError(
            "npm is not installed on the server, so a lockfile cannot be generated. "
            "Please upload package-lock.json as well."
        )

    with tempfile.TemporaryDirectory() as temp_folder:
        (Path(temp_folder) / "package.json").write_text(safe_package_json_text, encoding="utf-8")

        try:
            completed = subprocess.run(
                [
                    npm_path,
                    "install",
                    "--package-lock-only",
                    "--ignore-scripts",
                    "--no-audit",
                    "--no-fund",
                    f"--registry={NPM_REGISTRY_URL}",
                ],
                cwd=temp_folder,
                capture_output=True,
                text=True,
                timeout=NPM_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as error:
            raise DependencyParseError(
                f"npm took longer than {NPM_TIMEOUT_SECONDS} seconds to resolve the dependencies. "
                "Try again, or upload package-lock.json."
            ) from error

        if completed.returncode != 0:
            raise DependencyParseError(
                f"npm could not resolve the dependencies in package.json: {explain_npm_error(completed.stderr)}"
            )

        lockfile_path = Path(temp_folder) / "package-lock.json"
        if not lockfile_path.exists():
            raise DependencyParseError("npm finished but did not create a package-lock.json.")
        return lockfile_path.read_text(encoding="utf-8")


def explain_npm_error(error_text: str) -> str:
    """Turn npm's error output into one of our own fixed messages.

    We never pass npm's raw text to the user: it can contain server paths or the
    contents of internal responses. We only read the short error code (like E404)
    and choose a message we wrote ourselves.

    Example: "npm error code E404\n..." -> "a package or version listed was not found in the npm registry."
    """
    code_match = re.search(r"npm error code (E[A-Z0-9_]+)", error_text)
    error_code = code_match.group(1) if code_match else None

    if error_code in ("E404", "ETARGET", "E405"):
        return "a package or version listed was not found in the npm registry."
    if error_code in ("ENOTFOUND", "ETIMEDOUT", "ECONNRESET", "ECONNREFUSED", "EAI_AGAIN"):
        return "the npm registry could not be reached. Please try again in a moment."
    if error_code == "ERESOLVE":
        return "the dependency versions conflict with each other."
    return "npm reported an error (the version ranges may be invalid)."

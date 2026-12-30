# record_case_studies.py: records the real OSV, npm registry and EPSS answers for the case-study fixtures, and the real
# `npm audit` output, so the tests can replay them offline. It needs the internet. Run it only when you want fresh recordings:
#     cd backend && PYTHONPATH=. .venv/bin/python scripts/record_case_studies.py
#
# SAFETY (read tests/case_study_fixtures/README-DO-NOT-INSTALL.md):
#   - Only plain JSON is requested: OSV queries, npm registry metadata documents, the npm downloads API and EPSS scores.
#     No package tarball is ever downloaded. Nothing is installed, imported or run.
#   - `npm audit` runs in a throwaway COPY of the fixture's two files (package.json, package-lock.json). npm audit reads
#     the lockfile and asks the registry for advisories. It installs nothing. (npm install, npm ci and friends are never used.)
# Each run also writes recorded/live-run-<date>.json: what the tool reported with the REAL services on that day.
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path

from app import config
from app.database import create_tables
from scripts.record_registry_fixtures import trim_history
from tests.case_study_support import FIXTURES, RECORDED_FILE, RecordingTransport, ReplayTransport, scan_case, summarise

CASES = ["event-stream", "log4shell-style-npm-analogue", "ua-parser-js-0.7.29", "ua-parser-js-0.8.0", "ua-parser-js-1.0.0"]
if len(sys.argv) > 1:
    CASES = sys.argv[1:]


def run_npm_audit(case_folder: str) -> dict:
    """`npm audit --json` on a throwaway copy of the lockfile. Never an install."""
    with tempfile.TemporaryDirectory() as temporary:
        for name in ("package.json", "package-lock.json"):
            shutil.copy(FIXTURES / case_folder / name, Path(temporary) / name)
        command = ["npm", "audit", "--json"]
        completed = subprocess.run(command, cwd=temporary, capture_output=True, text=True, timeout=180)
        try:
            output = json.loads(completed.stdout)
        except ValueError:
            output = {"unreadable_output": completed.stdout[:2000]}
        version = subprocess.run(["npm", "--version"], capture_output=True, text=True).stdout.strip()
        return {
            "command": " ".join(command), "npm_version": version, "ran_on": date.today().isoformat(),
            "ran_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "exit_code": completed.returncode, "stderr": completed.stderr[:2000], "output": output,
        }


def main() -> None:
    database = Path(tempfile.mkdtemp()) / "case_study_recording.db"
    config.DATABASE_URL = f"sqlite:///{database}"
    create_tables()

    for case in CASES:
        print(f"== {case}")
        recorder = RecordingTransport(trim_registry_history=trim_history)
        live = summarise(scan_case(case, recorder))
        recorded_on = date.today().isoformat()
        folder = FIXTURES / case / "recorded"
        folder.mkdir(exist_ok=True)
        (FIXTURES / case / RECORDED_FILE).write_text(json.dumps({
            "recorded_on": recorded_on,
            "note": "Real OSV, npm registry (trimmed to the fields the parser reads) and EPSS answers. JSON only, no package files.",
            "exchanges": sorted(recorder.exchanges, key=lambda e: (e["method"], e["url"], e["request_body"] or "")),
        }, indent=1) + "\n")
        (folder / f"live-run-{recorded_on}.json").write_text(json.dumps({
            "kind": "LIVE: real OSV, npm registry and EPSS on this day", "ran_on": recorded_on, "result": live,
        }, indent=1) + "\n")

        # Check that replaying the saved answers gives exactly the same result as the live run.
        replay = ReplayTransport(json.loads((FIXTURES / case / RECORDED_FILE).read_text())["exchanges"])
        replayed = summarise(scan_case(case, replay))
        print(f"  requests recorded: {len(recorder.exchanges)}; replay identical to live run: {replayed == live}; misses: {replay.misses}")

        audit = run_npm_audit(case)
        (folder / f"npm-audit-{recorded_on}.json").write_text(json.dumps(audit, indent=1) + "\n")
        print(f"  npm audit exit code {audit['exit_code']}; metadata: {audit['output'].get('metadata', {}).get('vulnerabilities')}")


if __name__ == "__main__":
    main()

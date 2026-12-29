# record_registry_fixtures.py: saves REAL npm registry answers as test fixtures, so the tests can run offline.
# Run it only when you want fresh fixtures (it needs the internet):
#     cd backend && PYTHONPATH=. .venv/bin/python scripts/record_registry_fixtures.py
#
# A full package history can be megabytes. For every version we keep only the fields our parser reads
# (who published it, its install scripts, its repository, whether it has provenance), in the registry's own shape.
# The values are real as of the day recorded; the file notes that day under "_recorded".
import json
import sys
from datetime import date
from pathlib import Path
from urllib.parse import quote

import httpx

from app import config

OUTPUT_FOLDER = Path(__file__).resolve().parents[1] / "tests" / "sample_data" / "registry"
# lodash: healthy and popular. core-js: an install script that runs "node -e". @babel/core: a scoped name with
# provenance. left-pad: old, small and quiet.
PACKAGES = ["lodash", "core-js", "@babel/core", "left-pad"]
UNSCOPED_FOR_BULK_DOWNLOADS = ["lodash", "core-js", "left-pad", "this-package-does-not-exist-chain-inspector-xyz"]
SINGLE_VERSION_DOCUMENT = ("lodash", "4.17.21")


def file_name_for(name: str) -> str:
    return name.lstrip("@").replace("/", "-")


def trim_version(version_document: dict) -> dict:
    """Keep only what the parser reads from one version."""
    trimmed: dict = {}
    if isinstance(version_document.get("_npmUser"), dict):
        trimmed["_npmUser"] = {"name": version_document["_npmUser"].get("name")}
    scripts = version_document.get("scripts")
    if isinstance(scripts, dict):
        trimmed["scripts"] = {key: value for key, value in scripts.items() if key in config.INSTALL_SCRIPT_NAMES}
    if "repository" in version_document:
        trimmed["repository"] = version_document["repository"]
    attestations = (version_document.get("dist") or {}).get("attestations")
    if attestations:
        trimmed["dist"] = {"attestations": {"provenance": attestations.get("provenance")}}
    else:
        trimmed["dist"] = {}
    return trimmed


def trim_history(document: dict) -> dict:
    return {
        "_recorded": {"on": date.today().isoformat(), "note": "Real registry answer, trimmed to the fields the parser reads."},
        "name": document["name"],
        "dist-tags": document.get("dist-tags", {}),
        "time": document.get("time", {}),
        "maintainers": [{"name": person.get("name")} for person in document.get("maintainers", [])],
        "repository": document.get("repository"),
        "versions": {version: trim_version(body) for version, body in document.get("versions", {}).items()},
    }


def save(file_name: str, content: object) -> None:
    path = OUTPUT_FOLDER / file_name
    path.write_text(json.dumps(content, indent=1, sort_keys=True) + "\n")
    print(f"saved {path.name:40} {path.stat().st_size:>8} bytes")


def main() -> None:
    OUTPUT_FOLDER.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=60) as client:
        for name in PACKAGES:
            document = client.get(config.NPM_REGISTRY_URL + quote(name, safe="@")).raise_for_status().json()
            save(f"{file_name_for(name)}.json", trim_history(document))

        name, version = SINGLE_VERSION_DOCUMENT
        version_document = client.get(f"{config.NPM_REGISTRY_URL}{quote(name, safe='@')}/{version}").raise_for_status().json()
        save(f"{file_name_for(name)}-{version}-version.json", trim_version(version_document))

        bulk_url = config.NPM_DOWNLOADS_URL + ",".join(UNSCOPED_FOR_BULK_DOWNLOADS)
        save("downloads-bulk.json", client.get(bulk_url).raise_for_status().json())
        save("downloads-single-lodash.json", client.get(config.NPM_DOWNLOADS_URL + "lodash").raise_for_status().json())
        save("downloads-babel-core.json", client.get(config.NPM_DOWNLOADS_URL + "@babel/core").raise_for_status().json())


if __name__ == "__main__":
    sys.exit(main())

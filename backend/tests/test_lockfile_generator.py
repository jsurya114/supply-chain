# test_lockfile_generator.py: checks npm handling WITHOUT really running npm
# (tests must be fast and work offline), by replacing subprocess.run with a fake.
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.parsing import lockfile_generator
from app.parsing.errors import DependencyParseError


def test_returns_the_lockfile_npm_created(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_npm_run(command, cwd, **kwargs):
        (Path(cwd) / "package-lock.json").write_text('{"packages": {}}')
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(lockfile_generator.shutil, "which", lambda name: "/usr/bin/npm")
    monkeypatch.setattr(lockfile_generator.subprocess, "run", fake_npm_run)

    assert lockfile_generator.generate_lockfile_from_package_json("{}") == '{"packages": {}}'


def test_missing_npm_gives_a_friendly_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lockfile_generator.shutil, "which", lambda name: None)
    with pytest.raises(DependencyParseError, match="npm is not installed"):
        lockfile_generator.generate_lockfile_from_package_json("{}")


def test_npm_failure_gives_our_own_message_not_npms_raw_text(monkeypatch: pytest.MonkeyPatch) -> None:
    def failing_npm_run(command, cwd, **kwargs):
        raw_error = (
            "npm error code E404\nnpm error 404 GET http://10.0.0.5/secret - Not found\n"
            "npm error A complete log of this run can be found in: /home/server/.npm/_logs/x.log\n"
        )
        return SimpleNamespace(returncode=1, stderr=raw_error)

    monkeypatch.setattr(lockfile_generator.shutil, "which", lambda name: "/usr/bin/npm")
    monkeypatch.setattr(lockfile_generator.subprocess, "run", failing_npm_run)

    with pytest.raises(DependencyParseError, match="not found in the npm registry") as error_info:
        lockfile_generator.generate_lockfile_from_package_json("{}")
    assert "10.0.0.5" not in str(error_info.value)
    assert "/home/server" not in str(error_info.value)


def test_npm_only_sees_a_sanitized_package_json_and_the_fixed_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, str] = {}

    def spying_npm_run(command, cwd, **kwargs):
        seen["command"] = " ".join(command)
        seen["package_json"] = (Path(cwd) / "package.json").read_text()
        (Path(cwd) / "package-lock.json").write_text("{}")
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(lockfile_generator.shutil, "which", lambda name: "/usr/bin/npm")
    monkeypatch.setattr(lockfile_generator.subprocess, "run", spying_npm_run)

    lockfile_generator.generate_lockfile_from_package_json(
        '{"dependencies": {"lodash": "^4.17.15"}, "overrides": {"x": "http://10.0.0.5/x.tgz"}, "workspaces": ["../.."]}'
    )
    assert "--registry=https://registry.npmjs.org/" in seen["command"]
    assert "--ignore-scripts" in seen["command"]
    assert "lodash" in seen["package_json"]
    assert "overrides" not in seen["package_json"]
    assert "workspaces" not in seen["package_json"]


def test_dangerous_dependency_is_rejected_before_npm_is_ever_run(monkeypatch: pytest.MonkeyPatch) -> None:
    def npm_must_not_run(*args, **kwargs):
        raise AssertionError("npm must not run for an unsafe package.json")

    monkeypatch.setattr(lockfile_generator.shutil, "which", lambda name: "/usr/bin/npm")
    monkeypatch.setattr(lockfile_generator.subprocess, "run", npm_must_not_run)

    with pytest.raises(DependencyParseError, match="URL, git repo, file or alias"):
        lockfile_generator.generate_lockfile_from_package_json('{"dependencies": {"x": "http://169.254.169.254/a.tgz"}}')


def test_npm_timeout_gives_a_friendly_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def slow_npm_run(command, cwd, **kwargs):
        raise subprocess.TimeoutExpired(cmd=command, timeout=1)

    monkeypatch.setattr(lockfile_generator.shutil, "which", lambda name: "/usr/bin/npm")
    monkeypatch.setattr(lockfile_generator.subprocess, "run", slow_npm_run)

    with pytest.raises(DependencyParseError, match="took longer than"):
        lockfile_generator.generate_lockfile_from_package_json("{}")


def test_temp_folder_is_deleted_afterwards(monkeypatch: pytest.MonkeyPatch) -> None:
    used_folders: list[str] = []

    def fake_npm_run(command, cwd, **kwargs):
        used_folders.append(cwd)
        (Path(cwd) / "package-lock.json").write_text("{}")
        return SimpleNamespace(returncode=0, stderr="")

    monkeypatch.setattr(lockfile_generator.shutil, "which", lambda name: "/usr/bin/npm")
    monkeypatch.setattr(lockfile_generator.subprocess, "run", fake_npm_run)

    lockfile_generator.generate_lockfile_from_package_json("{}")
    assert not Path(used_folders[0]).exists()

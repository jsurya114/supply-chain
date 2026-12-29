# registry_helpers.py: a fake npm registry for the offline tests.
# It answers with the REAL recorded files in tests/sample_data/registry/ (see scripts/record_registry_fixtures.py).
# Every request is written down, so a test can check how many requests were made and which.
import json
import threading
from time import sleep as real_sleep  # taken now, so tests that switch off time.sleep do not affect the fake delay
from collections.abc import Callable
from pathlib import Path
from urllib.parse import unquote

import httpx

from app.models import Package

FIXTURES = Path(__file__).parent / "sample_data" / "registry"

# Which recorded file answers for which package name.
HISTORY_FILES = {"lodash": "lodash.json", "core-js": "core-js.json", "@babel/core": "babel-core.json", "left-pad": "left-pad.json"}


def load_fixture(file_name: str) -> dict:
    return json.loads((FIXTURES / file_name).read_text())


def package(name: str, version: str) -> Package:
    return Package(name=name, version=version, is_direct=True)


class FakeRegistry:
    """A pretend npm registry and downloads API. Use `.client()` to get an httpx client wired to it.

    `override` lets a test take over: a function (request) -> Response, or None to fall back to the recorded answers.
    """

    def __init__(self, override: Callable[[httpx.Request], httpx.Response | None] | None = None, delay: float = 0.0) -> None:
        self.override = override
        self.delay = delay
        self.requests: list[str] = []  # every address asked, in order
        self._lock = threading.Lock()
        self._in_flight = 0
        self.peak_in_flight = 0  # the most requests that were being answered at the same moment
        self._in_flight_by_host: dict[str, int] = {}
        self._peak_by_host: dict[str, int] = {}

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self._answer))

    def peak_in_flight_for(self, host: str) -> int:
        return self._peak_by_host.get(host, 0)

    def history_requests(self) -> list[str]:
        return [address for address in self.requests if "registry.npmjs.org" in address]

    def downloads_requests(self) -> list[str]:
        return [address for address in self.requests if "api.npmjs.org" in address]

    def _answer(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            self.requests.append(str(request.url))
            self._in_flight += 1
            self.peak_in_flight = max(self.peak_in_flight, self._in_flight)
            host = request.url.host
            self._in_flight_by_host[host] = self._in_flight_by_host.get(host, 0) + 1
            self._peak_by_host[host] = max(self._peak_by_host.get(host, 0), self._in_flight_by_host[host])
        try:
            if self.delay:
                real_sleep(self.delay)
            if self.override is not None:
                custom = self.override(request)
                if custom is not None:
                    return custom
            return self._recorded_answer(request)
        finally:
            with self._lock:
                self._in_flight -= 1
                self._in_flight_by_host[request.url.host] -= 1

    def _recorded_answer(self, request: httpx.Request) -> httpx.Response:
        path = unquote(request.url.path).lstrip("/")  # "@babel%2Fcore" arrives as "@babel/core"
        if request.url.host == "api.npmjs.org":
            wanted = path.removeprefix("downloads/point/last-week/")
            if "," in wanted:
                return httpx.Response(200, json=load_fixture("downloads-bulk.json"))
            single_files = {"lodash": "downloads-single-lodash.json", "@babel/core": "downloads-babel-core.json"}
            if wanted in single_files:
                return httpx.Response(200, json=load_fixture(single_files[wanted]))
            return httpx.Response(404, json={"error": f"package {wanted} not found"})

        if path in HISTORY_FILES:
            return httpx.Response(200, json=load_fixture(HISTORY_FILES[path]))
        if path == "lodash/4.17.21":
            return httpx.Response(200, json=load_fixture("lodash-4.17.21-version.json"))
        return httpx.Response(404, json={"error": "Not found"})


def always(status: int, **headers: str) -> Callable[[httpx.Request], httpx.Response]:
    """An override that answers every request with the same HTTP status."""
    return lambda request: httpx.Response(status, headers=headers)

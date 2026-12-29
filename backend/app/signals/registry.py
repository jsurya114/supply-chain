# registry.py: the checkpoint that runs every signal.
#
# Airport analogy: each signal is a scanner machine that checks a bag (the package's metadata) for ONE
# thing and hands back a note (a SignalFlag). The registry runs every machine, throws away badly filled-in
# notes, and carries on if one machine jams. Adding a new machine never means changing the checkpoint.
#
# A signal is just a function:   def my_signal(metadata: PackageMetadata) -> list[SignalFlag]
# and it joins the checkpoint with a decorator:
#
#     @register_signal("new_package", category="health")
#     def new_package(metadata): ...
import logging
from collections.abc import Callable
from dataclasses import dataclass
from math import isfinite

from app import config
from app.models import PackageMetadata, SignalFlag

logger = logging.getLogger(__name__)

SignalFunction = Callable[[PackageMetadata], list[SignalFlag]]


@dataclass(frozen=True)
class RegisteredSignal:
    """A signal function together with the name and group it signed up under."""

    signal_id: str
    category: str
    function: SignalFunction


class SignalRegistry:
    """A list of signals that can be run on a package. The app uses one shared registry (below);
    each test makes its own, so tests never leak into each other."""

    def __init__(self) -> None:
        self._signals: dict[str, RegisteredSignal] = {}

    def register(self, signal_id: str, category: str) -> Callable[[SignalFunction], SignalFunction]:
        """Decorator: sign a signal function up under a unique id and one of config.SIGNAL_CATEGORIES.

        Mistakes raise at start-up (a typo is found at once, not in the middle of a scan).
        """
        if category not in config.SIGNAL_CATEGORIES:
            raise ValueError(f"Unknown signal category {category!r}. Use one of {config.SIGNAL_CATEGORIES}.")
        if signal_id in self._signals:
            raise ValueError(f"A signal called {signal_id!r} is already registered.")

        def sign_up(function: SignalFunction) -> SignalFunction:
            self._signals[signal_id] = RegisteredSignal(signal_id, category, function)
            return function  # unchanged, so a signal can still be called directly in a test

        return sign_up

    def signal_ids(self) -> list[str]:
        """Every registered signal id, in the order they signed up."""
        return list(self._signals)

    def category_of(self, signal_id: str) -> str:
        """Which group a signal belongs to. Example: category_of("typosquat") -> "typosquat". Unknown id -> KeyError."""
        return self._signals[signal_id].category

    def run(self, metadata: PackageMetadata) -> list[SignalFlag]:
        """Run every signal on one package and return all the valid flags they raised.

        One broken signal must never stop a scan, so a signal that crashes, or that returns a bad flag,
        is logged and skipped while the others carry on. (Use run_reporting_failures() to also learn WHICH ones failed.)
        """
        return self.run_reporting_failures(metadata)[0]

    def run_reporting_failures(self, metadata: PackageMetadata) -> tuple[list[SignalFlag], list[str]]:
        """Like run(), but also returns the ids of the signals that crashed, returned the wrong kind of thing, or gave a
        bad flag. A scan marks such a package incomplete: a signal that could not run must never look like "nothing found".

        Example: run_reporting_failures(card) -> ([SignalFlag(...)], ["install_script_dangerous"])
        """
        flags: list[SignalFlag] = []
        failed: list[str] = []
        for registered in self._signals.values():
            try:
                produced = registered.function(metadata)
            except Exception:  # noqa: BLE001 - on purpose: any failure in one signal is contained here
                logger.exception("Signal %r crashed on %s@%s and was skipped.", registered.signal_id, metadata.name, metadata.version)
                failed.append(registered.signal_id)
                continue

            if not isinstance(produced, list):
                logger.warning("Signal %r returned %s instead of a list and was skipped.", registered.signal_id, type(produced).__name__)
                failed.append(registered.signal_id)
                continue

            for flag in produced:
                problem = find_problem(flag, registered.signal_id)
                if problem:
                    logger.warning("Signal %r gave a bad flag (%s) and it was dropped.", registered.signal_id, problem)
                    if registered.signal_id not in failed:
                        failed.append(registered.signal_id)
                    continue
                flags.append(flag)
        return flags, failed


def find_problem(flag: object, signal_id: str) -> str | None:
    """Check one flag. Returns what is wrong with it, or None if it is fine.

    Example: find_problem(SignalFlag("typosquat", 1.5, "..."), "typosquat") -> "points 1.5 is outside 0 to 1"
    """
    if not isinstance(flag, SignalFlag):
        return f"it is a {type(flag).__name__}, not a SignalFlag"
    if flag.signal_id != signal_id:
        return f"its id {flag.signal_id!r} does not match the registered id {signal_id!r}"
    # "not (low <= x <= high)" also catches NaN, which compares false with everything.
    if not isinstance(flag.points, (int, float)) or not isfinite(flag.points) or not (
        config.SIGNAL_MIN_POINTS <= flag.points <= config.SIGNAL_MAX_POINTS
    ):
        return f"points {flag.points!r} is outside {config.SIGNAL_MIN_POINTS:g} to {config.SIGNAL_MAX_POINTS:g}"
    if not isinstance(flag.reason, str) or not flag.reason.strip():
        return "the reason is empty"
    return None


# The registry the app uses. Signal files sign up here; see app/signals/__init__.py.
registry = SignalRegistry()
register_signal = registry.register
run_signals = registry.run
run_signals_reporting_failures = registry.run_reporting_failures

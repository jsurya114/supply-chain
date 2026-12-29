# signals: supply chain warning signs for one package, one small function each (Phase 2).
#   registry.py   the checkpoint: signals sign up with @register_signal and run_signals() runs them all
# Later steps add one file per family of signals. Each file is imported below, which is what makes
# its decorators run and its signals sign up (the "plug-in" part).
from app.signals.registry import SignalRegistry, register_signal, registry, run_signals, run_signals_reporting_failures

from app.signals import health, install_scripts, typosquat  # noqa: E402,F401  (importing them makes their signals sign up)

__all__ = ["SignalRegistry", "register_signal", "registry", "run_signals", "run_signals_reporting_failures"]

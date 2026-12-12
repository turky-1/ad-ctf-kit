#!/usr/bin/env python3
"""
cfg.py — one place that decides WHICH config is loaded.

    AD_CONFIG_PATH=/path/to/profile.py  python3 farm.py     # rehearsal / second event
    python3 farm.py                                         # normal: config.py

Every module imports this instead of importing `config` directly. That matters because the
selection has to be identical in the parent and in every subprocess the kit spawns (watchdog,
validate, harden, the farm's exploit runs). `AD_CONFIG_PATH` lives in the environment, and
children inherit the environment, so one variable switches the whole tree.

This is why the earlier version was deleted: it only applied to autopilot's own process, so
`validate.py` and the watchdog silently read the real config and the rehearsal tested nothing.
A feature that half-applies is worse than no feature.
"""
import os
import importlib.util

_HERE = os.path.dirname(os.path.realpath(__file__))


def _load(path, modname):
    spec = importlib.util.spec_from_file_location(modname, path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"[cfg] cannot load config at {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_alt = os.environ.get("AD_CONFIG_PATH", "").strip()
if _alt:
    _path = _alt if os.path.isabs(_alt) else os.path.join(_HERE, _alt)
    if not os.path.isfile(_path):
        raise SystemExit(f"[cfg] AD_CONFIG_PATH is set but no file exists at {_path}")
    config = _load(_path, "ad_config_profile")
    PROFILE = f"profile:{os.path.basename(_path)}"
    PATH = _path
else:
    PATH = os.path.join(_HERE, "config.py")
    config = _load(PATH, "ad_config")
    PROFILE = "config.py"

# State (flag store, oracle ledger) lives next to the config that is in use, so a rehearsal
# profile can never write into the real event's scoreboard. AD_STATE_DIR overrides everything.
#   real config.py       -> ad/state       (unchanged)
#   range/lab_config.py  -> range/state    (auto-isolated — no env var needed)
STATE_DIR = os.environ.get("AD_STATE_DIR") or os.path.join(os.path.dirname(PATH), "state")

__all__ = ["config", "PROFILE", "PATH", "STATE_DIR"]

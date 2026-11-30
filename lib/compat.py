"""Non-mutating native API checks; version strings are descriptive, not gates."""
from __future__ import annotations

import inspect
import os
import re

from common import ToolError

LATEST_REVIEWED = "2026.11.26-0016-rolling"
REVIEWED_ROLLING = (
    "2026.11.26-0016-rolling", "2026.11.25-0017-rolling",
    "2026.11.22-0018-rolling", "2026.11.21-0016-rolling",
    "2026.11.20-0016-rolling", "2026.11.18-0016-rolling",
    "2026.11.17-0016-rolling", "2026.11.16-0022-rolling",
    "2026.11.15-0018-rolling", "2026.11.14-0016-rolling",
    "2026.11.13-0016-rolling",
)


def version_family(version):
    if re.fullmatch(r"\d{4}\.\d{2}(?:\.\d{2}-\d{4}-rolling)?", version):
        return "rolling" if version.endswith("-rolling") else "stream"
    if "rolling" in version.lower():
        return "rolling"
    return "release/custom"


def accepts(function, *args, **kwargs):
    if not callable(function):
        return False
    try:
        inspect.signature(function).bind(*args, **kwargs)
        return True
    except (TypeError, ValueError):
        return False


def archive_backend(module):
    if accepts(getattr(module, "get_config_tree_revision", None), 0):
        return "module function"
    cls = getattr(module, "ConfigMgmt", None)
    if accepts(cls) and accepts(getattr(cls, "get_config_tree_revision", None), None, 0):
        return "ConfigMgmt method"
    return None


def revision_tree(module, number=0):
    backend = archive_backend(module)
    if backend == "module function":
        return module.get_config_tree_revision(number)
    if backend == "ConfigMgmt method":
        return module.ConfigMgmt().get_config_tree_revision(number)
    raise ToolError("Native archive access is unavailable: expected get_config_tree_revision() or ConfigMgmt.get_config_tree_revision().")


def method_missing(cls, specifications, name):
    missing = []
    for method, args, kwargs in specifications:
        if not accepts(getattr(cls, method, None), None, *args, **kwargs):
            missing.append(name + "." + method)
    return missing


def capability_report(version, config_cls, tree_cls, session_cls, commit_probe,
                      config_mgmt, executable=None):
    """Inspect signatures and executable availability without opening a session."""
    executable = executable or (lambda path: os.path.isfile(path) and os.access(path, os.X_OK))
    read_missing = []
    if not accepts(config_cls):
        read_missing.append("Config constructor")
    read_missing += method_missing(config_cls, [
        ("get_config_dict", ([],), {"effective": True, "get_first_key": True, "no_tag_node_value_mangle": True}),
        ("get_config_tree", (), {"effective": True}),
    ], "Config")
    for name in ("to_json", "to_string"):
        # ConfigTree may be an extension class without Python signatures.
        if not callable(getattr(tree_cls, name, None)):
            read_missing.append("ConfigTree." + name)
    config_missing = read_missing.copy()
    if not accepts(config_cls, session_env={}):
        config_missing.append("Config(session_env=...)")
    config_missing += method_missing(config_cls, [("session_changed", (), {})], "Config")
    if not accepts(session_cls, 12345, app="First30-VyOS"):
        config_missing.append("ConfigSession constructor")
    config_missing += method_missing(session_cls, [
        ("get_session_env", (), {}),
        ("set", (["system", "host-name"], "example"), {}),
        ("delete", (["system", "host-name"],), {}),
        ("commit", (), {}), ("discard", (), {}),
        ("save_config", ("/config/config.boot",), {}),
    ], "ConfigSession")
    if not accepts(commit_probe):
        config_missing.append("commit_in_progress")
    if not executable("/usr/bin/systemctl"):
        config_missing.append("systemctl")
    confirmed_missing = config_missing.copy()
    confirmed_missing += method_missing(session_cls, [("commit_confirm", (), {"minutes": 3})], "ConfigSession")
    if not executable("/usr/bin/config-mgmt"):
        confirmed_missing.append("config-mgmt executable")
    backend = archive_backend(config_mgmt)
    if backend is None:
        confirmed_missing.append("native revision archive API")
    cls = getattr(config_mgmt, "ConfigMgmt", None)
    confirmed_missing += method_missing(cls, [("confirm", (), {}), ("revert_soft", (), {})], "ConfigMgmt")
    service_missing = config_missing.copy()
    if not executable("/opt/vyatta/bin/vyatta-op-cmd-wrapper"):
        service_missing.append("native operational command wrapper")
    session_missing = config_missing.copy()
    if not executable("/usr/bin/loginctl"):
        session_missing.append("loginctl")
    def result(missing):
        missing = sorted(set(missing))
        return {"available": not missing, "missing": missing}
    return {"policy": "Native API/command checks; no exact version restriction",
            "reported_version": version, "version_family": version_family(version),
            "latest_reviewed_rolling": LATEST_REVIEWED,
            "reviewed_rolling_builds": len(REVIEWED_ROLLING),
            "archive_backend": backend or "unavailable",
            "read_configuration": result(read_missing),
            "configuration_changes": result(config_missing),
            "management_trials": result(confirmed_missing),
            "service_restart": result(service_missing),
            "session_termination": result(session_missing),
            "reboot": result(config_missing)}

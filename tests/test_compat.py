"""Offline native-API contract checks and cross-build compatibility behavior."""
from __future__ import annotations

import inspect
import json
import sys
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from common import TARGET, ToolError
from compat import (LATEST_REVIEWED, REVIEWED_ROLLING, archive_backend,
                    capability_report, revision_tree, version_family)
from native import Native
import test_native as native_fixture

FIXTURE = json.loads((Path(__file__).parent / "fixtures/upstream-contracts.json").read_text())


def contract_class(name, methods):
    namespace = {}
    for method, params in methods.items():
        def placeholder(*args, **kwargs):
            raise AssertionError("A capability probe must not open a configuration session or run an operation")
        parameters = []
        for p in params:
            kind = getattr(inspect.Parameter, p["kind"])
            default = inspect.Parameter.empty
            if not p["required"] and kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
                default = None
            parameters.append(inspect.Parameter(p["name"], kind, default=default))
        placeholder.__signature__ = inspect.Signature(parameters)
        namespace[method] = placeholder
    return type(name, (), namespace)


def profile_report(version, legacy=False, missing=None):
    api = FIXTURE["python_api_contracts"]
    config = contract_class("Config", api["Config"])
    session = contract_class("ConfigSession", api["ConfigSession"])
    mgmt = contract_class("ConfigMgmt", api["ConfigMgmt"])
    tree = type("ConfigTree", (), {"to_json": lambda self: "{}", "to_string": lambda self: ""})
    module = SimpleNamespace(ConfigMgmt=mgmt)
    if not legacy:
        module.get_config_tree_revision = lambda revision: None
    if missing:
        setattr(session, missing, None)
    return capability_report(version, config, tree, session, lambda: False, module,
                             executable=lambda path: True)


class APIContracts(unittest.TestCase):
    def test_current_and_ten_preceding_profiles_have_expected_interfaces(self):
        self.assertEqual(len(FIXTURE["profiles"]), 11)
        self.assertEqual(tuple(p["build"] for p in FIXTURE["profiles"]), REVIEWED_ROLLING)
        self.assertEqual(FIXTURE["profiles"][0]["build"], LATEST_REVIEWED)
        for profile in FIXTURE["profiles"]:
            with self.subTest(build=profile["build"]):
                for path in ("python/vyos/config.py", "python/vyos/configsession.py", "python/vyos/config_mgmt.py", "src/op_mode/restart.py"):
                    # These inspected source files are byte-identical across the 11 snapshots.
                    self.assertEqual(profile["files"][path], FIXTURE["profiles"][0]["files"][path])
                report = profile_report(profile["build"])
                self.assertTrue(report["configuration_changes"]["available"])
                self.assertTrue(report["management_trials"]["available"])
    def test_stream_2026_03_accepts_compatible_contract(self):
        report = profile_report("2026.03", legacy=True)
        self.assertEqual(report["version_family"], "stream")
        self.assertTrue(report["configuration_changes"]["available"])
        self.assertTrue(report["management_trials"]["available"])
        self.assertEqual(report["archive_backend"], "ConfigMgmt method")
    def test_future_label_uses_capabilities(self):
        self.assertTrue(profile_report("2027.01.01-0001-rolling")["configuration_changes"]["available"])
    def test_missing_commit_blocks_changes_but_not_read_contract(self):
        report = profile_report("2026.03", missing="commit")
        self.assertTrue(report["read_configuration"]["available"])
        self.assertFalse(report["configuration_changes"]["available"])
        self.assertIn("ConfigSession.commit", report["configuration_changes"]["missing"])
    def test_missing_confirmed_commit_only_blocks_management(self):
        report = profile_report("2026.03", missing="commit_confirm")
        self.assertTrue(report["configuration_changes"]["available"])
        self.assertFalse(report["management_trials"]["available"])
    def test_changed_commit_confirm_signature_refuses_management(self):
        api = FIXTURE["python_api_contracts"]
        config = contract_class("Config", api["Config"])
        session = contract_class("ConfigSession", api["ConfigSession"])
        session.commit_confirm = lambda self, unknown_parameter: None
        tree = type("Tree", (), {"to_json": lambda self: "{}", "to_string": lambda self: ""})
        mgmt = contract_class("ConfigMgmt", api["ConfigMgmt"])
        report = capability_report("2026.03", config, tree, session, lambda: False,
                                   SimpleNamespace(ConfigMgmt=mgmt), executable=lambda p: True)
        self.assertTrue(report["configuration_changes"]["available"])
        self.assertFalse(report["management_trials"]["available"])
    def test_missing_configuration_session_preserves_read_report(self):
        api = FIXTURE["python_api_contracts"]
        config = contract_class("Config", api["Config"])
        tree = type("Tree", (), {"to_json": lambda self: "{}", "to_string": lambda self: ""})
        report = capability_report("2026.03", config, tree, None, None, None, executable=lambda p: True)
        self.assertTrue(report["read_configuration"]["available"])
        self.assertFalse(report["configuration_changes"]["available"])
    def test_missing_optional_executables_are_reported_per_feature(self):
        api = FIXTURE["python_api_contracts"]
        config = contract_class("Config", api["Config"])
        session = contract_class("ConfigSession", api["ConfigSession"])
        tree = type("Tree", (), {"to_json": lambda self: "{}", "to_string": lambda self: ""})
        mgmt = contract_class("ConfigMgmt", api["ConfigMgmt"])
        report = capability_report("2026.03", config, tree, session, lambda: False,
                                   SimpleNamespace(ConfigMgmt=mgmt), executable=lambda p: p == "/usr/bin/systemctl")
        self.assertTrue(report["configuration_changes"]["available"])
        self.assertFalse(report["management_trials"]["available"])
        self.assertFalse(report["service_restart"]["available"])
        self.assertFalse(report["session_termination"]["available"])
    def test_archive_module_function_preferred(self):
        class Legacy:
            def get_config_tree_revision(self, number): return "legacy"
        module = SimpleNamespace(ConfigMgmt=Legacy, get_config_tree_revision=lambda number: ("module", number))
        self.assertEqual(archive_backend(module), "module function")
        self.assertEqual(revision_tree(module, 0), ("module", 0))
    def test_archive_class_method_fallback(self):
        class Legacy:
            def get_config_tree_revision(self, number): return ("class", number)
        module = SimpleNamespace(ConfigMgmt=Legacy)
        self.assertEqual(revision_tree(module, 0), ("class", 0))
    def test_missing_archive_api_fails_explicitly(self):
        with self.assertRaises(ToolError): revision_tree(SimpleNamespace(), 0)
    def test_version_families_are_informational(self):
        self.assertEqual(version_family("2026.03"), "stream")
        self.assertEqual(version_family(TARGET), "rolling")
        self.assertEqual(version_family("1.5.0"), "release/custom")


class CrossBuildTransactions(unittest.TestCase):
    setUp = native_fixture.NativeAdapter.setUp
    changes = native_fixture.NativeAdapter.changes
    # Reuse the real Native.change transaction fixture for each reviewed label.
    def test_commit_save_for_current_ten_prior_and_stream(self):
        for version in REVIEWED_ROLLING + ("2026.03",):
            with self.subTest(version=version):
                self.setUp()
                self.native.version = version
                self.native.change(self.active.copy(), self.changes(), save=True)
                self.assertEqual(self.calls, ["setup", "set", "commit", "save", "discard"])
                self.assertEqual(self.active, self.saved)
    def test_confirmed_commit_for_current_ten_prior_and_stream(self):
        for version in REVIEWED_ROLLING + ("2026.03",):
            with self.subTest(version=version):
                self.setUp()
                self.native.version = version
                self.native.change(self.active.copy(), self.changes(), minutes=3)
                self.assertEqual(self.calls, ["setup", "set", "commit_confirm", "commit", "discard"])
                self.assertTrue(self.armed)
                self.assertNotEqual(self.active, self.saved)
    def test_stream_missing_api_refuses_before_session_creation(self):
        self.native.version = "2026.03"
        self.native.ConfigSession.commit = None
        with self.assertRaises(ToolError): self.native.change(self.active.copy(), self.changes(), save=True)
        self.assertEqual(self.calls, [])


class ServiceVariants(unittest.TestCase):
    def host(self, units):
        host = Native.__new__(Native)
        def run(args, **kwargs):
            unit = args[2]
            canonical = units.get(unit)
            body = f"Id={canonical}\nLoadState=loaded\nActiveState=active\n" if canonical else "LoadState=not-found\nActiveState=inactive\n"
            return SimpleNamespace(returncode=0, stdout=body)
        host.run = run
        return host
    def test_older_kea_unit_is_detected(self):
        host = self.host({"kea-dhcp4-server.service": "kea-dhcp4-server.service"})
        row = host.service_status({"service": {"dhcp-server": {}}})[0]
        self.assertEqual(row["unit"], "kea-dhcp4-server.service")
        self.assertTrue(row["loaded"])
    def test_current_kea_unit_is_detected(self):
        host = self.host({"isc-kea-dhcp4-server.service": "isc-kea-dhcp4-server.service"})
        row = host.service_status({"service": {"dhcp-server": {}}})[0]
        self.assertEqual(row["unit"], "isc-kea-dhcp4-server.service")
        self.assertTrue(row["loaded"])
    def test_ssh_aliases_share_one_canonical_unit(self):
        host = self.host({"ssh.service": "ssh.service", "sshd.service": "ssh.service"})
        row = host.service_status({"service": {"ssh": {}}})[0]
        self.assertTrue(row["loaded"])
        self.assertFalse(row["ambiguous"])
    def test_distinct_loaded_units_are_ambiguous(self):
        host = self.host({"isc-kea-dhcp4-server.service": "isc-kea-dhcp4-server.service", "kea-dhcp4-server.service": "kea-dhcp4-server.service"})
        row = host.service_status({"service": {"dhcp-server": {}}})[0]
        self.assertFalse(row["loaded"])
        self.assertTrue(row["ambiguous"])
    def test_unloaded_unit_does_not_claim_compatibility(self):
        host = self.host({})
        row = host.service_status({"service": {"dhcp-server": {}}})[0]
        self.assertFalse(row["loaded"])


if __name__ == "__main__": unittest.main(verbosity=2)

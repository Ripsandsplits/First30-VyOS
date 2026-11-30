"""Behavior tests with a simulated router. No real users, rules, or services change."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

LIB = Path(__file__).resolve().parents[1] / "lib"
sys.path.insert(0, str(LIB))
from common import Passwords, Presentation, Store, TARGET, ToolError, digest
from native import Native, apply_changes
from toolkit import App, account_records, endpoint, key_records, management_plan, parser, secret, policy_records

HASHER = Passwords()
DEFAULT_HASH = HASHER.crypt("vyos", "$6$rounds=1000$fixture$")
OTHER_HASH = HASHER.crypt("A different password 36!", "$6$rounds=1000$fixture2$")


def baseline():
    return {"system": {"host-name": "vyos-lab", "login": {"user": {
        "vyos": {"authentication": {"encrypted-password": DEFAULT_HASH}},
        "operator": {"operator": {"group": ["read-only"]},
                     "authentication": {"encrypted-password": OTHER_HASH}},
        "keyonly": {"authentication": {"public-keys": {}}},
    }}, "config-management": {"commit-confirm": {"action": "reload"}, "commit-revisions": "10"}},
        "interfaces": {"ethernet": {"eth0": {"address": ["198.51.100.2/24"]},
                                      "eth1": {"address": ["192.0.2.1/24"]}}},
        "service": {"ssh": {"port": "22"}, "dns": {"forwarding": {"listen-address": ["192.0.2.1"]}}},
        "firewall": {"ipv4": {"input": {"filter": {"rule": {"10": {"action": "accept", "protocol": "icmp"}},
                                                    "default-action": "drop"}}}},
        "nat": {"source": {"rule": {"100": {"outbound-interface": {"name": "eth0"}, "translation": {"address": "masquerade"}}}}}}


class FakeNative:
    check_mutation = Native.check_mutation

    def __init__(self):
        self.version, self.boot_id = TARGET, "fixture-boot"
        self.config = baseline()
        self.saved = copy.deepcopy(self.config)
        self.archived = copy.deepcopy(self.config)
        self.commit_in_progress = lambda: False
        self.available = {name: True for name in ("read_configuration", "configuration_changes",
            "management_trials", "service_restart", "session_termination", "reboot")}
        self.events = []
        self.native_timer = {"active": False, "identity": "", "entered": "0"}
        self.users = [
            {"name": "vyos", "uid": 1000, "groups": ["users", "sudo", "vyattacfg"], "shell": "/bin/vbash", "hash": DEFAULT_HASH, "locked": False, "expired": False, "home": "/home/vyos"},
            {"name": "operator", "uid": 1001, "groups": ["users"], "shell": "/bin/vbash", "hash": OTHER_HASH, "locked": False, "expired": False, "home": "/home/operator"},
            {"name": "root", "uid": 0, "groups": ["root"], "shell": "/bin/bash", "hash": "!", "locked": True, "expired": False, "home": "/root"},
            {"name": "keyonly", "uid": 1002, "groups": ["sudo"], "shell": "/bin/vbash", "hash": "!", "locked": True, "expired": False, "home": "/home/keyonly"},
        ]
        self.session_rows = [
            {"id": "1", "user": "vyos", "tty": "pts/0", "remote": True, "source": "192.0.2.10", "current": True,
             "fingerprint": "original", "connection": "192.0.2.10 50000 192.0.2.1 22"},
            {"id": "2", "user": "operator", "tty": "pts/1", "remote": True, "source": "192.0.2.20", "current": False,
             "fingerprint": "other", "connection": None},
        ]

    def read_active(self): return copy.deepcopy(self.config)
    def active_text(self): return "// fixture running config\n" + json.dumps(self.config)
    def boot_bytes(self): return json.dumps(self.saved).encode()
    def shadow_bytes(self): return "\n".join(u["name"] + ":" + u["hash"] for u in self.users).encode()
    def boot_digest(self): return digest(self.saved)
    def archive_digest(self): return digest(self.archived)
    def active_tree_digest(self): return digest(self.config)
    def timer(self): return self.native_timer.copy()
    def compatibility(self):
        return {name: {"available": available, "missing": [] if available else ["fixture missing API"]}
                for name, available in self.available.items()}
    def require(self, feature):
        if not self.available[feature]:
            raise ToolError("Missing native capability: " + feature)
    def saved_matches_active(self): return self.config == self.saved
    def os_accounts(self): return copy.deepcopy(self.users)
    def sessions(self): return copy.deepcopy(self.session_rows)
    def interface_names(self): return {"eth0", "eth1", "lo"}
    def network(self): return {"interfaces": [{"name": "eth1", "address": "192.0.2.1/24"}], "listeners": ["tcp LISTEN 192.0.2.1:22"]}
    def persistence_files(self): return [{"path": "/config/scripts/vyos-postconfig-bootup.script", "owner_uid": 0, "mode": "0o755", "sha256": "fixture"}]

    def change(self, before, changes, save=False, minutes=None):
        self.check_mutation(before)
        if before != self.config or not self.saved_matches_active():
            raise ToolError("fixture stale/unsaved config")
        self.events.append(("change", copy.deepcopy(changes), save, minutes))
        self.config = apply_changes(before, changes)
        for user in self.users:
            stored = self.config["system"]["login"]["user"].get(user["name"], {}).get("authentication", {}).get("encrypted-password")
            if stored is not None:
                user["hash"] = stored
        if minutes:
            self.native_timer = {"active": True, "identity": "a" * 32, "entered": "1000"}
        else:
            self.archived = copy.deepcopy(self.config)
        if save:
            self.saved = copy.deepcopy(self.config)
        return self.read_active()

    def service_status(self, configuration):
        return [{"key": "ssh", "configured": True, "loaded": True,
                 "unit": "ssh.service", "status": "active", "vrf": "default"}]
    def restart(self, key, configuration):
        self.events.append(("restart", key))
        return self.service_status(configuration)[0]
    def terminate(self, selected):
        if selected["current"]:
            raise ToolError("protected")
        self.events.append(("terminate", selected["id"]))
        self.session_rows = [s for s in self.session_rows if s["fingerprint"] != selected["fingerprint"]]
    def confirm(self):
        self.events.append(("confirm",))
        self.native_timer["active"] = False
        self.archived = copy.deepcopy(self.config)
    def save(self, expected):
        if digest(self.config) != expected:
            raise ToolError("stale before save")
        self.events.append(("save",))
        self.saved = copy.deepcopy(self.config)
    def revert(self):
        self.events.append(("revert",))
        self.config = copy.deepcopy(self.archived)
    def reboot(self): self.events.append(("reboot",))


class AppCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = Store(Path(self.directory.name) / "state")
        self.host = FakeNative()
        self.secrets = []
        self.app = App(self.host, self.store, get_secret=lambda prompt: self.secrets.pop(0))
    def call(self, text): return self.app.invoke(text.split())
    def all_reports(self): return "\n".join(self.store.read(r["file"]).decode() for r in self.store.logs())
    def stage(self): return self.call("management-stage --interface eth1 --allow 192.0.2.10/32 --ports 22,443 --minutes 3 --console-ready --apply")
    def fresh_session(self, new_connection=True):
        self.host.session_rows[0].update(id="3", fingerprint="fresh",
            connection="192.0.2.10 51000 192.0.2.1 22" if new_connection else "192.0.2.10 50000 192.0.2.1 22")


class Accounts(AppCase):
    def test_default_match_and_os_only_root(self):
        rows = {r["name"]: r for r in self.app.accounts()}
        self.assertTrue(rows["vyos"]["known_default"])
        self.assertTrue(rows["vyos"]["rotation_eligible"])
        self.assertFalse(rows["root"]["rotation_eligible"])
        self.assertFalse(rows["operator"]["rotation_eligible"])
        self.assertFalse(rows["keyonly"]["rotation_eligible"])
    def test_operator_retaining_sudo_is_privileged(self):
        self.host.users[1]["groups"].append("sudo")
        row = next(r for r in self.app.accounts() if r["name"] == "operator")
        self.assertTrue(row["rotation_eligible"])
    def test_disabled_account_excluded(self):
        self.host.config["system"]["login"]["user"]["vyos"]["disable"] = {}
        self.assertFalse(self.app.accounts()[-1]["rotation_eligible"])
    def test_locked_account_excluded(self):
        self.host.users[0]["locked"] = True
        self.assertEqual(self.call("rotate")["selected_accounts"], [])
    def test_expired_account_excluded(self):
        self.host.users[0]["expired"] = True
        self.assertEqual(self.call("rotate")["selected_accounts"], [])
    def test_os_hash_mismatch_excluded(self):
        self.host.users[0]["hash"] = OTHER_HASH
        self.assertEqual(self.call("rotate")["selected_accounts"], [])
    def test_explicit_os_only_root_refused(self):
        with self.assertRaises(ToolError): self.call("rotate --user root --apply")
    def test_unknown_user_refused(self):
        with self.assertRaises(ToolError): self.call("rotate --user missing")
    def test_preview_changes_no_credentials(self):
        self.call("rotate --defaults-only")
        self.assertEqual(self.host.events, [])
    def test_custom_default_is_memory_only_and_additive(self):
        value = "Initial supplied value 427!"
        self.host.config["system"]["login"]["user"]["vyos"]["authentication"]["encrypted-password"] = HASHER.crypt(value, "$6$rounds=1000$provided$")
        self.host.users[0]["hash"] = self.host.config["system"]["login"]["user"]["vyos"]["authentication"]["encrypted-password"]
        self.host.saved = copy.deepcopy(self.host.config)
        self.assertFalse(next(r for r in self.app.accounts() if r["name"] == "vyos")["known_default"])
        self.secrets.extend([value, value])
        self.app.set_default()
        report = self.call("audit")
        self.assertTrue(next(r for r in report["accounts"] if r["name"] == "vyos")["known_default"])
        self.assertNotIn(value, self.all_reports())
        self.app.provided = None
        self.assertFalse(next(r for r in self.app.accounts() if r["name"] == "vyos")["known_default"])
    def test_default_mismatch_retains_previous(self):
        self.app.provided = "keep"
        self.secrets.extend(["one", "two"])
        with self.assertRaises(ToolError): self.app.set_default()
        self.assertEqual(self.app.provided, "keep")
    def test_empty_default_retains_previous(self):
        self.app.provided = "keep"
        self.secrets.extend(["", ""])
        with self.assertRaises(ToolError): self.app.set_default()
        self.assertEqual(self.app.provided, "keep")
    def test_rotation_commits_and_saves_only_password_field(self):
        before = copy.deepcopy(self.host.config)
        password = "A new strong passphrase 927!"
        self.secrets.extend([password, password])
        result = self.call("rotate --defaults-only --apply")
        changed = self.host.config["system"]["login"]["user"]["vyos"]["authentication"]["encrypted-password"]
        expected = apply_changes(before, [("set", ["system", "login", "user", "vyos", "authentication", "encrypted-password"], changed)])
        self.assertEqual(expected, self.host.config)
        self.assertEqual(self.host.config, self.host.saved)
        self.assertTrue(HASHER.matches(password, changed))
        self.assertNotIn(password, json.dumps(result) + self.all_reports())
        self.assertNotIn(changed, self.all_reports())
    def test_bad_confirmation_commits_nothing(self):
        self.secrets.extend(["Longer password A12!", "Longer password B12!"])
        with self.assertRaises(ToolError): self.call("rotate --apply")
        self.assertEqual(self.host.events, [])
    def test_reusing_old_password_refused(self):
        self.secrets.extend(["vyos", "vyos"])
        with self.assertRaises(ToolError): self.call("rotate --apply")
        self.assertEqual(self.host.events, [])
    def test_weak_length_refused(self):
        self.secrets.extend(["short", "short"])
        with self.assertRaises(ToolError): self.call("rotate --apply")
        self.assertEqual(self.host.events, [])
    def test_unsaved_changes_not_persisted_incidentally(self):
        self.host.config["system"]["host-name"] = "unsaved"
        with self.assertRaises(ToolError): self.call("rotate --apply")
        self.assertEqual(self.host.events, [])
    def test_partial_native_failure_journal_has_no_hash_or_password(self):
        password = "A new strong passphrase 927!"
        self.secrets.extend([password, password])
        self.host.change = lambda *args, **kw: (_ for _ in ()).throw(ToolError("Native transaction failed"))
        with self.assertRaises(ToolError): self.call("rotate --apply")
        self.assertNotIn(password, self.all_reports())
        self.assertNotIn("$6$", self.all_reports())
        self.assertIn("password-rotation-needs-review", self.all_reports())


class Management(AppCase):
    def test_preview_changes_no_configuration_or_pending_state(self):
        self.call("management-stage --interface eth1 --allow 192.0.2.10")
        self.assertEqual(self.host.events, [])
        self.assertIsNone(self.store.load("management.json"))
    def test_apply_requires_console(self):
        with self.assertRaises(ToolError): self.call("management-stage --interface eth1 --allow 192.0.2.10 --apply")
    def test_apply_requires_reload_recovery(self):
        del self.host.config["system"]["config-management"]["commit-confirm"]
        with self.assertRaises(ToolError): self.stage()
        self.assertEqual(self.host.events, [])
    def test_rollback_mode_is_explicit_committed_saved(self):
        del self.host.config["system"]["config-management"]
        self.host.saved = copy.deepcopy(self.host.config)
        self.call("rollback-mode")
        self.assertEqual(self.host.events, [])
        self.call("rollback-mode --console-ready --apply")
        self.assertEqual(self.host.config["system"]["config-management"]["commit-confirm"]["action"], "reload")
        self.assertEqual(self.host.config, self.host.saved)
    def test_stage_enforces_both_families_and_keeps_saved_baseline(self):
        before = copy.deepcopy(self.host.config)
        result = self.stage()
        token = result["token"]
        self.assertTrue(self.host.timer()["active"])
        self.assertEqual(self.host.saved, before)
        self.assertEqual(self.host.config["nat"], before["nat"])
        v4 = self.host.config["firewall"]["ipv4"]
        self.assertEqual(v4["input"]["filter"]["rule"]["10"], before["firewall"]["ipv4"]["input"]["filter"]["rule"]["10"])
        self.assertEqual(v4["name"]["F30_" + token + "_4"]["rule"]["10"]["action"], "return")
        v6 = self.host.config["firewall"]["ipv6"]
        self.assertEqual(v6["name"]["F30_" + token + "_6"]["default-action"], "drop")
        self.assertNotIn("rule", v6["name"]["F30_" + token + "_6"])
    def test_reuses_existing_rule_number_never(self):
        self.host.config["firewall"]["ipv4"]["input"]["filter"]["rule"]["1"] = {"action": "drop"}
        with self.assertRaises(ToolError): self.stage()
        self.assertEqual(self.host.events, [])
    def test_another_native_trial_refused(self):
        self.host.native_timer["active"] = True
        with self.assertRaises(ToolError): self.stage()
    def test_trial_blocks_other_mutating_commands(self):
        self.stage()
        for command in ("rotate --apply", "service-restart --service ssh --apply", "sessions-kill --others --apply", "reboot --console-ready --apply"):
            with self.subTest(command=command), self.assertRaises(ToolError): self.call(command)
    def test_same_login_cannot_confirm(self):
        token = self.stage()["token"]
        with self.assertRaises(ToolError): self.call(f"management-confirm --token {token} --access-tested --apply")
        self.assertTrue(self.host.timer()["active"])
    def test_new_session_on_same_ssh_connection_cannot_confirm(self):
        token = self.stage()["token"]
        self.fresh_session(new_connection=False)
        with self.assertRaises(ToolError): self.call(f"management-confirm --token {token} --access-tested --apply")
    def test_fresh_login_confirms_and_saves(self):
        token = self.stage()["token"]
        self.fresh_session()
        self.call(f"management-confirm --token {token} --access-tested --apply")
        self.assertFalse(self.host.timer()["active"])
        self.assertEqual(self.host.config, self.host.saved)
        self.assertEqual(self.store.load("management.json")["phase"], "confirmed")
    def test_console_cannot_confirm_remotely_staged_trial(self):
        token = self.stage()["token"]
        self.fresh_session()
        self.host.session_rows[0]["remote"] = False
        with self.assertRaises(ToolError): self.call(f"management-confirm --token {token} --access-tested --apply")
    def test_missing_access_assertion_cannot_confirm(self):
        token = self.stage()["token"]
        self.fresh_session()
        with self.assertRaises(ToolError): self.call(f"management-confirm --token {token} --apply")
    def test_expired_deadline_cannot_confirm(self):
        token = self.stage()["token"]
        self.fresh_session()
        state = self.store.load("management.json")
        state["deadline_monotonic"] = time.monotonic() - 1
        self.store.json("management.json", state)
        with self.assertRaises(ToolError): self.call(f"management-confirm --token {token} --access-tested --apply")
    def test_wrong_token_refused(self):
        self.stage()
        with self.assertRaises(ToolError): self.call("management-confirm --token wrong --access-tested --apply")
    def test_external_running_config_edit_refused(self):
        token = self.stage()["token"]
        self.host.config["system"]["host-name"] = "other-admin"
        with self.assertRaises(ToolError): self.call(f"management-rollback --token {token} --apply")
    def test_external_saved_config_edit_refused(self):
        token = self.stage()["token"]
        self.host.saved["system"]["host-name"] = "other-admin"
        with self.assertRaises(ToolError): self.call(f"management-rollback --token {token} --apply")
    def test_archive_edit_refused(self):
        token = self.stage()["token"]
        self.host.archived["system"]["host-name"] = "other-admin"
        with self.assertRaises(ToolError): self.call(f"management-rollback --token {token} --apply")
    def test_timer_identity_change_refused(self):
        token = self.stage()["token"]
        self.host.native_timer["identity"] = "b" * 32
        with self.assertRaises(ToolError): self.call(f"management-rollback --token {token} --apply")
    def test_reboot_identity_change_refused(self):
        token = self.stage()["token"]
        self.host.boot_id = "new-boot"
        with self.assertRaises(ToolError): self.call(f"management-rollback --token {token} --apply")
    def test_native_expiry_is_observed_as_rollback(self):
        self.stage()
        self.host.config = copy.deepcopy(self.host.archived)
        self.host.native_timer["active"] = False
        status = self.call("management-status")
        self.assertEqual(status["management"]["phase"], "rolled-back")
    def test_explicit_rollback_restores_baseline_without_saving_trial(self):
        original = copy.deepcopy(self.host.config)
        token = self.stage()["token"]
        self.call(f"management-rollback --token {token} --apply")
        self.assertEqual(self.host.config, original)
        self.assertEqual(self.host.saved, original)
        self.assertFalse(self.host.timer()["active"])
    def test_save_failure_can_be_recovered_after_confirmation(self):
        token = self.stage()["token"]
        self.fresh_session()
        actual_save = self.host.save
        self.host.save = lambda expected: (_ for _ in ()).throw(ToolError("save failed"))
        with self.assertRaises(ToolError): self.call(f"management-confirm --token {token} --access-tested --apply")
        self.assertEqual(self.store.load("management.json")["phase"], "confirmed-unsaved")
        self.host.save = actual_save
        self.call(f"management-confirm --token {token} --apply")
        self.assertEqual(self.host.saved, self.host.config)
    def test_no_recorded_timer_identity_is_refused(self):
        token = self.stage()["token"]
        state = self.store.load("management.json")
        del state["timer"]
        self.store.json("management.json", state)
        with self.assertRaises(ToolError): self.call(f"management-rollback --token {token} --apply")


class Plans(unittest.TestCase):
    def plan(self, **options):
        values = dict(configuration=baseline(), interface_names={"eth0", "eth1", "lo"},
                      interfaces=["eth1"], allowed=["192.0.2.10/32"], ports="22,443", token="012345abcdef")
        values.update(options)
        return management_plan(**values)
    def test_port_source_normalization(self):
        plan = self.plan(ports="443,22,443", allowed=["192.0.2.17/24", "2001:db8::10/128"])
        self.assertEqual(plan["tcp_ports"], [22, 443])
        self.assertEqual(plan["allow_sources"], ["192.0.2.0/24", "2001:db8::10/128"])
    def test_invalid_source_inputs(self):
        for value in ("0.0.0.0/0", "::/0", "0.0.0.0/32", "224.0.0.1", "invalid", "$(touch /tmp/oops)"):
            with self.subTest(value=value), self.assertRaises(ToolError): self.plan(allowed=[value])
    def test_invalid_ports(self):
        for value in ("", "0", "65536", "22;reboot", "22,", "ssh"):
            with self.subTest(value=value), self.assertRaises(ToolError): self.plan(ports=value)
    def test_invalid_interfaces(self):
        for value in ("lo", "eth*", "missing", "eth1;reboot"):
            with self.subTest(value=value), self.assertRaises(ToolError): self.plan(interfaces=[value])
    def test_unsupported_topologies(self):
        for section in ("vrf", "vpp", "zone-policy"):
            cfg = baseline(); cfg[section] = {"example": {}}
            with self.subTest(section=section), self.assertRaises(ToolError): self.plan(configuration=cfg)
    def test_head_room_for_all_interfaces(self):
        cfg = baseline()
        cfg["firewall"]["ipv4"]["input"]["filter"]["rule"] = {"2": {"action": "drop"}}
        with self.assertRaises(ToolError): self.plan(configuration=cfg, interfaces=["eth0", "eth1"])
    def test_two_families_use_only_selected_tcp_ports_and_interfaces(self):
        result = apply_changes(baseline(), self.plan()["changes"])
        for family in ("ipv4", "ipv6"):
            rule = result["firewall"][family]["input"]["filter"]["rule"]["1"]
            self.assertEqual(rule["protocol"], "tcp")
            self.assertEqual(rule["destination"]["port"], "22,443")
            self.assertEqual(rule["inbound-interface"]["name"], "eth1")
    def test_endpoint_parser(self):
        self.assertEqual(endpoint("192.0.2.1:443"), ("192.0.2.1", 443))
        self.assertEqual(endpoint("[2001:db8::1]:22"), ("2001:db8::1", 22))
    def test_endpoint_invalid(self):
        for value in ("example.com:22", "192.0.2.1:0", "::1", "[::1]", "192.0.2.1:70000"):
            with self.subTest(value=value), self.assertRaises(ToolError): endpoint(value)
    def test_policy_inventory_has_rules_and_nat_without_credentials(self):
        result = policy_records(baseline())
        self.assertEqual(result["configured_firewall_rules"][1]["rule"], "10")
        self.assertEqual(result["configured_nat_rules"][0]["rule"], "100")
        self.assertNotIn("$6$", json.dumps(result))


class OtherOperations(AppCase):
    def test_protected_operator_session(self):
        with self.assertRaises(ToolError): self.call("sessions-kill --session 1 --apply")
    def test_sessions_preview_then_selected_apply(self):
        self.call("sessions-kill --others")
        self.assertEqual(self.host.events, [])
        self.call("sessions-kill --session 2 --apply")
        self.assertEqual(self.host.events, [("terminate", "2")])
        self.assertEqual(self.host.session_rows[0]["id"], "1")
    def test_unknown_current_session_refuses_termination(self):
        self.host.session_rows[0]["current"] = False
        with self.assertRaises(ToolError): self.call("sessions-kill --others --apply")
    def test_missing_session_refused(self):
        with self.assertRaises(ToolError): self.call("sessions-kill --session missing --apply")
    def test_service_preview_and_selected_apply(self):
        self.call("service-restart --service ssh")
        self.assertEqual(self.host.events, [])
        self.call("service-restart --service ssh --apply")
        self.assertEqual(self.host.events, [("restart", "ssh")])
    def test_unconfigured_service_refused(self):
        with self.assertRaises(ToolError): self.call("service-restart --service dhcp --apply")
    def test_version_label_does_not_block_compatible_native_api(self):
        self.host.version = "future-rolling"
        self.call("audit")
        self.call("service-restart --service ssh --apply")
        self.assertEqual(self.host.events, [("restart", "ssh")])
    def test_stream_version_does_not_block_mutation(self):
        self.host.version = "2026.03"
        self.call("service-restart --service ssh --apply")
        self.assertEqual(self.host.events, [("restart", "ssh")])
    def test_missing_configuration_api_still_blocks_changes(self):
        self.host.version = "2026.03"
        self.host.available["configuration_changes"] = False
        with self.assertRaises(ToolError): self.call("service-restart --service ssh --apply")
    def test_preflight_reports_capabilities_without_exact_match_flag(self):
        self.host.version = "2026.03"
        result = self.call("preflight")
        self.assertEqual(result["detected"], "2026.03")
        self.assertTrue(result["compatibility"]["configuration_changes"]["available"])
        self.assertNotIn("target_matches", result)
        self.assertEqual(self.app.exit_code, 0)
    def test_preflight_fails_if_required_native_api_missing(self):
        self.host.available["configuration_changes"] = False
        result = self.call("preflight")
        self.assertFalse(result["compatibility"]["configuration_changes"]["available"])
        self.assertEqual(self.app.exit_code, 1)
    def test_ha_deployment_refused(self):
        self.host.config["high-availability"] = {"vrrp": {}}
        with self.assertRaises(ToolError): self.call("service-restart --service ssh --apply")
    def test_remote_auth_deployment_refused(self):
        marker = "RADIUS-SECRET-MUST-NOT-APPEAR-937A"
        self.host.config["system"]["login"]["radius"] = {"server": {"192.0.2.2": {"key": marker}}}
        with self.assertRaises(ToolError): self.call("service-restart --service ssh --apply")
        self.assertNotIn(marker, json.dumps(self.call("audit")))
    def test_reboot_needs_deliberate_apply_and_console(self):
        self.call("reboot")
        with self.assertRaises(ToolError): self.call("reboot --apply")
        self.assertEqual(self.host.events, [])
        self.call("reboot --console-ready --apply")
        self.assertEqual(self.host.events, [("reboot",)])
    def test_reboot_refuses_unsaved_changes(self):
        self.host.config["system"]["host-name"] = "unsaved"
        with self.assertRaises(ToolError): self.call("reboot --console-ready --apply")
        self.assertEqual(self.host.events, [])
    def test_backup_preview_and_private_permissions(self):
        self.call("backup")
        self.assertFalse((self.store.base / "backups").exists())
        self.call("backup --apply")
        for file in self.store.base.rglob("*"):
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o700 if file.is_dir() else 0o600)
    def test_log_listing_excludes_sensitive_backups(self):
        self.call("audit")
        self.assertTrue(self.store.logs())
        self.assertFalse(any("backups/" in r["file"] for r in self.store.logs()))
        with self.assertRaises(ToolError): self.call("logs --file backups/example/saved.boot")
    def test_saved_report_view_does_not_modify_json(self):
        report = self.call("audit")
        key = str(Path(report["audit_report"]).relative_to(self.store.base))
        before = self.store.read(key)
        viewed = self.app.invoke(["logs", "--file", key])
        self.assertEqual(before, self.store.read(key))
        self.assertIn("accounts", viewed["contents"])
    def test_jsonl_viewer_reads_every_record(self):
        self.store.journal("one"); self.store.journal("two")
        rows = self.call("logs --file actions.jsonl")["contents"]
        self.assertEqual([r["action"] for r in rows], ["one", "two"])
    def test_malformed_json_displayed_as_sanitized_text(self):
        self.store.write("broken.json", "not json\x1b[31mRED\x1b[0m")
        self.assertEqual(self.call("logs --file broken.json")["contents"], "not jsonRED")
    def test_tcp_check_real_local_listener_and_closed_port(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0)); listener.listen()
            port = listener.getsockname()[1]
            good = self.call(f"check --tcp 127.0.0.1:{port}")
            self.assertEqual(good["tcp_checks"][0]["result"], "PASS")
        bad = self.call(f"check --tcp 127.0.0.1:{port} --timeout 0.1")
        self.assertEqual(bad["tcp_checks"][0]["result"], "FAIL")
        self.assertEqual(self.app.exit_code, 2)
    def test_tcp_validation_before_network_calls(self):
        with patch("socket.create_connection") as connection, self.assertRaises(ToolError):
            self.call("check --tcp 192.0.2.1:22 --tcp invalid")
        connection.assert_not_called()


class PrivateStore(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name) / "state"
        self.store = Store(self.base)
    def test_rejects_symlink_file(self):
        (self.base / "alias.json").symlink_to(Path(self.temp.name) / "outside")
        with self.assertRaises(OSError): self.store.read("alias.json")
        with self.assertRaises(OSError): self.store.write("alias.json", "x")
    def test_rejects_symlink_directory(self):
        (self.base / "alias").symlink_to(self.temp.name)
        with self.assertRaises(ToolError): self.store.write("alias/x.json", "x")
    def test_rejects_hard_link(self):
        self.store.write("one.json", "x"); os.link(self.base / "one.json", self.base / "two.json")
        with self.assertRaises(ToolError): self.store.read("two.json")
    def test_rejects_nonprivate_file(self):
        self.store.write("one.json", "x"); (self.base / "one.json").chmod(0o644)
        with self.assertRaises(ToolError): self.store.read("one.json")
    def test_rejects_nonprivate_directory(self):
        self.base.chmod(0o755)
        with self.assertRaises(ToolError): Store(self.base)
    def test_rejects_parent_traversal(self):
        for value in ("../escape", "/tmp/escape", "folder/../../escape"):
            with self.subTest(value=value), self.assertRaises(ToolError): self.store.read(value)
    def test_lock_blocks_second_operator(self):
        other = Store(self.base)
        with self.store.lock():
            with self.assertRaises(ToolError):
                with other.lock(): pass
        with other.lock(): pass
    def test_oversize_requires_raw(self):
        self.store.write("one.json", b"x" * 20)
        with self.assertRaises(ToolError): self.store.read("one.json", maximum=10)


class DisplayAndCLI(unittest.TestCase):
    def test_table_lines_fit_narrow_console(self):
        fmt = Presentation(columns=40)
        result = fmt.render({"rows": [{"service": "dns", "description": "A long description that must retain every word " * 4}]})
        self.assertTrue(all(len(line) <= 38 for line in result.splitlines()))
    def test_escapes_and_bidi_controls_removed(self):
        result = Presentation().render({"value": "\x1b[31mhello\x1b[0m\x1b]0;title\x07\u202e"})
        self.assertNotIn("\x1b", result); self.assertNotIn("\u202e", result); self.assertIn("hello", result)
    def test_json_output_round_trips(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream): Presentation(True).output({"status": True, "unicode": "路由器"})
        self.assertEqual(json.loads(stream.getvalue()), {"status": True, "unicode": "路由器"})
    def test_unsupported_hash_is_unknown(self):
        self.assertIsNone(HASHER.matches("password", "$unknown$bad$hash"))
    def test_hidden_secret_refuses_pipe(self):
        with patch("sys.stdin.isatty", return_value=False), self.assertRaises(ToolError): secret("hidden:")
    def test_new_password_control_characters_refused(self):
        for password in ("a" * 1025, "abc\0defghijklmnop", "abc\ndefghijklmnop"):
            with self.subTest(password_len=len(password)), self.assertRaises(ToolError): HASHER.generate(password)
    def launch(self, *arguments):
        return subprocess.run(["bash", str(LIB.parent / "vy-start.sh"), *arguments], capture_output=True, text=True)
    def test_shell_help_without_native_platform(self):
        result = self.launch("help")
        self.assertEqual(result.returncode, 0); self.assertIn("2026.11.26", result.stdout)
    def test_shell_version_json(self):
        result = self.launch("version", "--json")
        self.assertEqual(result.returncode, 0); self.assertEqual(json.loads(result.stdout)["latest_reviewed_rolling"], TARGET)
    def test_duplicate_json_refused(self):
        self.assertEqual(self.launch("version", "--json", "--json").returncode, 1)
    def test_raw_and_json_conflict(self):
        self.assertEqual(self.launch("logs", "--raw", "--json").returncode, 1)
    def test_unexpected_cli_argument_refused(self):
        self.assertEqual(self.launch("rotate", "--password", "never-use-argv").returncode, 2)
    def test_local_host_cannot_apply_router_changes(self):
        result = self.launch("rotate", "--apply")
        self.assertEqual(result.returncode, 1); self.assertIn("ERROR:", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)

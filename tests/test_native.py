"""Exercise the production transaction adapter against native API boundary stubs."""
import contextlib
import copy
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from common import TARGET, ToolError, digest
from native import Native, apply_changes
from compat import capability_report
from test_toolkit import baseline


class NativeAdapter(unittest.TestCase):
    def setUp(self):
        self.native = Native.__new__(Native)
        self.native.version = TARGET
        self.native.commit_in_progress = lambda: False
        self.active = baseline()
        self.saved = copy.deepcopy(self.active)
        self.candidate = copy.deepcopy(self.active)
        self.pending = False
        self.calls = []
        self.surprise = False
        self.commit_error = False
        self.save_error = False
        self.armed = False
        self.group_depth = 0
        case = self
        @contextlib.contextmanager
        def group():
            case.group_depth += 1
            try: yield
            finally: case.group_depth -= 1
        self.native.cfg_group = group
        self.native.timer = lambda: {"active": self.armed, "identity": "a" * 32, "entered": "1000"}
        self.native.saved_matches_active = lambda: self.saved == self.active
        class Config:
            def __init__(self, session_env=None): pass
            def get_config_tree(self, effective=False): return None
            def get_config_dict(self, path, effective=False, **kwargs):
                self_value = case.active if effective else case.candidate
                return copy.deepcopy(self_value)
            def session_changed(self): return case.pending
        class Session:
            def __init__(self, pid, app):
                case.calls.append("setup")
                case.assertGreater(case.group_depth, 0)
                case.candidate = copy.deepcopy(case.active)
                os.environ["FIRST30_TEST_SESSION"] = "must disappear"
            def get_session_env(self): return os.environ
            def set(self, path, value):
                case.calls.append("set")
                case.candidate = apply_changes(case.candidate, [("set", path, value)])
                if case.surprise: case.candidate["unexpected"] = "block this"
            def delete(self, path):
                case.candidate = apply_changes(case.candidate, [("delete", path, None)])
            def commit_confirm(self, minutes):
                case.assertEqual(os.environ.get("IN_COMMIT_CONFIRM"), "t")
                case.assertEqual(os.environ.get("COMMIT_CONFIRM_TIME"), str(minutes))
                case.calls.append("commit_confirm")
            def commit(self):
                case.calls.append("commit")
                case.active = copy.deepcopy(case.candidate)
                if os.environ.get("IN_COMMIT_CONFIRM"): case.armed = True
                if case.commit_error: raise RuntimeError("SENSITIVE native error $6$hash")
            def save_config(self, path):
                case.assertEqual(path, "/config/config.boot")
                case.calls.append("save")
                if case.save_error: raise RuntimeError("SENSITIVE save error")
                case.saved = copy.deepcopy(case.active)
            def discard(self):
                case.calls.append("discard")
                case.candidate = copy.deepcopy(case.active)
        self.native.Config, self.native.ConfigSession = Config, Session
        class Tree:
            def to_json(self): return "{}"
            def to_string(self): return ""
        class ConfigMgmt:
            def get_config_tree_revision(self, number): return Tree()
            def confirm(self): pass
            def revert_soft(self): pass
        self.native.ConfigTree = Tree
        self.native.config_mgmt = SimpleNamespace(ConfigMgmt=ConfigMgmt)
        self.native.compatibility = lambda: capability_report(self.native.version,
            self.native.Config, self.native.ConfigTree, self.native.ConfigSession,
            self.native.commit_in_progress, self.native.config_mgmt, executable=lambda path: True)

    def changes(self): return [("set", ["system", "host-name"], "new-lab")]
    def test_commit_then_save_and_cleanup(self):
        self.native.change(copy.deepcopy(self.active), self.changes(), save=True)
        self.assertEqual(self.calls, ["setup", "set", "commit", "save", "discard"])
        self.assertEqual(self.active, self.saved)
        self.assertNotIn("FIRST30_TEST_SESSION", os.environ)
    def test_confirmed_commit_prepares_then_commits_without_saving(self):
        original = copy.deepcopy(self.saved)
        self.native.change(copy.deepcopy(self.active), self.changes(), minutes=3)
        self.assertEqual(self.calls, ["setup", "set", "commit_confirm", "commit", "discard"])
        self.assertTrue(self.armed)
        self.assertEqual(original, self.saved)
        self.assertNotIn("IN_COMMIT_CONFIRM", os.environ)
        self.assertNotIn("COMMIT_CONFIRM_TIME", os.environ)
    def test_surprising_candidate_is_discarded_before_commit(self):
        original = copy.deepcopy(self.active); self.surprise = True
        with self.assertRaises(ToolError): self.native.change(original, self.changes(), save=True)
        self.assertNotIn("commit", self.calls)
        self.assertEqual(self.active, original)
    def test_dirty_session_is_refused(self):
        self.pending = True
        with self.assertRaises(ToolError): self.native.change(copy.deepcopy(self.active), self.changes())
        self.assertNotIn("set", self.calls)
    def test_stale_baseline_is_refused(self):
        stale = copy.deepcopy(self.active); stale["system"]["host-name"] = "stale"
        with self.assertRaises(ToolError): self.native.change(stale, self.changes())
        self.assertNotIn("set", self.calls)
    def test_unsaved_baseline_refused_before_session_setup(self):
        self.saved["system"]["host-name"] = "older"
        with self.assertRaises(ToolError): self.native.change(copy.deepcopy(self.active), self.changes())
        self.assertEqual(self.calls, [])
    def test_partial_commit_failure_never_claims_rollback(self):
        self.commit_error = True
        with self.assertRaises(ToolError) as error:
            self.native.change(copy.deepcopy(self.active), self.changes(), save=True)
        self.assertEqual(self.active["system"]["host-name"], "new-lab")
        self.assertNotEqual(self.active, self.saved)
        self.assertNotIn("SENSITIVE", str(error.exception))
        self.assertNotIn("$6$", str(error.exception))
        self.assertNotIn("FIRST30_TEST_SESSION", os.environ)
    def test_save_failure_leaves_active_change_and_sanitized_error(self):
        self.save_error = True
        with self.assertRaises(ToolError) as error:
            self.native.change(copy.deepcopy(self.active), self.changes(), save=True)
        self.assertNotEqual(self.active, self.saved)
        self.assertNotIn("SENSITIVE", str(error.exception))
    def test_inactive_rollback_timer_after_commit_is_error(self):
        self.native.timer = lambda: {"active": False}
        with self.assertRaisesRegex(ToolError, "without a rollback timer"):
            self.native.change(copy.deepcopy(self.active), self.changes(), minutes=3)
    def test_native_run_does_not_echo_failure_output_or_argv(self):
        result = SimpleNamespace(returncode=1, stdout="$6$PRIVATEHASH", stderr="PRIVATEPASSWORD")
        with patch("native.subprocess.run", return_value=result), self.assertRaises(ToolError) as error:
            Native.run(self.native, ["/usr/bin/example", "SECRETARG"])
        self.assertNotIn("SECRET", str(error.exception)); self.assertNotIn("PRIVATE", str(error.exception))
    def test_missing_transient_timer_is_inactive(self):
        self.native.run = lambda *a, **kw: SimpleNamespace(returncode=1,
            stdout="LoadState=not-found\nActiveState=inactive\nInvocationID=\nActiveEnterTimestampMonotonic=0\n")
        self.assertFalse(Native.timer(self.native)["active"])
    def test_timer_bus_failure_is_not_treated_as_inactive(self):
        self.native.run = lambda *a, **kw: SimpleNamespace(returncode=1, stdout="")
        with self.assertRaises(ToolError): Native.timer(self.native)
    def test_group_and_umask_restore_on_exception(self):
        self.native.group = 999
        with patch("native.os.getegid", return_value=1000), patch("native.os.setegid") as setgid, patch("native.os.umask", return_value=0o077) as umask:
            with self.assertRaises(RuntimeError):
                with Native.cfg_group(self.native): raise RuntimeError("test")
            self.assertEqual([call.args[0] for call in setgid.call_args_list], [999, 1000])
            self.assertEqual([call.args[0] for call in umask.call_args_list], [0o002, 0o077])


if __name__ == "__main__": unittest.main(verbosity=2)

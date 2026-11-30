"""Regression for SSH logins in who/utmp but absent from systemd-logind."""
from __future__ import annotations

import contextlib
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from common import ToolError
from native import Native
from sessions import ProcessProbe, connection_tuple, merge_inventory, parse_stat, terminal_name, who_records
import test_toolkit as core_fixture

PEER = "192.0.2.10"
CONNECTION = PEER + " 50000 192.0.2.1 22"
WHO = ("vyos pts/0 2026-11-30 09:33 . 2851 (" + PEER + ")\n"
       "vyos pts/1 2026-11-30 10:08 . 3423 (" + PEER + ")\n")
LOGIND = [{"Id": "1", "User": "1002", "Name": "vyos", "TTY": "pts/0",
           "Leader": "2851", "Remote": "no", "RemoteHost": "", "TimestampMonotonic": "1000"}]


class FakeProcesses:
    def __init__(self):
        self.items = {
            1: self.item(1, 0, "systemd", 0),
            2000: self.item(2000, 1, "sshd", 0),
            2851: self.item(2851, 2000, "vbash", 1002, "pts/0"),
            3423: self.item(3423, 2000, "vbash", 1002, "pts/1"),
            4000: self.item(4000, 2851, "sudo", 0, "pts/0"),
            4001: self.item(4001, 4000, "python3", 0, "pts/8"),
        }
        self.env = {2851: {"connection": CONNECTION, "tty": "pts/0"},
                    3423: {"connection": PEER + " 51000 192.0.2.1 22", "tty": "pts/1"}}
    def item(self, pid, ppid, comm, uid, tty=""):
        return {"pid": pid, "ppid": ppid, "comm": comm, "uid": uid,
                "sid": pid, "start": str(pid * 10), "tty_dev": 1 if tty else 0,
                "state": "S", "tty": tty}
    def get(self, pid): return self.items.get(pid)
    def chain(self, pid):
        result, visited = [], set()
        while pid in self.items and pid not in visited:
            visited.add(pid); result.append(self.items[pid]); pid = self.items[pid]["ppid"]
        return result
    def tty(self, pid): return self.items.get(pid, {}).get("tty", "")
    def ssh_environment(self, pid): return self.env.get(pid, {})
    def connection(self, pid):
        return next((self.env[p["pid"]]["connection"] for p in self.chain(pid)
                     if self.env.get(p["pid"], {}).get("connection")), None)


def inventory(registered=LOGIND, who=WHO, processes=None):
    return merge_inventory(registered, who, processes or FakeProcesses(), 4001,
                           user_lookup=lambda uid: "vyos" if uid == 1002 else "root",
                           uid_lookup=lambda name: 1002 if name == "vyos" else 0)


class LoginInventory(unittest.TestCase):
    def test_reported_two_logins_one_logind_session_are_both_visible(self):
        rows = inventory()
        self.assertEqual([r["tty"] for r in rows], ["pts/0", "pts/1"])
        self.assertEqual([r["id"] for r in rows], ["1", "utmp-3423"])
        self.assertTrue(rows[0]["current"])
        self.assertFalse(rows[1]["current"])
        self.assertTrue(rows[0]["remote"])
        self.assertEqual(rows[0]["connection"], CONNECTION)
        self.assertTrue(rows[0]["terminable"])
        self.assertFalse(rows[1]["terminable"])
    def test_registered_and_utmp_rows_are_deduplicated(self):
        rows = inventory()
        self.assertEqual(len(rows), 2)
        self.assertIn("logind", rows[0]["detection"])
        self.assertIn("who/utmp", rows[0]["detection"])
        self.assertEqual(rows[0]["uid"], 1002)
    def test_sudo_pseudo_terminal_preserves_original_session_protection(self):
        rows = inventory()
        self.assertTrue(next(r for r in rows if r["tty"] == "pts/0")["current"])
        self.assertFalse(next(r for r in rows if r["tty"] == "pts/1")["current"])
    def test_empty_logind_still_shows_both_who_logins(self):
        rows = inventory(registered=[])
        self.assertEqual(len(rows), 2)
        self.assertEqual([r["tty"] for r in rows], ["pts/0", "pts/1"])
        self.assertTrue(rows[0]["current"])
        self.assertTrue(all(not r["terminable"] for r in rows))
    def test_no_accounting_uses_current_original_ssh_ancestry(self):
        rows = inventory(registered=[], who="")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["id"], "proc-2851")
        self.assertEqual(rows[0]["user"], "vyos")
        self.assertEqual(rows[0]["tty"], "pts/0")
        self.assertTrue(rows[0]["current"])
        self.assertFalse(rows[0]["terminable"])
    def test_root_privilege_monitor_is_not_preferred_over_login_shell(self):
        processes = FakeProcesses()
        processes.env[2000] = {"connection": CONNECTION}
        rows = inventory(registered=[], who="", processes=processes)
        self.assertEqual(rows[0]["user"], "vyos")
        self.assertEqual(rows[0]["id"], "proc-2851")
    def test_missing_registered_leader_is_visible_but_not_terminable(self):
        processes = FakeProcesses(); del processes.items[2851]
        rows = inventory(who="", processes=processes)
        self.assertEqual(rows[0]["id"], "1")
        self.assertFalse(rows[0]["terminable"])
    def test_stale_who_record_is_labeled_listing_only(self):
        processes = FakeProcesses(); del processes.items[3423]
        row = next(r for r in inventory(processes=processes) if r["tty"] == "pts/1")
        self.assertFalse(row["terminable"])
        self.assertIn("without a live process", row["review"])
    def test_registered_fingerprint_changes_with_reused_pid(self):
        processes = FakeProcesses(); before = inventory(processes=processes)[0]["fingerprint"]
        processes.items[2851]["start"] = "different-start"
        self.assertNotEqual(before, inventory(processes=processes)[0]["fingerprint"])
    def test_who_user_uid_is_not_assumed_to_equal_privileged_monitor_uid(self):
        processes = FakeProcesses(); processes.items[2851]["uid"] = 0
        rows = inventory(processes=processes)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["uid"], 1002)
    def test_who_parsing_handles_ipv6_and_variable_date_format(self):
        rows = who_records("vyos pts/1 Nov 30 10:08 old 3423 (2001:db8::10)\n")
        self.assertEqual(rows[0]["pid"], 3423)
        self.assertEqual(rows[0]["source"], "2001:db8::10")
    def test_special_dev_tty_alias_is_not_a_real_terminal_name(self):
        self.assertEqual(terminal_name("/dev/tty"), "")
        self.assertEqual(terminal_name("/dev/pts/0"), "pts/0")
    def test_invalid_ssh_connection_is_rejected(self):
        for value in ("", "private garbage", "192.0.2.10 0 192.0.2.1 22", "192.0.2.10 22 invalid 22"):
            with self.subTest(value=value): self.assertIsNone(connection_tuple(value))


class NativeSessionAdapter(unittest.TestCase):
    def host(self):
        host = Native.__new__(Native)
        def run(args, **kwargs):
            if args[0].endswith("who"):
                return SimpleNamespace(returncode=0, stdout=WHO)
            if args[1] == "list-sessions":
                return SimpleNamespace(returncode=0, stdout="1 1002 vyos pts/0\n")
            return SimpleNamespace(returncode=0, stdout="\n".join(k + "=" + v for k, v in LOGIND[0].items()))
        host.run = run
        return host
    def test_native_adapter_merges_who_even_when_logind_succeeds(self):
        host = self.host()
        with patch("native.ProcessProbe", return_value=FakeProcesses()), patch("native.os.getpid", return_value=4001), patch("sessions.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=1002)):
            rows = host.sessions()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["id"], "utmp-3423")
    def test_unavailable_logind_does_not_hide_who_sessions(self):
        host = self.host(); original = host.run
        host.run = lambda args, **kw: None if args[0].endswith("loginctl") else original(args, **kw)
        with patch("native.ProcessProbe", return_value=FakeProcesses()), patch("native.os.getpid", return_value=4001), patch("sessions.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=1002)):
            rows = host.sessions()
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[0]["current"])
    def test_fallback_target_never_reaches_loginctl_termination(self):
        host = self.host(); rows = inventory()
        host.require = lambda feature: None
        host.sessions = lambda: rows
        calls = []; host.run = lambda args, **kw: calls.append(args)
        with self.assertRaises(ToolError): host.terminate(rows[1])
        self.assertEqual(calls, [])


class ProcessFiles(unittest.TestCase):
    def test_stat_parser_handles_parentheses_and_start_time(self):
        text = "123 (a process) with parenthesis) " + " ".join(["S", "1", "123", "123", "34816"] + ["0"] * 14 + ["98765"])
        process = parse_stat(text)
        self.assertEqual(process["pid"], 123)
        self.assertEqual(process["comm"], "a process) with parenthesis")
        self.assertEqual(process["start"], "98765")
    def test_environ_read_failure_does_not_stop_ancestry_connection_lookup(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def write_process(pid, ppid, uid):
                folder = root / str(pid); folder.mkdir()
                (folder / "stat").write_text(str(pid) + " (vbash) " + " ".join(["S", str(ppid), str(pid), str(pid), "34816"] + ["0"] * 14 + [str(pid * 10)]))
                (folder / "status").write_text(f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
                return folder
            write_process(20, 10, 0)
            parent = write_process(10, 0, 1002)
            (parent / "environ").write_bytes(("PRIVATE_PASSWORD=must-not-return\0SSH_CONNECTION=" + CONNECTION + "\0SSH_TTY=/dev/pts/0\0").encode())
            probe = ProcessProbe(root)
            self.assertEqual(probe.connection(20), CONNECTION)
            self.assertNotIn("PRIVATE_PASSWORD", str(probe.ssh_environment(10)))


class SessionSelection(unittest.TestCase):
    def test_mixed_selection_refuses_before_any_termination(self):
        case = core_fixture.AppCase(); case.setUp()
        try:
            case.host.session_rows.append({"id": "utmp-3423", "user": "vyos", "tty": "pts/2", "current": False,
                "remote": True, "source": PEER, "connection": None, "fingerprint": "fallback", "terminable": False, "backend": "utmp"})
            with self.assertRaises(ToolError): case.call("sessions-kill --others --apply")
            self.assertEqual(case.host.events, [])
        finally:
            case.doCleanups()


if __name__ == "__main__": unittest.main(verbosity=2)

"""Merge logind and utmp inventory, using process identity and ancestry as evidence."""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import pwd
import re

from common import digest


def terminal_name(value):
    value = str(value or "").removeprefix("/dev/")
    return value if re.fullmatch(r"(?:pts/\d+|tty[A-Za-z0-9_.-]+|hvc\d+|console)", value) else ""


def connection_tuple(value):
    try:
        parts = value.split()
        if len(parts) != 4:
            return None
        ipaddress.ip_address(parts[0])
        ipaddress.ip_address(parts[2])
        if not all(1 <= int(parts[i]) <= 65535 for i in (1, 3)):
            return None
        return " ".join(parts)
    except (ValueError, TypeError, AttributeError):
        return None


def parse_stat(text):
    left, right = text.find("("), text.rfind(")")
    fields = text[right + 2:].split()
    if left < 1 or right <= left or len(fields) < 20:
        raise ValueError("Incomplete process identity")
    return {"pid": int(text[:left].strip()), "comm": text[left + 1:right],
            "state": fields[0], "ppid": int(fields[1]), "sid": int(fields[3]),
            "tty_dev": int(fields[4]), "start": fields[19]}


class ProcessProbe:
    def __init__(self, root=Path("/proc")):
        self.root = Path(root)
        self.cache = {}
        self.environments = {}

    def get(self, pid):
        if not isinstance(pid, int) or pid <= 0:
            return None
        if pid in self.cache:
            return self.cache[pid]
        result = None
        try:
            first = parse_stat((self.root / str(pid) / "stat").read_text())
            status = (self.root / str(pid) / "status").read_text()
            uid = next(line.split()[1] for line in status.splitlines() if line.startswith("Uid:"))
            second = parse_stat((self.root / str(pid) / "stat").read_text())
            if first["pid"] == pid and all(first[k] == second[k] for k in ("pid", "ppid", "sid", "tty_dev", "start")) and second["state"] != "Z":
                result = {**second, "uid": int(uid)}
        except (OSError, ValueError, StopIteration, IndexError):
            pass
        self.cache[pid] = result
        return result

    def chain(self, pid):
        visited, chain = set(), []
        while isinstance(pid, int) and pid > 0 and pid not in visited:
            visited.add(pid)
            process = self.get(pid)
            if process is None:
                break
            chain.append(process)
            pid = process["ppid"]
        return chain

    def ssh_environment(self, pid):
        if pid in self.environments:
            return self.environments[pid]
        selected = {}
        try:
            with (self.root / str(pid) / "environ").open("rb") as stream:
                data = stream.read(1024 * 1024)
            # Retain only non-credential SSH metadata; never return other variables.
            for entry in data.split(b"\0"):
                if entry.startswith(b"SSH_CONNECTION="):
                    value = connection_tuple(entry.split(b"=", 1)[1].decode())
                    if value:
                        selected["connection"] = value
                elif entry.startswith(b"SSH_TTY="):
                    value = terminal_name(entry.split(b"=", 1)[1].decode())
                    if value:
                        selected["tty"] = value
        except (OSError, UnicodeError):
            pass
        self.environments[pid] = selected
        return selected

    def connection(self, pid):
        for process in self.chain(pid):
            value = self.ssh_environment(process["pid"]).get("connection")
            if value:
                return value
        return None

    def tty(self, pid):
        process = self.get(pid)
        if not process or not process["tty_dev"]:
            return ""
        for descriptor in (0, 1, 2):
            try:
                value = terminal_name(os.readlink(self.root / str(pid) / "fd" / str(descriptor)))
                if value:
                    return value
            except OSError:
                pass
        return self.ssh_environment(pid).get("tty", "")


def who_records(text):
    rows = []
    for line in text.splitlines():
        host = ""
        match = re.search(r"\s+\(([^()]*)\)\s*$", line)
        if match:
            host = match.group(1)
            line = line[:match.start()]
        parts = line.split()
        # With who -u the PID is the last field before the optional remote host.
        if len(parts) < 5 or not parts[-1].isdigit() or not terminal_name(parts[1]):
            continue
        pid = int(parts[-1])
        if pid > 0:
            rows.append({"user": parts[0], "tty": terminal_name(parts[1]), "pid": pid,
                         "source": host, "login_time": " ".join(parts[2:4])})
    return rows


def merge_inventory(logind, who_text, processes, current_pid, user_lookup=None, uid_lookup=None):
    """Unregistered sessions are visible but deliberately not termination targets."""
    user_lookup = user_lookup or (lambda uid: pwd.getpwuid(uid).pw_name)
    uid_lookup = uid_lookup or (lambda name: pwd.getpwnam(name).pw_uid)
    ancestry = processes.chain(current_pid)
    ancestors = {p["pid"] for p in ancestry}
    current_ttys = {processes.tty(p["pid"]) for p in ancestry} - {""}
    rows = []

    def connection(row, pid):
        value = processes.connection(pid)
        if value:
            row.update(remote=True, source=value.split()[0], connection=value)

    def add(row):
        match = next((existing for existing in rows if row["tty"] and existing["tty"] == row["tty"] and
                      existing["user"] == row["user"] and existing["uid"] == row["uid"]), None)
        if match is None:
            rows.append(row)
            return
        match["current"] = match["current"] or row["current"]
        match["remote"] = match["remote"] or row["remote"]
        match["detection"] = ", ".join(sorted(set(match["detection"].split(", ") + row["detection"].split(", "))))
        if row.get("connection"):
            match["connection"], match["source"] = row["connection"], row["source"]
        elif not match["source"]:
            match["source"] = row["source"]
        # Keep the original registered ID/fingerprint; a fallback cannot make it killable.

    for values in logind:
        try:
            pid, uid = int(values.get("Leader", "0")), int(values.get("User", "-1"))
        except ValueError:
            continue
        process = processes.get(pid)
        tty = terminal_name(values.get("TTY"))
        row = {"id": values["Id"], "user": values.get("Name") or str(uid), "uid": uid,
               "tty": tty, "remote": values.get("Remote") == "yes",
               "source": values.get("RemoteHost", ""), "current": pid in ancestors or bool(tty and tty in current_ttys),
               "connection": None, "backend": "logind", "detection": "logind",
               "leader_pid": pid, "terminable": process is not None and uid >= 0,
               "review": "" if process else "Live logind leader unavailable; listing only",
               "fingerprint": digest({"id": values["Id"], "uid": uid, "leader": pid,
                    "start": process["start"] if process else None, "timestamp": values.get("TimestampMonotonic")})}
        connection(row, pid)
        add(row)

    for values in who_records(who_text):
        pid, tty = values["pid"], values["tty"]
        process = processes.get(pid)
        try:
            uid = uid_lookup(values["user"])
        except KeyError:
            uid = process["uid"] if process else None
        row = {"id": "utmp-" + str(pid), "user": values["user"], "uid": uid,
               "tty": tty, "remote": bool(values["source"]), "source": values["source"],
               "current": pid in ancestors or bool(tty and tty in current_ttys),
               "connection": None, "backend": "utmp", "detection": "who/utmp",
               "leader_pid": pid, "terminable": False,
               "review": "Not registered/verified by logind; listing only" if process else "Accounting record without a live process; listing only",
               "fingerprint": digest({"pid": pid, "start": process["start"] if process else None,
                    "uid": uid, "tty": tty, "login_time": values["login_time"]})}
        connection(row, pid)
        add(row)

    # A sudo pseudo-terminal can differ from the original SSH terminal. Walk all
    # ancestors and select the outermost authenticated process environment.
    current_connection = processes.connection(current_pid)
    if any(row["current"] for row in rows):
        if current_connection:
            for row in rows:
                if row["current"]:
                    row.update(remote=True, source=current_connection.split()[0], connection=current_connection)
        return sorted(rows, key=lambda row: (row["tty"], row["user"], row["id"]))
    candidates = [p for p in reversed(ancestry) if processes.ssh_environment(p["pid"]).get("connection")]
    if candidates:
        shells = {"vbash", "bash", "sh", "dash", "zsh", "ksh", "fish", "ash", "rbash"}
        preferred = [p for p in candidates if p["comm"] in shells]
        if not preferred:
            preferred = [p for p in candidates if p["uid"] != 0] or candidates
        process = preferred[0]
        pid, uid = process["pid"], process["uid"]
        tty = processes.tty(pid) or processes.ssh_environment(pid).get("tty", "")
        try:
            user = user_lookup(uid)
        except KeyError:
            user = str(uid)
        row = {"id": "proc-" + str(pid), "user": user, "uid": uid, "tty": tty,
               "remote": True, "source": "", "current": True, "connection": None,
               "backend": "process", "detection": "process ancestry", "leader_pid": pid,
               "terminable": False, "review": "Current SSH ancestry; listing only unless matched to logind",
               "fingerprint": digest({"pid": pid, "start": process["start"], "uid": uid, "tty": tty})}
        connection(row, pid)
        add(row)
    return sorted(rows, key=lambda row: (row["tty"], row["user"], row["id"]))

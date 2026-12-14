"""Small VyOS adapter. No generated OS configuration files are edited directly."""
from __future__ import annotations

import contextlib
import copy
import grp
import hashlib
import importlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import stat
import subprocess
import time
import tempfile

from common import ToolError, digest, get
from compat import capability_report, revision_tree
from sessions import ProcessProbe, merge_inventory

SERVICES = {
    "ssh": (["service", "ssh"], ["restart", "ssh"], "ssh.service"),
    "dns": (["service", "dns", "forwarding"], ["restart", "dns", "forwarding"], "pdns-recursor.service"),
    "dhcp": (["service", "dhcp-server"], ["restart", "dhcp", "server"], "isc-kea-dhcp4-server.service"),
    "dhcpv6": (["service", "dhcpv6-server"], ["restart", "dhcpv6", "server"], "isc-kea-dhcp6-server.service"),
    "snmp": (["service", "snmp"], ["restart", "snmp"], "snmpd.service"),
}

SERVICE_UNITS = {
    "ssh": ("ssh.service", "sshd.service"),
    "dns": ("pdns-recursor.service", "recursor.service"),
    "dhcp": ("isc-kea-dhcp4-server.service", "kea-dhcp4-server.service"),
    "dhcpv6": ("isc-kea-dhcp6-server.service", "kea-dhcp6-server.service"),
    "snmp": ("snmpd.service",),
}


def apply_changes(config, changes):
    result = copy.deepcopy(config)
    for operation, path, value in changes:
        parent = result
        for name in path[:-1]:
            parent = parent.setdefault(name, {})
        if operation == "set":
            parent[path[-1]] = value
        elif operation == "delete":
            parent.pop(path[-1], None)
        else:
            raise ToolError("Unknown configuration operation.")
    return result


def read_private_system_file(path, maximum=16 * 1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0:
            raise ToolError("The native configuration source is not a root-owned regular file.")
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ToolError("Native configuration source exceeds the supported size.")
    return data


class Native:
    def __init__(self):
        if os.geteuid() != 0:
            raise ToolError("Run from operational mode with sudo bash ./vy-start.sh (UID 0 required).")
        if not Path("/bin/cli-shell-api").is_file() or not Path("/config").is_dir():
            raise ToolError("Requires an installed VyOS router; native configuration APIs are missing.")
        try:
            from vyos.config import Config
            from vyos.configtree import ConfigTree
            from vyos.utils.boot import boot_configuration_complete
            from vyos.version import get_full_version_data
            self.Config, self.ConfigTree = Config, ConfigTree
            if not boot_configuration_complete():
                raise ToolError("VyOS has not finished applying its boot configuration.")
            self.version_data = get_full_version_data()
            if self.version_data.get("boot_via") == "livecd":
                raise ToolError("Install VyOS to disk first; persistent changes are refused in the live ISO.")
            self.group = grp.getgrnam("vyattacfg").gr_gid
        except ToolError:
            raise
        except Exception:
            raise ToolError("Required VyOS Python APIs are missing or incompatible with this build.") from None
        self.version = str(self.version_data.get("version", "unknown"))
        self.state_base = Path("/config").resolve() / "first30-vyos"
        self.boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        # Write-only APIs are optional at startup so read-only audits stay useful.
        try:
            self.ConfigSession = importlib.import_module("vyos.configsession").ConfigSession
        except (ImportError, AttributeError):
            self.ConfigSession = None
        try:
            self.commit_in_progress = importlib.import_module("vyos.utils.commit").commit_in_progress
        except (ImportError, AttributeError):
            self.commit_in_progress = None
        try:
            self.config_mgmt = importlib.import_module("vyos.config_mgmt")
        except ImportError:
            self.config_mgmt = None

    def compatibility(self):
        return capability_report(self.version, self.Config, self.ConfigTree,
            self.ConfigSession, self.commit_in_progress, self.config_mgmt)

    def require(self, feature):
        status = self.compatibility()[feature]
        if not status["available"]:
            raise ToolError("This VyOS installation cannot run " + feature.replace("_", " ") +
                            "; missing/incompatible: " + ", ".join(status["missing"]) +
                            ". Run preflight for the capability report.")

    @contextlib.contextmanager
    def cfg_group(self):
        # Native CLI sessions must create group-writable files for vyattacfg.
        # Private toolkit files always use explicit 0700/0600 modes separately.
        old_group, old_umask = os.getegid(), os.umask(0o002)
        try:
            os.setegid(self.group)
            try:
                yield
            finally:
                os.setegid(old_group)
        finally:
            os.umask(old_umask)

    def run(self, arguments, timeout=30, required=True, input_data=None):
        env = os.environ.copy()
        env.update(LC_ALL="C", SYSTEMD_COLORS="0", PAGER="cat")
        try:
            result = subprocess.run(arguments, input=input_data, capture_output=True,
                                    text=True, timeout=timeout, env=env, check=False)
        except (OSError, subprocess.TimeoutExpired):
            if required:
                raise ToolError(f"Native {Path(arguments[0]).name} command unavailable or timed out; inspect it from the console.") from None
            return None
        if result.returncode and required:
            # Native errors may contain password hashes or private configuration.
            raise ToolError(f"Native {Path(arguments[0]).name} command failed (exit {result.returncode}); inspect the native CLI privately.")
        return result

    def read_active(self):
        try:
            with self.cfg_group():
                return dict(self.Config().get_config_dict([], effective=True,
                    get_first_key=True, no_tag_node_value_mangle=True))
        except Exception:
            raise ToolError("Cannot read the active VyOS configuration through its native API.") from None

    def active_text(self):
        try:
            with self.cfg_group():
                return self.Config().get_config_tree(effective=True).to_string()
        except Exception:
            raise ToolError("Cannot export the active configuration.") from None

    def boot_bytes(self):
        return read_private_system_file("/config/config.boot")

    def boot_digest(self):
        return hashlib.sha256(self.boot_bytes()).hexdigest()

    def saved_matches_active(self):
        try:
            with self.cfg_group():
                active = json.loads(self.Config().get_config_tree(effective=True).to_json())
                saved = json.loads(self.ConfigTree(self.boot_bytes().decode()).to_json())
            return digest(active) == digest(saved)
        except Exception:
            raise ToolError("Cannot compare running and saved configuration; save/review them in the native CLI first.") from None

    def archive_digest(self):
        try:
            with self.cfg_group():
                tree = revision_tree(self.config_mgmt, 0)
                return digest(json.loads(tree.to_json()))
        except Exception:
            raise ToolError("Native revision 0 is unavailable; confirmed-commit recovery cannot be verified.") from None

    def active_tree_digest(self):
        with self.cfg_group():
            return digest(json.loads(self.Config().get_config_tree(effective=True).to_json()))

    def timer(self):
        result = self.run(["/usr/bin/systemctl", "show", "commit-confirm.timer", "--no-pager",
                           "--property=LoadState,ActiveState,InvocationID,ActiveEnterTimestampMonotonic"], required=False)
        if result is None:
            raise ToolError("Cannot inspect the native commit-confirm timer.")
        values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if result.returncode and values.get("LoadState") != "not-found":
            raise ToolError("Cannot inspect the native commit-confirm timer.")
        if "ActiveState" not in values:
            raise ToolError("Native timer inspection returned no unit state.")
        return {"active": values.get("ActiveState") == "active",
                "identity": values.get("InvocationID", ""),
                "entered": values.get("ActiveEnterTimestampMonotonic", "")}

    def check_mutation(self, configuration, allow_timer=False):
        self.require("configuration_changes")
        if self.commit_in_progress():
            raise ToolError("A native configuration commit is in progress.")
        if not allow_timer and self.timer()["active"]:
            raise ToolError("A native commit-confirm trial is pending. Complete or roll it back first.")
        if get(configuration, "high-availability") or get(configuration, "service", "config-sync"):
            raise ToolError("Automated changes require a standalone router; adapt HA/config-sync handling first.")
        if get(configuration, "system", "login", "radius") or get(configuration, "system", "login", "tacacs"):
            raise ToolError("Remote authentication is configured; review its interaction before applying local changes.")

    def parse_backup(self, data):
        """Build the same native dictionary used by read_active, off-session."""
        if not data or len(data) > 16 * 1024 * 1024 or b"\0" in data:
            raise ToolError("Invalid backup size or encoding.")
        try:
            from vyos.configsource import ConfigSourceTree
            with self.cfg_group():
                tree = self.ConfigTree(data.decode("utf-8"))
                source = ConfigSourceTree(tree, tree)
                return dict(self.Config(config_source=source).get_config_dict([], effective=True,
                            get_first_key=True, no_tag_node_value_mangle=True))
        except ImportError:
            raise ToolError("This build lacks ConfigSourceTree. Decrypt privately and use native recovery.") from None
        except Exception:
            raise ToolError("Native parsing failed. Use a trusted same-build VyOS configuration.") from None

    def change(self, before, changes, save=False, minutes=None, *, restore=None):
        self.check_mutation(before)
        if minutes is not None:
            self.require("management_trials")
        if not self.saved_matches_active():
            raise ToolError("Running and saved configuration differ. Review and save them in the native CLI before a toolkit change.")
        if restore is not None:
            data, expected, boot_hash = restore
            if changes or minutes is not None or not save or not callable(getattr(self.ConfigSession, "load_config", None)):
                raise ToolError("Full recovery requires a compatible native load_config session and commit/save.")
            self.check_mutation(expected)
            if digest(self.parse_backup(data)) != digest(expected) or self.boot_digest() != boot_hash:
                raise ToolError("Backup or saved configuration changed after preview.")
        else:
            expected = apply_changes(before, changes)
        session = None
        original_environment = os.environ.copy()
        try:
            with self.cfg_group():
                session = self.ConfigSession(os.getpid(), app="First30-VyOS")
                env = session.get_session_env()
                candidate = self.Config(session_env=env)
                if candidate.session_changed() or digest(self.read_active()) != digest(before):
                    raise ToolError("Configuration changed during planning, or the new native session is not clean.")
                if restore is not None:
                    # Private staging for native loadFile only, never an edit to config.boot.
                    with tempfile.NamedTemporaryFile(dir=self.state_base, prefix=".restore-", suffix=".boot") as fp:
                        fp.write(data)
                        fp.flush()
                        session.load_config(fp.name)
                for operation, path, value in changes:
                    if operation == "set":
                        session.set(path, value)
                    else:
                        session.delete(path)
                candidate_data = self.Config(session_env=env).get_config_dict([], get_first_key=True,
                                                        no_tag_node_value_mangle=True)
                if digest(candidate_data) != digest(expected):
                    raise ToolError("The native candidate contains unexpected changes; nothing was committed.")
                if digest(self.read_active()) != digest(before) or self.commit_in_progress():
                    raise ToolError("Another configuration edit occurred; nothing was committed.")
                if restore is not None:
                    self.check_mutation(before)
                    if self.boot_digest() != boot_hash:
                        raise ToolError("Saved configuration changed before commit.")
                if minutes is not None:
                    # Same sequence as VyOS's own HTTP API, not just commit_confirm().
                    env["IN_COMMIT_CONFIRM"] = "t"
                    env["COMMIT_CONFIRM_TIME"] = str(minutes)
                    try:
                        session.commit_confirm(minutes=minutes)
                        session.commit()
                    finally:
                        env.pop("IN_COMMIT_CONFIRM", None)
                        env.pop("COMMIT_CONFIRM_TIME", None)
                else:
                    session.commit()
                after = self.read_active()
                if digest(after) != digest(expected):
                    raise ToolError("Commit returned, but the running configuration differs from the plan. Earlier changes may be active; inspect from the console.")
                if minutes is not None and not self.timer()["active"]:
                    raise ToolError("Changes may be active without a rollback timer. Keep the console open and roll back immediately.")
                if save:
                    if restore is not None and self.boot_digest() != boot_hash:
                        raise ToolError("Configuration is active but another writer changed config.boot. Verify before saving.")
                    session.save_config("/config/config.boot")
                    if not self.saved_matches_active():
                        raise ToolError("Changes are active, but saving was not verified. Recover using the native CLI.")
                return after
        except ToolError:
            raise
        except Exception:
            raise ToolError("The native transaction failed. Changes may already be active; inspect running/saved configuration before retrying.") from None
        finally:
            if session is not None:
                with self.cfg_group():
                    try:
                        session.discard()
                    except Exception:
                        pass
                    del session
            os.environ.clear()
            os.environ.update(original_environment)

    def confirm(self):
        self.require("management_trials")
        with self.cfg_group():
            self.run(["/usr/bin/config-mgmt", "confirm"], timeout=90)
        if self.timer()["active"]:
            raise ToolError("The native rollback timer did not stop.")

    def save(self, expected):
        self.require("configuration_changes")
        if digest(self.read_active()) != expected or self.commit_in_progress():
            raise ToolError("Configuration changed before save. Use the native CLI to review and save.")
        session = None
        original_environment = os.environ.copy()
        try:
            with self.cfg_group():
                session = self.ConfigSession(os.getpid(), app="First30-VyOS")
                session.save_config("/config/config.boot")
        except Exception:
            raise ToolError("Native save failed; use the native CLI to save the confirmed configuration.") from None
        finally:
            if session is not None:
                with self.cfg_group():
                    del session
            os.environ.clear()
            os.environ.update(original_environment)
        if not self.saved_matches_active():
            raise ToolError("The confirmed configuration is active but saving was not verified.")

    def revert(self):
        self.require("management_trials")
        with self.cfg_group():
            self.run(["/usr/bin/config-mgmt", "revert_soft"], timeout=180)

    def os_accounts(self):
        shadow = {}
        for line in read_private_system_file("/etc/shadow").decode().splitlines():
            parts = line.split(":")
            if len(parts) >= 8:
                shadow[parts[0]] = parts
        groups = grp.getgrall()
        rows = []
        days = int(time.time() // 86400)
        for account in pwd.getpwall():
            memberships = sorted({g.gr_name for g in groups if
                                  account.pw_gid == g.gr_gid or account.pw_name in g.gr_mem})
            entry = shadow.get(account.pw_name)
            stored = entry[1] if entry else None
            expired = bool(entry and entry[7].isdigit() and 0 < int(entry[7]) <= days)
            password_expired = bool(entry and entry[2].isdigit() and entry[4].isdigit()
                and int(entry[4]) < 99999 and int(entry[2]) + int(entry[4]) <= days)
            rows.append({"name": account.pw_name, "uid": account.pw_uid, "groups": memberships,
                         "shell": account.pw_shell, "hash": stored,
                         "locked": stored is None or stored.startswith(("!", "*")),
                         "expired": expired or password_expired, "home": account.pw_dir})
        return rows

    def shadow_bytes(self):
        return read_private_system_file("/etc/shadow")

    def service_status(self, configuration):
        rows = []
        for key, (path, operation, unit) in SERVICES.items():
            configured = get(configuration, *path)
            if configured is None:
                continue
            vrf = get(configured, "vrf")
            loaded = []
            for candidate in SERVICE_UNITS[key]:
                actual = candidate if not vrf else candidate.removesuffix(".service") + "@" + str(vrf) + ".service"
                response = self.run(["/usr/bin/systemctl", "show", actual, "--no-pager",
                                     "--property=Id,LoadState,ActiveState,SubState"], required=False)
                properties = dict(line.split("=", 1) for line in (response.stdout.splitlines() if response else []) if "=" in line)
                if properties.get("LoadState") == "loaded":
                    # Aliases such as ssh/sshd can refer to the same canonical unit.
                    canonical = properties.get("Id") or actual
                    if not any(existing[0] == canonical for existing in loaded):
                        loaded.append((canonical, properties))
            ambiguous = len(loaded) > 1
            actual_unit, props = loaded[0] if loaded else (unit, {})
            rows.append({"key": key, "configured": "disable" not in configured,
                         "unit": actual_unit, "status": props.get("ActiveState", "unknown"),
                         "loaded": len(loaded) == 1, "ambiguous": ambiguous,
                         "vrf": vrf or "default"})
        return rows

    def restart(self, key, configuration):
        self.require("service_restart")
        if key not in SERVICES:
            raise ToolError("Choose a service key from services.")
        path, operation, unit = SERVICES[key]
        if get(configuration, *path, "vrf"):
            raise ToolError("Service restart for a VRF needs a deployment-specific adapter.")
        self.run(["/opt/vyatta/bin/vyatta-op-cmd-wrapper", *operation], timeout=120)
        status = next((r for r in self.service_status(self.read_active()) if r["key"] == key), None)
        if not status or not status["loaded"] or status["status"] != "active":
            raise ToolError("Restart attempted, but the service does not report active. Inspect native status and client availability.")
        return status

    def sessions(self):
        result = self.run(["/usr/bin/loginctl", "list-sessions", "--no-legend", "--no-pager"], required=False)
        identifiers = [line.split()[0] for line in result.stdout.splitlines() if line.split()] if result and result.returncode == 0 else []
        registered = []
        for identifier in identifiers:
            if not re.fullmatch(r"[A-Za-z0-9]+", identifier):
                continue
            details = self.run(["/usr/bin/loginctl", "show-session", identifier, "--no-pager",
                "--property=Id,User,Name,TTY,Remote,RemoteHost,Leader,TimestampMonotonic,Service"], required=False)
            if not details or details.returncode:
                continue
            values = dict(line.split("=", 1) for line in details.stdout.splitlines() if "=" in line)
            if values.get("Id") != identifier:
                continue
            registered.append(values)
        who = self.run(["/usr/bin/who", "-u"], required=False)
        who_text = who.stdout if who and who.returncode == 0 else ""
        if not registered and not who_text and (result is None or result.returncode):
            # Current SSH ancestry is still useful even without either accounting backend.
            probe = ProcessProbe()
            rows = merge_inventory([], "", probe, os.getpid())
            if not rows:
                raise ToolError("Login accounting is unavailable and no current SSH ancestry could be identified.")
            return rows
        return merge_inventory(registered, who_text, ProcessProbe(), os.getpid())

    def terminate(self, selected):
        self.require("session_termination")
        rows = self.sessions()
        if not any(r["current"] for r in rows):
            raise ToolError("Cannot identify the operator's session; session termination is refused.")
        current = next((r for r in rows if r["id"] == selected["id"]), None)
        if not current or current["current"] or current["fingerprint"] != selected["fingerprint"]:
            raise ToolError("Session disappeared, changed identity, or is the operator's session.")
        if not current.get("terminable", False) or current.get("backend") != "logind":
            raise ToolError("This session was detected through fallback accounting only; automatic termination is refused.")
        self.run(["/usr/bin/loginctl", "terminate-session", current["id"]])

    def network(self):
        result = {}
        for key, args in {
            "interfaces": ["ip", "-j", "address", "show"],
            "routes": ["ip", "-j", "route", "show", "table", "all"],
            "ipv6_routes": ["ip", "-j", "-6", "route", "show", "table", "all"],
            "listeners": ["ss", "-lntup"],
        }.items():
            binary = shutil.which(args[0], path="/usr/sbin:/usr/bin:/sbin:/bin")
            response = self.run([binary or args[0], *args[1:]], required=False)
            if response is None or response.returncode:
                result[key] = {"status": "unavailable"}
            elif "-j" in args:
                try:
                    result[key] = json.loads(response.stdout)
                except ValueError:
                    result[key] = {"status": "invalid native JSON"}
            else:
                result[key] = response.stdout.splitlines()
        return result

    def interface_names(self):
        return {name for _, name in socket.if_nameindex()}

    def persistence_files(self):
        paths = [Path("/config/scripts/vyos-preconfig-bootup.script"),
                 Path("/config/scripts/vyos-postconfig-bootup.script"), Path("/etc/sudoers"),
                 Path("/etc/crontab")]
        for directory in ("/config/scripts/commit/pre-hooks.d", "/config/scripts/commit/post-hooks.d",
                          "/etc/cron.d", "/etc/sudoers.d"):
            folder = Path(directory)
            if folder.is_dir() and not folder.is_symlink():
                paths.extend(sorted(folder.iterdir()))
        rows = []
        for path in paths:
            try:
                st = path.lstat()
                row = {"path": str(path), "owner_uid": st.st_uid,
                       "mode": oct(stat.S_IMODE(st.st_mode)), "sha256": None}
                if stat.S_ISLNK(st.st_mode):
                    row["review"] = "symbolic link; inspect manually"
                elif stat.S_ISREG(st.st_mode) and st.st_size <= 1024 * 1024:
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, "rb") as stream:
                        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                            continue
                        data = stream.read(1024 * 1024 + 1)
                    if len(data) <= 1024 * 1024:
                        row["sha256"] = hashlib.sha256(data).hexdigest()
                else:
                    row["review"] = "nonregular file or over 1 MiB; inspect manually"
                rows.append(row)
            except (OSError, ValueError):
                continue
        return rows

    def reboot(self):
        self.require("reboot")
        self.run(["/usr/bin/systemctl", "reboot"], timeout=20)

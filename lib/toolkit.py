"""First30 VyOS operations, pure planning helpers, and the interactive menu."""
from __future__ import annotations

import argparse
import base64
import copy
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time
import warnings

from common import (Passwords, Presentation, Store, VERSION, ToolError,
                    as_list, clean, digest, get, now)
from native import Native, SERVICES, apply_changes, read_private_system_file
from compat import LATEST_REVIEWED
from recovery import recovery_menu


def secret(prompt):
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ToolError("Password entry requires an interactive terminal; values cannot be piped or passed as arguments.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass(prompt)
        except (getpass.GetPassWarning, EOFError):
            raise ToolError("Hidden password entry is unavailable; use the VM console or an interactive SSH terminal.") from None
    if "\0" in value or "\n" in value or len(value.encode()) > 1024:
        raise ToolError("Use one line, without NUL, at most 1024 bytes.")
    return value


def account_records(configuration, os_users, passwords, provided=None):
    managed = get(configuration, "system", "login", "user", default={})
    os_map = {u["name"]: u for u in os_users}
    output = []
    for name in sorted(set(managed) | set(os_map)):
        cfg, system = managed.get(name), os_map.get(name)
        is_managed = cfg is not None
        groups = system["groups"] if system else []
        privileged_groups = set(groups) & {"sudo", "wheel", "vyattacfg", "disk"}
        administrator = is_managed and "operator" not in cfg
        privileged = administrator or bool(privileged_groups) or bool(system and system["uid"] == 0)
        if not is_managed and not privileged:
            continue
        stored = get(cfg, "authentication", "encrypted-password")
        os_hash = system["hash"] if system else None
        in_sync = is_managed and stored is not None and stored == os_hash
        disabled = is_managed and "disable" in cfg
        locked = system["locked"] if system else True
        expired = system["expired"] if system else False
        known = False
        check_status = "not checked"
        if stored is not None and in_sync and not locked:
            candidates = ["", "vyos", name]
            if provided is not None:
                candidates.append(provided)
            checks = [passwords.matches(v, stored) for v in candidates]
            known = True if True in checks else None if None in checks else False
            check_status = "unsupported hash" if known is None else "checked locally"
        eligible = privileged and is_managed and not (disabled or locked or expired) and in_sync
        reasons = []
        if administrator:
            reasons.append("configured administrator")
        if privileged_groups:
            reasons.append("privileged OS groups: " + ", ".join(sorted(privileged_groups)))
        if system and system["uid"] == 0:
            reasons.append("UID 0")
        if is_managed and "operator" in cfg:
            reasons.append("configured operator role; review OS groups and sudo policy")
        if not is_managed:
            reasons.append("OS account; inspect manually (locked root is normal on VyOS)")
        if is_managed and not in_sync:
            reasons.append("missing or mismatched configured/OS password hash; automatic rotation excluded")
        output.append({"name": name, "kind": "managed" if is_managed else "OS-only",
            "uid": system["uid"] if system else None,
            "role": "administrator" if administrator else "operator" if is_managed else "OS",
            "privileged": privileged, "disabled": bool(disabled), "locked": locked,
            "expired": expired, "known_default": known, "default_check": check_status,
            "hash_in_sync": bool(in_sync), "rotation_eligible": bool(eligible),
            "groups": groups, "reasons": reasons})
    return output


def key_records(configuration):
    rows = []
    for user, cfg in get(configuration, "system", "login", "user", default={}).items():
        for identifier, key in get(cfg, "authentication", "public-keys", default={}).items():
            try:
                raw = base64.b64decode(key.get("key", ""), validate=True)
                if not raw:
                    raise ValueError()
                fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
            except (ValueError, TypeError):
                fingerprint = "invalid/missing key encoding"
            rows.append({"user": user, "identifier": identifier,
                "type": key.get("type", "unknown"), "fingerprint": fingerprint,
                "options_present": "options" in key})
    return rows


def policy_records(configuration):
    rows = []
    firewall = get(configuration, "firewall", default={})
    for family in ("ipv4", "ipv6"):
        family_config = firewall.get(family, {})
        chains = [(f"{family}/{hook}/{stage}", value)
                  for hook in ("input", "forward", "output", "prerouting")
                  for stage, value in family_config.get(hook, {}).items()]
        chains += [(f"{family}/name/{name}", value)
                   for name, value in family_config.get("name", {}).items()]
        for chain, value in chains:
            if not isinstance(value, dict):
                continue
            rows.append({"chain": chain, "rule": "default", "action": value.get("default-action", "native default"),
                         "protocol": "", "source": "", "destination": "", "ingress": "", "jump_target": "", "disabled": False})
            for number, rule in sorted(value.get("rule", {}).items(), key=lambda r: int(r[0]) if str(r[0]).isdigit() else 1000000):
                rows.append({"chain": chain, "rule": str(number), "action": rule.get("action", "unknown"),
                    "protocol": rule.get("protocol", "any"), "source": rule.get("source", {}),
                    "destination": rule.get("destination", {}), "ingress": rule.get("inbound-interface", {}),
                    "jump_target": rule.get("jump-target", ""), "disabled": "disable" in rule})
    nat = []
    for direction in ("source", "destination"):
        for number, rule in get(configuration, "nat", direction, "rule", default={}).items():
            nat.append({"direction": direction, "rule": str(number), "protocol": rule.get("protocol", "any"),
                        "source": rule.get("source", {}), "destination": rule.get("destination", {}),
                        "inbound_interface": rule.get("inbound-interface", {}),
                        "outbound_interface": rule.get("outbound-interface", {}),
                        "translation": rule.get("translation", {}), "disabled": "disable" in rule})
    return {"configured_firewall_rules": rows, "configured_nat_rules": nat,
            "scope": "Selected configured match fields; compare with native active firewall rules and full private configuration"}


def management_plan(configuration, interface_names, interfaces, allowed, ports, token):
    if not re.fullmatch(r"[a-f0-9]{12}", token):
        raise ToolError("Invalid management token.")
    interfaces = list(dict.fromkeys(interfaces))
    if not interfaces or len(interfaces) > 4:
        raise ToolError("Select one to four management ingress interfaces.")
    for interface in interfaces:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", interface) or interface not in interface_names or interface == "lo":
            raise ToolError("Use a real non-loopback interface name from the audit.")
    if get(configuration, "vrf") or get(configuration, "vpp") or get(configuration, "firewall", "zone") or get(configuration, "zone-policy"):
        raise ToolError("VRF, VPP, and zone-policy topologies need a deployment-specific management adapter.")
    if get(configuration, "firewall", "global-options", "state-policy", "new", "action") == "accept":
        raise ToolError("A global accept policy for new connections requires manual firewall review.")
    networks = []
    if not allowed or len(allowed) > 32:
        raise ToolError("Provide one to 32 allowed source IP addresses/CIDRs.")
    for item in allowed:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ToolError("Invalid allowed source IP/CIDR.") from None
        if network.prefixlen == 0 or network.is_multicast or network.network_address.is_unspecified:
            raise ToolError("Allowed sources must identify a management network, not an all-addresses/unspecified/multicast range.")
        if str(network) not in networks:
            networks.append(str(network))
    try:
        ports = sorted(set(int(v) for v in ports.split(",")))
    except (AttributeError, ValueError):
        raise ToolError("Use comma-separated TCP ports, such as 22,443.") from None
    if not ports or len(ports) > 16 or any(p < 1 or p > 65535 for p in ports):
        raise ToolError("Select one to 16 valid TCP ports.")
    changes = []
    for family, number in (("ipv4", 4), ("ipv6", 6)):
        rules = get(configuration, "firewall", family, "input", "filter", "rule", default={})
        if any(not str(n).isdigit() for n in rules):
            raise ToolError("Unexpected input rule identifiers; inspect the native firewall configuration.")
        if rules and min(map(int, rules)) <= len(interfaces):
            raise ToolError("There are no free rule positions before existing input rules. Review numbering manually; existing rules will not be moved.")
        chain = "F30_" + token + "_" + str(number)
        if get(configuration, "firewall", family, "name", chain) is not None:
            raise ToolError("Management chain name is already present.")
        base = ["firewall", family, "name", chain]
        changes += [("set", base + ["description"], "First30 management " + token),
                    ("set", base + ["default-action"], "drop")]
        family_sources = [n for n in networks if ipaddress.ip_network(n).version == number]
        for index, network in enumerate(family_sources, 1):
            rule = base + ["rule", str(index * 10)]
            # A permitted source still passes through the original input policy.
            changes += [("set", rule + ["action"], "return"),
                        ("set", rule + ["source", "address"], network)]
        for index, interface in enumerate(interfaces, 1):
            rule = ["firewall", family, "input", "filter", "rule", str(index)]
            for leaf, value in [(["action"], "jump"), (["jump-target"], chain),
                                (["protocol"], "tcp"), (["destination", "port"], ",".join(map(str, ports))),
                                (["inbound-interface", "name"], interface),
                                (["description"], "First30 management " + token)]:
                changes.append(("set", rule + leaf, value))
    return {"token": token, "interfaces": interfaces, "allow_sources": networks,
        "tcp_ports": ports, "ip_families": "IPv4 and IPv6",
        "scope": "Traffic to this router on selected ingress interfaces and TCP ports",
        "allowed_sources": "Continue through the existing input policy",
        "other_sources": "Drop; a family with no allowed source is blocked",
        "transit_traffic": "No forward/NAT policy changes",
        "changes": changes}


def endpoint(value):
    try:
        if value.startswith("["):
            match = re.fullmatch(r"\[([^\]]+)\]:(\d+)", value)
            if not match:
                raise ValueError()
            address, port = match.groups()
        else:
            address, port = value.rsplit(":", 1)
        ipaddress.ip_address(address)
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError()
        return address, port
    except (ValueError, AttributeError):
        raise ToolError("Use an IP:port or [IPv6]:port endpoint; hostnames are not resolved by this probe.") from None


def parser():
    p = argparse.ArgumentParser(description=f"First30 VyOS Toolkit {VERSION}; native capability checks for Stream/rolling builds")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("help")
    sub.add_parser("version")
    sub.add_parser("menu")
    sub.add_parser("preflight")
    sub.add_parser("audit").add_argument("--prompt-default", action="store_true")
    sub.add_parser("accounts").add_argument("--prompt-default", action="store_true")
    sub.add_parser("keys")
    sub.add_parser("backup").add_argument("--apply", action="store_true")
    rotate = sub.add_parser("rotate")
    rotate.add_argument("--user", action="append", default=[])
    rotate.add_argument("--defaults-only", action="store_true")
    rotate.add_argument("--prompt-default", action="store_true")
    rotate.add_argument("--apply", action="store_true")
    sub.add_parser("sessions")
    kill = sub.add_parser("sessions-kill")
    choice = kill.add_mutually_exclusive_group(required=True)
    choice.add_argument("--session", action="append", default=[])
    choice.add_argument("--others", action="store_true")
    kill.add_argument("--apply", action="store_true")
    sub.add_parser("services")
    restart = sub.add_parser("service-restart")
    restart.add_argument("--service", required=True, choices=sorted(SERVICES))
    restart.add_argument("--apply", action="store_true")
    check = sub.add_parser("check")
    check.add_argument("--tcp", action="append", required=True)
    check.add_argument("--timeout", type=float, default=3)
    stage = sub.add_parser("management-stage")
    stage.add_argument("--interface", action="append", required=True)
    stage.add_argument("--allow", action="append", required=True)
    stage.add_argument("--ports", default="22")
    stage.add_argument("--minutes", type=int, default=3)
    stage.add_argument("--console-ready", action="store_true")
    stage.add_argument("--apply", action="store_true")
    sub.add_parser("management-status")
    for command in ("management-confirm", "management-rollback"):
        command_parser = sub.add_parser(command)
        command_parser.add_argument("--token", required=True)
        command_parser.add_argument("--apply", action="store_true")
        if command == "management-confirm":
            command_parser.add_argument("--access-tested", action="store_true")
    mode = sub.add_parser("rollback-mode")
    mode.add_argument("--console-ready", action="store_true")
    mode.add_argument("--apply", action="store_true")
    reboot = sub.add_parser("reboot")
    reboot.add_argument("--console-ready", action="store_true")
    reboot.add_argument("--apply", action="store_true")
    logs = sub.add_parser("logs")
    logs.add_argument("--list", action="store_true")
    logs.add_argument("--file")
    logs.add_argument("--raw", action="store_true")
    return p


class App:
    def __init__(self, host, store, presentation=None, get_secret=secret):
        self.host, self.store = host, store
        self.presentation = presentation or Presentation()
        self.get_secret = get_secret
        self.provided = None
        self.passwords = Passwords()
        self.exit_code = 0

    def set_default(self):
        first = self.get_secret("Provided default password (hidden): ")
        second = self.get_secret("Confirm provided default (hidden): ")
        if not first or first != second:
            raise ToolError("Blank or mismatched entry; the previous default was retained.")
        self.provided = first
        return {"provided_default_supplied": True, "storage": "Memory for this menu/process only"}

    def accounts(self, configuration=None):
        configuration = self.host.read_active() if configuration is None else configuration
        return account_records(configuration, self.host.os_accounts(), self.passwords, self.provided)

    def backup(self, reason):
        key = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
        base = "backups/" + key
        self.store.write(base + "/running.boot", self.host.active_text())
        self.store.write(base + "/saved.boot", self.host.boot_bytes())
        self.store.write(base + "/shadow.reference", self.host.shadow_bytes())
        self.store.json(base + "/README.json", {"time": now(), "reason": reason,
            "version": self.host.version, "sensitive": True,
            "recovery": "Use console and native load/compare/commit/save. Shadow is a reference, not an automatic restore input."})
        self.store.journal("backup", directory=base, reason=reason)
        return str(self.store.base / base)

    def management_state(self):
        state = self.store.load("management.json")
        if not state or state.get("phase") in ("confirmed", "rolled-back"):
            return state
        active = digest(self.host.read_active())
        timer = self.host.timer()
        if active == state.get("before_hash") and not timer["active"]:
            state["phase"] = "rolled-back"
            state["observed_at"] = now()
            self.store.json("management.json", state)
        return state

    def no_pending(self):
        state = self.management_state()
        if state and state.get("phase") not in ("confirmed", "rolled-back"):
            raise ToolError("A management transaction needs review. Use management-status/confirm/rollback first.")

    def audit(self):
        configuration = self.host.read_active()
        backup = self.backup("opening audit")
        try:
            sessions = self.host.sessions()
        except ToolError:
            sessions = {"status": "unavailable; session termination will be refused"}
        report = {"toolkit_version": VERSION, "time": now(), "vyos_version": self.host.version,
            "latest_reviewed_rolling": LATEST_REVIEWED, "protected_backup": backup,
            "provided_default_supplied": self.provided is not None,
            "accounts": self.accounts(configuration), "ssh_keys": key_records(configuration),
            "ssh": {"configured": get(configuration, "service", "ssh") is not None,
                    "ports": as_list(get(configuration, "service", "ssh", "port", default="22")),
                    "listen_addresses": as_list(get(configuration, "service", "ssh", "listen-address")),
                    "password_auth_disabled": "disable-password-authentication" in get(configuration, "service", "ssh", default={})},
            "services": self.host.service_status(configuration), "sessions": sessions,
            "network": self.host.network(),
            "policy_inventory": policy_records(configuration),
            "persistence_file_inventory": self.host.persistence_files(),
            "configuration_review": {
                "top_level_sections": sorted(configuration),
                "firewall_configured": "firewall" in configuration,
                "nat_configured": "nat" in configuration,
                "scheduled_task_names": sorted(get(configuration, "system", "task-scheduler", "task", default={})),
                "remote_authentication": bool(get(configuration, "system", "login", "radius") or get(configuration, "system", "login", "tacacs")),
                "review": "Inspect SSH keys, sudo policy, boot/commit hooks, scheduled tasks, packages, routing, NAT and firewall policy against your baseline. Reports do not prove absence of persistence."}}
        run = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + secrets.token_hex(4)
        path = self.store.json("runs/" + run + "/audit.json", report)
        self.store.journal("audit", report=path)
        return {"audit_report": path, **report}

    def rotate(self, args):
        configuration = self.host.read_active()
        records = self.accounts(configuration)
        wanted = set(args.user)
        by_name = {r["name"]: r for r in records}
        if wanted and (wanted - set(by_name) or any(not by_name[n]["rotation_eligible"] for n in wanted)):
            raise ToolError("Every named account must exist and be an eligible managed privileged account; review accounts.")
        selected = [r for r in records if r["rotation_eligible"] and
                    (not wanted or r["name"] in wanted) and
                    (not args.defaults_only or r["known_default"] is True)]
        plan = {"operation": "Rotate local passwords", "preview": not args.apply,
                "selected_accounts": [r["name"] for r in selected],
                "defaults_only": args.defaults_only,
                "provided_default_supplied": self.provided is not None,
                "verification": "Configuration and OS hashes must match; test a NEW login afterward"}
        if not args.apply or not selected:
            return plan
        self.no_pending()
        self.host.check_mutation(configuration)
        if not self.host.saved_matches_active():
            raise ToolError("Running and saved configuration differ; review/save in the native CLI first.")
        plan["protected_backup"] = self.backup("password rotation")
        changes, new_hashes = [], {}
        for record in selected:
            name = record["name"]
            first = self.get_secret(f"New password for {name} (hidden; at least 12 characters): ")
            second = self.get_secret(f"Confirm new password for {name}: ")
            if first != second:
                raise ToolError("New-password confirmation did not match; no credential commit was attempted.")
            stored = get(configuration, "system", "login", "user", name, "authentication", "encrypted-password")
            if first in ("", "vyos", name, self.provided) or self.passwords.matches(first, stored):
                raise ToolError("Replacement matches a checked default or the existing password; no credential commit was attempted.")
            value = self.passwords.generate(first)
            new_hashes[name] = value
            changes.append(("set", ["system", "login", "user", name, "authentication", "encrypted-password"], value))
            first = second = None
        names = sorted(new_hashes)
        self.store.journal("password-rotation-start", users=names)
        try:
            after = self.host.change(configuration, changes, save=True)
            os_map = {r["name"]: r for r in self.host.os_accounts()}
            for name, value in new_hashes.items():
                if get(after, "system", "login", "user", name, "authentication", "encrypted-password") != value or os_map.get(name, {}).get("hash") != value:
                    raise ToolError("A credential change was not verified in both configuration and OS state; inspect before retrying.")
            self.store.journal("password-rotation-verified", users=names)
            plan.update(preview=False, result="Committed, saved, and hashes verified")
            return plan
        except Exception:
            self.store.journal("password-rotation-needs-review", users=names,
                               note="Changes may already be active; verify running/saved/OS state")
            raise
        finally:
            new_hashes.clear()

    def sessions_kill(self, args):
        sessions = self.host.sessions()
        identifiers = set(args.session)
        if identifiers - {s["id"] for s in sessions}:
            raise ToolError("A selected session is missing; list sessions again.")
        selected = [s for s in sessions if (args.others and s["tty"] and not s["current"]) or s["id"] in identifiers]
        if any(s["current"] for s in selected):
            raise ToolError("The operator's current session is always protected.")
        if args.apply:
            if any(not row.get("terminable", True) for row in selected):
                raise ToolError("Selection includes a listing-only session without a verified logind target. Review detection/terminable fields and select registered sessions explicitly.")
            self.no_pending()
            self.host.check_mutation(self.host.read_active())
            if not any(s["current"] for s in sessions):
                raise ToolError("Cannot identify the operator's session; termination is refused.")
            for row in selected:
                self.store.journal("session-terminate-start", session=row["id"], user=row["user"])
                self.host.terminate(row)
                if any(s["id"] == row["id"] and s["fingerprint"] == row["fingerprint"] for s in self.host.sessions()):
                    raise ToolError("A session still appears after termination; review it before retrying.")
                self.store.journal("session-terminated", session=row["id"], user=row["user"])
        return {"preview": not args.apply, "selected_sessions": selected,
                "scope": "Only verified logind targets can be terminated; fallback accounting is listing-only"}

    def restart(self, args):
        configuration = self.host.read_active()
        row = next((r for r in self.host.service_status(configuration) if r["key"] == args.service), None)
        if not row or not row["configured"] or not row["loaded"] or row["vrf"] != "default":
            raise ToolError("Choose an enabled, loaded service in the default VRF from services.")
        result = {"preview": not args.apply, "service": row,
                  "client_check": "Verify the application from a client after restart"}
        if args.apply:
            self.no_pending()
            self.host.check_mutation(configuration)
            result["protected_backup"] = self.backup("service restart")
            self.store.journal("service-restart-start", service=args.service)
            result["service"] = self.host.restart(args.service, configuration)
            self.store.journal("service-restart-active", service=args.service)
        return result

    def rollback_mode(self, args):
        configuration = self.host.read_active()
        current = get(configuration, "system", "config-management", "commit-confirm", "action", default="reboot (default)")
        revisions = get(configuration, "system", "config-management", "commit-revisions")
        changes = [("set", ["system", "config-management", "commit-confirm", "action"], "reload")]
        if revisions is None or not str(revisions).isdigit() or int(revisions) < 10:
            changes.append(("set", ["system", "config-management", "commit-revisions"], "10"))
        result = {"preview": not args.apply, "old_timeout_action": current,
                  "new_timeout_action": "reload previous configuration without reboot",
                  "minimum_commit_revisions": 10}
        if args.apply:
            if not args.console_ready:
                raise ToolError("Rollback-mode setup requires --console-ready.")
            self.no_pending()
            self.host.require("management_trials")
            result["protected_backup"] = self.backup("configure rollback mode")
            self.host.change(configuration, changes, save=True)
            self.store.journal("rollback-mode-configured", action_on_timeout="reload")
        return result

    def stage(self, args):
        if not 1 <= args.minutes <= 10:
            raise ToolError("Choose a management trial between 1 and 10 minutes.")
        configuration = self.host.read_active()
        token = secrets.token_hex(6)
        plan = management_plan(configuration, self.host.interface_names(), args.interface, args.allow, args.ports, token)
        changes = plan.pop("changes")
        plan.update(preview=not args.apply, timeout_minutes=args.minutes,
                    rollback_mode_ready=get(configuration, "system", "config-management", "commit-confirm", "action") == "reload",
                    behavior="--apply immediately enforces a timed native confirmed commit; confirm from a NEW allowed SSH session")
        if not args.apply:
            return plan
        if not args.console_ready:
            raise ToolError("Management changes require --console-ready and an available recovery console.")
        self.no_pending()
        self.host.check_mutation(configuration)
        self.host.require("management_trials")
        if not plan["rollback_mode_ready"]:
            raise ToolError("Run rollback-mode --console-ready --apply first to configure native reload recovery.")
        if self.host.archive_digest() != self.host.active_tree_digest():
            raise ToolError("Native revision 0 does not match the active baseline. Review commit history/save before staging.")
        sessions = self.host.sessions()
        operator = next((s for s in sessions if s["current"]), None)
        if operator is None:
            raise ToolError("Cannot identify the operator's login session; use the VM console or a new interactive SSH login.")
        if operator["remote"] and not operator.get("connection"):
            raise ToolError("Cannot identify the staging SSH connection tuple; stage from the recovery console instead.")
        backup = self.backup("management trial")
        expected = apply_changes(configuration, changes)
        state = {"schema": 1, "phase": "preparing", "token": token, "time": now(),
            "boot_id": self.host.boot_id, "before_hash": digest(configuration),
            "after_hash": digest(expected), "boot_file_hash": self.host.boot_digest(),
            "archive_hash": self.host.archive_digest(), "backup": backup,
            "deadline_monotonic": time.monotonic() + args.minutes * 60,
            "operator_session": operator, "plan": plan}
        self.store.json("management.json", state)
        self.store.journal("management-stage-start", token=token)
        try:
            self.host.change(configuration, changes, minutes=args.minutes)
            timer = self.host.timer()
            if not timer["active"] or not timer["identity"]:
                raise ToolError("Cannot verify the native rollback timer identity; keep console access and roll back.")
            state.update(phase="pending", timer=timer)
            self.store.json("management.json", state)
            self.store.journal("management-stage-pending", token=token)
        except Exception:
            state["phase"] = "needs-review"
            try:
                timer = self.host.timer()
                if timer["active"] and timer["identity"] and digest(self.host.read_active()) == state["after_hash"]:
                    state["timer"] = timer
            except Exception:
                pass
            self.store.json("management.json", state)
            self.store.journal("management-stage-needs-review", token=token)
            raise
        return {**plan, "token": token, "protected_backup": backup, "phase": "pending",
                "next": "Open a NEW allowed SSH login, then management-confirm --token TOKEN --access-tested --apply"}

    def validate_trial(self, args, require_timer=True):
        state = self.management_state()
        if not state or state.get("token") != args.token or state.get("phase") not in ("pending", "needs-review", "confirming", "confirmed-unsaved"):
            raise ToolError("No matching pending management transaction; inspect management-status.")
        if state.get("boot_id") != self.host.boot_id:
            raise ToolError("The router rebooted after staging; inspect configuration and native timer from the console.")
        self.host.check_mutation(self.host.read_active(), allow_timer=True)
        if digest(self.host.read_active()) != state["after_hash"] or self.host.boot_digest() != state["boot_file_hash"]:
            raise ToolError("Running or saved configuration changed outside the trial. Automatic confirm/rollback is refused.")
        timer = self.host.timer()
        if timer["active"] and not state.get("timer"):
            raise ToolError("The active native timer was not recorded by this trial; inspect from the console.")
        if timer["active"] and state.get("timer") and timer != state["timer"]:
            raise ToolError("The native rollback timer changed identity; refusing to affect another transaction.")
        if require_timer and (not timer["active"] or not state.get("timer")):
            raise ToolError("The expected native rollback timer is not active; inspect from the console.")
        if self.host.archive_digest() != state["archive_hash"]:
            raise ToolError("Native rollback history changed; inspect from the console.")
        return state

    def confirm(self, args):
        recovery = self.store.load("management.json")
        if recovery and recovery.get("token") == args.token and recovery.get("phase") in ("confirmed-unsaved", "confirming") and not self.host.timer()["active"]:
            if recovery.get("boot_id") != self.host.boot_id or digest(self.host.read_active()) != recovery["after_hash"] or self.host.timer()["active"]:
                raise ToolError("The confirmed transaction changed before save recovery; inspect native configuration.")
            self.host.check_mutation(self.host.read_active())
            if self.host.boot_digest() != recovery["boot_file_hash"] and not self.host.saved_matches_active():
                raise ToolError("Saved configuration changed during confirmation recovery; inspect it before saving.")
            if not args.apply:
                return {"preview": True, "operation": "Save previously confirmed management configuration", "token": args.token}
            self.host.save(recovery["after_hash"])
            recovery.update(phase="confirmed", confirmed_at=now())
            self.store.json("management.json", recovery)
            self.store.journal("management-confirmed-save-recovered", token=args.token)
            return {"result": "Previously confirmed configuration saved and verified", "token": args.token}
        state = self.validate_trial(args)
        result = {"preview": not args.apply, "operation": "Confirm and save management trial", "token": args.token}
        if not args.apply:
            return result
        if not args.access_tested:
            raise ToolError("Test a NEW allowed SSH login and provide --access-tested.")
        operator = next((s for s in self.host.sessions() if s["current"]), None)
        if operator is None:
            raise ToolError("Cannot identify the confirming session.")
        original = state["operator_session"]
        if original["remote"] and (not operator["remote"] or operator["fingerprint"] == original["fingerprint"]):
            raise ToolError("Confirm from a NEW remote SSH session, with connection multiplexing disabled.")
        if not operator["remote"] and original["remote"]:
            raise ToolError("A remotely staged trial must be confirmed from a new remote login.")
        if original["remote"] and (not operator.get("connection") or operator["connection"] == original.get("connection")):
            raise ToolError("The SSH connection tuple is unchanged or unavailable. Open a new connection with multiplexing disabled.")
        if time.monotonic() >= state["deadline_monotonic"] - 10:
            raise ToolError("Too close to the rollback deadline to confirm safely. Let it expire, verify recovery, and stage again.")
        state["phase"] = "confirming"
        self.store.json("management.json", state)
        self.host.confirm()
        if digest(self.host.read_active()) != state["after_hash"]:
            raise ToolError("The trial changed while confirming; inspect native state before saving.")
        state["phase"] = "confirmed-unsaved"
        self.store.json("management.json", state)
        if self.host.boot_digest() != state["boot_file_hash"]:
            raise ToolError("Saved configuration changed while confirming; inspect it before saving.")
        self.host.save(state["after_hash"])
        state.update(phase="confirmed", confirmed_at=now())
        self.store.json("management.json", state)
        self.store.journal("management-confirmed-saved", token=args.token)
        result["result"] = "Native timer stopped; configuration confirmed, saved, and verified"
        return result

    def rollback(self, args):
        state = self.validate_trial(args, require_timer=False)
        result = {"preview": not args.apply, "operation": "Reload native baseline revision", "token": args.token}
        if not args.apply:
            return result
        self.store.journal("management-rollback-start", token=args.token)
        self.host.revert()
        if digest(self.host.read_active()) != state["before_hash"]:
            raise ToolError("Native reload did not restore the expected baseline; keep the console open.")
        timer = self.host.timer()
        if timer["active"]:
            if state.get("timer") and timer != state["timer"]:
                raise ToolError("Baseline restored, but another timer appeared; refusing to cancel it.")
            self.host.confirm()
        state.update(phase="rolled-back", observed_at=now())
        self.store.json("management.json", state)
        self.store.journal("management-rolled-back", token=args.token)
        result["result"] = "Native baseline restored; saved boot configuration retained"
        return result

    def checks(self, args):
        if not 0 < args.timeout <= 10 or len(args.tcp) > 32:
            raise ToolError("Use a timeout above zero and at most 10 seconds; limit a check to 32 endpoints.")
        targets = [endpoint(v) for v in args.tcp]
        rows = []
        for address, port in targets:
            start = time.monotonic()
            try:
                with socket.create_connection((address, port), timeout=args.timeout):
                    passed, detail = True, "TCP connected"
            except OSError as error:
                passed, detail = False, type(error).__name__
            rows.append({"endpoint": f"[{address}]:{port}" if ":" in address else f"{address}:{port}",
                         "result": "PASS" if passed else "FAIL",
                         "milliseconds": round((time.monotonic() - start) * 1000), "detail": detail})
        self.exit_code = 2 if any(r["result"] == "FAIL" for r in rows) else 0
        result = {"tcp_checks": rows, "scope": "Reachability from the router; test application behavior from the client too"}
        self.store.journal("tcp-check", results=rows)
        return result

    def logs(self, args):
        if args.raw and not args.file:
            raise ToolError("--raw requires --file with a key from logs --list.")
        if args.list and args.file:
            raise ToolError("Choose --list or --file.")
        if not args.file:
            return {"saved_logs": self.store.logs()}
        key = self.store.log_key(args.file)
        if args.raw:
            fd = self.store._open(key)
            with os.fdopen(fd, "rb") as stream:
                while data := stream.read(65536):
                    sys.stdout.buffer.write(data)
            return None
        value = self.store.read(key).decode(errors="replace")
        try:
            data = [json.loads(line) for line in value.splitlines() if line.strip()] if key.endswith(".jsonl") else json.loads(value)
        except ValueError:
            data = clean(value)
        return {"file": key, "contents": data}

    def execute(self, args):
        self.exit_code = 0
        if getattr(args, "prompt_default", False):
            self.set_default()
        if args.command == "logs":
            return self.logs(args)
        if args.command == "preflight":
            compatibility = self.host.compatibility()
            conf = self.host.read_active() if compatibility["read_configuration"]["available"] else {}
            self.exit_code = 0 if compatibility["configuration_changes"]["available"] else 1
            try:
                saved_matches = self.host.saved_matches_active() if conf else None
            except ToolError as error:
                saved_matches = {"error": str(error)}
                self.exit_code = 1
            try:
                timer = self.host.timer()
            except ToolError as error:
                timer = {"error": str(error)}
                self.exit_code = 1
            return {"toolkit_version": VERSION, "latest_reviewed_rolling": LATEST_REVIEWED,
                    "detected": self.host.version, "compatibility": compatibility,
                    "running_matches_saved": saved_matches,
                    "native_confirm_timer": timer,
                    "rollback_action": get(conf, "system", "config-management", "commit-confirm", "action", default="reboot (default)"),
                    "validation": "Automated fixture tests only; perform the VM smoke test in docs/VALIDATION.md"}
        if args.command == "audit":
            return self.audit()
        if args.command == "accounts":
            return {"provided_default_supplied": self.provided is not None, "accounts": self.accounts()}
        if args.command == "keys":
            return {"configured_ssh_keys": key_records(self.host.read_active()),
                    "review": "Also inspect each account's actual authorized_keys and sudo rules; password changes do not revoke keys"}
        if args.command == "backup":
            return {"preview": True, "operation": "Save private running/saved configuration and shadow reference"} if not args.apply else {"protected_backup": self.backup("requested backup")}
        if args.command == "rotate":
            return self.rotate(args)
        if args.command == "sessions":
            return {"login_sessions": self.host.sessions()}
        if args.command == "sessions-kill":
            return self.sessions_kill(args)
        if args.command == "services":
            return {"services": self.host.service_status(self.host.read_active()),
                    "scope": "Supported native restart tools; this is not a complete process inventory"}
        if args.command == "service-restart":
            return self.restart(args)
        if args.command == "check":
            return self.checks(args)
        if args.command == "rollback-mode":
            return self.rollback_mode(args)
        if args.command == "management-stage":
            return self.stage(args)
        if args.command == "management-status":
            return {"management": self.management_state() or {"phase": "none"}, "native_timer": self.host.timer()}
        if args.command == "management-confirm":
            return self.confirm(args)
        if args.command == "management-rollback":
            return self.rollback(args)
        if args.command == "reboot":
            if args.apply:
                if not args.console_ready:
                    raise ToolError("Reboot requires --console-ready.")
                self.no_pending()
                self.host.check_mutation(self.host.read_active())
                if not self.host.saved_matches_active():
                    raise ToolError("Running and saved configuration differ; review and save before rebooting.")
                self.backup("reboot")
                self.store.journal("reboot-requested")
                self.host.reboot()
            return {"preview": not args.apply, "operation": "Reboot router", "impact": "Interrupts traffic and sessions"}
        raise ToolError("Unsupported command.")

    def invoke(self, arguments):
        args = parser().parse_args(arguments)
        with self.store.lock():
            try:
                return self.execute(args)
            except ToolError:
                self.store.journal("operation-needs-review", command=args.command)
                raise

    def page(self, data):
        text = self.presentation.render(data)
        if sys.stdin.isatty() and sys.stdout.isatty() and Path("/usr/bin/less").is_file():
            env = os.environ.copy()
            env.update(LESSSECURE="1", LESSHISTFILE="/dev/null", LESSOPEN="", LESSCLOSE="", LESS="")
            subprocess.run(["/usr/bin/less", "-F", "-X"], input=text + "\n", text=True, env=env, check=False)
        else:
            print(text)

    def menu_action(self, arguments, apply=True, extra=None):
        self.presentation.output(self.invoke(arguments))
        if apply and input("Apply this preview? [y/N]: ").strip().lower() == "y":
            self.presentation.output(self.invoke(arguments + (extra or []) + ["--apply"]))

    def menu(self):
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise ToolError("The menu requires an interactive terminal. Use an explicit audit/logs command when redirecting.")
        try:
            while True:
                print(f"\nFirst30 VyOS Toolkit {VERSION}\nDetected: {self.host.version}")
                print("Provided default: " + ("set for this menu session" if self.provided is not None else "not set"))
                print("""  1) Opening audit
  2) Save a recovery backup
  3) Rotate local passwords
  4) List login sessions
  5) Terminate selected login sessions
  6) Review configured SSH key fingerprints
  7) List supported services
  8) Restart a selected service
  9) Check TCP endpoints
 10) Management access tools
 11) View saved logs and reports
 12) Help and command reference
 13) Reboot
 14) Set or clear provided default password
 15) Check native compatibility and saved configuration
 16) Encrypt, verify or recover backups
  0) Exit""")
                choice = input("Select: ").strip()
                if choice == "0":
                    return
                try:
                    if choice in ("1", "4", "6", "7", "15"):
                        self.page(self.invoke([{"1": "audit", "4": "sessions", "6": "keys", "7": "services", "15": "preflight"}[choice]]))
                    elif choice == "16":
                        try:
                            recovery_menu(self)
                        except OSError:
                            raise ToolError("Recovery file access failed. Check permissions, free space and the action log.") from None
                    elif choice == "2":
                        self.menu_action(["backup"])
                    elif choice == "3":
                        names = input("Usernames separated by spaces (blank = eligible privileged users): ").split()
                        args = ["rotate"] + [v for name in names for v in ("--user", name)]
                        if input("Limit to matching default passwords? [y/N]: ").lower().strip() == "y":
                            args.append("--defaults-only")
                        self.menu_action(args)
                    elif choice == "5":
                        self.presentation.output(self.invoke(["sessions"]))
                        ids = input("Session IDs separated by spaces, or 'others': ").split()
                        if ids:
                            self.menu_action(["sessions-kill"] + (["--others"] if ids == ["others"] else
                                [v for i in ids for v in ("--session", i)]))
                    elif choice == "8":
                        self.presentation.output(self.invoke(["services"]))
                        key = input("Service key (blank cancels): ").strip()
                        if key:
                            self.menu_action(["service-restart", "--service", key])
                    elif choice == "9":
                        targets = input("IP:port endpoints separated by spaces (IPv6 uses [IP]:port): ").split()
                        if targets:
                            self.presentation.output(self.invoke(["check"] + [v for t in targets for v in ("--tcp", t)]))
                    elif choice == "10":
                        self.management_menu()
                    elif choice == "11":
                        self.log_menu()
                    elif choice == "12":
                        print(help_text())
                    elif choice == "13":
                        self.presentation.output(self.invoke(["reboot"]))
                        if input("With console access available, type REBOOT to reboot now: ") == "REBOOT":
                            self.presentation.output(self.invoke(["reboot", "--console-ready", "--apply"]))
                    elif choice == "14":
                        action = input("1) Enter default  2) Clear default  0) Cancel: ").strip()
                        if action == "1":
                            self.presentation.output(self.set_default())
                        elif action == "2":
                            self.provided = None
                            print("Provided default cleared.")
                    else:
                        print("Choose a number from the menu.")
                except (ToolError, ValueError) as error:
                    print("ERROR: " + clean(str(error)), file=sys.stderr)
                except SystemExit:
                    # argparse rejected a menu entry; keep the menu available.
                    pass
                input("Press Enter to return to the menu...")
        except EOFError:
            return
        finally:
            self.provided = None

    def management_menu(self):
        print("1) Status  2) Prepare reload rollback  3) Apply timed restriction  4) Confirm  5) Roll back  0) Back")
        choice = input("Select: ").strip()
        if choice == "1":
            self.presentation.output(self.invoke(["management-status"]))
        elif choice == "2":
            if input("Is the recovery console available? [y/N]: ").lower().strip() == "y":
                self.menu_action(["rollback-mode"], extra=["--console-ready"])
        elif choice == "3":
            interfaces = input("Ingress interfaces separated by spaces: ").split()
            sources = input("Allowed source IPs/CIDRs separated by spaces: ").split()
            ports = input("TCP ports, comma-separated (use the actual SSH port): ").strip()
            minutes = input("Timeout in minutes, 1-10 [3]: ").strip() or "3"
            args = ["management-stage", "--ports", ports, "--minutes", minutes]
            args += [v for i in interfaces for v in ("--interface", i)]
            args += [v for s in sources for v in ("--allow", s)]
            if input("Is the recovery console available? [y/N]: ").lower().strip() == "y":
                self.menu_action(args, extra=["--console-ready"])
        elif choice in ("4", "5"):
            token = input("Transaction token from management-status: ").strip()
            if not token:
                return
            command = "management-confirm" if choice == "4" else "management-rollback"
            extra = []
            if choice == "4":
                if input("Have you tested a NEW allowed SSH login after enforcement? [y/N]: ").lower().strip() != "y":
                    return
                extra = ["--access-tested"]
            self.menu_action([command, "--token", token], extra=extra)

    def log_menu(self):
        while True:
            files = self.store.logs()
            self.presentation.output({"logs": [{"number": i, **r} for i, r in enumerate(files, 1)]})
            choice = input("Log number to view, r to refresh, or 0 to return: ").strip()
            if choice == "0":
                return
            if choice == "r":
                continue
            if not choice.isdigit() or not 1 <= int(choice) <= len(files):
                print("Choose a log number from the list.")
                continue
            self.page(self.invoke(["logs", "--file", files[int(choice) - 1]["file"]]))


def help_text():
    return (Path(__file__).resolve().parent.parent / "HELP.txt").read_text()


def main(arguments=None):
    arguments = list(sys.argv[1:] if arguments is None else arguments)
    if arguments.count("--json") > 1:
        raise ToolError("Provide --json at most once.")
    json_mode = "--json" in arguments
    arguments = [a for a in arguments if a != "--json"]
    if json_mode and "--raw" in arguments:
        raise ToolError("Choose --json or --raw, not both.")
    if arguments in (["--help"], ["-h"], ["help"]):
        print(help_text())
        return 0
    if arguments == ["version"]:
        Presentation(json_mode).output({"version": VERSION, "latest_reviewed_rolling": LATEST_REVIEWED,
                                       "compatibility_policy": "Native API/command checks; no exact version restriction"})
        return 0
    if not arguments:
        arguments = ["menu" if sys.stdin.isatty() and sys.stdout.isatty() else "audit"]
    args = parser().parse_args(arguments)
    if args.command == "menu" and json_mode:
        raise ToolError("--json is for individual commands; the menu uses tables.")
    if args.command == "logs":
        # Viewing old reports must work even when native VyOS APIs cannot load.
        if os.geteuid() != 0:
            raise ToolError("Saved reports require root access.")
        store = Store(Path("/config").resolve() / "first30-vyos", owner=0)
        host = None
    else:
        host = Native()
        store = Store(host.state_base, owner=0)
    app = App(host, store, Presentation(json_mode))
    if args.command == "menu":
        app.menu()
        return 0
    result = app.invoke(arguments)
    if result is not None:
        app.presentation.output(result)
    return app.exit_code

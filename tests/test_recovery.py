"""Recovery uses real encryption, private temporary files and simulated VyOS."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import recovery
from common import Store, ToolError, digest
from native import Native
from toolkit import App
from test_toolkit import FakeNative, baseline
import test_native

PASS = "unique test passphrase"
PASSWORD = PASS.encode()


def encode(config):
    return json.dumps(config).encode()


def token(data):
    return "RESTORE " + hashlib.sha256(data).hexdigest()[:8]


class CryptoTests(unittest.TestCase):
    def test_production_kdf_and_authenticated_roundtrip(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        data = encode(baseline())
        sealed = recovery.seal(data, PASSWORD)
        self.assertNotIn(data, sealed)
        self.assertNotIn(PASSWORD, sealed)
        self.assertEqual(recovery.unseal(sealed, PASSWORD), data)
        header = sealed[:recovery.HEADER]
        key = hashlib.pbkdf2_hmac("sha256", PASSWORD, header[-32:-16], 600_000, 32)
        index = bytes(4)
        self.assertEqual(AESGCM(key).decrypt(header[-16:-8] + index, sealed[len(header):],
                                             header + index), data)

    @patch("recovery.COST", 1000)
    def test_tamper_truncate_extend_platform_and_wrong_password(self):
        blob = recovery.seal(b"private data", PASSWORD)
        self.assertNotEqual(blob, recovery.seal(b"private data", PASSWORD))
        for bad in [blob[1:], blob[:-1], blob + b"0", blob.replace(b"vyos", b"xxxx"),
                    blob[:20] + bytes([blob[20] ^ 4]) + blob[21:],
                    blob[:-17] + bytes([blob[-17] ^ 1]) + blob[-16:],
                    blob[:-1] + bytes([blob[-1] ^ 1])]:
            with self.assertRaises(ToolError):
                recovery.unseal(bad, PASSWORD)
        with self.assertRaisesRegex(ToolError, "Authentication failed"):
            recovery.unseal(blob, b"incorrect passphrase")

    @patch("recovery.COST", 1000)
    def test_chunk_boundaries_and_reordering(self):
        size = recovery.BLOCK
        data = b"x" * size + b"y" * size + b"tail"
        blob = recovery.seal(data, PASSWORD)
        self.assertEqual(recovery.unseal(blob, PASSWORD), data)
        left, block = recovery.HEADER, size + 16
        swapped = blob[:left] + blob[left+block:left+2*block] + blob[left:left+block] + blob[left+2*block:]
        with self.assertRaises(ToolError):
            recovery.unseal(swapped, PASSWORD)

    def test_invalid_passphrase_and_size(self):
        for pw in (b"", b"short", b"a"*513, PASSWORD+b"\0", PASSWORD+b"\n"):
            with self.assertRaises(ToolError):
                recovery.seal(b"one", pw)
        with self.assertRaises(ToolError):
            recovery.seal(b"", PASSWORD)

    def test_missing_dependency_does_not_write_plaintext(self):
        with patch.dict(sys.modules, {"cryptography.hazmat.primitives.ciphers.aead": None}):
            with self.assertRaisesRegex(ToolError, "python3-cryptography"):
                recovery.seal(b"data", PASSWORD)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        cost = patch("recovery.COST", 1000)
        cost.start()
        self.addCleanup(cost.stop)
        self.store = Store(Path(temp.name)/"vault")

        class Router(FakeNative):
            def parse_backup(self, data):
                return json.loads(data.removeprefix(b"// fixture running config\n"))

            def boot_digest(self):
                return hashlib.sha256(self.boot_bytes()).hexdigest()

            def change(self, before, changes, save=False, restore=None):
                data, expected, boot = restore
                if save and self.boot_digest() == boot and self.parse_backup(data) == expected:
                    self.events.append(("restore",))
                    self.config = copy.deepcopy(expected)
                    self.saved = copy.deepcopy(expected)
        self.host = Router()
        self.app = App(self.host, self.store, get_secret=lambda prompt: PASS)
        self.original = self.host.boot_bytes()
        self.target = baseline()
        self.target["system"]["host-name"] = "previous-firewall"
        self.data = encode(self.target)

    def menu(self, *answers):
        out = io.StringIO()
        with patch("builtins.input", side_effect=answers), contextlib.redirect_stdout(out):
            recovery.recovery_menu(self.app)
        return out.getvalue()

    def add(self, data=None, encrypted=True):
        data = self.data if data is None else data
        return Path(recovery.publish(self.store, recovery.seal(data, PASSWORD) if encrypted else data, encrypted))

    def test_main_menu_and_back(self):
        with patch("sys.stdin.isatty", return_value=True), patch("sys.stdout.isatty", return_value=True), \
             patch("builtins.input", side_effect=["16", "0", "", "0"]), patch("builtins.print") as out:
            self.app.menu()
        self.assertIn("Encrypt an existing backup", str(out.call_args_list))
        self.assertFalse(self.host.events)

    def test_current_encrypted_copy_without_plaintext(self):
        msg = self.menu("1")
        rows = recovery.inventory(self.store, "3")
        self.assertEqual(len(rows), 1)
        path = self.store.path(rows[0][1])
        self.assertTrue(path.name.endswith(".boot.f30"))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.assertEqual(recovery.unseal(path.read_bytes(), PASSWORD), self.original)
        self.assertNotIn(PASS, msg)
        self.assertEqual([e["file"] for e in self.store.logs()], ["actions.jsonl"])

    def test_existing_saved_and_running_only(self):
        self.app.backup("fixture")
        rows = recovery.inventory(self.store, "2")
        self.assertEqual({Path(r[1]).name for r in rows}, {"saved.boot", "running.boot"})
        before = self.store.read(rows[0][1])
        self.menu("2", "1")
        self.assertEqual(self.store.read(rows[0][1]), before)
        key = recovery.inventory(self.store, "4")[0][1]
        self.assertEqual(recovery.unseal(self.store.read(key), PASSWORD), before)

    def test_invalid_choice_empty_list_and_password_mismatch(self):
        self.assertIn("No matching", self.menu("3"))
        self.add()
        with self.assertRaises(ToolError):
            self.menu("3", "../../etc/shadow")
        self.app.get_secret = lambda prompt: PASS if prompt.startswith("Backup") else "changed"
        with self.assertRaises(ToolError):
            self.menu("1")
        self.assertEqual(len(recovery.inventory(self.store, "3")), 1)

    def test_verify_does_not_emit_credentials_or_publish_plaintext(self):
        self.add()
        msg = self.menu("3", "1")
        self.assertIn("Authenticated", msg)
        self.assertIn("system", msg)
        self.assertNotIn("$6$", msg)
        self.assertNotIn(PASS, msg)
        self.assertFalse(recovery.inventory(self.store, "2"))
        self.assertFalse(self.host.events)

    def test_decrypt_requires_explicit_confirmation(self):
        self.add()
        self.menu("4", "1", "yes")
        self.assertFalse(recovery.inventory(self.store, "2"))
        self.menu("4", "1", "DECRYPT")
        key = recovery.inventory(self.store, "2")[0][1]
        self.assertEqual(self.store.read(key), self.data)
        self.assertFalse(self.host.events)
        self.assertNotIn(PASSWORD, self.store.read("actions.jsonl"))

    def test_failed_decrypt_never_publishes_or_applies(self):
        path = self.add()
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaises(ToolError):
            self.menu("5", "1")
        self.assertFalse(self.host.events)
        self.assertFalse(recovery.inventory(self.store, "2"))

    def test_blanket_yes_cannot_apply(self):
        self.add()
        self.assertIn("cancelled", self.menu("5", "1", "yes"))
        self.assertFalse(self.host.events)

    def test_encrypted_restore_and_pre_restore_snapshot(self):
        self.add()
        msg = self.menu("5", "1", token(self.data))
        self.assertIn("verified", msg)
        self.assertEqual(self.host.events, [("restore",)])
        self.assertEqual(self.host.saved, self.target)
        rows = recovery.inventory(self.store, "2")
        previous = next(key for _, key, _, _ in rows if key.endswith("/saved.boot"))
        self.assertEqual(self.store.read(previous), self.original)
        self.assertNotIn(b"$6$", self.store.read("actions.jsonl"))
        self.assertNotIn(PASSWORD, self.store.read("actions.jsonl"))

    def test_plaintext_restore(self):
        self.add(encrypted=False)
        self.assertIn("no cryptographic proof", self.menu("5","1",token(self.data)))
        self.assertEqual(self.host.saved, self.target)

    def test_no_write_on_unsaved_edits_pending_trial_or_ha(self):
        self.add()
        self.host.saved["system"]["host-name"] = "unsaved"
        with self.assertRaises(ToolError):
            self.menu("5","1",token(self.data))
        self.host.saved = self.host.read_active()
        self.host.native_timer["active"] = True
        with self.assertRaises(ToolError):
            self.menu("5","1",token(self.data))
        self.host.native_timer["active"] = False
        self.host.config["high-availability"] = {"vrrp": {"group": "a"}}
        with self.assertRaises(ToolError):
            self.menu("5","1",token(self.data))
        self.assertFalse(self.host.events)

    def test_stale_preview(self):
        previous = self.host.read_active()
        self.host.config["system"]["host-name"] = "race"
        self.host.saved = self.host.read_active()
        with patch("builtins.input", return_value=token(self.data)), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(ToolError):
                recovery.restore(self.app, "copy", self.data, self.target, previous,
                                 self.host.boot_digest(), hashlib.sha256(self.data).hexdigest())
        self.assertFalse(self.host.events)

    def test_no_administrator_or_different_interfaces(self):
        for edit in ("disabled", "ethernet", "partial"):
            bad = copy.deepcopy(self.target)
            if edit == "disabled":
                bad["system"]["login"]["user"]["vyos"]["disable"] = {}
            elif edit == "ethernet":
                del bad["interfaces"]["ethernet"]["eth0"]
            else:
                del bad["system"]["login"]
            path = self.add(encode(bad))
            with self.assertRaises(ToolError):
                self.menu("5","1")
            path.unlink()
        self.assertFalse(self.host.events)

    def test_broken_safety_snapshot_blocks_restore(self):
        self.add()
        with patch.object(self.app, "backup", side_effect=ToolError("disk full")):
            with self.assertRaisesRegex(ToolError, "disk full"):
                self.menu("5","1",token(self.data))
        self.assertFalse(self.host.events)

    def test_links_and_unsafe_modes_refused(self):
        path = self.add()
        alias = path.with_name("20000101-000000-0000abcd.boot")
        for create in (alias.symlink_to, alias.hardlink_to):
            create(path)
            with self.assertRaises((OSError,ToolError)):
                recovery.inventory(self.store, "3")
            alias.unlink()
        path.chmod(0o644)
        with self.assertRaises(ToolError):
            recovery.inventory(self.store, "3")


class SessionRecovery(unittest.TestCase):
    def setUp(self):
        adapter = self.adapter = test_native.NativeAdapter()
        adapter.setUp()
        self.native = native = adapter.native
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        native.state_base = Path(root.name)
        native.boot_digest = lambda: digest(adapter.saved)
        native.parse_backup = json.loads
        self.before = native.read_active()
        self.target = copy.deepcopy(self.before)
        self.target["system"]["host-name"] = "recovered"
        self.args = (encode(self.target), self.target, native.boot_digest())

        def load(session, name):
            adapter.calls.append("load")
            self.assertEqual(stat.S_IMODE(Path(name).stat().st_mode), 0o600)
            adapter.candidate = json.loads(Path(name).read_bytes())
        native.ConfigSession.load_config = load

    def test_native_load_commit_save_verify_cleanup(self):
        self.native.change(self.before, [], save=True, restore=self.args)
        self.assertEqual(self.adapter.saved, self.target)
        self.assertEqual(self.adapter.calls, ["setup","load","commit","save","discard"])
        self.assertEqual(list(self.native.state_base.iterdir()), [])

    def test_native_candidate_mismatch_discards(self):
        self.native.ConfigSession.load_config = lambda session, path: None
        with self.assertRaisesRegex(ToolError, "candidate"):
            self.native.change(self.before, [], save=True, restore=self.args)
        self.assertNotIn("commit", self.adapter.calls)
        self.assertEqual(list(self.native.state_base.iterdir()), [])

    def test_api_unavailable(self):
        self.native.ConfigSession.load_config = None
        with self.assertRaisesRegex(ToolError, "load_config"):
            self.native.change(self.before, [], save=True, restore=self.args)
        self.assertFalse(self.adapter.calls)

    def test_native_load_error_redacted_and_cleaned(self):
        def fail(session, path):
            raise RuntimeError("secret credentials")
        self.native.ConfigSession.load_config = fail
        with self.assertRaises(ToolError) as failure:
            self.native.change(self.before, [], save=True, restore=self.args)
        self.assertNotIn("secret credentials", str(failure.exception))
        self.assertNotIn("commit", self.adapter.calls)
        self.assertEqual(list(self.native.state_base.iterdir()), [])

    def test_native_reader_uses_offline_source(self):
        fake = SimpleNamespace(ConfigSourceTree=lambda first, second: first)
        self.native.ConfigTree = json.loads
        self.native.Config = lambda config_source: SimpleNamespace(get_config_dict=lambda *a, **k: config_source)
        with patch.dict(sys.modules, {"vyos.configsource": fake}):
            self.assertEqual(Native.parse_backup(self.native, encode(self.target)), self.target)
            with self.assertRaises(ToolError):
                Native.parse_backup(self.native, b"this is not a config")
        self.assertFalse(self.adapter.calls)

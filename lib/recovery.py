"""Interactive, authenticated First30 backups. Only native VyOS config is restorable."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
from pathlib import Path

from common import ToolError, digest, get

BLOCK = 1024 * 1024
LIMIT = 16 * BLOCK
COST = 600_000
PREFIX = b"F30B1\0vyos\0boot\0"
HEADER = len(PREFIX) + 32
MAX_FILE = LIMIT + HEADER + 16 * (LIMIT // BLOCK)
ID = r"[0-9]{8}-[0-9]{6}-[0-9a-f]{8}"


def cipher(passphrase, salt):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise ToolError("Encrypted backups require the router's python3-cryptography package. No plaintext fallback.") from None
    if not 12 <= len(passphrase) <= 512 or any(c in passphrase for c in (0, 10, 13)):
        raise ToolError("Use a unique backup passphrase of 12 to 512 bytes on one line.")
    return AESGCM(hashlib.pbkdf2_hmac("sha256", passphrase, salt, COST, 32))


def seal(data, passphrase):
    if not 0 < len(data) <= LIMIT:
        raise ToolError("An empty or oversized configuration cannot be encrypted.")
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(8)
    header = PREFIX + salt + nonce + len(data).to_bytes(8, "big")
    aes = cipher(passphrase, salt)
    output = bytearray(header)
    for i, offset in enumerate(range(0, len(data), BLOCK)):
        ix = i.to_bytes(4, "big")
        output.extend(aes.encrypt(nonce + ix, data[offset:offset + BLOCK], header + ix))
    return bytes(output)


def unseal(blob, passphrase):
    if not blob.startswith(PREFIX) or not HEADER < len(blob) <= MAX_FILE:
        raise ToolError("Wrong platform, size or First30 backup version.")
    header = blob[:HEADER]
    salt, nonce = header[-32:-16], header[-16:-8]
    size = int.from_bytes(header[-8:], "big")
    blocks = (size + BLOCK - 1) // BLOCK
    if not 0 < size <= LIMIT or len(blob) != HEADER + size + 16 * blocks:
        raise ToolError("Truncated, oversized or malformed encrypted backup.")
    aes = cipher(passphrase, salt)
    output = bytearray()
    for i in range(blocks):
        ix = i.to_bytes(4, "big")
        start = HEADER + i * (BLOCK + 16)
        try:
            output.extend(aes.decrypt(nonce + ix, blob[start:start + BLOCK + 16], header + ix))
        except Exception:
            raise ToolError("Authentication failed. Check the passphrase and backup integrity.") from None
    return bytes(output)


def inventory(store, action):
    """Accept only known configuration names in private, link-free directories."""
    store.path("backups/recovery/placeholder", parents=True)
    rows = []
    for folder in store.path("backups").iterdir():
        recovered = folder.name == "recovery"
        if not recovered and not re.fullmatch(ID, folder.name):
            continue
        store._directory_check(folder)
        for path in folder.iterdir():
            if recovered:
                if not re.fullmatch(ID + r"\.boot(?:\.f30)?", path.name):
                    continue
            elif path.name not in ("running.boot", "saved.boot"):
                continue
            encrypted = path.name.endswith(".f30")
            if (action == "2" and encrypted) or (action == "4" and not encrypted):
                continue
            key = str(path.relative_to(store.base))
            with os.fdopen(store._open(key), "rb") as stream:
                info = os.fstat(stream.fileno())
            rows.append((info.st_mtime_ns, key, encrypted, info.st_size))
    return sorted(rows, reverse=True)


def choose(app, action):
    rows = inventory(app.store, action)
    if not rows:
        print("No matching backups. Create one first.")
        return None
    print(app.presentation.table(["#", "Format", "KiB", "Backup"],
        [[n, "Encrypted" if enc else "Plaintext", (size + 1023) // 1024, key[8:]]
         for n, (_, key, enc, size) in enumerate(rows, 1)]))
    index = input("Select backup (0 = back): ").strip()
    if index in ("", "0"):
        return None
    if not re.fullmatch("[1-9][0-9]{0,7}", index) or int(index) > len(rows):
        raise ToolError("Invalid backup number.")
    _, key, encrypted, size = rows[int(index) - 1]
    if size > (MAX_FILE if encrypted else LIMIT):
        raise ToolError("Backup exceeds the 16 MiB configuration limit.")
    return key, encrypted


def publish(store, data, encrypted):
    key = "backups/recovery/" + time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    key += "-" + secrets.token_hex(4) + ".boot" + (".f30" if encrypted else "")
    with store.lock():
        path = store.path(key, parents=True)
        if path.exists() or path.is_symlink():
            raise ToolError("Output already exists. Retry for a fresh name.")
        store.write(key, data)
        store.journal("backup-encrypted" if encrypted else "backup-decrypted", file=key)
    return str(path)


def validate_target(config):
    users = get(config, "system", "login", "user")
    if not isinstance(users, dict) or not users or not config.get("interfaces"):
        raise ToolError("A full VyOS configuration with local users and interfaces is required.")


def restore(app, key, data, target, current, boot_hash, fingerprint):
    host, store = app.host, app.store
    validate_target(target)
    if digest(current) == digest(target):
        raise ToolError("The backup already matches the running configuration.")
    users = get(target, "system", "login", "user")
    def administrator(user):
        password = get(user, "authentication", "encrypted-password", default="")
        enabled = isinstance(user, dict) and "disable" not in user and "operator" not in user
        return enabled and ((password and not password.startswith(("*", "!"))) or
                            get(user, "authentication", "public-keys"))

    if not any(administrator(user) for user in users.values()):
        raise ToolError("No enabled local administrator with configured authentication was found.")
    if set(get(current, "interfaces", "ethernet", default={})) != set(get(target, "interfaces", "ethernet", default={})):
        raise ToolError("Ethernet assignments differ. Review and remap using native recovery.")
    print("Full restore commits and saves immediately. It can interrupt SSH, routing and client traffic.")
    print("Use a trusted same-build backup. Keep the console open. A private plaintext safety backup is made first.")
    token = "RESTORE " + fingerprint[:8]
    if input(f"With console access ready, type {token} to commit and save: ") != token:
        print("Restore cancelled.")
        return
    with store.lock():
        app.no_pending()
        host.check_mutation(current)
        host.check_mutation(target)
        if not host.saved_matches_active() or digest(host.read_active()) != digest(current) or host.boot_digest() != boot_hash:
            raise ToolError("Running or saved configuration changed or differs. Review with the native CLI first.")
        backup = app.backup("before full configuration recovery")
        print("Safety backup:", backup, flush=True)
        safety = Path(backup).relative_to(store.base)
        if hashlib.sha256(store.read(safety / "saved.boot", LIMIT)).hexdigest() != boot_hash:
            raise ToolError("Safety copy does not match the saved configuration.")
        store.journal("configuration-restore-start", source=key, backup=str(safety))
        try:
            host.change(current, [], save=True, restore=(data, target, boot_hash))
            if digest(host.read_active()) != digest(target) or not host.saved_matches_active():
                raise ToolError("Restore did not verify. Check the console and safety backup before retrying.")
        except BaseException:
            store.journal("configuration-restore-needs-review", backup=str(safety))
            raise
        store.journal("configuration-restored", source=key, backup=str(safety))
    print("Running and saved configuration verified. Test a new login and routed traffic. No reboot requested.")


def recovery_menu(app):
    print("""Backup encryption and recovery
  1) Create encrypted copy of current saved configuration
  2) Encrypt an existing backup (keeps original)
  3) Verify and preview a backup
  4) Decrypt to a private file only
  5) Restore full configuration (console required)
  0) Back""")
    print("Private files:", app.store.base / "backups/recovery")
    action = input("Select: ").strip()
    if action in ("", "0"):
        return
    if action not in ("1", "2", "3", "4", "5"):
        raise ToolError("Invalid recovery option.")
    if action == "1":
        key, encrypted = "current config.boot", False
        data = app.host.boot_bytes()
    else:
        selected = choose(app, action)
        if not selected:
            return
        key, encrypted = selected
        data = app.store.read(key, MAX_FILE if encrypted else LIMIT)
    if encrypted:
        password = app.get_secret("Backup passphrase (hidden, blank cancels): ").encode()
        if not password:
            return
        data = unseal(data, password)
        del password
    if action in ("1", "2"):
        print("Keep a unique passphrase of 12 to 512 bytes offline. Lost passphrases cannot be recovered.")
        password = app.get_secret("Backup passphrase (hidden, blank cancels): ").encode()
        if not password:
            return
        if not hmac.compare_digest(password, app.get_secret("Repeat passphrase (hidden): ").encode()):
            raise ToolError("Passphrases do not match.")
        filename = publish(app.store, seal(data, password), True)
        print("Encrypted copy:", filename, "\nOriginal files remain unchanged.")
        return
    if action == "4":
        if input("Leave a root-only plaintext copy on disk? Type DECRYPT: ") == "DECRYPT":
            print("Private plaintext copy:", publish(app.store, data, False))
        return
    print("Authenticated encrypted backup." if encrypted else "Plaintext has no cryptographic proof of origin. Use only trusted backups.")
    fingerprint = hashlib.sha256(data).hexdigest()
    print("Backup:", key, "\nSHA-256:", fingerprint)
    target = app.host.parse_backup(data)
    validate_target(target)
    current = app.host.read_active()
    boot_hash = app.host.boot_digest()
    def count(c, *path):
        return len(get(c, *path, default={}) or {})
    print(app.presentation.table(["Configuration", "Current", "Backup"],
          [["Local accounts", count(current, "system", "login", "user"), count(target, "system", "login", "user")],
           ["Ethernet interfaces", count(current, "interfaces", "ethernet"), count(target, "interfaces", "ethernet")]]))
    changed = [name for name in ("system", "interfaces", "firewall", "nat", "service", "protocols", "vpn", "pki")
               if current.get(name) != target.get(name)]
    print("Selected sections with differences:", ", ".join(changed) or "none")
    if action == "5":
        restore(app, key, data, target, current, boot_hash, fingerprint)

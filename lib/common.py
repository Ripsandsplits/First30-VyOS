"""Presentation, credential hashing, and private storage. No VyOS imports here."""
from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import tempfile
import unicodedata
from datetime import datetime, timezone

VERSION = "0.2.0"
# Descriptive baseline retained in saved metadata; it is not a version gate.
TARGET = "2026.11.26-0016-rolling"


class ToolError(Exception):
    """An operator-facing error that must not include credentials."""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode()).hexdigest()


def get(tree, *path, default=None):
    for item in path:
        if not isinstance(tree, dict) or item not in tree:
            return default
        tree = tree[item]
    return tree


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def clean(value):
    # Remove terminal control sequences, bidi overrides, and other control chars.
    value = str(value)
    value = re.sub(r"\x1b\][^\x07]*(?:\x07|\x1b\\)", "", value)
    value = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", value)
    return "".join(c for c in value if c == "\n" or
                   not unicodedata.category(c).startswith("C"))


def width(text):
    return sum(0 if unicodedata.combining(c) else
               2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def wrap(value, limit):
    result = []
    for line in clean(value).split("\n"):
        part, size = "", 0
        for char in line:
            size_char = width(char)
            if size + size_char > limit and part:
                result.append(part)
                part, size = "", 0
            part += char
            size += size_char
        result.append(part)
    return result or [""]


def label(value):
    return str(value).replace("_", " ").replace("-", " ").capitalize()


def cell(value):
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    if value is None:
        return "Unknown"
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


class Presentation:
    def __init__(self, json_mode=False, columns=None):
        self.json_mode = json_mode
        try:
            columns = int(columns or os.environ.get("COLUMNS") or
                          shutil.get_terminal_size((80, 24)).columns)
        except (ValueError, TypeError):
            columns = 80
        self.columns = min(200, max(40, columns)) - 2

    def table(self, headers, rows):
        rows = [[clean(cell(v)) for v in r] for r in rows]
        headers = [clean(h) for h in headers]
        if not rows:
            return "(none)"
        sizes = [max(width(h), *(max((width(p) for p in r[i].split("\n")), default=0)
                                 for r in rows)) for i, h in enumerate(headers)]
        minimum = 6
        if len(headers) * minimum + 3 * (len(headers) - 1) > self.columns:
            return "\n\n".join(self.table(["Field", "Value"], list(zip(headers, r)))
                                for r in rows)
        while sum(sizes) + 3 * (len(sizes) - 1) > self.columns:
            i = max(range(len(sizes)), key=lambda n: sizes[n])
            sizes[i] -= 1
        def row_lines(row):
            parts = [wrap(v, s) for v, s in zip(row, sizes)]
            return [" | ".join((p[n] if n < len(p) else "") +
                               " " * (s - width(p[n] if n < len(p) else ""))
                               for p, s in zip(parts, sizes)).rstrip()
                    for n in range(max(map(len, parts)))]
        out = row_lines(headers)
        out.append("-+-".join("-" * s for s in sizes))
        for row in rows:
            out.extend(row_lines(row))
        return "\n".join(out)

    def render(self, data, title=None):
        out = [clean(title)] if title else []
        if isinstance(data, dict):
            scalars = [(label(k), v) for k, v in data.items()
                       if not isinstance(v, (list, dict))]
            if scalars:
                out.append(self.table(["Field", "Value"], scalars))
            for key, value in data.items():
                if isinstance(value, (list, dict)):
                    out.append(self.render(value, label(key)))
        elif isinstance(data, list):
            if data and all(isinstance(v, dict) for v in data):
                keys = list(dict.fromkeys(k for row in data for k in row))
                if len(keys) <= 5 and all(not isinstance(v, (dict, list))
                                         for row in data for v in row.values()):
                    out.append(self.table([label(k) for k in keys],
                                          [[r.get(k, "") for k in keys] for r in data]))
                else:
                    for index, row in enumerate(data, 1):
                        out.append(self.render(row, f"Record {index}"))
            else:
                out.append(self.table(["Item", "Value"],
                                      [(str(i), cell(v)) for i, v in enumerate(data, 1)]))
        else:
            out.extend(wrap(cell(data), self.columns))
        return "\n".join(out)

    def output(self, data):
        print(json.dumps(data, ensure_ascii=False, indent=2) if self.json_mode
              else self.render(data))


class Passwords:
    """libcrypt supports native Linux crypt hashes, including yescrypt if installed."""
    def __init__(self):
        name = ctypes.util.find_library("crypt")
        if not name:
            raise ToolError("libcrypt is unavailable; password checks and rotation cannot run.")
        self.library = ctypes.CDLL(name)
        self.library.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        self.library.crypt.restype = ctypes.c_char_p

    def crypt(self, password, salt):
        if "\0" in password or "\n" in password or len(password.encode()) > 1024:
            raise ToolError("Password must be one line, without NUL, at most 1024 bytes.")
        value = self.library.crypt(password.encode(), salt.encode())
        if not value or value.startswith(b"*"):
            return None
        return value.decode()

    def matches(self, password, stored):
        if stored == "":
            return password == ""
        if not stored or stored.startswith(("!", "*")):
            return False
        computed = self.crypt(password, stored)
        return None if computed is None else hmac.compare_digest(computed, stored)

    def generate(self, password):
        if len(password) < 12:
            raise ToolError("Use at least 12 characters for a replacement password.")
        salt = "$6$rounds=100000$" + "".join(secrets.choice(
            "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") for _ in range(16)) + "$"
        value = self.crypt(password, salt)
        if value is None or not self.matches(password, value):
            raise ToolError("The native crypt library cannot generate/verify SHA-512 passwords.")
        return value


class Store:
    """All contents live in a private directory; symlinks and hard links are refused."""
    def __init__(self, base, owner=None):
        self.base = Path(base)
        self.owner = os.geteuid() if owner is None else owner
        self._directory(self.base)

    def _directory(self, path):
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
        st = path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != self.owner or st.st_mode & 0o077:
            raise ToolError("State directories must be owned by the operator and mode 0700; links are refused.")

    def path(self, relative, parents=False):
        relative = PurePosixPath(relative)
        if relative.is_absolute() or not relative.parts or any(
                p in (".", "..") or not re.fullmatch(r"[A-Za-z0-9_.-]+", p)
                for p in relative.parts):
            raise ToolError("Invalid saved-file key.")
        path = self.base
        for part in relative.parts[:-1]:
            path /= part
            if parents:
                self._directory(path)
            else:
                self._directory_check(path)
        return path / relative.parts[-1]

    def _directory_check(self, path):
        st = path.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != self.owner or st.st_mode & 0o077:
            raise ToolError("Unsafe directory in the saved-file path.")

    def _open(self, relative, flags=os.O_RDONLY):
        path = self.path(relative, parents=bool(flags & os.O_CREAT))
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != self.owner or st.st_mode & 0o077:
            os.close(fd)
            raise ToolError("Saved files must be private regular files; links are refused.")
        return fd

    def read(self, relative, maximum=8 * 1024 * 1024):
        fd = self._open(relative)
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(maximum + 1)
        if len(data) > maximum:
            raise ToolError("File exceeds the 8 MiB report limit; use --raw to stream it.")
        return data

    def write(self, relative, data):
        if isinstance(data, str):
            data = data.encode()
        path = self.path(relative, parents=True)
        if path.exists() or path.is_symlink():
            fd = self._open(relative)
            os.close(fd)
        fd, temporary = tempfile.mkstemp(prefix=".write-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return str(path)

    def json(self, relative, value):
        return self.write(relative, json.dumps(value, indent=2, ensure_ascii=False) + "\n")

    def load(self, relative, default=None):
        try:
            return json.loads(self.read(relative))
        except FileNotFoundError:
            return default

    def journal(self, action, **details):
        data = {"time": now(), "action": action, **details}
        fd = self._open("actions.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND)
        with os.fdopen(fd, "ab") as stream:
            stream.write((json.dumps(data, ensure_ascii=False) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())

    @contextlib.contextmanager
    def lock(self):
        fd = self._open("operation.lock", os.O_RDWR | os.O_CREAT)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ToolError("Another toolkit operation is running.") from None
            yield
        finally:
            os.close(fd)

    def logs(self):
        rows = []
        for root, directories, files in os.walk(self.base, followlinks=False):
            directories[:] = [d for d in directories if d != "backups" and
                               not Path(root, d).is_symlink()]
            for name in files:
                if not name.endswith((".json", ".jsonl", ".log", ".txt")):
                    continue
                key = str(Path(root, name).relative_to(self.base))
                try:
                    fd = self._open(key)
                    st = os.fstat(fd)
                    os.close(fd)
                except (OSError, ToolError):
                    continue
                rows.append({"file": key, "bytes": st.st_size,
                             "modified_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds")})
        return sorted(rows, key=lambda r: r["modified_utc"], reverse=True)

    def log_key(self, key):
        if key not in {row["file"] for row in self.logs()}:
            raise ToolError("Choose a file key from logs --list. Backups are excluded.")
        return key

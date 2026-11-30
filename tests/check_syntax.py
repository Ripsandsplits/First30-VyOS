#!/usr/bin/env python3
"""Parse Python sources without executing them or writing .pyc cache files."""
from __future__ import annotations

import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True


def source_files(base):
    def cannot_scan(error):
        raise error
    for folder in ("lib", "tests"):
        for directory, children, filenames in os.walk(base / folder, followlinks=False, onerror=cannot_scan):
            children[:] = sorted(name for name in children if name != "__pycache__" and
                                 not Path(directory, name).is_symlink())
            for name in sorted(filenames):
                path = Path(directory, name)
                if path.suffix == ".py" and not path.is_symlink():
                    yield path


def main(base=None):
    base = Path(base) if base is not None else Path(__file__).resolve().parents[1]
    count, failures = 0, 0
    try:
        files = list(source_files(base))
    except OSError as error:
        print(f"ERROR: Cannot enumerate Python sources ({type(error).__name__}).", file=sys.stderr)
        return 1
    for path in files:
        count += 1
        try:
            compile(path.read_bytes(), str(path), "exec")
        except (SyntaxError, OSError) as error:
            failures += 1
            if isinstance(error, SyntaxError):
                detail = f"line {error.lineno}: {error.msg}"
            else:
                detail = f"cannot read source ({type(error).__name__})"
            print(f"ERROR: {path.relative_to(base)}: {detail}", file=sys.stderr)
    if not count:
        print("ERROR: No Python source files found under lib/ or tests/.", file=sys.stderr)
        return 1
    if failures:
        print(f"Syntax check failed: {failures} of {count} files.", file=sys.stderr)
        return 1
    print(f"Syntax check passed: {count} Python files. No bytecode cache files written.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

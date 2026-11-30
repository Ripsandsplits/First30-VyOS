#!/usr/bin/env python3
"""Isolated Python entry point. Add only this package's trusted lib directory."""
import os
from pathlib import Path
import resource
import sys

# Root runs must not leave private, root-owned bytecode caches in a user's clone.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ToolError, clean
from toolkit import main

if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    try:
        raise SystemExit(main())
    except ToolError as error:
        print("ERROR: " + clean(str(error)), file=sys.stderr)
        raise SystemExit(1)
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled. Review any action already started before retrying.", file=sys.stderr)
        raise SystemExit(130)
    except BrokenPipeError:
        raise SystemExit(1)
    except Exception as error:
        # Avoid leaking native exception text, which may include a hash or config.
        print("ERROR: Unexpected " + type(error).__name__ +
              "; inspect native configuration and the action log before retrying.", file=sys.stderr)
        raise SystemExit(1)

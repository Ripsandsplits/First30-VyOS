#!/bin/bash
# First30 VyOS Toolkit. Keep lib/ next to this launcher.
set +x
set -euo pipefail
umask 077
kit_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec /usr/bin/python3 -I -B "$kit_dir/lib/vy_start.py" "$@"

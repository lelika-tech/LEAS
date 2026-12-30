#!/bin/sh
# Install LEAS for the current user on macOS or Linux.
set -eu
folder=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
for python in python3.14 python3.13 python3.12 python3; do
    if command -v "$python" >/dev/null 2>&1 &&
        "$python" -I -c 'import sys, venv, ensurepip; sys.exit(not (3, 12) <= sys.version_info[:2] <= (3, 14))' 2>/dev/null; then
        exec "$python" -I -B "$folder/install.py" "$@"
    fi
done
echo "LEAS needs Python 3.12, 3.13 or 3.14 with venv. Get it from https://www.python.org/downloads/" >&2
exit 1

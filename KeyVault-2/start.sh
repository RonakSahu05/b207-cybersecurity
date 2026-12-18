#!/bin/sh
# Keep setup and the database next to this script, even if launched from Finder.
set -eu
cd "$(dirname "$0")"
umask 077

if [ ! -x .venv/bin/python ]; then
    for py in python3 python3.12 python3.13 python3.14 python3.11; do
        if command -v "$py" >/dev/null && "$py" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
            "$py" -m venv .venv
            break
        fi
    done
fi
if [ ! -x .venv/bin/python ]; then
    echo "Install Python 3.11 or later with venv, then run sh start.sh again." >&2
    exit 1
fi

if ! cmp -s requirements.txt .venv/installed.txt ||
    ! .venv/bin/python -c 'import vault, cheroot' 2>/dev/null; then
    .venv/bin/python -m pip install --disable-pip-version-check -r requirements.txt
    .venv/bin/python -m pip check
    cp requirements.txt .venv/installed.txt
fi
exec .venv/bin/python -m vault

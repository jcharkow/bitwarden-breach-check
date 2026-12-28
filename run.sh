#!/bin/sh
# Runs one exact version of bw_breach_check.py. Review that version before changing COMMIT.
COMMIT=ced28fd0b7cc6d021cbc4565b14eb2ed2c9dbd9a
# The Bitwarden CLI: "bw" searches your PATH, or give the full path, e.g. BW="$HOME/Downloads/bw"
BW=bw
exec env PYTHONPATH= PYTHONSAFEPATH=1 uv run --no-config --python '>=3.11' "https://raw.githubusercontent.com/jcharkow/bitwarden-breach-check/$COMMIT/bw_breach_check.py" "$BW"

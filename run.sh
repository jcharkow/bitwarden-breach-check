#!/bin/sh
# Runs one exact version of bw_breach_check.py. Review that version before changing COMMIT.
COMMIT=61bcb985dd6377a6be07f532150b00e88c9fe5e1
# The Bitwarden CLI: "bw" searches your PATH, or give the full path, e.g. BW="$HOME/Downloads/bw"
BW=bw
exec env PYTHONSAFEPATH=1 uv run "https://raw.githubusercontent.com/jcharkow/bitwarden-breach-check/$COMMIT/bw_breach_check.py" "$BW"

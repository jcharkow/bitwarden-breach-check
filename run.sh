#!/bin/sh
# Runs one exact version of bw_breach_check.py. Review that version before changing COMMIT.
COMMIT=733b976378a4169f37c4c3e360bbbc44e9571c44
exec env PYTHONSAFEPATH=1 uv run "https://raw.githubusercontent.com/jcharkow/bitwarden-breach-check/$COMMIT/bw_breach_check.py"

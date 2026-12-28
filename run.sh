#!/bin/sh
# Runs one exact version of bw_breach_check.py. Review that version before changing COMMIT.
COMMIT=b567712dcee564b3464444b0036d356c15aeecf9
exec uv run "https://raw.githubusercontent.com/jcharkow/bitwarden-breach-check/$COMMIT/bw_breach_check.py"

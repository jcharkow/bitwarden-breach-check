#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# ///
"""List Bitwarden logins whose passwords are breached or reused.

Coded with Claude Opus 5.6 (claude-opus-5-6). Python standard library only.
Run it by hand, on your own computer. See README.md.
"""

import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request

API = "https://api.pwnedpasswords.com/range/"


class AuditError(Exception):
    """An error whose message is safe to show: it never contains vault data."""


def run_bw(bw, args, env, interactive=False):
    """Run the Bitwarden CLI and return its stdout as bytes."""
    if not interactive:
        args = [*args, "--nointeraction"]
    result = subprocess.run(
        [bw, *args],
        env=env,
        stdin=None if interactive else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
    )
    if result.returncode != 0:
        raise AuditError(f"'bw {args[0]}' failed.")
    return result.stdout


def read_logins(bw):
    """Unlock the vault, return [(label, sha1)], and always lock it again."""
    env = os.environ.copy()
    env.pop("BW_SESSION", None)

    status = json.loads(run_bw(bw, ["status"], env))["status"]
    if status == "unauthenticated":
        raise AuditError("You are not logged in. Run 'bw login' first.")

    try:
        # bw itself asks for the master password; this script never sees it.
        session = run_bw(bw, ["unlock", "--raw"], env, interactive=True)
        env["BW_SESSION"] = session.decode().strip()
        try:
            run_bw(bw, ["sync"], env)
        except AuditError:
            print("Warning: sync failed; checking the last synced copy.", file=sys.stderr)
        return extract_logins(run_bw(bw, ["list", "items"], env))
    finally:
        try:
            run_bw(bw, ["lock"], env)
        except AuditError:
            print("WARNING: could not lock the vault. Run 'bw lock'.", file=sys.stderr)


def extract_logins(raw):
    """Keep only a label and a password hash for each login."""
    logins = []
    for item in json.loads(raw):
        login = item.get("login") or {}
        password = login.get("password")
        if password:
            label = clean(item.get("name") or "(no name)")
            if login.get("username"):
                label += f" ({clean(login['username'])})"
            logins.append((label, sha1(password)))
    return logins


def sha1(password):
    # SHA-1 is what the Pwned Passwords API uses, not a choice made here.
    return hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()


def clean(text):
    """Replace control characters so an item name cannot manipulate the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def breach_count(digest):
    """Return how often a password was seen. Only 5 hash characters are sent."""
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        API + prefix,
        headers={"User-Agent": "bw-breach-check", "Add-Padding": "true"},
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                body = response.read().decode()
            break
        except (OSError, http.client.HTTPException):  # OSError includes URLError
            if attempt == 2:
                raise AuditError("Could not reach the Pwned Passwords API.") from None
            time.sleep(2**attempt)
    lines = body.splitlines()
    if not lines or not all(re.fullmatch(r"[0-9A-F]{35}:[0-9]+", line) for line in lines):
        raise AuditError("Unexpected reply from the Pwned Passwords API.")
    for line in lines:
        candidate, _, count = line.partition(":")
        if candidate == suffix:
            return int(count)
    return 0


def audit(logins):
    """Print the report. Return True if any password is breached or reused."""
    by_hash = {}
    for label, digest in logins:
        by_hash.setdefault(digest, []).append(label)

    print(f"Checking {len(by_hash)} different passwords from {len(logins)} logins...")
    breached = []
    for digest, labels in by_hash.items():
        count = breach_count(digest)
        if count:
            breached.append((count, sorted(labels)))
    reused = [sorted(labels) for labels in by_hash.values() if len(labels) > 1]

    print(f"\nBREACHED: {len(breached)} password(s)")
    for count, labels in sorted(breached, reverse=True):
        for label in labels:
            print(f"  {label} - seen {count:,} times")

    print(f"\nREUSED: {len(reused)} password(s)")
    for labels in sorted(reused):
        print(f"  Same password on {len(labels)} logins:")
        for label in labels:
            print(f"    {label}")

    return bool(breached or reused)


def main():
    sys.stdout.reconfigure(errors="replace")
    bw = shutil.which(sys.argv[1] if len(sys.argv) > 1 else "bw")
    if not bw:
        print("Error: the Bitwarden CLI (bw) was not found. See README.md.", file=sys.stderr)
        return 2
    try:
        logins = read_logins(bw)
        print("Vault locked.")
        if not logins:
            raise AuditError("bw returned no logins with passwords.")
        return 1 if audit(logins) else 0
    except AuditError as error:
        print(f"Error: {error} The check did NOT complete.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nStopped. The check did NOT complete.", file=sys.stderr)
        return 2
    except Exception as error:
        # Show only the type: the message could contain vault data.
        print(f"Unexpected {type(error).__name__}. The check did NOT complete.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

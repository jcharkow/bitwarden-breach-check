"""Offline tests with a fake bw, a fake API and made-up passwords.

Run: python3 -m unittest -v
"""

import contextlib
import io
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

import bw_breach_check as app

BREACHED, REUSED, UNIQUE = "fake-breached", "fake-reused", "fake-unique-é"
VAULT = [
    {"name": "Shop", "login": {"username": "me", "password": BREACHED, "totp": "FAKE-TOTP"}},
    {"name": "Forum\x1b[2J", "login": {"username": None, "password": REUSED}},
    {"name": "Wiki", "login": {"username": "me", "password": REUSED}},
    {"name": "Bank", "login": {"username": "me", "password": UNIQUE}},
    {"name": "Empty", "login": {"username": "me", "password": None}},
    {"name": "Note", "notes": "FAKE-NOTE", "login": None},
]

FAKE_BW = """#!{python}
import os, pathlib, sys
here = pathlib.Path(__file__).parent
cmd = sys.argv[1]
session = os.environ.get("BW_SESSION")
with open(here / "log", "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\\n")
if cmd == (here / "fail").read_text():
    sys.exit(1)
if cmd == "status":
    print('{{"status": "%s"}}' % (here / "status").read_text())
elif cmd == "unlock":
    assert session is None
    print("fake-session", end="")
elif cmd == "list":
    assert session == "fake-session"
    print((here / "vault").read_text())
"""


class FakeAPI:
    def __init__(self):
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append(request)
        digest = app.sha1(BREACHED)
        lines = ["0" * 35 + ":7"]
        if request.full_url.endswith(digest[:5]):
            lines.append(digest[5:] + ":1234")
        # Padding entries always have a count of 0.
        lines.append(app.sha1(UNIQUE)[5:] + ":0")
        return io.BytesIO("\r\n".join(lines).encode())


@unittest.skipIf(os.name == "nt", "the fake bw is a POSIX script")
class EndToEnd(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        self.bw = self.dir / "bw"
        self.bw.write_text(FAKE_BW.format(python=sys.executable))
        self.bw.chmod(stat.S_IRWXU)
        (self.dir / "status").write_text("locked")
        (self.dir / "fail").write_text("")
        (self.dir / "vault").write_text(json.dumps(VAULT))

    def run_app(self, api=None):
        self.api = api or FakeAPI()
        out, err = io.TextIOWrapper(io.BytesIO(), "utf-8"), io.StringIO()
        with (
            mock.patch.object(app.shutil, "which", return_value=str(self.bw)),
            mock.patch.object(app.urllib.request, "urlopen", self.api),
            mock.patch.object(app.time, "sleep"),
            mock.patch.dict(os.environ, {"BW_SESSION": "stale"}),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = app.main()
        out.seek(0)
        self.log = (self.dir / "log").read_text().splitlines()
        return code, out.read(), err.getvalue()

    def test_report(self):
        code, out, _ = self.run_app()
        self.assertEqual(code, 1)
        self.assertIn("Checking 3 different passwords from 4 logins", out)
        self.assertIn("BREACHED: 1 password(s)\n  Shop (me) - seen 1,234 times", out)
        self.assertIn("Same password on 2 logins:\n    Forum?[2J\n    Wiki (me)", out)
        self.assertNotIn("Bank", out)

    def test_no_secret_is_printed_or_sent(self):
        _, out, err = self.run_app()
        sent = " ".join(r.full_url + str(r.headers) for r in self.api.requests)
        for secret in (BREACHED, REUSED, UNIQUE, "FAKE-TOTP", "FAKE-NOTE", "fake-session"):
            self.assertNotIn(secret, out + err + sent + " ".join(self.log))
        for request in self.api.requests:
            self.assertRegex(request.full_url, r"^https://api\.pwnedpasswords\.com/range/[0-9A-F]{5}$")
            self.assertEqual(request.get_header("Add-padding"), "true")

    def test_clean_vault(self):
        (self.dir / "vault").write_text(json.dumps([VAULT[3]]))
        self.assertEqual(self.run_app()[0], 0)

    def test_vault_is_locked_before_any_network_check(self):
        locked = []

        class API(FakeAPI):
            def __call__(api, request, timeout):
                locked.append("lock --nointeraction" in (self.dir / "log").read_text())
                return super().__call__(request, timeout)

        self.run_app(API())
        self.assertTrue(locked and all(locked))

    def test_vault_is_locked_after_failure(self):
        (self.dir / "fail").write_text("list")
        code, _, err = self.run_app()
        self.assertEqual(code, 2)
        self.assertIn("did NOT complete", err)
        self.assertEqual(self.log[-1], "lock --nointeraction")

    def test_sync_failure_only_warns(self):
        (self.dir / "fail").write_text("sync")
        code, _, err = self.run_app()
        self.assertEqual(code, 1)
        self.assertIn("sync failed", err)

    def test_network_failure_is_not_reported_as_clean(self):
        code, out, err = self.run_app(mock.Mock(side_effect=OSError))
        self.assertEqual(code, 2)
        self.assertIn("did NOT complete", err)
        self.assertNotIn("BREACHED", out)

    def test_crash_is_not_reported_as_clean_and_still_locks(self):
        (self.dir / "vault").write_text("not json: " + BREACHED)
        code, out, err = self.run_app()
        self.assertEqual(code, 2)
        self.assertNotIn(BREACHED, out + err)
        self.assertEqual(self.log[-1], "lock --nointeraction")

    def test_not_logged_in(self):
        (self.dir / "status").write_text("unauthenticated")
        code, _, err = self.run_app()
        self.assertEqual(code, 2)
        self.assertIn("bw login", err)


if __name__ == "__main__":
    unittest.main()

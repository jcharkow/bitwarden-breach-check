# bitwarden-breach-check

Lists the logins in your Bitwarden vault whose passwords are **breached** or **reused**. It works with a free Bitwarden account.

> **Coded with Claude Opus 5.6** (`claude-opus-5-6`, by Anthropic). It has not had an independent security audit. It is one short Python file with no third-party packages, so please [read it](bw_breach_check.py) before you run it.
>
> AI wrote the code but plays no part in running it. **Run it yourself, in a normal terminal.** Never run it through an AI agent or paste vault data into a chat.

Example output (made-up logins):

```
Checking 212 different passwords from 230 logins...

BREACHED: 1 password(s)
  Old forum (josh) - seen 1,234 times

REUSED: 1 password(s)
  Same password on 2 logins:
    Shop (me@example.com)
    Wiki (me@example.com)
```

## Quick start (with uv)

First install and log in to the Bitwarden CLI ([setup steps 1-4](#setup-once)). Then, with [uv](https://docs.astral.sh/uv/getting-started/installation/) installed, download [`run.sh`](run.sh) (macOS or Linux) and run it. It replaces step 5 and "Run it", with no clone and no Python setup:

```bash
sh run.sh
```

`COMMIT` in `run.sh` pins one exact version of the script, so later changes to this repo can't change what you run. To update, review the new version of `bw_breach_check.py`, then set `COMMIT` to its full commit hash. Avoid setting it to `main`: that would run whatever is there at the time.

If `bw` isn't on your `PATH`, set `BW` in `run.sh` to its full path, e.g. `BW="$HOME/Downloads/bw"`.

Without uv, follow all the steps below.

## Setup (once)

You need Python 3.11 or newer (`python3 --version`) and the official Bitwarden CLI, `bw`.

### 1. Download the Bitwarden CLI

Open [Bitwarden's releases](https://github.com/bitwarden/clients/releases) and find the newest one titled **CLI v...** (browser, desktop and web releases are listed there too). For example: [CLI v2026.11.2](https://github.com/bitwarden/clients/releases/tag/cli-v2026.11.2). Under **Assets**, download the file for your computer:

| Computer | File |
|---|---|
| Mac, Apple silicon | `bw-oss-macos-arm64-<version>.zip` |
| Mac, Intel | `bw-oss-macos-<version>.zip` |
| Linux, x64 | `bw-oss-linux-<version>.zip` |
| Linux, arm64 | `bw-oss-linux-arm64-<version>.zip` |
| Windows | `bw-oss-windows-<version>.zip` |

This guide avoids npm because a [malicious version (2026.4.0) was briefly published there](https://community.bitwarden.com/t/bitwarden-cli-2026-4-0-infected-with-malware/96126) in April 2026. If you ever installed that version, deal with that first.

### 2. Verify the download

Compute the file's SHA-256, using the name of the file you downloaded:

```bash
shasum -a 256 bw-oss-macos-arm64-2026.11.2.zip     # macOS
sha256sum bw-oss-linux-2026.11.2.zip               # Linux
Get-FileHash bw-oss-windows-2026.11.2.zip          # Windows PowerShell
```

It must match the `sha256:` value beside that file on the release page. If it doesn't, delete the file and stop.

### 3. Install it

macOS or Linux:

```bash
unzip bw-oss-*.zip
chmod +x bw
sudo mkdir -p /usr/local/bin
sudo mv bw /usr/local/bin/
bw --version
```

Windows: unzip it, put `bw.exe` in a folder that is on your `PATH`, then run `bw --version` in a new PowerShell window.

### 4. Log in

```bash
bw login
```

Enter your email, master password and two-step code when asked. If your account is on Bitwarden's EU server, first run `bw config server https://vault.bitwarden.eu`; if you self-host, use your own address.

`bw login` also prints a session key. Ignore it: you don't need to copy or export it.

### 5. Get this script

```bash
git clone https://github.com/jcharkow/bitwarden-breach-check.git
cd bitwarden-breach-check
```

Optionally, run the tests. They use a fake vault and need neither your account nor the internet:

```bash
python3 -m unittest -v
```

## Run it

```bash
python3 bw_breach_check.py
```

On Windows, use `py bw_breach_check.py`. If `bw` isn't on your `PATH`, add its full path at the end: `python3 bw_breach_check.py /path/to/bw`.

`bw` asks for your master password. The script reads the vault, locks it, and then checks the passwords one at a time, so a large vault can take a few minutes.

When you're done, close the terminal, because the report shows which of your accounts are weak. To also remove the encrypted vault copy that `bw` keeps on your computer, run `bw logout`; you'll then need `bw login` next time.

### What to do with the results

- **Breached:** change it now, starting with email and banking. The count is how often that *password* appears in known breaches, not proof that your account was broken into.
- **Reused:** give each login its own generated password.
- **`The check did NOT complete`:** don't treat it as a clean result. Fix the problem and run it again.

Exit codes: `0` nothing found, `1` something found, `2` did not complete.

## Security

**What leaves your computer.** For each different password, the first 5 characters of its SHA-1 hash go to the free [Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords) over HTTPS. It returns every breached hash that starts with those 5 characters, and the comparison happens on your computer. Passwords, full hashes, usernames and item names are never sent. Responses are padded so their size gives nothing away. `bw` itself talks to Bitwarden as usual.

**What the script does**

- Leaves the master password prompt to `bw` and never sees what you type.
- Never writes vault data to disk, and never prints a password.
- Keeps only names, usernames and password hashes, and locks the vault before contacting the API.

**What it can't protect against**

- Malware on your computer, or a tampered `bw`.
- Traces in memory. `bw` hands over the whole decrypted vault, including notes and authenticator seeds. The script discards what it doesn't need, but Python can't guarantee that memory is wiped.

**What it doesn't check**

- Weak passwords that are neither breached nor reused.
- Archived items, items in the trash, and passwords kept in notes or custom fields.
- Items `bw` can't decrypt, and shared items whose password your organization hides from you. `bw` gives no warning about either.
- Whether your email address appears in a breach. Bitwarden's free Data Breach report does that.

If you belong to a Bitwarden organization, its event log may record shared items as viewed.

**Don't redirect the output to a file inside this folder**, and never commit a vault export. `.gitignore` blocks common export file types, but only as a backstop.

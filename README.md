# pwrot — assisted password-rotation agent

[![PyPI](https://img.shields.io/pypi/v/pwrot.svg)](https://pypi.org/project/pwrot/)
[![CI](https://github.com/abhishekkgarala/pwrot/actions/workflows/ci.yml/badge.svg)](https://github.com/abhishekkgarala/pwrot/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Website:** https://abhishekkgarala.github.io/pwrot/
**PyPI:** https://pypi.org/project/pwrot/

`pwrot` reads a CSV of logins, opens each site in a real browser, signs in, walks
the change-password flow, optionally fetches an OTP or reset link from Gmail,
sets a new password, verifies the change, and writes the result to a rotated
CSV.

It is intended for **accounts you own or are explicitly authorized to manage**.
The default is a dry run; `--live` is required to change anything.

```
CSV ──► agent ──► Playwright browser ──► site
          │             ▲
          │             └── Gmail IMAP (optional: OTP / reset link / confirmation)
          ▼
   <name>-rotated.csv + run.json + audit.jsonl + screenshots/
```

The deterministic heuristics use field names, autocomplete hints, button text,
and page structure. An optional local Ollama model can choose which visible
element matches a goal. CAPTCHAs, SMS codes, OS prompts, and missing TOTP seeds
are **not** bypassed: the row is marked `needs human`, a screenshot is saved, and
the run continues.

## Read this first (safety)

- **`--live` is required to change anything.** Without it, `run` is a dry run
  that only reads the CSV. `plan` is always a dry run.
- **The rotated CSV contains plaintext passwords.** JSON reports are masked by
  default; `--include-passwords` stores plaintext old/new passwords in the
  report and should be used only in a private location.
- **Screenshots may contain account data, email addresses, or OTPs.** Keep
  `output/` private and delete it when no longer needed.
- **Only use this on accounts you own.** Automated password changes may violate
  a site's terms and can trigger a lockout. Test with a throwaway account first.
- **The agent does not solve CAPTCHAs or bypass MFA.** Those rows are reported
  for manual completion, or paused in `--assist` mode.
- Banks, payment providers, government sites, the inbox account used for OTPs,
  and password-manager logins are skipped by default.
- Start with a small `--limit` until you trust the heuristics on your sites.

## Requirements

- Python 3.10+
- Windows 10/11, macOS, or Linux
- Chrome, Edge, Brave, or Playwright's bundled Chromium
- Optional: [Ollama](https://ollama.com) for the unfamiliar-page fallback
- Optional: a Gmail account with 2-Step Verification and an App Password
  (needed for sites that send OTPs or reset links)

## Install

Install with `pipx`:

```bash
pipx install pwrot
```

Then run `pwrot` from any directory.

pwrot auto-detects Chrome, Edge, Brave, or Chromium. Install one of those first if
none is available. No YAML or Python environment setup is required.

### Install from source

Use this for development or to run the latest `main`:

```bash
git clone https://github.com/abhishekkgarala/pwrot.git
cd pwrot
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
python -m pip install -U pip
pip install -e ".[dev]"
playwright install chromium
```

Or run `./setup.ps1` on Windows from a source checkout. Create `config.yaml`
and `.env` manually as described below.

## Configure

Create `config.yaml` and `.env` in the project directory. Do not commit either
file. Add secrets to `.env`, for example:

```env
GMAIL_APP_PASSWORD=
```

`config.yaml` is optional when a CSV is passed on the command line:
`pwrot run --live --csv PATH` uses the safe built-in defaults.

Then put the settings below in `config.yaml`. A minimal setup:

```yaml
csv:
  path: "C:/Users/you/Downloads/Passwords.csv"
  output: null               # null = <name>-rotated.csv next to the input

rotation:
  new_password:
    length: 24
    symbols: true
  delay_between_sites_seconds: 5
  max_sites_per_run: 0       # 0 = every row

safety:
  only_domains: []           # if set, ONLY these domains are touched
  skip_domains:
    - "*bank*"
    - "*.gov"
  skip_email_account: true
  skip_password_manager: true

gmail:
  enabled: true
  address: "you@example.com"
  app_password_env: GMAIL_APP_PASSWORD
  folder: "INBOX"

llm:
  enabled: false             # safe deterministic default
  base_url: "http://localhost:11434/v1"
  model: "qwen3.5:4b"
  include_page_text: false
  allow_remote: false

browser:
  headless: false
  slow_mo_ms: 50
  timeout_ms: 30000
  profile_dir: ".browser-profile"
  channel: chrome            # chrome | msedge | null (bundled chromium)

verification:
  relogin: true              # verify by logging in with the new password
  headless: true             # verification uses a separate clean profile
  timeout_seconds: 90

passwords:
  sync: false                # opt in to writing the browser password store
  browser: auto
  user_data_dir: null
  profile: "Default"

report:
  path: "output/run.json"

logging:
  audit_path: "output/audit.jsonl"
```

### CSV input

Required columns: `url`, `password`. A `username` (or `email`) column is used to
sign in; a `totp_secret` column is optional. Unknown columns are preserved.

```csv
name,url,username,password,note
Example,https://www.example.com/login,me@example.com,old-secret,hello
```

Header aliases are accepted (`origin`/`website` for `url`, `email`/`login` for
`username`, `pass` for `password`, `otp`/`2fa` for `totp_secret`).

The input CSV is never modified. New passwords are written to
`<name>-rotated.csv` or an explicit output path.

### Gmail

1. Enable 2-Step Verification on the Google account.
2. Google Account → Security → App passwords → create one for "Mail".
3. Put it in `.env` as `GMAIL_APP_PASSWORD=...` and set `gmail.address`.

The client opens the mailbox **read-only**, so it never marks mail as read. If
OTP mail is filtered into another tab, set `gmail.folder: "[Gmail]/All Mail"`.

If Gmail is disabled or unreachable, sites that require an OTP are reported as
`needs human`; everything else still runs.

### Local model fallback

```powershell
ollama pull qwen3.5:4b
ollama serve
```

The fallback only chooses which visible element matches a goal. It never types
or invents passwords, and it is capped by `llm.max_calls_per_site`.

Privacy controls:

- Form values are never included in prompts.
- Sensitive controls (passwords, OTP, code, token, recovery, payment, PIN) are
  redacted.
- Visible text, ARIA labels, titles, and placeholders are sanitized for URLs,
  email addresses, UUIDs, long tokens, and numeric identifiers.
- Page text is excluded unless `llm.include_page_text: true`; when enabled it
  passes through the same sanitizer.
- Only `localhost`, loopback IP literals, and IPv6 `::1` are treated as local.
  Other endpoints are refused unless `llm.allow_remote: true`.

Keep the model local unless you have reviewed what data leaves the machine.

### Browser

The default launches a dedicated profile in `.browser-profile/`, so sessions
persist between runs. pwrot auto-detects Chrome, Edge, Brave, and Chromium; set
`browser.channel` or `browser.executable_path` only to force a specific browser.
To reuse a Chrome you already started:

```powershell
chrome.exe --remote-debugging-port=9222 --user-data-dir="C:\chrome-pwrot"
```

Then set `browser.attach_url: "http://127.0.0.1:9222"`.

Keep `headless: false`: CAPTCHA and OS prompts need a visible window.

### Re-login verification

Re-login verification is enabled by default. Set
`verification.relogin: false` to disable it.

- pwrot launches a separate browser profile in a temporary directory, with no
  cookies or existing session.
- It navigates to the original URL and performs one sign-in attempt with the new
  password.
- Only after a successful sign-in does it write the rotated CSV or update the
  browser password store.
- A failed, blocked, OTP-gated, or inconclusive re-login marks the row
  `needs human` and leaves the CSV and password store untouched.
- If the site accepted the change but re-login could not be completed, the new
  password is preserved in `relogin-recovery.json` next to the report so you do
  not get locked out. That file is sensitive; move it to a password manager and
  delete it.
- The temporary profile is deleted afterwards.

Verification runs headless by default via `verification.headless: true`. It does
not bypass CAPTCHA or MFA and does not retry repeatedly, reducing lockout risk.

### Browser password manager sync

`pwrot` can write rotated passwords into a Chromium-family browser's built-in
password manager: Chrome, Edge, Brave, Chromium, Vivaldi, and Opera, on Windows,
macOS, and Linux.

- Set `passwords.sync: true` only after reading the security notes.
- Leave `passwords.user_data_dir: null` to auto-detect the profile folder.
- **Close the browser completely** before a live run. Chromium locks and caches
  `Login Data`; a running browser can overwrite the change.
- If the browser is open, the rotation still succeeds and the run prints a
  reminder; sync later with `sync-passwords`.

```powershell
# show every detected store and its profiles
pwrot sync-passwords --list

# after a live run, sync rows marked "updated" in an unmasked report
pwrot sync-passwords --report output/run.json

# target a specific browser and CSV
pwrot sync-passwords --browser chrome --csv "C:/Users/you/Downloads/Chrome Passwords.csv"

# preview the matches without writing
pwrot sync-passwords --browser brave --csv "..." --dry-run

# wait until the browser is closed, then sync
pwrot sync-passwords --browser edge --csv "..." --wait
```

The sync matches a saved login by **host + username**, writes the new password
into `Login Data`, backs the database up first, and verifies the write by
decrypting it. Restart the browser afterwards.

How the password is encrypted depends on the OS:

| OS | Format | Key source |
|---|---|---|
| Windows | `v10`, AES-256-GCM | DPAPI-protected `os_crypt.encrypted_key` in `Local State` |
| macOS | `v10`, AES-128-CBC | "Safe Storage" password from the login Keychain (PBKDF2-SHA1, 1003 iterations) |
| Linux | `v10`, AES-128-CBC | Secret Service via `secret-tool`, or the `peanuts` fallback (PBKDF2-SHA1, 1 iteration) |

Trade-off: recent Chrome/Brave on Windows store new passwords with app-bound
encryption (`v20`). Only the browser itself can create `v20` entries, so the
sync writes legacy `v10` entries. The browser still reads them, but they are not
app-bound. Prefer `--report` (only rows that were just rotated) over `--csv`
(which rewrites every matching row).

The password-manager **UI** can be locked behind Windows Hello or a similar
reauthentication gate. The sync does not try to bypass that UI; it updates the
encrypted store directly.

## Use it

### Simplest: guided mode

```powershell
pwrot
```

The guided flow finds likely password CSVs, shows the account count, explains
the safety settings, and asks you to type `ROTATE` before changing all accounts.
No YAML is required.

### Direct commands

With no `config.yaml`, pass the CSV directly:

```powershell
# dry run using built-in defaults; re-login verification is enabled
pwrot run --csv "C:/Users/you/Downloads/Passwords.csv"

# make changes
pwrot run --live --csv "C:/Users/you/Downloads/Passwords.csv"
```

Built-in defaults use a visible Chrome browser, keep browser-store sync off,
enable re-login verification, and write `output/run.json` plus
`<name>-rotated.csv`. Start with one row when possible:

```powershell
pwrot run --live --csv "C:/Users/you/Downloads/Passwords.csv" --limit 1
```

When a `config.yaml` is present, the same commands use it automatically:

```powershell
# validate config, CSV, browser, model, Gmail, and detected password stores
pwrot doctor

# inspect what would happen without changing anything
pwrot plan --limit 3

# make a small live run first
pwrot run --live --limit 1
```

Useful flags: `--csv PATH`, `--out PATH`, `--site DOMAIN` (repeatable),
`--limit N`, `--mask`, `--include-passwords`, `-c other-config.yaml`.

### Human-assisted mode

The default run is unattended. Add `--assist` when a site needs a CAPTCHA, an
SMS code, or an unusual page:

```powershell
pwrot run --live --assist --site example.com
```

When a row hits a blocker, pwrot keeps the browser open at that page and waits
in the console:

- Solve only the blocker (CAPTCHA, SMS/email code, or navigate to the right page).
- **Do not type or save the new password yourself.** pwrot still generates,
  fills, submits and verifies it.
- Press **Enter** when ready, or type `s` to skip the row.

Each assist is recorded in `sites/assist-recipes.json` (URLs and control
descriptions only, never passwords or codes). On later runs pwrot logs the
saved tip and tries the recorded page before its own guesses.

`--assist` must run in a normal terminal, not detached or redirected. Set
`assist.enabled: true` in `config.yaml` to make it the default.

### Finding the change-password page automatically

Before a row becomes `needs human`, pwrot tries to discover the right page:

1. A page learned in `--assist` mode (`sites/assist-recipes.json`).
2. A keyless web search (`websearch:` in `config.yaml`). It tries Bing's RSS
   endpoint first, then DuckDuckGo.
3. The built-in URL guesses (`/settings/security`, `/change-password`, ...).
4. The site's own navigation (`discovery.crawl_site`). It follows same-site
   links whose text or URL mentions account, security, settings or password,
   up to `max_pages`. Logout, delete, deactivate and unsubscribe links are
   always excluded.

Search engines block bots unpredictably, so the search step is best-effort and
may return nothing. That is harmless: the site crawl and built-in guesses still
run. Off-site results are never used to enter credentials. They are opened
read-only only when `websearch.allow_external_navigation: true`; the setting
defaults to `false` when omitted.

Email reset links and “Sign in” links are followed only when they resolve to the
account’s own domain or a parent/subdomain covered by the same-site rule. An
off-site reset or login link stops the row at `needs human` instead of sending
credentials elsewhere.

A URL that works is saved to `sites/assist-recipes.json`. Persisted navigation
keeps the site origin and only allowlisted account/security path segments such
as `/account/security`. Query strings, fragments, userinfo, encoded emails,
UUIDs, opaque tokens, and any unknown path segment reduce the saved hint to a
safe prefix or the origin.

## Output

- **`<name>-rotated.csv`** — the original headers plus new passwords. The input
  CSV is never modified. Treat this file as a secret.
- **`output/run.json`** — one record per row: status, reason, verification, and
  screenshot path. Passwords are masked unless `--include-passwords` is used.
- **`output/audit.jsonl`** — secrets-free action log.
- **`output/screenshots/`** — captures for rows that need a human or failed.
  Treat these as sensitive.

Statuses: `updated`, `needs human`, `failed`, `skipped`, `dry run`.

A row is marked `updated` only when the site shows a success message or a
confirmation email arrives. Re-login verification is on by default: pwrot also
signs in again with the new password in a clean profile. Only then is the
password written to the rotated CSV; unverified changes are reported as
`needs human`.

Exit codes: `0` all rows handled, `1` config/CSV/precondition error, `2` at least
one row needs a human or failed, `130` interrupted.

## How it works

1. Open the CSV `url`.
2. If a login form is present, fill the username/email and old password, submit,
   and detect a failed sign-in.
3. Find a change-password entry point (learned page, search result, same-site
   account/security link, or common URL) and open the form.
4. Fill old/new/confirm fields, submit, and answer an email OTP, TOTP code or
   emailed reset link when required.
5. Confirm success on the page or in the inbox, then record the new password.
6. Skip CAPTCHA/SMS/unknown-TOTP rows with a screenshot and continue. With
   `--assist`, keep the page open and wait for a human instead.

## Limitations / troubleshooting

- **Unfamiliar pages:** the deterministic pass may miss a custom widget; the
  local model gets one chance per step. If it still cannot proceed, the row is
  reported instead of guessed at.
- **CAPTCHA / device approval / security questions:** completed manually. With
  `--assist` pwrot pauses on the page; otherwise it marks the row `needs human`.
- **Wrong password in the CSV:** the row is reported as `needs human`; fix the
  CSV and re-run that site.
- **Search engines are unreliable:** DuckDuckGo/Google may show bot checks and
  Bing may return generic results. This does not block the site crawl or the
  built-in guesses.
- **Some sites cannot be automated:** tenant portals and app-only settings may
  still require manual work.

## Project layout

```
src/pwrot/
  cli.py          command line: run | plan | doctor | sync-passwords
  config.py       config.yaml loader
  csv_store.py    CSV read/write and header aliases
  models.py       Credential / AccountResult / Status
  dom.py          Playwright page wrapper + element snapshot + recorder
  heuristics.py   login, password, OTP, CAPTCHA and success detection
  llm.py          OpenAI-compatible client with prompt redaction
  agent.py        per-account state machine and safety rules
  recipes.py      secret-free per-site hints learned in --assist mode
  websearch.py    keyless search clients (Bing RSS, DuckDuckGo) + ranking
  discover.py     same-site account/security link discovery
  mail.py         Gmail OTP / reset-link / confirmation polling
  gmail_imap.py   read-only IMAP + extraction helpers
  browser.py      Playwright launch or CDP attach
  browser_store.py Chromium Login Data sync for every browser/OS
  brave.py        compatibility shim; defaults to Brave
  security.py     password generation, masking, redaction
  totp.py         TOTP generation
  report.py       JSON summary
  audit.py        append-only JSONL trail
```

## Development

```powershell
pip install -e ".[dev]"
ruff check src tests
python -m unittest discover -s tests
python -m build
```

See `CONTRIBUTING.md` and `SECURITY.md`. Never use a real account while
developing, and never include real credentials in a test or bug report.
Release steps and PyPI trusted publishing are documented in `RELEASING.md`.

## License

MIT. See `LICENSE`.

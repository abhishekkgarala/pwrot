# pwrot — rotate old passwords safely

[![PyPI](https://img.shields.io/pypi/v/pwrot.svg)](https://pypi.org/project/pwrot/)
[![CI](https://img.shields.io/github/actions/workflow/status/abhishekkgarala/pwrot/ci.yml?branch=main)](https://github.com/abhishekkgarala/pwrot/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Website:** https://abhishekkgarala.github.io/pwrot/  
**PyPI:** https://pypi.org/project/pwrot/

pwrot takes a CSV of logins, opens each site in a real browser, signs in, changes
the password, and verifies the new password by signing in again in a clean
browser profile. The original CSV is never modified; a rotated copy is written
instead.

Use it only on accounts you own or are explicitly authorized to manage.

> **Guided-flow status:** the zero-argument `pwrot` wizard, re-login verification
> by default, and browser auto-detection are on `main` and will ship in the next
> release. On the currently published `0.3.2`, use the source install below to
> try this flow now.

## Safety first

- `--live` is required to change anything. Without it, pwrot performs a dry run.
- CAPTCHA, SMS, OTP, and OS prompts are never bypassed. Those rows become
  `needs human`.
- pwrot does not enter credentials on a different site. Off-site login, reset,
  and forgot-password links stop the row.
- JSON reports are masked by default.
- Rotated CSVs, unmasked reports, screenshots, and recovery files contain
  secrets. Keep them private.
- Banks, payment providers, government sites, and the OTP inbox account are
  skipped by default.
- Test one account before running a whole file.

## Requirements

- Windows 10/11, macOS, or Linux
- [pipx](https://pipx.pypa.io/)
- Chrome, Edge, Brave, or Chromium
- Optional: Gmail App Password for sites that send OTP or reset links
- Optional: local Ollama for the unfamiliar-page fallback

pwrot auto-detects the installed browser. No Python environment or YAML file is
needed for normal use.

## Install

```bash
pipx install pwrot
```

Then run:

```bash
pwrot
```

## Quick start

### Guided mode

```bash
pwrot
```

pwrot finds likely password CSVs, shows how many accounts it found, explains the
safety settings, and asks you to type `ROTATE` before changing all accounts.

```text
Accounts:       9
Output CSV:     C:\Users\you\Downloads\Brave Passwords-rotated.csv
Report:         C:\Users\you\pwrot\output\run.json
Re-login check: on
Browser sync:   off

Type ROTATE to change all 9 passwords, or press Enter to cancel:
```

### Direct dry run

```bash
pwrot run --csv "C:/Users/you/Downloads/Passwords.csv"
```

### Direct live run

```bash
pwrot run --live --csv "C:/Users/you/Downloads/Passwords.csv"
```

### Start with one account

```bash
pwrot run --live --csv "C:/Users/you/Downloads/Passwords.csv" --limit 1
```

Or target a specific domain:

```bash
pwrot run --live --csv "C:/Users/you/Downloads/Passwords.csv" --site example.com --limit 1
```

## What happens during a run

1. pwrot reads a CSV and skips rows blocked by safety rules.
2. It opens a real browser, signs in, and finds the change-password page.
3. It generates, fills, submits, and confirms the new password.
4. It opens a temporary clean browser profile and signs in with the new password.
5. Only after that verification does it write the new password to the rotated CSV.
6. If verification fails, the row becomes `needs human`, and the CSV and browser
   store are left untouched.

If a site accepted the change but re-login verification could not complete, the
new password is preserved in:

```text
relogin-recovery.json
```

next to the report. Use it to sign in manually or reset the account, then move it
to your password manager and delete it.

## Output files

| File | Purpose |
|---|---|
| `<input>-rotated.csv` | Original columns plus new passwords. Treat as a secret. |
| `output/run.json` | Per-row status and reasons. Passwords masked by default. |
| `output/audit.jsonl` | Secrets-free action trail. |
| `output/relogin-recovery.json` | Only created when post-change re-login fails. |
| `output/screenshots/` | Screenshots for rows that need a human or fail. |

The input CSV is never modified.

## CSV format

Required columns:

```csv
url,password
https://example.com/login,old-password
```

Recommended:

```csv
url,username,password
https://example.com/login,me@example.com,old-password
```

Optional columns include `totp_secret` and notes. Header aliases such as
`website`, `email`, `pass`, `otp`, and `2fa` are accepted. Unknown columns are
preserved.

## Gmail OTP and reset links

Gmail is optional. If a site sends an OTP or reset link, configure a Google App
Password in `.env`:

```env
GMAIL_APP_PASSWORD=your-app-password
```

Then enable Gmail in the advanced config:

```yaml
gmail:
  enabled: true
  address: "you@example.com"
  app_password_env: GMAIL_APP_PASSWORD
  folder: "INBOX"
```

The mailbox is opened read-only. If Gmail is not configured, OTP rows are marked
`needs human`; other rows still run.

## Human-assisted blockers

For CAPTCHA, SMS, or an unusual page:

```bash
pwrot run --live --assist --csv "C:/Users/you/Downloads/Passwords.csv"
```

When a row is blocked, the browser stays open:

- Solve only the blocker.
- Do not type or save the new password yourself; pwrot still fills and verifies it.
- Press **Enter** to continue, or type `s` to skip.

`--assist` requires a real terminal.

## Advanced configuration

YAML is optional. Use it only when you need to change defaults.

Create `config.yaml` next to where you run `pwrot`:

```yaml
csv:
  path: "C:/Users/you/Downloads/Passwords.csv"
  output: null

rotation:
  new_password:
    length: 24
    symbols: true
  delay_between_sites_seconds: 5
  max_sites_per_run: 0

safety:
  only_domains: []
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
  enabled: false
  base_url: "http://localhost:11434/v1"
  model: "qwen3.5:4b"
  include_page_text: false
  allow_remote: false

browser:
  headless: false
  timeout_ms: 30000
  profile_dir: ".browser-profile"
  channel: null            # auto-detect; or chrome | msedge | brave | chromium

verification:
  relogin: true            # clean-session re-login verification
  headless: true
  timeout_seconds: 90

passwords:
  sync: false              # opt in to writing the browser password store
  browser: auto
  user_data_dir: null
  profile: "Default"

report:
  path: "output/run.json"

logging:
  audit_path: "output/audit.jsonl"
```

`config.yaml` and `.env` are gitignored.

### Browser password-store sync

This is advanced and opt-in. Close the target browser completely first.

```bash
pwrot sync-passwords --list
pwrot sync-passwords --report output/run.json
pwrot sync-passwords --browser chrome --csv "C:/path/Chrome Passwords.csv" --dry-run
```

Matching is by host and username. The store is backed up and the write is
verified. Recent Chrome/Brave on Windows use app-bound `v20` encryption; pwrot
writes legacy `v10` entries that the browser still reads but are not app-bound.
Prefer report-based sync over bulk CSV sync.

### Local model fallback

The deterministic heuristics run first. Ollama is optional and only chooses an
element when the page is unfamiliar:

```bash
ollama pull qwen3.5:4b
ollama serve
```

Form values never enter prompts. Remote LLM endpoints are blocked unless
explicitly allowed. Page text is excluded by default.

### Other commands

```bash
pwrot run --help
pwrot plan --help
pwrot doctor
pwrot sync-passwords --help
```

Useful advanced flags:

- `--csv PATH` — input file
- `--out PATH` — output file
- `--site DOMAIN` — process a domain
- `--limit N` — limit rows
- `--assist` — pause at blockers
- `--include-passwords` — plaintext JSON report, sensitive
- `-c config.yaml` — advanced config

## Troubleshooting

### “Config not found”

Pass a CSV directly:

```bash
pwrot run --live --csv "C:/path/passwords.csv"
```

### No browser found

Install Chrome, Edge, Brave, or Chromium. pwrot auto-detects all four.

### “Needs human”

The site requires CAPTCHA, MFA, an OTP, or an unusual flow. Re-run that row with
`--assist`, or complete it manually. Never bypass MFA.

### Password changed but CSV was not updated

Re-login verification failed. Check `relogin-recovery.json` next to the report.
The site may already have the new password.

### Reports are masked

This is intentional. Do not enable `--include-passwords` unless you are in a
private environment.

## Privacy

- No telemetry.
- No cloud service.
- Gmail is read-only.
- Search queries contain only the domain.
- Remote LLM endpoints are refused by default.
- Recipient files and reports stay on your machine.

## Development

```bash
git clone https://github.com/abhishekkgarala/pwrot.git
cd pwrot
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests
python -m unittest discover -s tests
python -m build
```

See `CONTRIBUTING.md`, `SECURITY.md`, and `RELEASING.md`.

## License

MIT. See `LICENSE`.

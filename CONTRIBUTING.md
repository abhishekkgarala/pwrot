# Contributing

## Development setup

```powershell
git clone <repository-url>
cd pwrot
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
pip install -e ".[dev]"
playwright install chromium
```

On macOS or Linux, use `source .venv/bin/activate`.

## Checks

```powershell
ruff check src tests
python -m unittest discover -s tests
python -m build
```

Run only synthetic, offline tests. Never run `pwrot run --live` against a real
account while developing.

## Security rules for contributions

- Use only synthetic credentials and reserved domains such as `example.com`.
- Never commit a real CSV, browser profile, screenshot, report, `.env`, reset
  link, OTP, cookie, or API key.
- Do not add code that bypasses CAPTCHA, MFA, OS reauthentication, or browser
  security prompts.
- Keep credentials on the account's own site.
- Do not weaken the recipe sanitizer, LLM redaction, or remote-endpoint guard.
- Add regression tests for any change involving URLs, secrets, browser stores,
  email, or page snapshots.

## Pull requests

Include:

- the problem and the chosen approach
- tests that would fail before the change
- any privacy or security impact
- confirmation that no live-account testing was performed

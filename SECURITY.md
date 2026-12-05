# Security policy

## Supported versions

Security fixes are provided for the latest `0.3.x` release while the project is
in beta.

## Reporting a vulnerability

Use the repository's **private GitHub Security Advisory** feature. Do not open a
public issue for a vulnerability.

Include:

- affected version and operating system
- a minimal reproduction using synthetic accounts and data
- impact and any suggested fix
- whether credentials, browser stores, Gmail, or local files are involved

**Never include real passwords, OTPs, cookies, reset links, CSV exports,
screenshots, browser databases, or API keys in a report.** Redact identifiers and
replace secrets with synthetic values.

If you accidentally expose a real credential, rotate it immediately and
invalidate active sessions. Deleting a public file or post does not remove
copies that were already downloaded.

## High-risk areas

Review these carefully before using the tool:

- `src/pwrot/browser_store.py` writes directly into a Chromium `Login Data`
  database and creates backups.
- `src/pwrot/gmail_imap.py` and `mail.py` read mailbox messages.
- `src/pwrot/llm.py` sends redacted page element descriptions to a configured
  model endpoint. Non-loopback endpoints are refused unless explicitly allowed.
- `src/pwrot/websearch.py` and `discover.py` navigate to discovered pages.
- Email reset links and “Sign in” links are rejected when they point to a
  different site.
- Credentials are only ever entered on the account's own site or a
  parent/subdomain covered by the same-site rule.
- `output/` reports, rotated CSVs, and screenshots can contain plaintext
  passwords or account data.

## Intended use

Use pwrot only on accounts you own or are explicitly authorized to manage.
Automated password changes may violate a site's terms and can trigger lockouts
or additional verification.

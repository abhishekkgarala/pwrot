# Changelog

## 0.3.3 — 2026-12-06

### Added

- `config.yaml` is optional when `--csv` is supplied. Built-in safe defaults
  enable re-login verification, keep browser-store sync off, and write reports
  under `output/`.
- Zero-argument `pwrot` guided CLI: finds likely password CSVs, shows account
  counts and safety settings, and requires typing `ROTATE` before changing all
  accounts.
- Automatic browser detection for Chrome, Edge, Brave, and Chromium on Windows,
  macOS, and Linux.
- One-line usage: `pwrot run --live --csv <file>`.
- Optional clean-session re-login verification
  (`verification.relogin: true`). pwrot opens a temporary browser profile with
  no cookies, signs in once with the new password, and only then writes the
  rotated CSV or updates the browser password store. Failed or inconclusive
  checks stop at `needs human`.
- On a post-change re-login failure, the generated password is preserved in
  `relogin-recovery.json` next to the report while the CSV and browser store
  remain untouched.

### Changed

- Re-login verification is enabled by default. Set
  `verification.relogin: false` to disable it.
- README rewritten around the guided end-user flow; advanced YAML settings moved
  to the bottom.
- macOS 3.12 added to CI and required branch protection.

## 0.3.2 — 2026-12-05

### Added

- PyPI Trusted Publishing via GitHub Actions OIDC. Future releases publish
  without a stored PyPI API token.
- `RELEASING.md` with the trusted-publisher setup and release workflow.

### Changed

- Release automation now runs lint, tests, builds, and `twine check` before
  uploading to PyPI.
- No runtime behavior changed from 0.3.1.

## 0.3.1 — 2026-12-05

### Changed

- PyPI is now the primary installation method: `pip install pwrot` and
  `pipx install pwrot`.
- Added PyPI, CI, and MIT badges to the README.
- Added a separate source-development installation section.
- Updated repository, website, package metadata, and canonical URLs after the
  repository rename to `pwrot`.
- Added a GitHub Pages project site with a dark default theme.
- Published the independent-review-hardened 0.3.0 code to PyPI.

### Fixed

- Browser-store test now uses the platform-aware password decoder, fixing CI on
  Linux and macOS. No runtime behavior changed.

## 0.3.0 — 2026-12-05

### Added

- Opt-in human-assisted mode with a visible console pause and resume.
- Secret-free per-site navigation hints.
- Keyless web-search fallback and bounded same-site discovery.
- Human-assisted and automatic recovery of the change-password page.

### Security

- Learned recipe URLs are reduced to an allowlisted account/security path; all
  queries, fragments, userinfo, emails, UUIDs and opaque tokens are removed.
- LLM-bound element text, ARIA, titles and placeholders are sanitized; form
  values are never read, page text is opt-in, and non-loopback endpoints require
  explicit approval.
- Reset, login and forgot-password links are rejected when they leave the
  account's own site, including redirects and LLM-selected navigation.
- JSON reports are masked by default. Plaintext reports require
  `--include-passwords`.
- Public examples disable browser-store sync, remote LLM use, and off-site
  navigation by default.

## 0.2.0

- Cross-platform Chromium password-store synchronization.
- Gmail OTP and reset-link support.
- Deterministic heuristics with optional local Ollama fallback.
- CSV rotation reports, audit log, screenshots, and dry-run mode.

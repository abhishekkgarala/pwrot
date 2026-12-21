from __future__ import annotations

import fnmatch
import json
import os
import shutil
import tempfile
import time
from dataclasses import replace
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

from .audit import AuditLog
from .browser import BrowserError, BrowserSession
from .config import Config
from .csv_store import CsvStore
from .discover import extract_candidates, normalize_url
from .dom import PageOps
from .gmail_imap import GmailClient
from .heuristics import (
    detect_blocker,
    find_forgot_link,
    find_login_link,
    find_otp_fields,
    find_password_fields,
    find_reset_link,
    find_submit,
    find_username_field,
    is_login_url,
    is_reauth_prompt,
    looks_logged_in,
    page_failure,
    page_success,
)
from .llm import LLMClient, LLMError
from .mail import Mailbox, MailError
from .models import AccountResult, Credential, Status
from .recipes import RecipeError, RecipeStore, same_origin
from .report import JsonReport
from .security import generate_password, redact, restrict_file
from .totp import generate_totp, seconds_left
from .websearch import SearchError, WebSearcher, is_same_site, rank_results

_MAX_STEPS = 14


def _looks_relevant(result, site: str) -> bool:
    """True when an off-site result plausibly concerns this account.

    Off-site pages are only ever opened read-only, so this is about avoiding
    wasted navigation to generic "password manager" or news pages, not about
    trust. The site's own brand (the label before the TLD) must appear.
    """
    haystack = f"{result.url} {result.title} {result.snippet}".lower()
    if not any(word in haystack for word in ("password", "security", "account")):
        return False
    labels = [part for part in (site or "").lower().split(".") if part]
    brand = labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")
    return bool(brand) and brand in haystack

_HIGH_RISK = [
    "*bank*",
    "*.gov",
    "*paypal*",
    "*stripe*",
    "*coinbase*",
    "*binance*",
    "*aws.amazon.com*",
    "*azure*",
    "*appleid*",
    "*icloud*",
    "*okta*",
    "*workday*",
]

_PASSWORD_MANAGERS = [
    "*bitwarden.com",
    "*1password.com",
    "*lastpass.com",
    "*dashlane.com",
    "*keepersecurity.com",
    "*keepass.info",
    "*nordpass.com",
]

_CHANGE_PATHS = (
    "/settings/security",
    "/change-password",
    "/account/security",
    "/settings/password",
    "/account/password",
    "/security",
)


class AgentError(RuntimeError):
    """Raised for configuration/precondition problems, not per-site failures."""


class NeedsHuman(RuntimeError):
    """The agent reached a step only a human can complete."""

    def __init__(self, reason: str, screenshot: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.screenshot = screenshot


class Agent:
    """Autonomous CSV-driven password reset agent."""

    def __init__(
        self,
        config: Config,
        store: CsvStore,
        *,
        live: bool = False,
        log=print,
        include_passwords: bool = False,
        browser=None,
        mailbox=None,
        llm=None,
        assist: bool = False,
        recipes: RecipeStore | None = None,
        searcher=None,
    ):
        self.config = config
        self.store = store
        self.live = live
        self.log = log
        self.include_passwords = include_passwords
        self.assist = assist

        self.report_path = config.resolve(config.get("report.path", "output/run.json"))
        self.screenshot_dir = self.report_path.parent / "screenshots"
        self.report = JsonReport(self.report_path, include_passwords=include_passwords)
        self.audit = AuditLog(
            config.resolve(config.get("logging.audit_path", "output/audit.jsonl"))
        )

        self._browser = browser
        self._owns_browser = browser is None
        if mailbox is None:
            self._mailbox = self._build_mailbox()
            self._owns_mailbox = True
        else:
            self._mailbox = mailbox
            self._owns_mailbox = False
        self._llm = llm if llm is not None else self._build_llm()
        self._llm_calls = 0
        self._llm_limit = int(config.get("llm.max_calls_per_site", 8) or 8)

        self._recipes = recipes
        if self._recipes is None:
            recipe_path = config.resolve(
                config.get("assist.recipes_path", "sites/assist-recipes.json")
            )
            try:
                self._recipes = RecipeStore(recipe_path)
            except RecipeError as exc:
                self.log(f"  learned-site hints disabled: {exc}")
                self._recipes = None

        self._searcher = searcher
        if self._searcher is None and bool(config.get("websearch.enabled", False)):
            self._searcher = WebSearcher(
                provider=str(config.get("websearch.provider", "duckduckgo") or "duckduckgo"),
                timeout=int(config.get("websearch.timeout_seconds", 10) or 10),
                max_results=int(config.get("websearch.max_results", 8) or 8),
            )
        self._search_cache: dict[str, list] = {}

    # -- lifecycle ---------------------------------------------------------
    def run(
        self,
        only_sites: list[str] | None = None,
        limit: int | None = None,
    ) -> list[AccountResult]:
        credentials = self._select(only_sites)
        if limit is None:
            limit = int(self.config.get("rotation.max_sites_per_run", 0) or 0)
        if limit:
            credentials = credentials[:limit]

        mode = "live" if self.live else "dry run"
        self.log(f"Mode: {mode} | {len(credentials)} account(s) | report: {self.report_path}")
        self.audit.write("run_start", mode=mode, count=len(credentials))

        results: list[AccountResult] = []
        try:
            for index, credential in enumerate(credentials, start=1):
                self.log(
                    f"[{index}/{len(credentials)}] {credential.site} "
                    f"({credential.username or 'no username'})"
                )
                result = self._process(credential)
                results.append(result)
                self.report.write(results, mode=mode)
                self.audit.write(
                    "account_result",
                    site=credential.site,
                    username=credential.username,
                    status=result.status.value,
                    reason=result.reason,
                )
                self._pause(index, len(credentials))
        finally:
            self.close()

        self.audit.write(
            "run_end", updated=sum(1 for result in results if result.status == Status.UPDATED)
        )
        return results

    def close(self) -> None:
        if self._browser is not None and self._owns_browser:
            self._browser.close()
        self._browser = None
        if self._mailbox is not None and self._owns_mailbox:
            self._mailbox.close()
        self._mailbox = None

    # -- per account -------------------------------------------------------
    def _process(self, credential: Credential) -> AccountResult:
        result = AccountResult(
            site=credential.site,
            url=credential.url,
            username=credential.username,
            old_password=credential.password,
        )
        reason = self._safety_reason(credential)
        if reason:
            result.status = Status.SKIPPED
            result.reason = reason
            self.log(f"  {reason}")
            return result

        if not self.live:
            result.status = Status.DRY_RUN
            result.reason = "dry run: no password changed"
            self.log(f"  {result.reason}")
            return result

        self._llm_calls = 0
        started = datetime.now(timezone.utc)
        new_password = self._generate_password()
        page: PageOps | None = None
        try:
            page = self._new_page()
            return self._run_account(page, credential, result, new_password, started)
        except NeedsHuman as exc:
            if self.assist and page is not None:
                try:
                    return self._assist_account(
                        page, credential, result, exc, new_password, started
                    )
                except NeedsHuman as exc_after:
                    exc = exc_after
                except Exception as exc_after:  # noqa: BLE001 - keep the batch alive
                    result.status = Status.FAILED
                    result.reason = redact(
                        f"{type(exc_after).__name__}: {exc_after}",
                        [credential.password],
                    )
                    result.screenshot = page.screenshot(credential.site)
                    self.log(f"  FAILED: {result.reason}")
                    return result
            result.status = Status.NEEDS_HUMAN
            result.reason = redact(exc.reason, [credential.password])
            result.screenshot = exc.screenshot or (
                page.screenshot(credential.site) if page is not None else ""
            )
            self.log(f"  NEEDS HUMAN: {result.reason}")
        except Exception as exc:  # noqa: BLE001 - one row must not stop the batch
            result.status = Status.FAILED
            result.reason = redact(f"{type(exc).__name__}: {exc}", [credential.password])
            result.screenshot = page.screenshot(credential.site) if page is not None else ""
            self.log(f"  FAILED: {result.reason}")
        finally:
            if page is not None:
                page.close()
        return result

    def _run_account(
        self,
        page: PageOps,
        credential: Credential,
        result: AccountResult,
        new_password: str,
        started: datetime,
    ) -> AccountResult:
        hint = self._recipes.summary(credential.site) if self._recipes else ""
        if hint:
            self.log(f"  saved tip: {hint}")
        self.log(f"  open {credential.url}")
        page.goto(credential.url)
        page.wait_for_load()
        ready_timeout = int(self.config.get("browser.timeout_ms", 60000) or 60000)
        snapshot = page.wait_for_ready(ready_timeout)
        if not (snapshot.get("elements") or (snapshot.get("text") or "").strip()):
            raise NeedsHuman("page did not load any content (site may be slow or blocking)")
        if looks_logged_in(snapshot) is not True:
            self.log("  sign in")
            if not self._login(page, credential, started):
                raise NeedsHuman("could not sign in (check the username/password)")
            snapshot = page.wait_for_ready(ready_timeout)
            if not (snapshot.get("elements") or (snapshot.get("text") or "").strip()):
                raise NeedsHuman("dashboard did not load after sign-in")

        needs_link = self._open_change_password(page, credential, started)
        self._perform_change(page, credential, new_password, started, awaiting_link=needs_link)

        if not self._verify(page, credential, started):
            raise NeedsHuman("could not confirm the password change (verify manually)")

        if self._relogin_enabled():
            self.log("  verify new password by re-login in a clean session")
            if not self._relogin_verify(credential, new_password):
                result.new_password = new_password
                self._save_relogin_recovery(
                    credential,
                    new_password,
                    "password change accepted but clean re-login verification failed",
                )
                raise NeedsHuman(
                    "new password could not be verified by a clean re-login"
                )

        result.status = Status.UPDATED
        result.new_password = new_password
        result.verified = True
        result.updated_at = datetime.now()
        result.reason = (
            "password changed and confirmed; re-login verified"
            if self._relogin_enabled()
            else "password changed and confirmed"
        )
        self.store.update_password(credential, new_password)
        self.log("  updated and confirmed")
        return result

    # -- human assistance --------------------------------------------------
    def _assist_account(
        self,
        page: PageOps,
        credential: Credential,
        result: AccountResult,
        exc: NeedsHuman,
        new_password: str,
        started: datetime,
    ) -> AccountResult:
        """Keep the page open, let a human clear the blocker, then finish.

        The agent owns the new password: the human only solves CAPTCHA/SMS/OTP
        or navigates to the right page. Every click and navigation is recorded
        (without values) so the next run has a hint for this site.
        """
        reason = exc.reason
        start_recorder = getattr(page, "start_recorder", None)
        if start_recorder is not None:
            start_recorder()
        self.log("")
        self.log(f"  HUMAN STEP NEEDED: {reason}")
        self.log(f"  Browser is at: {page.url or credential.url}")
        hint = self._recipes.summary(credential.site) if self._recipes else ""
        if hint:
            self.log(f"  Saved tip for {credential.site}: {hint}")
        self.log("  Fix only the blocker (CAPTCHA, SMS/email code, or the right page).")
        self.log("  Do not type the new password yourself: pwrot fills it after you continue.")

        self._assist_resolved_url = ""
        for _ in range(5):
            if self._ask_human(credential.site) == "skip":
                raise NeedsHuman(reason)
            if self._page_closed(page):
                raise NeedsHuman("browser page was closed during human assistance")
            actions = self._read_recorder(page)
            if self._finish_change(page, credential, new_password, started):
                if self._relogin_enabled():
                    self.log("  verify new password by re-login in a clean session")
                    if not self._relogin_verify(credential, new_password):
                        result.new_password = new_password
                        self._save_relogin_recovery(
                            credential,
                            new_password,
                            "human-assisted change accepted but clean re-login verification failed",
                        )
                        raise NeedsHuman(
                            "new password could not be verified by a clean re-login"
                        )
                self._record_recipe(
                    credential,
                    reason,
                    self._assist_resolved_url or page.url,
                    actions,
                )
                result.status = Status.UPDATED
                result.new_password = new_password
                result.verified = True
                result.updated_at = datetime.now()
                result.reason = (
                    "password changed and confirmed (human-assisted; re-login verified)"
                    if self._relogin_enabled()
                    else "password changed and confirmed (human-assisted)"
                )
                self.store.update_password(credential, new_password)
                self.log("  updated and confirmed")
                return result
            self.log("  pwrot could not finish the change on this page yet.")
            self.log("  Adjust the page, then press Enter again (or type s to skip).")

        raise NeedsHuman(f"human assistance did not finish the change ({reason})")

    def _finish_change(
        self, page: PageOps, credential: Credential, new_password: str, started: datetime
    ) -> bool:
        snapshot = page.snapshot()
        text = snapshot.get("text") or ""
        if page_success(text):
            return True
        elements = snapshot.get("elements") or []
        fields = find_password_fields(elements)

        # If the human is still at sign-in, finish that first; a lone password
        # box on a login page must not be mistaken for a "new password" field.
        on_login = is_login_url(page.url) or (
            find_username_field(elements) is not None
            and len(fields["all"]) == 1
            and looks_logged_in(snapshot) is not True
        )
        if on_login:
            self.log("  still at sign-in; completing sign-in")
            try:
                if not self._login(page, credential, started):
                    return False
            except NeedsHuman as exc:
                self.log(f"  still blocked: {exc.reason}")
                return False
            snapshot = page.snapshot()
            text = snapshot.get("text") or ""
            elements = snapshot.get("elements") or []
            fields = find_password_fields(elements)
            if page_success(text):
                return True

        blocker = detect_blocker(snapshot)
        if blocker is not None and not fields["all"] and not find_otp_fields(elements):
            # Do not navigate away from the challenge the human is solving.
            self.log(f"  still waiting on: {blocker}")
            return False

        if fields["all"] and not getattr(self, "_assist_resolved_url", ""):
            self._assist_resolved_url = page.url

        try:
            if not fields["all"] and not find_otp_fields(elements):
                # The human may have left us on a dashboard; find the form again.
                awaiting_link = self._open_change_password(page, credential, started)
                self._perform_change(
                    page, credential, new_password, started, awaiting_link=awaiting_link
                )
            else:
                self._perform_change(page, credential, new_password, started)
        except NeedsHuman as exc:
            self.log(f"  still blocked: {exc.reason}")
            return False
        return self._verify(page, credential, started)

    def _ask_human(self, site: str) -> str:
        prompt = f"  [{site}] Press Enter when ready, or type 's' to skip this site: "
        try:
            answer = input(prompt)
        except EOFError:
            self.log("")
            self.log("  no interactive console available; leaving this row for a human")
            return "skip"
        return "skip" if answer.strip().lower() in {"s", "skip", "q", "quit"} else "continue"

    def _read_recorder(self, page: PageOps) -> list[dict]:
        reader = getattr(page, "read_recorder", None)
        if reader is None:
            return []
        try:
            return reader()
        except Exception:
            return []

    def _page_closed(self, page: PageOps) -> bool:
        checker = getattr(page, "is_closed", None)
        if checker is None:
            return False
        try:
            return bool(checker())
        except Exception:
            return True

    def _record_recipe(
        self,
        credential: Credential,
        reason: str,
        resolved_url: str,
        actions: list[dict],
    ) -> None:
        if self._recipes is None:
            return
        try:
            self._recipes.record(
                credential.site,
                reason=reason,
                resolved_url=resolved_url,
                actions=actions,
                note="human-assisted",
            )
            self.log(f"  saved site instructions: {self._recipes.path}")
        except RecipeError as exc:
            self.log(f"  could not save site instructions: {exc}")

    # -- login -------------------------------------------------------------
    def _login(self, page: PageOps, credential: Credential, started: datetime) -> bool:
        for _ in range(3):
            if not self._on_account_site(page, credential):
                raise NeedsHuman("sign-in is on a different site")
            snapshot = page.snapshot()
            self._guard_blocker(snapshot, credential)
            elements = snapshot.get("elements") or []
            password_fields = find_password_fields(elements)
            username = find_username_field(elements)

            if not password_fields["all"] and username is None:
                link = find_login_link(elements)
                if link is not None and not is_login_url(page.url):
                    target = self._element_target(page, link)
                    if target and not self._url_on_account_site(target, credential):
                        raise NeedsHuman("sign-in link points to a different site")
                    self._click(page, link["id"])
                    page.wait(2)
                    page.wait_for_load()
                    if not self._on_account_site(page, credential):
                        raise NeedsHuman("sign-in redirected to a different site")
                    continue
                return True

            if username is not None:
                page.fill_id(username["id"], credential.username)
            if password_fields["all"]:
                page.fill_id(password_fields["all"][0]["id"], credential.password)

            # Re-snapshot after filling: some sites keep the submit button
            # disabled until the form has valid input.
            page.wait(1)
            snapshot = page.snapshot()
            self._guard_blocker(snapshot, credential)
            elements = snapshot.get("elements") or []
            anchor = password_fields["all"][0] if password_fields["all"] else username
            submit = find_submit(
                elements,
                prefer=r"sign in|log in|login|continue|next|submit",
                form=anchor.get("form"),
            )
            if submit is not None and not submit.get("disabled"):
                self._click(page, submit["id"])
            else:
                page.press_enter()

            outcome = self._wait_for_login(page, credential)
            if outcome is True:
                return True
            if outcome is False:
                continue
        snapshot = page.snapshot()
        if find_password_fields(snapshot.get("elements") or [])["all"]:
            raise NeedsHuman("still on the sign-in form after submitting")
        return True

    def _wait_for_login(
        self, page: PageOps, credential: Credential, timeout: int = 120
    ) -> bool | None:
        """Poll until the sign-in request finishes. None means 'try again'."""
        before = page.url
        deadline = time.monotonic() + max(5, timeout)
        while time.monotonic() < deadline:
            page.wait(1.5)
            snapshot = page.snapshot()
            self._guard_blocker(snapshot, credential)
            text = snapshot.get("text") or ""
            fields = find_password_fields(snapshot.get("elements") or [])
            failure = page_failure(text)
            if failure and not fields["all"]:
                raise NeedsHuman(f"sign-in failed ({failure})")
            if looks_logged_in(snapshot) is True:
                return True
            if not fields["all"] and not is_login_url(page.url):
                return True
            if not fields["all"] and page.url != before:
                return True
        return False

    # -- clean-session verification ---------------------------------------
    def _relogin_enabled(self) -> bool:
        return bool(self.config.get("verification.relogin", True))

    def _relogin_verify(self, credential: Credential, new_password: str) -> bool:
        """Log in with the new password in a temporary, cookie-free profile."""
        timeout_s = int(self.config.get("verification.timeout_seconds", 90) or 90)
        timeout_ms = max(10_000, timeout_s * 1000)
        profile_dir = tempfile.mkdtemp(prefix="pwrot-relogin-")
        session: BrowserSession | None = None
        try:
            try:
                session = self._open_relogin_browser(profile_dir, timeout_ms)
            except Exception as exc:  # noqa: BLE001 - verification must not crash a run
                self.log(
                    f"  re-login verification unavailable: "
                    f"{type(exc).__name__}: {exc}"
                )
                return False
            try:
                raw_page = session.new_page()
            except Exception as exc:  # noqa: BLE001
                self.log(f"  re-login verification page failed: {type(exc).__name__}")
                return False
            page = PageOps(raw_page, screenshot_dir=None, timeout_ms=timeout_ms)
            try:
                return self._relogin_check(
                    page, credential, new_password, timeout_ms
                )
            finally:
                page.close()
        finally:
            if session is not None:
                session.close()
            self._cleanup_temp_profile(profile_dir)

    def _cleanup_temp_profile(self, profile_dir: str) -> None:
        for _ in range(3):
            try:
                shutil.rmtree(profile_dir)
                return
            except FileNotFoundError:
                return
            except OSError:
                time.sleep(0.5)
        self.log(
            "  warning: could not remove the temporary re-login profile; "
            f"remove it manually: {profile_dir}"
        )

    def _save_relogin_recovery(
        self, credential: Credential, new_password: str, reason: str
    ) -> None:
        """Preserve the new password if the site accepted it but re-login failed.

        The rotated CSV and browser store stay untouched in this case, but
        losing the generated password could lock the user out. This file is
        sensitive and uses owner-only permissions on POSIX.
        """
        path = self.report_path.parent / "relogin-recovery.json"
        entries: list[dict] = []
        try:
            if path.is_file():
                payload = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(payload, dict) and isinstance(payload.get("entries"), list):
                    entries = [entry for entry in payload["entries"] if isinstance(entry, dict)]
        except (OSError, ValueError):
            entries = []

        entry = {
            "site": credential.site,
            "url": credential.url,
            "username": credential.username,
            "new_password": new_password,
            "reason": reason,
            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        entries = [
            existing
            for existing in entries
            if not (
                existing.get("site") == entry["site"]
                and existing.get("username") == entry["username"]
            )
        ]
        entries.append(entry)
        payload = {"version": 1, "entries": entries}
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + ".tmp")
            with tmp.open("w", encoding="utf-8") as handle:
                restrict_file(tmp)
                json.dump(payload, handle, indent=2, ensure_ascii=False)
            os.replace(tmp, path)
            restrict_file(path)
            self.log(f"  new password saved for recovery: {path}")
        except OSError as exc:
            self.log(f"  warning: could not save the recovery password: {exc}")

    def _open_relogin_browser(
        self, profile_dir: str, timeout_ms: int
    ) -> BrowserSession:
        section = self.config.section("browser")
        verification = self.config.section("verification")
        executable = section.get("executable_path")
        session = BrowserSession(
            headless=bool(verification.get("headless", True)),
            slow_mo_ms=0,
            timeout_ms=timeout_ms,
            profile_dir=profile_dir,
            channel=section.get("channel") or None,
            attach_url=None,
            screenshot_dir=None,
            executable_path=self.config.resolve(executable) if executable else None,
        )
        return session.__enter__()

    def _relogin_check(
        self,
        page: PageOps,
        credential: Credential,
        new_password: str,
        timeout_ms: int,
    ) -> bool:
        verify_credential = replace(credential, password=new_password)
        started = datetime.now(timezone.utc)
        try:
            page.goto(credential.url)
            page.wait_for_load()
            snapshot = page.wait_for_ready(timeout_ms)
        except Exception as exc:  # noqa: BLE001
            self.log(f"  re-login verification could not open the site: {type(exc).__name__}")
            return False

        if not (snapshot.get("elements") or (snapshot.get("text") or "").strip()):
            self.log("  re-login verification could not load the site")
            return False
        elements = snapshot.get("elements") or []
        if looks_logged_in(snapshot) is True:
            self.log("  re-login verification inconclusive: site did not require sign-in")
            return False
        if (
            not find_password_fields(elements)["all"]
            and find_login_link(elements) is None
        ):
            self.log("  re-login verification inconclusive: no sign-in form or link")
            return False

        try:
            signed_in = self._login(page, verify_credential, started)
        except NeedsHuman as exc:
            self.log(f"  re-login verification blocked: {exc.reason}")
            return False
        except Exception as exc:  # noqa: BLE001
            self.log(f"  re-login verification failed: {type(exc).__name__}: {exc}")
            return False
        if not signed_in:
            self.log("  re-login verification failed: sign-in did not complete")
            return False

        try:
            snapshot = page.wait_for_ready(timeout_ms)
        except Exception:
            snapshot = page.snapshot()
        elements = snapshot.get("elements") or []
        if find_otp_fields(elements):
            self.log("  re-login verification requires a separate OTP step")
            return False
        if find_password_fields(elements)["all"] or is_login_url(page.url):
            self.log("  re-login verification failed: still at sign-in")
            return False
        if looks_logged_in(snapshot) is False:
            self.log("  re-login verification failed: session does not look signed in")
            return False
        self.log("  re-login verified")
        return True

    # -- change password ---------------------------------------------------
    def _open_change_password(
        self, page: PageOps, credential: Credential, started: datetime
    ) -> bool:
        base = self._origin(credential.url)
        wait_ms = int(getattr(page, "timeout_ms", 60000) or 60000)

        # Already on a form: never navigate away from it.
        if find_password_fields(page.snapshot().get("elements") or [])["all"]:
            return False

        # A previously learned page is tried first: it is usually the exact
        # security page the human found last time.
        recipe = self._recipes.get(credential.site) if self._recipes else None
        saved_url = (recipe or {}).get("resolved_url") or ""
        if (
            saved_url
            and saved_url != page.url
            and same_origin(saved_url, credential.url)
        ):
            self.log(f"  saved page for {credential.site}: {saved_url}")
            try:
                page.goto(saved_url)
                page.wait_for_load()
                page.wait_for_inputs(wait_ms)
            except Exception:
                pass
            if find_password_fields(page.snapshot().get("elements") or [])["all"]:
                return False

        if self._searcher is not None:
            try:
                if self._search_change_page(page, credential):
                    return False
            except Exception as exc:  # noqa: BLE001 - search must never break a run
                self.log(f"  web search failed: {exc}")

        clicked_reset = False
        for attempt in range(len(_CHANGE_PATHS) + 2):
            snapshot = page.snapshot()
            elements = snapshot.get("elements") or []
            if find_password_fields(elements)["all"]:
                return False

            link = find_reset_link(elements)
            if link is not None:
                self._guard_link(page, link, credential, "reset")
                self.log(f"  open '{self._label(link)}'")
                clicked_reset = True
                self._click(page, link["id"])
                page.wait(2)
                page.wait_for_load()
                if not self._on_account_site(page, credential):
                    raise NeedsHuman("reset page opened on a different site")
                page.wait_for_inputs(wait_ms)
                continue

            if (
                clicked_reset
                and find_username_field(elements) is not None
                and find_forgot_link(elements) is None
            ):
                # A "Reset password" link often opens an email-request form
                # instead of a change form. Submit the address and wait for mail.
                self.log("  request a reset link")
                self._submit_identity(page, credential)
                return True

            if attempt == 0:
                choice = self._pick(
                    page, snapshot, "open account settings, security or change password"
                )
                if choice is not None:
                    self._click(page, choice)
                    page.wait(2)
                    page.wait_for_load()
                    page.wait_for_inputs(wait_ms)
                    continue

            if attempt < len(_CHANGE_PATHS):
                url = base + _CHANGE_PATHS[attempt]
                self.log(f"  try {url}")
                try:
                    page.goto(url)
                    page.wait_for_load()
                    page.wait_for_inputs(wait_ms)
                except Exception:
                    continue
                continue
            break

        snapshot = page.snapshot()
        elements = snapshot.get("elements") or []
        if find_password_fields(elements)["all"]:
            return False

        try:
            if self._crawl_change_pages(page, credential):
                return False
            snapshot = page.snapshot()
            elements = snapshot.get("elements") or []
        except Exception as exc:  # noqa: BLE001 - browsing must never break a run
            self.log(f"  site browse failed: {exc}")

        # Last resort: use the site's "forgot password" reset flow. The link
        # arrives by email, so the caller has to fetch it before filling a form.
        forgot = find_forgot_link(elements)
        if forgot is None:
            for path in ("/login", "/signin", "/sign-in", "/account/login"):
                try:
                    page.goto(base + path)
                    page.wait_for_load()
                    page.wait_for_inputs(wait_ms)
                except Exception:
                    continue
                elements = page.snapshot().get("elements") or []
                forgot = find_forgot_link(elements)
                if forgot is not None:
                    break
        if forgot is not None:
            self._guard_link(page, forgot, credential, "forgot-password")
            self.log(f"  open '{self._label(forgot)}'")
            self._click(page, forgot["id"])
            page.wait(2)
            page.wait_for_load()
            if not self._on_account_site(page, credential):
                raise NeedsHuman("forgot-password page opened on a different site")
            page.wait_for_inputs(wait_ms)
            self._submit_identity(page, credential)
            return True

        raise NeedsHuman("could not find a change-password form")

    # -- web-search fallback ----------------------------------------------
    def _search_change_page(self, page: PageOps, credential: Credential) -> bool:
        """Search for the site's password/security page and try the results."""
        site = credential.site
        start_url = page.url
        nav_timeout = int(
            self.config.get("websearch.navigation_timeout_ms", 25000) or 25000
        )
        max_pages = int(self.config.get("websearch.max_pages_to_try", 3) or 3)
        results = self._search_cache.get(site)
        if results is None:
            results = self._search_for_site(site)
            self._search_cache[site] = results
            if results:
                self.log(f"  web search: {len(results)} candidate page(s)")
        allow_external = bool(
            self.config.get("websearch.allow_external_navigation", False)
        )
        tried = 0
        for result in results:
            if tried >= max_pages:
                break
            host = urlparse(result.url).hostname or ""
            same_site = is_same_site(host, site)
            if not same_site:
                # Off-site pages are only worth opening when the result itself
                # is about passwords/security; generic junk is skipped.
                if not allow_external or not _looks_relevant(result, site):
                    continue
            tried += 1
            self.log(f"  search try {result.url}")
            if not self._open_search_result(page, result.url, nav_timeout):
                continue
            if self._is_change_page(page, credential):
                self._record_search_recipe(credential, page.url, source="web-search")
                return True
            if not same_site:
                # Third-party help articles are read-only: follow a link back
                # to the account's own site if the article contains one.
                target = self._onsite_password_link(page, credential)
                if target and self._open_search_result(page, target, nav_timeout):
                    if self._is_change_page(page, credential):
                        self._record_search_recipe(
                            credential, page.url, source="web-search"
                        )
                        return True
        if page.url != start_url:
            try:
                page.goto(start_url, timeout_ms=nav_timeout)
                page.wait_for_load()
            except Exception:
                pass
        return False

    def _search_for_site(self, site: str) -> list:
        searcher = self._searcher
        if searcher is None:
            return []
        collected = []
        seen: set[str] = set()
        for query in (f"{site} change password", f"{site} account security password"):
            try:
                found = searcher.search(query)
            except SearchError as exc:
                self.log(f"  web search unavailable: {exc}")
                continue
            for result in found:
                if result.url in seen:
                    continue
                seen.add(result.url)
                collected.append(result)
            if len(collected) >= 4:
                break
        return rank_results(collected, site)

    def _crawl_change_pages(self, page: PageOps, credential: Credential) -> bool:
        """Follow the site's own account/security links to find the form.

        Search engines are often blocked or unreliable. Browsing same-site
        links is the fallback that actually works, and it never leaves the
        account's own domain. Links that could log out or delete the account
        are excluded by ``extract_candidates``.
        """
        if not bool(self.config.get("discovery.crawl_site", True)):
            return False
        max_pages = int(self.config.get("discovery.max_pages", 4) or 4)
        nav_timeout = int(
            self.config.get("discovery.navigation_timeout_ms", 25000) or 25000
        )
        start_url = page.url
        queue = extract_candidates(
            page.snapshot().get("elements") or [],
            start_url,
            credential.site,
            max_candidates=max_pages * 2,
        )
        seen = {normalize_url(start_url)}
        visited = 0
        found = False
        while queue and visited < max_pages:
            candidate = queue.pop(0)
            key = normalize_url(candidate.url)
            if not key or key in seen:
                continue
            seen.add(key)
            self.log(f"  browse {candidate.url}")
            if not self._browse_to(page, candidate.url, nav_timeout):
                continue
            visited += 1
            elements = page.snapshot().get("elements") or []
            if self._is_change_page(page, credential):
                self._record_search_recipe(
                    credential, page.url, source="site-browse"
                )
                found = True
                break
            for next_candidate in extract_candidates(
                elements, page.url, credential.site, max_candidates=4
            ):
                if normalize_url(next_candidate.url) not in seen:
                    queue.append(next_candidate)
        if not found and page.url != start_url:
            try:
                page.goto(start_url, timeout_ms=nav_timeout)
                page.wait_for_load()
            except Exception:
                pass
        return found

    def _browse_to(self, page: PageOps, url: str, timeout_ms: int) -> bool:
        try:
            page.goto(url, timeout_ms=timeout_ms)
            page.wait_for_load()
        except Exception:
            return False
        return True

    def _open_search_result(self, page: PageOps, url: str, timeout_ms: int) -> bool:
        try:
            page.goto(url, timeout_ms=timeout_ms)
            page.wait_for_load()
            page.wait_for_inputs(min(timeout_ms, 10000))
        except Exception:
            return False
        return True

    def _is_change_page(self, page: PageOps, credential: Credential) -> bool:
        host = urlparse(page.url).hostname or ""
        if not is_same_site(host, credential.site):
            # Never treat a third-party page as the place to enter credentials.
            return False
        snapshot = page.snapshot()
        elements = snapshot.get("elements") or []
        fields = find_password_fields(elements)
        if not fields["all"]:
            # Without a password field, only trust a page whose own URL is an
            # account/security page and which offers a reset or forgot link.
            # This keeps help articles and marketing pages from looking like
            # change-password forms.
            path = (urlparse(page.url).path or "").lower()
            on_account_page = any(
                word in path
                for word in ("password", "security", "account", "settings", "profile")
            )
            return on_account_page and (
                find_reset_link(elements) is not None
                or find_forgot_link(elements) is not None
            )
        if is_login_url(page.url):
            return False
        if (
            find_username_field(elements) is not None
            and len(fields["all"]) == 1
            and looks_logged_in(snapshot) is not True
        ):
            return False
        return True

    def _onsite_password_link(self, page: PageOps, credential: Credential) -> str | None:
        snapshot = page.snapshot()
        for element in snapshot.get("elements") or []:
            href = element.get("href") or ""
            if not href:
                continue
            absolute = urljoin(page.url, href)
            host = urlparse(absolute).hostname or ""
            if not is_same_site(host, credential.site):
                continue
            haystack = " ".join(
                str(element.get(key) or "") for key in ("href", "text", "aria")
            ).lower()
            if any(
                word in haystack
                for word in ("password", "security", "account", "settings")
            ):
                return absolute
        return None

    def _record_search_recipe(
        self, credential: Credential, url: str, source: str = "web-search"
    ) -> None:
        if self._recipes is None:
            return
        try:
            self._recipes.record(
                credential.site,
                reason=f"change-password page found via {source.replace('-', ' ')}",
                resolved_url=url,
                note=source,
            )
            self.log(f"  saved site instructions: {self._recipes.path}")
        except RecipeError as exc:
            self.log(f"  could not save site instructions: {exc}")

    def _perform_change(
        self,
        page: PageOps,
        credential: Credential,
        new_password: str,
        started: datetime,
        awaiting_link: bool = False,
    ) -> None:
        filled_old = False
        submitted = False
        reauth_done = False
        otp_attempts = 0
        link_attempts = 0
        link_requested = awaiting_link
        seen: set[int] = set()

        for _ in range(_MAX_STEPS):
            # A redirect or LLM-selected link may have moved the browser to an
            # identity provider or phishing page. Never fill old/new passwords
            # there; stop and let a human inspect it.
            if not self._on_account_site(page, credential):
                raise NeedsHuman("password-change page is on a different site")
            snapshot = page.snapshot()
            text = snapshot.get("text") or ""
            elements = snapshot.get("elements") or []

            self._guard_blocker(snapshot, credential)
            if page_success(text):
                return
            failure = page_failure(text)
            if failure and not find_password_fields(elements)["all"]:
                raise NeedsHuman(f"site reported: {failure}")

            otp_fields = find_otp_fields(elements)
            if otp_fields:
                code = self._code_for(credential, started)
                if not code:
                    raise NeedsHuman("OTP required but no code arrived")
                if (
                    len(otp_fields) >= 2
                    and all(field.get("maxlength") == 1 for field in otp_fields)
                    and len(code) >= len(otp_fields)
                ):
                    for field, digit in zip(otp_fields, code, strict=False):
                        page.fill_id(field["id"], digit)
                else:
                    page.fill_id(otp_fields[0]["id"], code)
                submit = find_submit(
                    elements,
                    prefer=r"verify|confirm|submit|continue|next|reset",
                    form=otp_fields[0].get("form"),
                )
                if submit is not None:
                    self._click(page, submit["id"])
                else:
                    page.press_enter()
                otp_attempts += 1
                page.wait(2)
                page.wait_for_load()
                continue

            fields = find_password_fields(elements)
            if fields["all"]:
                if is_reauth_prompt(text, fields) and not reauth_done:
                    self.log("  confirm current password")
                    page.fill_id(fields["all"][0]["id"], credential.password)
                    reauth_done = True
                    page.wait(1)
                    snapshot = page.snapshot()
                    elements = snapshot.get("elements") or []
                    submit = find_submit(
                        elements,
                        prefer=r"continue|confirm|verify|next|submit|unlock",
                        form=fields["all"][0].get("form"),
                    )
                    if submit is not None:
                        self._click(page, submit["id"])
                    else:
                        page.press_enter()
                    page.wait(2)
                    page.wait_for_load()
                    continue

                if fields["old"] is not None and not filled_old:
                    page.fill_id(fields["old"]["id"], credential.password)
                    filled_old = True
                for field in fields["new"]:
                    page.fill_id(field["id"], new_password)
                for field in fields["confirm"]:
                    page.fill_id(field["id"], new_password)
                # Re-snapshot: submit stays disabled until the fields are filled.
                page.wait(1)
                snapshot = page.snapshot()
                elements = snapshot.get("elements") or []
                submit = find_submit(
                    elements,
                    prefer=r"change|update|save|reset|submit|confirm",
                    form=fields["all"][0].get("form"),
                )
                if submit is not None:
                    self._click(page, submit["id"])
                else:
                    page.press_enter()
                submitted = True
                page.wait(3)
                page.wait_for_load()
                page.wait_for_network(8000)
                continue

            link = find_reset_link(elements)
            if link is not None and link["id"] not in seen:
                self._guard_link(page, link, credential, "reset")
                seen.add(link["id"])
                self._click(page, link["id"])
                page.wait(2)
                page.wait_for_load()
                if not self._on_account_site(page, credential):
                    raise NeedsHuman("reset page opened on a different site")
                continue

            forgot = find_forgot_link(elements)
            if forgot is not None and forgot["id"] not in seen:
                self._guard_link(page, forgot, credential, "forgot-password")
                seen.add(forgot["id"])
                self._click(page, forgot["id"])
                page.wait(2)
                page.wait_for_load()
                if not self._on_account_site(page, credential):
                    raise NeedsHuman("forgot-password page opened on a different site")
                self._submit_identity(page, credential)
                link_requested = True
                continue

            if link_requested and link_attempts < 1:
                link_attempts += 1
                if self._mailbox is None:
                    raise NeedsHuman("reset link required but Gmail is not configured")
                link_url = self._link_for(credential, started)
                if link_url:
                    if not self._url_on_account_site(link_url, credential):
                        raise NeedsHuman("reset link points to a different site")
                    page.goto(link_url)
                    page.wait_for_load()
                    link_requested = False
                    continue
                raise NeedsHuman("reset link did not arrive")

            choice = self._pick(
                page,
                snapshot,
                "continue the password reset: choose the next field, button or link",
            )
            if choice is not None and choice not in seen:
                seen.add(choice)
                self._click(page, choice)
                page.wait(2)
                page.wait_for_load()
                continue

            if submitted and otp_attempts == 0:
                return
            raise NeedsHuman("password reset form could not be completed")

        raise NeedsHuman("too many steps without completing the reset")

    def _submit_identity(self, page: PageOps, credential: Credential) -> None:
        snapshot = page.snapshot()
        elements = snapshot.get("elements") or []
        username = find_username_field(elements)
        if username is None:
            return
        page.fill_id(username["id"], credential.username)
        page.wait(1)
        elements = page.snapshot().get("elements") or []
        submit = find_submit(
            elements, prefer=r"send|reset|continue|submit|next", form=username.get("form")
        )
        if submit is not None:
            self._click(page, submit["id"])
        else:
            page.press_enter()
        page.wait(2)
        page.wait_for_load()

    # -- verification ------------------------------------------------------
    def _verify(self, page: PageOps, credential: Credential, started: datetime) -> bool:
        snapshot = page.snapshot()
        text = snapshot.get("text") or ""
        if page_success(text):
            return True
        if self._mailbox is not None:
            timeout = int(self.config.get("gmail.confirm_timeout_seconds", 45) or 45)
            try:
                if self._mailbox.wait_for_confirmation(credential.site, started, timeout=timeout):
                    return True
            except MailError:
                pass
        # Many apps redirect to the dashboard after a successful change without
        # showing a banner or sending a confirmation email. If the password form
        # is gone, no error is shown and we are not back at a login page, treat
        # the change as accepted.
        if (
            not find_password_fields(snapshot.get("elements") or [])["all"]
            and not page_failure(text)
            and not is_login_url(snapshot.get("url") or "")
            and (snapshot.get("elements") or text.strip())
        ):
            return True
        return False

    # -- helpers -----------------------------------------------------------
    def _guard_blocker(self, snapshot: dict, credential: Credential) -> None:
        blocker = detect_blocker(snapshot)
        if blocker is None:
            return
        if blocker == "totp" and credential.totp:
            return
        if blocker == "totp":
            raise NeedsHuman("authenticator-app code required (no TOTP seed in the CSV)")
        raise NeedsHuman(f"{blocker} challenge required")

    def _code_for(self, credential: Credential, started: datetime) -> str | None:
        if credential.totp:
            left = seconds_left(credential.totp)
            if left < 4:
                time.sleep(left + 0.5)
            return generate_totp(credential.totp)
        if self._mailbox is None:
            return None
        try:
            return self._mailbox.wait_for_otp(credential.site, started)
        except MailError:
            return None

    def _link_for(self, credential: Credential, started: datetime) -> str | None:
        if self._mailbox is None:
            return None
        try:
            return self._mailbox.wait_for_link(credential.site, started)
        except MailError:
            return None

    def _pick(self, page: PageOps, snapshot: dict, goal: str) -> int | None:
        if self._llm is None or self._llm_calls >= self._llm_limit:
            return None
        self._llm_calls += 1
        try:
            return self._llm.pick_element(snapshot, goal)
        except LLMError as exc:
            self.log(f"  LLM unavailable: {exc}")
            self._llm = None
            return None

    @staticmethod
    def _click(page: PageOps, element_id: int) -> None:
        page.click_id(element_id)

    @staticmethod
    def _label(element: dict) -> str:
        return (element.get("text") or element.get("aria") or element.get("name") or "element")[:40]

    @staticmethod
    def _origin(url: str) -> str:
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else url

    @staticmethod
    def _element_target(page: PageOps, element: dict) -> str:
        href = str(element.get("href") or "").strip()
        return urljoin(page.url, href) if href else ""

    def _guard_link(self, page: PageOps, element: dict, credential: Credential, label: str) -> None:
        target = self._element_target(page, element)
        if target and not self._url_on_account_site(target, credential):
            raise NeedsHuman(f"{label} points to a different site")

    @staticmethod
    def _url_on_account_site(url: str, credential: Credential) -> bool:
        host = urlparse(url).hostname or ""
        return bool(host) and is_same_site(host, credential.site)

    def _on_account_site(self, page: PageOps, credential: Credential) -> bool:
        return self._url_on_account_site(page.url, credential)

    @staticmethod
    def _domain_matches(site: str, pattern: str) -> bool:
        if fnmatch.fnmatch(site, pattern):
            return True
        if any(char in pattern for char in "*?["):
            return False
        return site == pattern or site.endswith("." + pattern)

    def _generate_password(self) -> str:
        length = int(self.config.get("rotation.new_password.length", 24))
        symbols = bool(self.config.get("rotation.new_password.symbols", True))
        return generate_password(length, symbols)

    # -- safety ------------------------------------------------------------
    def _safety_reason(self, credential: Credential) -> str | None:
        site = (credential.site or "").lower()
        url = (credential.url or "").lower()

        only = [str(item).lower() for item in (self.config.get("safety.only_domains") or [])]
        if only and not any(self._domain_matches(site, item) for item in only):
            return "skipped: domain is not in safety.only_domains"

        patterns = _HIGH_RISK + [
            str(item).lower() for item in (self.config.get("safety.skip_domains") or [])
        ]
        for pattern in patterns:
            if self._domain_matches(site, pattern) or fnmatch.fnmatch(url, pattern):
                return f"skipped by safety rule '{pattern}'"

        if bool(self.config.get("safety.skip_email_account", True)):
            address = str(self.config.get("gmail.address") or "").lower()
            inbox_domain = address.split("@")[-1] if "@" in address else ""
            if site and (
                site == inbox_domain
                or site in {"accounts.google.com", "myaccount.google.com", "mail.google.com"}
            ):
                return "skipped: this is the inbox used for OTP retrieval"

        if bool(self.config.get("safety.skip_password_manager", True)):
            for pattern in _PASSWORD_MANAGERS:
                if fnmatch.fnmatch(site, pattern):
                    return "skipped: password-manager account (rotate it manually)"

        return None

    def _select(self, only_sites: list[str] | None) -> list[Credential]:
        credentials = self.store.list_credentials()
        if not only_sites:
            return credentials
        wanted = [
            (urlparse(item).hostname or item).lower().removeprefix("www.")
            for item in only_sites
        ]
        selected = [
            credential
            for credential in credentials
            if any(
                credential.site == name or credential.site.endswith("." + name)
                for name in wanted
            )
        ]
        if not selected:
            raise AgentError("No CSV rows matched --site " + ", ".join(only_sites))
        return selected

    def _pause(self, index: int, total: int) -> None:
        if not self.live or index >= total:
            return
        delay = float(self.config.get("rotation.delay_between_sites_seconds", 5) or 0)
        if delay > 0:
            self.log(f"  waiting {delay:.0f}s before the next site")
            time.sleep(delay)

    # -- plumbing ----------------------------------------------------------
    def _new_page(self) -> PageOps:
        if self._browser is None:
            self._browser = self._open_browser()
        page = self._browser.new_page()
        return PageOps(
            page,
            screenshot_dir=self.screenshot_dir,
            timeout_ms=int(self.config.get("browser.timeout_ms", 20000) or 20000),
        )

    def _open_browser(self) -> BrowserSession:
        section = self.config.section("browser")
        executable = section.get("executable_path")
        session = BrowserSession(
            headless=bool(section.get("headless", False)) and not self.assist,
            slow_mo_ms=int(section.get("slow_mo_ms", 0)),
            timeout_ms=int(section.get("timeout_ms", 30000)),
            profile_dir=self.config.resolve(section.get("profile_dir") or ".browser-profile"),
            channel=section.get("channel") or None,
            attach_url=section.get("attach_url") or None,
            screenshot_dir=self.screenshot_dir,
            executable_path=self.config.resolve(executable) if executable else None,
        )
        try:
            return session.__enter__()
        except BrowserError as exc:
            raise AgentError(str(exc)) from exc

    def _build_llm(self) -> LLMClient | None:
        section = self.config.section("llm")
        if not bool(section.get("enabled", False)):
            return None
        env_name = str(section.get("api_key_env") or "")
        api_key = os.environ.get(env_name, "") if env_name else ""
        return LLMClient(
            base_url=str(section.get("base_url") or "http://localhost:11434/v1"),
            model=str(section.get("model") or ""),
            api_key=api_key,
            timeout=int(section.get("timeout_seconds", 120) or 120),
            include_page_text=bool(section.get("include_page_text", False)),
            allow_remote=bool(section.get("allow_remote", False)),
        )

    def _build_mailbox(self) -> Mailbox | None:
        section = self.config.section("gmail")
        if not bool(section.get("enabled", False)):
            return None
        address = str(section.get("address") or "")
        env_name = str(section.get("app_password_env") or "GMAIL_APP_PASSWORD")
        app_password = os.environ.get(env_name, "")
        if not address or not app_password:
            self.log(f"  Gmail disabled for this run ({env_name} is not set)")
            return None
        try:
            client = GmailClient(
                address=address,
                app_password=app_password,
                folder=str(section.get("folder") or "INBOX"),
            ).connect()
        except Exception as exc:  # noqa: BLE001 - degrade to blocked rows
            self.log(f"  Gmail unavailable: {exc}")
            return None
        return Mailbox(
            client,
            log=self.log,
            lookback_seconds=int(section.get("lookback_seconds", 300) or 0),
        )

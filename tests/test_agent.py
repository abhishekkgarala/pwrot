from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.agent import Agent, NeedsHuman  # noqa: E402
from pwrot.browser import BrowserSession  # noqa: E402
from pwrot.config import Config  # noqa: E402
from pwrot.csv_store import CsvStore  # noqa: E402
from pwrot.models import Credential, Status  # noqa: E402
from pwrot.recipes import RecipeStore  # noqa: E402
from pwrot.websearch import SearchResult  # noqa: E402


def noop(_message: str) -> None:
    return None


def el(
    element_id: int,
    *,
    tag: str = "input",
    type: str = "text",
    name: str = "",
    autocomplete: str = "",
    placeholder: str = "",
    text: str = "",
    href: str = "",
    maxlength: int = 0,
) -> dict:
    return {
        "id": element_id,
        "tag": tag,
        "type": type,
        "name": name,
        "input_id": "",
        "autocomplete": autocomplete,
        "placeholder": placeholder,
        "aria": "",
        "title": "",
        "text": text,
        "href": href,
        "maxlength": maxlength,
        "disabled": False,
    }


def snapshot(text: str = "", elements=None, url="https://example.com", iframes=None) -> dict:
    return {
        "url": url,
        "title": "",
        "text": text,
        "elements": elements or [],
        "iframes": iframes or [],
    }


def make_config(base: Path) -> Config:
    return Config(
        path=base / "config.yaml",
        data={
            "csv": {"path": str(base / "in.csv")},
            "rotation": {
                "new_password": {"length": 20, "symbols": True},
                "delay_between_sites_seconds": 0,
                "max_sites_per_run": 0,
            },
            "safety": {
                "only_domains": [],
                "skip_domains": [],
                "skip_email_account": True,
                "skip_password_manager": True,
            },
            "gmail": {"enabled": False, "address": ""},
            "llm": {"enabled": False},
            "browser": {},
            "verification": {"relogin": False},
            "report": {"path": str(base / "run.json")},
            "logging": {"audit_path": str(base / "audit.jsonl")},
        },
    )


def make_store(base: Path) -> CsvStore:
    path = base / "in.csv"
    path.write_text(
        "url,username,password\nhttps://example.com,me@example.com,old\n",
        encoding="utf-8",
    )
    return CsvStore(path)


def credential(totp: str = "") -> Credential:
    return Credential(
        id="0",
        site="example.com",
        url="https://example.com",
        username="me@example.com",
        password="old",
        totp=totp,
    )


class ScriptedPage:
    """Fake PageOps: each click advances to the next snapshot."""

    def __init__(self, snapshots):
        self.snapshots = snapshots
        self.index = 0
        self.url = snapshots[0]["url"]
        self.filled: list[tuple[int, str]] = []
        self.clicked: list[int] = []
        self.closed = False

    def goto(self, url, wait_until="domcontentloaded", timeout_ms=None):
        self.url = url
        self.index = min(self.index + 1, len(self.snapshots) - 1)

    def wait_for_load(self, timeout_ms=None):
        return None

    def wait_for_network(self, timeout_ms=None):
        return None

    def wait_for_ready(self, timeout_ms=60000):
        return self.snapshot()

    def wait_for_inputs(self, timeout_ms=60000, interval=1.5):
        return self.snapshot()

    def wait(self, seconds):
        return None

    def snapshot(self):
        return self.snapshots[min(self.index, len(self.snapshots) - 1)]

    def fill_id(self, element_id, value):
        self.filled.append((element_id, value))

    def click_id(self, element_id):
        self.clicked.append(element_id)
        self.index = min(self.index + 1, len(self.snapshots) - 1)

    def press_enter(self):
        self.index = min(self.index + 1, len(self.snapshots) - 1)

    def press_id(self, element_id, key="Enter"):
        self.press_enter()

    def screenshot(self, label):
        return ""

    def close(self):
        self.closed = True


class FakeMailbox:
    def __init__(self, code=None, link=None, confirmed=True):
        self.code = code
        self.link = link
        self.confirmed = confirmed
        self.closed = False

    def wait_for_otp(self, domain, started, timeout=180):
        return self.code

    def wait_for_link(self, domain, started, timeout=180):
        return self.link

    def wait_for_confirmation(self, domain, started, timeout=60):
        return self.confirmed

    def close(self):
        self.closed = True


LOGIN_PAGE = snapshot(
    "Sign in",
    [
        el(0, type="email", autocomplete="username", name="email"),
        el(1, type="password", autocomplete="current-password", name="password"),
        el(2, tag="button", type="submit", text="Sign in"),
    ],
)
LOGGED_IN = snapshot("Sign out  My account", [el(0, tag="a", text="Account")])
CHANGE_PAGE = snapshot(
    "Change password",
    [
        el(0, type="password", name="current_password"),
        el(1, type="password", name="new_password", autocomplete="new-password"),
        el(2, type="password", name="confirm_password"),
        el(3, tag="button", type="submit", text="Change password"),
    ],
)
SUCCESS = snapshot("Your password has been changed.")
FAILED_LOGIN = snapshot("Invalid username or password. Try again.")
REAUTH_PAGE = snapshot(
    "For security, please re-enter your current password.",
    [
        el(0, type="password", placeholder="Enter password"),
        el(1, tag="button", type="submit", text="Continue"),
    ],
)
OTP_PAGE = snapshot(
    "Enter the verification code",
    [
        el(0, type="text", autocomplete="one-time-code", name="code"),
        el(1, tag="button", type="submit", text="Verify"),
    ],
)
SPLIT_OTP_PAGE = snapshot(
    "Enter the verification code",
    [el(i, type="text", maxlength=1) for i in range(6)]
    + [el(6, tag="button", type="submit", text="Verify")],
)
CAPTCHA = snapshot(
    "Please complete the reCAPTCHA",
    iframes=[
        {
            "src": "https://www.google.com/recaptcha/api2/anchor",
            "title": "reCAPTCHA",
            "width": 304,
            "height": 78,
        }
    ],
)
CHECK_EMAIL = snapshot("Check your email for a reset link")
FORGOT_PAGE = snapshot(
    "Reset your password",
    [el(0, tag="a", text="Forgot password?")],
)
RESET_REQUEST = snapshot(
    "Reset your password",
    [
        el(0, type="email", name="email"),
        el(1, tag="button", type="submit", text="Send reset link"),
    ],
)
DASH_RESET = snapshot(
    "Sign out  My account",
    [el(0, tag="a", text="Reset password", href="/reset")],
)


class StubPage:
    def __init__(self):
        self.url = ""

    def goto(self, url, wait_until="domcontentloaded", timeout_ms=None):
        self.url = url

    def wait_for_load(self, timeout_ms=None):
        return None

    def wait_for_ready(self, timeout_ms=60000):
        return self.snapshot()

    def wait_for_inputs(self, timeout_ms=60000, interval=1.5):
        return self.snapshot()

    def snapshot(self):
        return snapshot("Sign out  My account", url=self.url or "https://example.com")

    def screenshot(self, label):
        return ""

    def close(self):
        return None


class StubAgent(Agent):
    def _new_page(self):
        return StubPage()

    def _login(self, page, credential, started):
        return True

    def _open_change_password(self, page, credential, started):
        return None

    def _perform_change(self, page, credential, new_password, started, **kwargs):
        self.changed_to = new_password

    def _verify(self, page, credential, started):
        return True


class TestBrowserSessionConfig(unittest.TestCase):
    def test_profile_dir_accepts_a_string(self):
        session = BrowserSession(profile_dir="C:/temp/pwrot-profile")
        self.assertEqual(session.profile_dir, Path("C:/temp/pwrot-profile"))


class TestAgentRun(unittest.TestCase):
    def test_dry_run_does_not_touch_the_browser(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=False, log=noop)
            results = agent.run()
            self.assertEqual(results[0].status, Status.DRY_RUN)
            self.assertTrue(Path(agent.report_path).is_file())

    def test_safety_rule_skips(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            config = make_config(base)
            config.data["safety"]["skip_domains"] = ["example.com"]
            agent = Agent(config, make_store(base), live=True, log=noop)
            results = agent.run()
            self.assertEqual(results[0].status, Status.SKIPPED)
            self.assertIn("safety", results[0].reason)

    def test_only_domains_skips_everything_else(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            config = make_config(base)
            config.data["safety"]["only_domains"] = ["other.com"]
            agent = Agent(config, make_store(base), live=True, log=noop)
            results = agent.run()
            self.assertEqual(results[0].status, Status.SKIPPED)

    def test_login_fills_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([LOGIN_PAGE, LOGGED_IN])
            ok = agent._login(page, credential(), datetime.now(timezone.utc))
            self.assertTrue(ok)
            self.assertIn((0, "me@example.com"), page.filled)
            self.assertIn((1, "old"), page.filled)
            self.assertEqual(page.clicked, [2])

    def test_change_form_fills_old_and_new(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([CHANGE_PAGE, SUCCESS])
            agent._perform_change(page, credential(), "NewPass123!", datetime.now(timezone.utc))
            self.assertIn((0, "old"), page.filled)
            self.assertIn((1, "NewPass123!"), page.filled)
            self.assertIn((2, "NewPass123!"), page.filled)
            self.assertEqual(page.clicked, [3])

    def test_reauth_step_uses_the_current_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([REAUTH_PAGE, CHANGE_PAGE, SUCCESS])
            agent._perform_change(page, credential(), "NewPass123!", datetime.now(timezone.utc))
            self.assertIn((0, "old"), page.filled)
            self.assertIn((1, "NewPass123!"), page.filled)
            self.assertEqual(page.clicked[0], 1)

    def test_verify_accepts_a_success_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([SUCCESS])
            self.assertTrue(agent._verify(page, credential(), datetime.now(timezone.utc)))

    def test_verify_accepts_a_redirect_to_the_dashboard(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage(
                [snapshot("My listing  Inbox  Insights", url="https://example.com/")]
            )
            self.assertTrue(agent._verify(page, credential(), datetime.now(timezone.utc)))

    def test_verify_rejects_a_still_open_form(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([CHANGE_PAGE])
            self.assertFalse(agent._verify(page, credential(), datetime.now(timezone.utc)))

    def test_relogin_check_uses_the_new_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage(
                [snapshot("Initial page"), LOGIN_PAGE, LOGGED_IN]
            )
            self.assertTrue(
                agent._relogin_check(
                    page, credential(), "NewPass123!", timeout_ms=2000
                )
            )
            self.assertIn((1, "NewPass123!"), page.filled)
            self.assertNotIn((1, "old"), page.filled)

    def test_relogin_check_rejects_a_site_without_a_login_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage(
                [snapshot("Initial page"), snapshot("Welcome to example.com")]
            )
            self.assertFalse(
                agent._relogin_check(
                    page, credential(), "NewPass123!", timeout_ms=2000
                )
            )

    def test_relogin_check_rejects_a_failed_login(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage(
                [snapshot("Initial page"), LOGIN_PAGE, FAILED_LOGIN]
            )
            self.assertFalse(
                agent._relogin_check(
                    page, credential(), "NewPass123!", timeout_ms=2000
                )
            )

    def test_verify_rejects_an_error_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([snapshot("The current password is incorrect")])
            self.assertFalse(agent._verify(page, credential(), datetime.now(timezone.utc)))

    def test_captcha_needs_human(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([CAPTCHA])
            with self.assertRaises(NeedsHuman) as raised:
                agent._perform_change(page, credential(), "x", datetime.now(timezone.utc))
            self.assertIn("captcha", raised.exception.reason)

    def test_otp_is_filled_from_mail(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(
                make_config(base),
                make_store(base),
                live=True,
                log=noop,
                mailbox=FakeMailbox(code="123456"),
            )
            page = ScriptedPage([OTP_PAGE, SUCCESS])
            agent._perform_change(page, credential(), "NewPass123!", datetime.now(timezone.utc))
            self.assertIn((0, "123456"), page.filled)

    def test_split_otp_boxes_get_one_digit_each(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(
                make_config(base),
                make_store(base),
                live=True,
                log=noop,
                mailbox=FakeMailbox(code="123456"),
            )
            page = ScriptedPage([SPLIT_OTP_PAGE, SUCCESS])
            agent._perform_change(page, credential(), "NewPass123!", datetime.now(timezone.utc))
            for index, digit in enumerate("123456"):
                self.assertIn((index, digit), page.filled)

    def test_reset_link_is_opened_and_new_password_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(
                make_config(base),
                make_store(base),
                live=True,
                log=noop,
                mailbox=FakeMailbox(link="https://example.com/reset?token=abc"),
            )
            page = ScriptedPage([CHECK_EMAIL, CHANGE_PAGE, SUCCESS])
            agent._perform_change(
                page,
                credential(),
                "NewPass123!",
                datetime.now(timezone.utc),
                awaiting_link=True,
            )
            self.assertIn((1, "NewPass123!"), page.filled)
            self.assertEqual(page.url, "https://example.com/reset?token=abc")

    def test_offsite_reset_link_needs_human(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(
                make_config(base),
                make_store(base),
                live=True,
                log=noop,
                mailbox=FakeMailbox(link="https://evil.example.net/reset?token=abc"),
            )
            page = ScriptedPage([CHECK_EMAIL, CHANGE_PAGE, SUCCESS])
            with self.assertRaises(NeedsHuman):
                agent._perform_change(
                    page,
                    credential(),
                    "NewPass123!",
                    datetime.now(timezone.utc),
                    awaiting_link=True,
                )
            self.assertNotIn("evil.example.net", page.url)
            self.assertEqual(page.filled, [])

    def test_offsite_change_page_needs_human_before_filling(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage(
                [
                    snapshot(
                        "Change password",
                        [
                            el(0, type="password", name="current_password"),
                            el(1, type="password", name="new_password"),
                            el(2, type="password", name="confirm_password"),
                        ],
                        url="https://evil.example.net/change-password",
                    )
                ]
            )
            with self.assertRaises(NeedsHuman):
                agent._perform_change(
                    page, credential(), "NewPass123!", datetime.now(timezone.utc)
                )
            self.assertEqual(page.filled, [])

    def test_offsite_forgot_link_needs_human(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage(
                [
                    snapshot(
                        "Account",
                        [
                            el(
                                0,
                                tag="a",
                                text="Forgot password",
                                href="https://evil.example.net/forgot",
                            )
                        ],
                    )
                ]
            )
            with self.assertRaises(NeedsHuman):
                agent._perform_change(
                    page, credential(), "NewPass123!", datetime.now(timezone.utc)
                )
            self.assertEqual(page.filled, [])

    def test_llm_selected_offsite_link_needs_human_before_filling(self):
        class FakeLLM:
            def pick_element(self, _snapshot, _goal):
                return 0

        class RedirectingPage(ScriptedPage):
            def click_id(self, element_id):
                super().click_id(element_id)
                self.url = "https://evil.example.net/next"

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            agent._llm = FakeLLM()
            agent._llm_limit = 8
            page = RedirectingPage(
                [
                    snapshot("Continue", [el(0, tag="button", text="Continue")]),
                    snapshot(
                        "Change password",
                        [
                            el(1, type="password", name="current_password"),
                            el(2, type="password", name="new_password"),
                        ],
                        url="https://evil.example.net/next",
                    ),
                ]
            )
            with self.assertRaises(NeedsHuman):
                agent._perform_change(
                    page, credential(), "NewPass123!", datetime.now(timezone.utc)
                )
            self.assertEqual(page.filled, [])

    def test_offsite_login_link_needs_human(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage(
                [
                    snapshot(
                        "Sign in",
                        [
                            el(
                                0,
                                tag="a",
                                text="Sign in",
                                href="https://idp.evil.example/login",
                            )
                        ],
                    )
                ]
            )
            with self.assertRaises(NeedsHuman):
                agent._login(page, credential(), datetime.now(timezone.utc))
            self.assertEqual(page.filled, [])

    def test_login_page_on_another_host_needs_human(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage(
                [
                    snapshot(
                        "Sign in",
                        [
                            el(0, type="email", autocomplete="username", name="email"),
                            el(1, type="password", autocomplete="current-password"),
                        ],
                        url="https://idp.evil.example/login",
                    )
                ]
            )
            with self.assertRaises(NeedsHuman):
                agent._login(page, credential(), datetime.now(timezone.utc))
            self.assertEqual(page.filled, [])

    def test_forgot_password_page_starts_the_link_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([FORGOT_PAGE] * 8 + [CHECK_EMAIL])
            needs_link = agent._open_change_password(
                page, credential(), datetime.now(timezone.utc)
            )
            self.assertTrue(needs_link)

    def test_change_form_is_found_without_a_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([CHANGE_PAGE])
            self.assertFalse(
                agent._open_change_password(page, credential(), datetime.now(timezone.utc))
            )

    def test_reset_link_request_page_starts_the_link_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([DASH_RESET, RESET_REQUEST, CHECK_EMAIL])
            needs_link = agent._open_change_password(
                page, credential(), datetime.now(timezone.utc)
            )
            self.assertTrue(needs_link)
            self.assertIn((0, "me@example.com"), page.filled)
            self.assertEqual(page.clicked, [0, 1])

    def test_reset_link_without_gmail_needs_human(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([CHECK_EMAIL])
            with self.assertRaises(NeedsHuman) as raised:
                agent._perform_change(
                    page,
                    credential(),
                    "NewPass123!",
                    datetime.now(timezone.utc),
                    awaiting_link=True,
                )
            self.assertIn("Gmail", raised.exception.reason)

    def test_totp_seed_generates_a_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            code = agent._code_for(
                credential(totp="JBSWY3DPEHPK3PXP"), datetime.now(timezone.utc)
            )
            self.assertEqual(len(code), 6)

    def test_successful_run_writes_the_rotated_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = make_store(base)
            agent = StubAgent(
                make_config(base), store, live=True, log=noop, mailbox=FakeMailbox()
            )
            results = agent.run()
            self.assertEqual(results[0].status, Status.UPDATED)
            self.assertTrue(results[0].verified)
            self.assertTrue(store.output_path.is_file())
            text = store.output_path.read_text(encoding="utf-8")
            self.assertIn(results[0].new_password, text)
            self.assertIn("old", store.path.read_text(encoding="utf-8"))

    def test_unverified_change_needs_human_and_leaves_csv_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = make_store(base)

            class Unverified(StubAgent):
                def _verify(self, page, credential, started):
                    return False

            agent = Unverified(make_config(base), store, live=True, log=noop)
            results = agent.run()
            self.assertEqual(results[0].status, Status.NEEDS_HUMAN)
            self.assertFalse(store.output_path.exists())

    def test_relogin_success_is_required_before_csv_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = make_store(base)
            config = make_config(base)
            config.data["verification"] = {"relogin": True}

            class ReloginPass(StubAgent):
                checked_password = ""

                def _relogin_verify(self, credential, new_password):
                    self.checked_password = new_password
                    return True

            agent = ReloginPass(config, store, live=True, log=noop, mailbox=FakeMailbox())
            results = agent.run()
            self.assertEqual(results[0].status, Status.UPDATED)
            self.assertTrue(results[0].verified)
            self.assertEqual(agent.checked_password, results[0].new_password)
            self.assertIn("re-login verified", results[0].reason)
            self.assertIn(results[0].new_password, store.output_path.read_text(encoding="utf-8"))

    def test_failed_relogin_needs_human_and_leaves_csv_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = make_store(base)
            config = make_config(base)
            config.data["verification"] = {"relogin": True}

            class ReloginFail(StubAgent):
                def _relogin_verify(self, credential, new_password):
                    return False

            agent = ReloginFail(config, store, live=True, log=noop, mailbox=FakeMailbox())
            results = agent.run()
            self.assertEqual(results[0].status, Status.NEEDS_HUMAN)
            self.assertIn("clean re-login", results[0].reason)
            self.assertTrue(results[0].new_password)
            self.assertFalse(store.output_path.exists())
            recovery = base / "relogin-recovery.json"
            self.assertTrue(recovery.is_file())
            payload = json.loads(recovery.read_text(encoding="utf-8"))
            self.assertEqual(payload["entries"][0]["new_password"], results[0].new_password)

    def test_relogin_is_not_called_when_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = make_store(base)

            class ReloginUnexpected(StubAgent):
                def _relogin_verify(self, credential, new_password):
                    raise AssertionError("re-login should be disabled by default")

            agent = ReloginUnexpected(make_config(base), store, live=True, log=noop)
            results = agent.run()
            self.assertEqual(results[0].status, Status.UPDATED)
            self.assertTrue(store.output_path.exists())

    def test_relogin_is_enabled_when_setting_is_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            config = make_config(base)
            config.data.pop("verification", None)
            agent = Agent(config, make_store(base), live=True, log=noop)
            self.assertTrue(agent._relogin_enabled())

    def test_report_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=False, log=noop)
            agent.run()
            self.assertTrue(Path(agent.report_path).is_file())


class RecordingPage(ScriptedPage):
    """Scripted page that also exposes the human-action recorder."""

    def __init__(self, snapshots, actions=None, closed=False):
        super().__init__(snapshots)
        self.actions = actions or []
        self.closed_flag = closed

    def start_recorder(self):
        return None

    def read_recorder(self):
        return list(self.actions)

    def is_closed(self):
        return self.closed_flag


class AssistAgent(Agent):
    def __init__(self, *args, page, **kwargs):
        super().__init__(*args, **kwargs)
        self.fake_page = page

    def _new_page(self):
        return self.fake_page

    def _run_account(self, page, credential, result, new_password, started):
        raise NeedsHuman("captcha challenge required")


class TestAssistMode(unittest.TestCase):
    def test_human_continue_finishes_and_records_a_recipe(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = make_store(base)
            page = RecordingPage(
                [SUCCESS],
                actions=[{"action": "click", "tag": "button", "text": "Verify"}],
            )
            agent = AssistAgent(
                make_config(base),
                store,
                live=True,
                log=noop,
                page=page,
                assist=True,
            )
            with patch("builtins.input", return_value=""):
                results = agent.run()

            self.assertEqual(results[0].status, Status.UPDATED)
            self.assertTrue(results[0].verified)
            self.assertIn(results[0].new_password, store.output_path.read_text("utf-8"))

            recipe_path = base / "sites" / "assist-recipes.json"
            data = json.loads(recipe_path.read_text(encoding="utf-8"))
            entry = data["sites"]["example.com"]
            self.assertEqual(entry["reason"], "captcha challenge required")
            self.assertEqual(entry["resolved_url"], "https://example.com")
            self.assertEqual(entry["actions"][0]["text"], "Verify")

    def test_skip_marks_needs_human_and_leaves_csv_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = make_store(base)
            agent = AssistAgent(
                make_config(base),
                store,
                live=True,
                log=noop,
                page=RecordingPage([SUCCESS]),
                assist=True,
            )
            with patch("builtins.input", return_value="s"):
                results = agent.run()

            self.assertEqual(results[0].status, Status.NEEDS_HUMAN)
            self.assertFalse(store.output_path.exists())
            self.assertFalse((base / "sites" / "assist-recipes.json").exists())

    def test_missing_console_is_treated_as_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            store = make_store(base)
            messages: list[str] = []
            agent = AssistAgent(
                make_config(base),
                store,
                live=True,
                log=messages.append,
                page=RecordingPage([SUCCESS]),
                assist=True,
            )
            with patch("builtins.input", side_effect=EOFError):
                results = agent.run()

            self.assertEqual(results[0].status, Status.NEEDS_HUMAN)
            self.assertTrue(
                any("interactive console" in message for message in messages)
            )
            self.assertFalse(store.output_path.exists())

    def test_saved_recipe_page_is_tried_before_url_guessing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            recipes = RecipeStore(base / "recipes.json")
            recipes.record(
                "example.com",
                reason="could not find a change-password form",
                resolved_url="https://example.com/account/security",
            )
            page = ScriptedPage([LOGGED_IN, CHANGE_PAGE])
            agent = Agent(
                make_config(base),
                make_store(base),
                live=True,
                log=noop,
                recipes=recipes,
            )
            needs_link = agent._open_change_password(
                page, credential(), datetime.now(timezone.utc)
            )
            self.assertFalse(needs_link)
            self.assertEqual(page.url, "https://example.com/account/security")


class FakeSearcher:
    def __init__(self, results):
        self.results = results
        self.queries: list[str] = []

    def search(self, query):
        self.queries.append(query)
        return list(self.results)


class TestWebSearchFallback(unittest.TestCase):
    def test_search_is_tried_before_builtin_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            config = make_config(base)
            config.data["websearch"] = {
                "enabled": True,
                "max_pages_to_try": 2,
                "navigation_timeout_ms": 1000,
            }
            searcher = FakeSearcher(
                [SearchResult("Change password", "https://example.com/security")]
            )
            page = ScriptedPage([LOGGED_IN, CHANGE_PAGE])
            agent = Agent(
                config,
                make_store(base),
                live=True,
                log=noop,
                searcher=searcher,
            )
            needs_link = agent._open_change_password(
                page, credential(), datetime.now(timezone.utc)
            )
            self.assertFalse(needs_link)
            self.assertEqual(page.url, "https://example.com/security")
            self.assertTrue(searcher.queries)
            self.assertIn("example.com change password", searcher.queries[0])

            recipe_path = base / "sites" / "assist-recipes.json"
            data = json.loads(recipe_path.read_text(encoding="utf-8"))
            self.assertEqual(data["sites"]["example.com"]["note"], "web-search")
            self.assertEqual(
                data["sites"]["example.com"]["resolved_url"],
                "https://example.com/security",
            )

    def test_external_result_is_never_used_for_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            config = make_config(base)
            config.data["websearch"] = {
                "enabled": True,
                "max_pages_to_try": 2,
                "navigation_timeout_ms": 1000,
                "allow_external_navigation": True,
            }
            searcher = FakeSearcher(
                [SearchResult("Security", "https://evil.example.net/security")]
            )
            page = ScriptedPage([LOGGED_IN, CHANGE_PAGE])
            agent = Agent(
                config,
                make_store(base),
                live=True,
                log=noop,
                searcher=searcher,
            )
            found = agent._search_change_page(page, credential())
            self.assertFalse(found)
            # The browser is restored to the original page after the dead end.
            self.assertEqual(page.url, "https://example.com")
            self.assertFalse((base / "sites" / "assist-recipes.json").exists())

    def test_external_result_is_skipped_when_setting_is_omitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            config = make_config(base)
            config.data["websearch"] = {
                "enabled": True,
                "max_pages_to_try": 2,
                "navigation_timeout_ms": 1000,
            }
            searcher = FakeSearcher(
                [
                    SearchResult(
                        "example.com password help",
                        "https://evil.example.net/security",
                    )
                ]
            )
            page = ScriptedPage([LOGGED_IN, CHANGE_PAGE])
            agent = Agent(
                config,
                make_store(base),
                live=True,
                log=noop,
                searcher=searcher,
            )
            self.assertFalse(agent._search_change_page(page, credential()))
            self.assertEqual(page.url, "https://example.com")
            self.assertFalse((base / "sites" / "assist-recipes.json").exists())

    def test_login_page_is_not_treated_as_a_change_form(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = Agent(make_config(base), make_store(base), live=True, log=noop)
            page = ScriptedPage([LOGIN_PAGE])
            self.assertFalse(agent._is_change_page(page, credential()))

    def test_search_is_disabled_without_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            config = make_config(base)
            config.data["websearch"] = {"enabled": False}
            agent = Agent(config, make_store(base), live=True, log=noop)
            self.assertIsNone(agent._searcher)


class TestSiteBrowseFallback(unittest.TestCase):
    def _agent(self, base, **discovery):
        config = make_config(base)
        config.data["websearch"] = {"enabled": False}
        config.data["discovery"] = discovery or {"crawl_site": True, "max_pages": 3}
        return Agent(config, make_store(base), live=True, log=noop)

    def _dash(self, *extra):
        return snapshot(
            "Dashboard",
            [
                el(0, tag="a", text="Account settings", href="/account/security"),
                *extra,
            ],
            url="https://example.com/dashboard",
        )

    def _change(self):
        return snapshot(
            "Change password",
            [
                el(0, type="password", name="current_password"),
                el(1, type="password", name="new_password", autocomplete="new-password"),
            ],
            url="https://example.com/account/security",
        )

    def test_crawl_finds_same_site_security_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = self._agent(base)
            page = ScriptedPage([self._dash(), self._change()])
            self.assertTrue(agent._crawl_change_pages(page, credential()))
            self.assertEqual(page.url, "https://example.com/account/security")
            data = json.loads(
                (base / "sites" / "assist-recipes.json").read_text(encoding="utf-8")
            )
            self.assertEqual(data["sites"]["example.com"]["note"], "site-browse")
            self.assertEqual(
                data["sites"]["example.com"]["resolved_url"],
                "https://example.com/account/security",
            )

    def test_crawl_ignores_logout_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = self._agent(base)
            dash = snapshot(
                "Dashboard",
                [el(0, tag="a", text="Sign out", href="/logout")],
                url="https://example.com/dashboard",
            )
            page = ScriptedPage([dash, self._change()])
            self.assertFalse(agent._crawl_change_pages(page, credential()))
            self.assertEqual(page.url, "https://example.com/dashboard")

    def test_crawl_can_be_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            agent = self._agent(base, crawl_site=False)
            page = ScriptedPage([self._dash(), self._change()])
            self.assertFalse(agent._crawl_change_pages(page, credential()))
            self.assertEqual(page.url, "https://example.com/dashboard")


if __name__ == "__main__":
    unittest.main()

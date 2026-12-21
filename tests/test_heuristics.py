from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot import heuristics  # noqa: E402


def el(
    element_id: int,
    *,
    tag: str = "input",
    type: str = "text",
    name: str = "",
    input_id: str = "",
    autocomplete: str = "",
    placeholder: str = "",
    aria: str = "",
    text: str = "",
    href: str = "",
    maxlength: int = 0,
    disabled: bool = False,
) -> dict:
    return {
        "id": element_id,
        "tag": tag,
        "type": type,
        "name": name,
        "input_id": input_id,
        "autocomplete": autocomplete,
        "placeholder": placeholder,
        "aria": aria,
        "title": "",
        "text": text,
        "href": href,
        "maxlength": maxlength,
        "disabled": disabled,
    }


def snapshot(text: str = "", elements=None, url="https://example.com", iframes=None) -> dict:
    return {
        "url": url,
        "title": "",
        "text": text,
        "elements": elements or [],
        "iframes": iframes or [],
    }


class TestLoginFields(unittest.TestCase):
    def test_email_input_wins(self):
        elements = [
            el(0, type="text", name="search"),
            el(1, type="email", name="email"),
            el(2, type="password", name="password"),
        ]
        self.assertEqual(heuristics.find_username_field(elements)["id"], 1)

    def test_search_input_is_ignored(self):
        elements = [el(0, type="text", name="search", placeholder="Search")]
        self.assertIsNone(heuristics.find_username_field(elements))

    def test_submit_button(self):
        elements = [
            el(0, tag="button", text="Cancel"),
            el(1, tag="button", type="submit", text="Sign in"),
        ]
        self.assertEqual(heuristics.find_submit(elements)["id"], 1)

    def test_sso_button_is_not_preferred(self):
        elements = [
            el(0, tag="button", type="submit", text="Continue with Google"),
            el(1, tag="button", type="submit", text="Sign in"),
        ]
        self.assertEqual(heuristics.find_submit(elements)["id"], 1)

    def test_login_link(self):
        elements = [el(0, tag="a", text="Sign in", href="/login")]
        self.assertEqual(heuristics.find_login_link(elements)["id"], 0)


class TestPasswordFields(unittest.TestCase):
    def test_roles_are_detected(self):
        elements = [
            el(0, type="password", name="current_password"),
            el(1, type="password", name="new_password", autocomplete="new-password"),
            el(2, type="password", name="confirm_password"),
        ]
        fields = heuristics.find_password_fields(elements)
        self.assertEqual(fields["old"]["id"], 0)
        self.assertEqual([field["id"] for field in fields["new"]], [1])
        self.assertEqual([field["id"] for field in fields["confirm"]], [2])

    def test_three_unlabelled_fields(self):
        elements = [el(0, type="password"), el(1, type="password"), el(2, type="password")]
        fields = heuristics.find_password_fields(elements)
        self.assertEqual(fields["old"]["id"], 0)
        self.assertEqual([field["id"] for field in fields["new"]], [1])
        self.assertEqual([field["id"] for field in fields["confirm"]], [2])

    def test_single_new_field(self):
        fields = heuristics.find_password_fields([el(0, type="password")])
        self.assertIsNone(fields["old"])
        self.assertEqual(fields["new"][0]["id"], 0)

    def test_reauth_prompt_is_detected(self):
        fields = heuristics.find_password_fields([el(0, type="password")])
        text = "For security, please re-enter your current password."
        self.assertTrue(heuristics.is_reauth_prompt(text, fields))

    def test_new_password_form_is_not_reauth(self):
        fields = heuristics.find_password_fields([el(0, type="password")])
        text = "Enter your new password"
        self.assertFalse(heuristics.is_reauth_prompt(text, fields))

    def test_two_fields_are_not_reauth(self):
        fields = heuristics.find_password_fields(
            [el(0, type="password"), el(1, type="password")]
        )
        self.assertFalse(heuristics.is_reauth_prompt("Re-enter your password", fields))

    def test_username_falls_back_to_a_lone_text_field(self):
        elements = [
            el(0, type="text", placeholder="me@example.com"),
            el(1, type="password"),
        ]
        self.assertEqual(heuristics.find_username_field(elements)["id"], 0)


class TestResetAndOtp(unittest.TestCase):
    def test_reset_link_prefers_change_password(self):
        elements = [
            el(0, tag="a", text="Security"),
            el(1, tag="a", text="Change password", href="/password"),
        ]
        self.assertEqual(heuristics.find_reset_link(elements)["id"], 1)

    def test_forgot_link_is_not_a_reset_link(self):
        elements = [el(0, tag="a", text="Forgot password?")]
        self.assertIsNone(heuristics.find_reset_link(elements))
        self.assertEqual(heuristics.find_forgot_link(elements)["id"], 0)

    def test_bare_reset_link_is_forgot(self):
        elements = [el(0, tag="a", text="Reset", href="/restore-password")]
        self.assertEqual(heuristics.find_forgot_link(elements)["id"], 0)

    def test_single_otp_input(self):
        elements = [el(0, type="text", autocomplete="one-time-code", name="code")]
        self.assertEqual(heuristics.find_otp_fields(elements)[0]["id"], 0)

    def test_plain_code_placeholder(self):
        elements = [el(0, type="text", name="code", placeholder="Enter code")]
        self.assertEqual(heuristics.find_otp_fields(elements)[0]["id"], 0)

    def test_zip_code_is_not_an_otp(self):
        elements = [el(0, type="text", name="zip_code", placeholder="ZIP code")]
        self.assertEqual(heuristics.find_otp_fields(elements), [])

    def test_split_otp_inputs(self):
        elements = [el(i, type="text", maxlength=1) for i in range(6)]
        self.assertEqual(len(heuristics.find_otp_fields(elements)), 6)


class TestBlockers(unittest.TestCase):
    def test_captcha_by_text(self):
        self.assertEqual(
            heuristics.detect_blocker(snapshot("Please complete the reCAPTCHA")), "captcha"
        )

    def test_captcha_by_iframe(self):
        page = snapshot(
            iframes=[
                {
                    "src": "https://www.google.com/recaptcha/api2/anchor",
                    "title": "reCAPTCHA",
                    "width": 304,
                    "height": 78,
                }
            ]
        )
        self.assertEqual(heuristics.detect_blocker(page), "captcha")

    def test_invisible_captcha_badge_is_not_a_blocker(self):
        page = snapshot(
            "Sign in",
            iframes=[
                {
                    "src": "https://www.google.com/recaptcha/api2/anchor?size=invisible",
                    "title": "reCAPTCHA",
                    "width": 256,
                    "height": 60,
                }
            ],
        )
        self.assertIsNone(heuristics.detect_blocker(page))

    def test_captcha_branding_is_not_a_blocker(self):
        page = snapshot("Sign in. This site is protected by reCAPTCHA.")
        self.assertIsNone(heuristics.detect_blocker(page))

    def test_sms(self):
        self.assertEqual(
            heuristics.detect_blocker(snapshot("We sent a text message to your phone")), "sms"
        )

    def test_totp(self):
        self.assertEqual(
            heuristics.detect_blocker(snapshot("Enter the code from your authenticator app")),
            "totp",
        )

    def test_clean_page(self):
        self.assertIsNone(heuristics.detect_blocker(snapshot("Change your password")))


class TestPageState(unittest.TestCase):
    def test_success_and_failure(self):
        self.assertTrue(heuristics.page_success("Your password has been changed."))
        self.assertTrue(heuristics.page_success("Password updated successfully"))
        self.assertFalse(heuristics.page_success("Reset your password"))
        self.assertEqual(heuristics.page_failure("The current password is incorrect"), "incorrect")

    def test_looks_logged_in(self):
        self.assertFalse(heuristics.looks_logged_in(snapshot(url="https://x.com/login")))
        self.assertTrue(heuristics.looks_logged_in(snapshot("Sign out  My account")))
        self.assertIsNone(heuristics.looks_logged_in(snapshot("Welcome")))


class TestRomanian(unittest.TestCase):
    """Romanian-language sites (e.g. nopCommerce in ro-RO)."""

    def test_login_submit(self):
        elements = [
            el(0, tag="button", text="Caută"),
            el(1, tag="button", text="Autentificare"),
        ]
        self.assertEqual(heuristics.find_submit(elements)["id"], 1)

    def test_change_submit(self):
        elements = [
            el(0, tag="button", text="Înapoi"),
            el(1, tag="button", text="Schimbați parola"),
        ]
        self.assertEqual(heuristics.find_submit(elements)["id"], 1)

    def test_password_roles(self):
        elements = [
            el(0, type="password", aria="Parola veche"),
            el(1, type="password", aria="Parolă nouă"),
            el(2, type="password", aria="Confirmă parola"),
        ]
        fields = heuristics.find_password_fields(elements)
        self.assertEqual(fields["old"]["id"], 0)
        self.assertEqual([f["id"] for f in fields["new"]], [1])
        self.assertEqual([f["id"] for f in fields["confirm"]], [2])

    def test_repeat_new_password_is_confirm(self):
        elements = [
            el(0, type="password", aria="Parolă nouă"),
            el(1, type="password", aria="Repetă parola nouă"),
        ]
        fields = heuristics.find_password_fields(elements)
        self.assertEqual([f["id"] for f in fields["confirm"]], [1])

    def test_reset_link(self):
        elements = [
            el(0, tag="a", text="Ai uitat parola?"),
            el(1, tag="a", text="Schimbă parola"),
        ]
        self.assertEqual(heuristics.find_reset_link(elements)["id"], 1)

    def test_generic_password_link_skips_forgot(self):
        elements = [
            el(0, tag="a", text="Ai uitat parola?"),
            el(1, tag="a", text="Parolă și securitate"),
        ]
        self.assertEqual(heuristics.find_reset_link(elements)["id"], 1)

    def test_forgot_link(self):
        elements = [el(0, tag="a", text="Ai uitat parola?")]
        self.assertEqual(heuristics.find_forgot_link(elements)["id"], 0)
        recover = [el(0, tag="a", text="Recuperare parolă")]
        self.assertEqual(heuristics.find_forgot_link(recover)["id"], 0)

    def test_login_link(self):
        elements = [el(0, tag="a", text="Despre noi"), el(1, tag="a", text="Autentificare")]
        self.assertEqual(heuristics.find_login_link(elements)["id"], 1)

    def test_reauth_prompt(self):
        fields = heuristics.find_password_fields([el(0, type="password")])
        self.assertTrue(
            heuristics.is_reauth_prompt("Reintroduceți parola pentru a continua", fields)
        )

    def test_success(self):
        self.assertTrue(heuristics.page_success("Parola a fost schimbată"))
        self.assertTrue(heuristics.page_success("Parola a fost modificată cu succes."))
        self.assertFalse(heuristics.page_success("Schimbați parola"))

    def test_failure(self):
        self.assertTrue(heuristics.page_failure("Parola veche este incorectă"))
        self.assertTrue(heuristics.page_failure("Parolele nu se potrivesc"))
        self.assertTrue(heuristics.page_failure("Parola este necesară."))
        self.assertIsNone(heuristics.page_failure("Parolă nouă"))

    def test_looks_logged_in(self):
        self.assertTrue(heuristics.looks_logged_in(snapshot("Contul meu  Deconectare")))
        self.assertTrue(heuristics.is_login_url("https://x.ro/autentificare"))
        self.assertTrue(heuristics.is_login_url("https://x.ro/conectare?returnUrl=/"))
        self.assertFalse(heuristics.is_login_url("https://x.ro/deconectare"))


if __name__ == "__main__":
    unittest.main()

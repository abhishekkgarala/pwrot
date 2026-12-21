from __future__ import annotations

import re

_LOGIN_URL = re.compile(
    r"(login|signin|sign-in|/auth|/session|/sso|/account/login|autentificare|(?<!de)conectare)",
    re.I,
)
_SUBMIT_TEXT = re.compile(
    r"\b(sign in|log in|login|continue|next|submit|save|change password|update password|"
    r"reset password|confirm|verify|send|done|apply|"
    # Romanian (\w* covers ă/ați endings; ş/ţ cedilla variants included).
    r"autentificare|conectare|conecteaz[ăa]|intr[ăa]|continu[ăa]|continua[țţ]i|urm[ăa]torul|"
    r"trimite|trimite[țţ]i|salveaz[ăa]|salva[țţ]i|schimb\w* parola|confirm[ăa]|confirma[țţ]i|"
    r"aplic[ăa])\b",
    re.I,
)
_RESET_TEXT = re.compile(
    r"(change password|reset password|update password|password|security|account settings|"
    r"privacy|login & security|sign-in & security)",
    re.I,
)
_FORGOT_TEXT = re.compile(
    r"(forgot password|forgot your password|reset it|trouble signing in|lost password|"
    r"uitat parola|parol[ăa] uitat[ăa]|recuper\w* parol)",
    re.I,
)
_OTP_TEXT = re.compile(
    r"(one[- ]time|\botp\b|2fa|two[- ]factor|verification code|security code|passcode|"
    r"authenticator|\bcode\b)",
    re.I,
)
_OTP_EXCLUDE = re.compile(
    r"(zip|postal|country|area code|promo|coupon|discount|invite|referral|gift|"
    r"voucher|search|phone)",
    re.I,
)
_CAPTCHA_TEXT = re.compile(
    r"(complete the (?:re)?captcha|solve the (?:re)?captcha|enter the characters|"
    r"verify (?:that )?you are (?:a )?human|confirm you are human|"
    r"i'?m not a robot|human verification|check the box below)",
    re.I,
)
_CAPTCHA_FRAME = re.compile(r"(recaptcha|hcaptcha|turnstile|captcha)", re.I)
_SMS_TEXT = re.compile(
    r"(text message|text a code|sms|code (?:was )?sent to your phone|mobile number)", re.I
)
_TOTP_TEXT = re.compile(r"(authenticator|authentication app|authy|two[- ]factor app)", re.I)
_REAUTH_TEXT = re.compile(
    r"(re-?enter (?:your )?(?:current )?password|for security|confirm your identity|"
    r"verify (?:it'?s|that it'?s) you|enter (?:your )?password to continue|"
    r"reintroduce\w* parola|confirm\w* identitatea|pentru (?:securitate|siguran[țţ][ăa]))",
    re.I,
)
_SUCCESS_TEXT = re.compile(
    r"(password (?:has been |was )?(?:changed|updated|reset|set)|successfully "
    r"(?:changed|updated|reset)|your new password|password changed|"
    r"parola (?:a fost |s-a )?(?:schimbat|modificat|actualizat|resetat)|"
    r"(?:schimbat|modificat|actualizat)[ăa]? cu succes)",
    re.I,
)
_FAILURE_TEXT = re.compile(
    r"(incorrect|invalid|wrong password|does not match|passwords? do not match|too weak|"
    r"not strong enough|try again|something went wrong|unable to|failed to|"
    r"incorect|gre[șş]it|nu se potrivesc|nu coincid|nu corespund|prea slab|"
    r"[îi]ncerca[țţ]i din nou|[îi]ncearc[ăa] din nou|este necesar)",
    re.I,
)


def _hay(element: dict) -> str:
    return " ".join(
        str(element.get(key) or "")
        for key in ("name", "input_id", "autocomplete", "placeholder", "aria", "title", "text")
    ).lower()


def is_login_url(url: str) -> bool:
    return bool(_LOGIN_URL.search(url or ""))


def find_username_field(elements: list[dict]) -> dict | None:
    best: dict | None = None
    best_score = 0
    candidates: list[dict] = []
    for element in elements:
        if element.get("tag") != "input" or element.get("disabled"):
            continue
        if element.get("type") not in ("", "text", "email", "tel"):
            continue
        hay = _hay(element)
        score = 0
        if element.get("type") == "email":
            score += 5
        if element.get("autocomplete") in ("username", "email"):
            score += 6
        if "username" in hay or "user name" in hay or "userid" in hay:
            score += 4
        if "email" in hay or "e-mail" in hay:
            score += 4
        if "login" in hay or "user id" in hay:
            score += 2
        if re.search(r"@\w+\.\w+", str(element.get("placeholder") or "")):
            score += 3
        if "search" in hay:
            score -= 8
        if "password" in hay:
            score -= 12
        if score >= 0:
            candidates.append(element)
        if score > best_score:
            best, best_score = element, score
    if best is not None:
        return best
    # Fallback: a lone text field next to a password field is the identity input.
    return candidates[0] if len(candidates) == 1 else None


def _password_role(element: dict) -> str:
    hay = _hay(element)
    if any(word in hay for word in ("confirm", "repeat", "retype", "re-enter", "verify", "repet")):
        return "confirm"
    if any(
        word in hay
        for word in ("current", "old", "existing", "previous", "vech", "actual", "curent")
    ):
        return "old"
    if "new" in hay or "nou" in hay:
        return "new"
    if element.get("autocomplete") == "current-password":
        return "old"
    if element.get("autocomplete") == "new-password":
        return "new"
    return "unknown"


def find_password_fields(elements: list[dict]) -> dict:
    """Classify password inputs into old / new / confirm."""
    fields = [
        element
        for element in elements
        if element.get("tag") == "input"
        and element.get("type") == "password"
        and not element.get("disabled")
    ]
    result: dict = {"all": fields, "old": None, "new": [], "confirm": []}
    if not fields:
        return result

    explicit_new: list[dict] = []
    explicit_confirm: list[dict] = []
    for element in fields:
        role = _password_role(element)
        if role == "old" and result["old"] is None:
            result["old"] = element
        elif role == "new":
            explicit_new.append(element)
        elif role == "confirm":
            explicit_confirm.append(element)

    if result["old"] is not None or explicit_new or explicit_confirm:
        result["new"] = explicit_new
        result["confirm"] = explicit_confirm
        unknown = [
            element
            for element in fields
            if element is not result["old"]
            and element not in explicit_new
            and element not in explicit_confirm
        ]
        if not result["new"]:
            result["new"] = unknown
        return result

    if len(fields) >= 3:
        result["old"] = fields[0]
        result["new"] = [fields[1]]
        result["confirm"] = fields[2:]
    elif len(fields) == 2:
        result["new"] = [fields[0]]
        result["confirm"] = [fields[1]]
    else:
        result["new"] = [fields[0]]
    return result


def is_reauth_prompt(text: str, fields: dict) -> bool:
    """True when a single password box is asking for the current password again."""
    if len(fields.get("all") or []) != 1:
        return False
    if fields.get("old") is not None:
        return False
    return bool(_REAUTH_TEXT.search(text or ""))


def find_submit(elements: list[dict], prefer: str | None = None) -> dict | None:
    candidates: list[tuple[int, dict]] = []
    for element in elements:
        if element.get("disabled"):
            continue
        tag = element.get("tag")
        element_type = element.get("type")
        if tag != "button" and not (tag == "input" and element_type in ("submit", "button")):
            continue
        hay = _hay(element)
        score = 0
        if element_type == "submit":
            score += 3
        if _SUBMIT_TEXT.search(hay):
            score += 4
        if prefer and re.search(prefer, hay, re.I):
            score += 6
        if re.search(r"google|apple|facebook|microsoft|github|\bsso\b|continue with|sign in with", hay):
            score -= 12
        if "cancel" in hay or "back" in hay:
            score -= 5
        candidates.append((score, element))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1] if candidates[0][0] > 0 else None


def find_reset_link(elements: list[dict]) -> dict | None:
    for element in elements:
        if element.get("disabled") or element.get("tag") not in ("a", "button"):
            continue
        hay = _hay(element)
        if re.search(
            r"change password|reset password|update password|"
            r"(?:schimb|modific|actualiz)\w* parol",
            hay,
        ):
            return element
    for element in elements:
        if element.get("disabled") or element.get("tag") not in ("a", "button"):
            continue
        hay = _hay(element)
        if re.search(r"password|security|parol|securitate", hay) and not _FORGOT_TEXT.search(hay):
            return element
    return None


def find_forgot_link(elements: list[dict]) -> dict | None:
    for element in elements:
        if element.get("disabled") or element.get("tag") not in ("a", "button"):
            continue
        hay = _hay(element)
        if _FORGOT_TEXT.search(hay):
            return element
        # Some sites label the link just "Reset" (e.g. "Forgot your password? Reset").
        href = str(element.get("href") or "").lower()
        if (element.get("text") or "").strip().lower() == "reset" and re.search(
            r"restore|forgot|reset", href
        ):
            return element
    return None


def find_login_link(elements: list[dict]) -> dict | None:
    for element in elements:
        if element.get("disabled") or element.get("tag") not in ("a", "button"):
            continue
        if re.search(r"\b(sign in|log in|login|signin|autentificare|conectare)\b", _hay(element)):
            return element
    return None


def find_otp_fields(elements: list[dict]) -> list[dict]:
    candidates = [
        element
        for element in elements
        if element.get("tag") == "input"
        and not element.get("disabled")
        and element.get("type") in ("", "text", "tel", "number")
        and _OTP_TEXT.search(_hay(element))
        and not _OTP_EXCLUDE.search(_hay(element))
    ]
    if candidates:
        return candidates
    single = [
        element
        for element in elements
        if element.get("tag") == "input"
        and not element.get("disabled")
        and element.get("maxlength") == 1
        and element.get("type") in ("", "text", "tel", "number")
    ]
    return single if len(single) >= 4 else []


def detect_blocker(snapshot: dict) -> str | None:
    """Return captcha/sms/totp when the page needs a human, else None."""
    text = snapshot.get("text") or ""
    if _CAPTCHA_TEXT.search(text):
        return "captcha"
    for frame in snapshot.get("iframes") or []:
        src = str(frame.get("src") or "")
        if "invisible" in src.lower():
            continue
        # Ignore small reCAPTCHA v3 badges; only visible challenge widgets count.
        if int(frame.get("height") or 0) < 70 and int(frame.get("width") or 0) < 300:
            continue
        if _CAPTCHA_FRAME.search(f"{src} {frame.get('title', '')}"):
            return "captcha"
    if _SMS_TEXT.search(text):
        return "sms"
    if _TOTP_TEXT.search(text):
        return "totp"
    return None


def page_success(text: str) -> bool:
    return bool(_SUCCESS_TEXT.search(text or ""))


def page_failure(text: str) -> str | None:
    match = _FAILURE_TEXT.search(text or "")
    return match.group(0) if match else None


def looks_logged_in(snapshot: dict) -> bool | None:
    """Best-effort logged-in check. None means the page is ambiguous."""
    elements = snapshot.get("elements") or []
    if find_password_fields(elements)["all"]:
        return False
    if is_login_url(snapshot.get("url") or ""):
        return False
    text = (snapshot.get("text") or "").lower()
    if re.search(
        r"\b(sign out|log out|logout|my account|profile|dashboard|settings|"
        r"deconectare|ie[șş]ire|contul meu|profil)\b",
        text,
    ):
        return True
    return None

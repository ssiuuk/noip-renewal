#!/usr/bin/env python3
"""Confirm No-IP free hostnames before they expire.

Free No-IP hostnames must be confirmed every 30 days, and the Confirm button
only appears from day 23. The timer fires daily, but the job only opens a
browser when a check is due: CONFIRM_AFTER_DAYS after the last confirmation
(default 22), plus a safety check every SAFETY_CHECK_DAYS (default 6) to catch
hostnames confirmed elsewhere or newly added. Set CONFIRM_AFTER_DAYS=0 to
check on every run.

Flow: reuse the saved session if it is still valid, otherwise log in with
username + password + TOTP; open the DNS records page; click Confirm on every
hostname showing an expiry banner; reload and verify each one cleared.

Exit codes: 0 = OK (confirmed something or nothing due), 1 = failed,
2 = configuration error. On failure the reason is written to
$DATA_DIR/last-error.txt and a screenshot + HTML dump to $DATA_DIR/debug/,
so the systemd OnFailure alert can say what went wrong.
"""
from __future__ import annotations

import argparse
import base64
import json
import smtplib
import hashlib
import hmac
import os
import re
import signal
import struct
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.message import EmailMessage
from email.utils import formatdate
from pathlib import Path

from playwright.sync_api import Locator, Page, sync_playwright

LOGIN_URL = os.getenv("NOIP_LOGIN_URL", "https://www.noip.com/login?ref_url=console")
RECORDS_URL = os.getenv("NOIP_RECORDS_URL", "https://my.noip.com/dns/records")

# Everything that depends on No-IP's page layout lives here, so a site change
# is usually a one-line fix. These match the actively maintained
# simao-silva/noip-renewer project as of Nov 2026.
SEL = {
    "username": "#username",
    "password": "#password",
    "login_button": "#clogs-captcha-button",
    "totp_input": "#challenge_code",
    "email_code_input": "#otp-input",
    "twofa_submit": "[name='submit']",
    "dashboard": "#main-wrapper",
    "records": "#zone-collection-wrapper",
    "banner": "[id^='expiration-banner-hostname-']",
    "error_text": ".alert-danger, .alert-error, .error-message, [role='alert']",
}
CONFIRM_TEXT = re.compile(r"^\s*confirm\s*$", re.I)
MAX_DEBUG_FILES = 20

_log_file = None


class Fail(Exception):
    """An expected failure with a human-readable reason."""


class ConfigError(Exception):
    pass


def log(msg: str, level: str = "INFO") -> None:
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S} {level:5} {msg}"
    print(line, flush=True)
    if _log_file:
        _log_file.write(line + "\n")
        _log_file.flush()


# --------------------------------------------------------------------------- config

@dataclass
class Config:
    username: str
    password: str
    totp_secret: str
    data_dir: Path
    webhook: str
    notify_on: str
    browser: str
    channel: str | None
    timeout: int
    confirm_after_days: int
    safety_check_days: int
    smtp_url: str
    smtp_user: str
    smtp_password: str
    email_from: str
    email_to: str


def normalise_totp(raw: str) -> str:
    raw = raw.strip()
    if raw.lower().startswith("otpauth://"):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(raw).query)
        raw = (qs.get("secret") or [""])[0]
    secret = re.sub(r"[\s-]", "", raw).upper()
    try:
        base64.b32decode(secret + "=" * (-len(secret) % 8))
    except Exception:
        raise ConfigError("NOIP_TOTP_SECRET isn't a valid base32 authenticator key")
    if len(secret) < 16:
        raise ConfigError("NOIP_TOTP_SECRET looks too short to be an authenticator key")
    return secret


def load_config() -> Config:
    missing = [k for k in ("NOIP_USERNAME", "NOIP_PASSWORD", "NOIP_TOTP_SECRET")
               if not os.getenv(k, "").strip()]
    if missing:
        raise ConfigError("missing " + ", ".join(missing))
    webhook = os.getenv("NOTIFY_WEBHOOK", "").strip()
    notify_on = os.getenv("NOTIFY_ON", "confirm").strip().lower()
    if notify_on not in ("confirm", "always", "never"):
        raise ConfigError("NOTIFY_ON must be confirm, always or never")
    browser = os.getenv("BROWSER", "firefox").strip().lower()
    if browser not in ("firefox", "chromium"):
        raise ConfigError("BROWSER must be firefox or chromium")
    def days(name: str, default: int) -> int:
        try:
            v = int(os.getenv(name, str(default)))
        except ValueError:
            raise ConfigError(f"{name} must be a whole number of days")
        if v < 0:
            raise ConfigError(f"{name} can't be negative")
        return v

    smtp_url = os.getenv("SMTP_URL", "").strip()
    email_to = os.getenv("EMAIL_TO", "").strip()
    if smtp_url and not re.match(r"^(smtps|smtp|smtp\+plain)://[^/:]+(:\d+)?/?$", smtp_url):
        raise ConfigError("SMTP_URL must look like smtps://host:465 or smtp://host:587")
    if bool(smtp_url) != bool(email_to):
        raise ConfigError("set both SMTP_URL and EMAIL_TO for email alerts, or neither")
    smtp_user = os.getenv("SMTP_USER", "").strip()

    return Config(
        username=os.environ["NOIP_USERNAME"].strip(),
        password=os.environ["NOIP_PASSWORD"].rstrip("\r\n"),
        totp_secret=normalise_totp(os.environ["NOIP_TOTP_SECRET"]),
        data_dir=Path(os.getenv("DATA_DIR", "/data")),
        webhook=webhook,
        notify_on=notify_on,
        browser=browser,
        channel=os.getenv("BROWSER_CHANNEL") or None,
        timeout=int(os.getenv("RUN_TIMEOUT", "600")),
        confirm_after_days=days("CONFIRM_AFTER_DAYS", 22),
        safety_check_days=days("SAFETY_CHECK_DAYS", 6),
        smtp_url=smtp_url,
        smtp_user=smtp_user,
        smtp_password=os.getenv("SMTP_PASSWORD", "").rstrip("\r\n"),
        email_from=os.getenv("EMAIL_FROM", "").strip() or smtp_user or "noip-confirm@localhost",
        email_to=email_to,
    )


# --------------------------------------------------------------------------- notify

def send_email(cfg: Config, subject: str, body: str) -> None:
    u = urllib.parse.urlparse(cfg.smtp_url)
    scheme, host = u.scheme, u.hostname
    port = u.port or {"smtps": 465, "smtp": 587, "smtp+plain": 25}[scheme]
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = cfg.email_from, cfg.email_to, subject
    msg["Date"] = formatdate(localtime=True)
    msg.set_content(body)
    try:
        if scheme == "smtps":
            server = smtplib.SMTP_SSL(host, port, timeout=30)
        else:
            server = smtplib.SMTP(host, port, timeout=30)
            if scheme == "smtp":
                server.starttls()
        with server:
            if cfg.smtp_user:
                server.login(cfg.smtp_user, cfg.smtp_password)
            server.send_message(msg, to_addrs=[a.strip() for a in cfg.email_to.split(",")])
        log(f"Email sent to {cfg.email_to}")
    except Exception as e:
        log(f"Couldn't send email: {e}", "WARN")


def notify(cfg: Config, title: str, message: str, status: str) -> None:
    """Send to the Home Assistant webhook (form fields title/message/status) and/or email."""
    if cfg.smtp_url:
        send_email(cfg, title, message)
    if not cfg.webhook:
        return
    body = urllib.parse.urlencode({"title": title, "message": message, "status": status}).encode()
    req = urllib.request.Request(cfg.webhook, data=body, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            log(f"Notification sent (HTTP {r.status})")
    except Exception as e:  # a failed notification shouldn't fail the run
        log(f"Couldn't send notification: {e}", "WARN")


# --------------------------------------------------------------------------- browser helpers

def visible(page: Page, selector: str) -> bool:
    try:
        return page.locator(selector).first.is_visible()
    except Exception:  # page mid-navigation
        return False


def wait_for_any(page: Page, checks: dict, timeout_s: float) -> str | None:
    """Poll until one named condition is true; return its name, or None on timeout."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        for name, check in checks.items():
            try:
                if check():
                    return name
            except Exception:
                pass
        page.wait_for_timeout(500)
    return None


def page_error_text(page: Page) -> str:
    try:
        texts = [t.strip() for t in page.locator(SEL["error_text"]).all_inner_texts() if t.strip()]
        return "; ".join(texts)[:300]
    except Exception:
        return ""


def settle(page: Page) -> None:
    try:
        page.wait_for_load_state("networkidle", timeout=10_000)
    except Exception:
        pass
    page.wait_for_timeout(1000)


def save_debug(page: Page | None, data_dir: Path, tag: str) -> None:
    if page is None:
        return
    d = data_dir / "debug"
    try:
        d.mkdir(parents=True, exist_ok=True)
        stem = d / f"{datetime.now():%Y%m%d-%H%M%S}-{tag}"
        page.screenshot(path=f"{stem}.png", full_page=True)
        Path(f"{stem}.html").write_text(page.content())
        log(f"Saved screenshot and HTML to {stem}.*  (URL was {page.url})")
        files = sorted(d.glob("*"), key=lambda p: p.stat().st_mtime)
        for old in files[:-MAX_DEBUG_FILES]:
            old.unlink(missing_ok=True)
    except Exception as e:
        log(f"Couldn't save debug files: {e}", "WARN")


# --------------------------------------------------------------------------- login

def totp(secret: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 TOTP (SHA-1, 30 s, 6 digits), as used by No-IP's authenticator 2FA.
    Done by hand because pyotp >= 2.12 refuses No-IP's 16-character keys."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((time.time() if at is None else at) // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return f"{code:0{digits}d}"


def fresh_totp(secret: str) -> str:
    remaining = 30 - (time.time() % 30)
    if remaining < 5:  # don't submit a code that's about to roll over
        time.sleep(remaining + 1)
    return totp(secret)


def logged_in(page: Page) -> bool:
    return visible(page, SEL["dashboard"]) or visible(page, SEL["records"])


def login(page: Page, cfg: Config) -> None:
    log("Logging in")
    if not visible(page, SEL["username"]):
        page.goto(LOGIN_URL, wait_until="domcontentloaded")
    page.locator(SEL["username"]).wait_for(state="visible", timeout=30_000)
    page.fill(SEL["username"], cfg.username)
    page.fill(SEL["password"], cfg.password)
    button = page.locator(SEL["login_button"])
    button.wait_for(state="visible", timeout=60_000)
    button.click()

    step = wait_for_any(page, {
        "totp": lambda: visible(page, SEL["totp_input"]),
        "email": lambda: visible(page, SEL["email_code_input"]),
        "done": lambda: logged_in(page),
    }, 90)

    if step is None:
        if visible(page, SEL["username"]):
            err = page_error_text(page)
            raise Fail("Login didn't go through" + (f": {err}" if err else
                       " (wrong password, a captcha, or the login page changed)"))
        # Not on the login page, but not a page we recognise either: let the
        # hostnames page be the real test.
        log(f"Didn't recognise the page after login ({page.url}); carrying on", "WARN")
        return

    if step == "email":
        raise Fail("No-IP asked for a code sent by email. Turn on authenticator-app 2FA "
                   "on the account (Account > Security) and store its key as the TOTP secret.")

    if step == "totp":
        log("Entering 2FA code")
        box = page.locator(SEL["totp_input"])
        box.click()
        box.press_sequentially(fresh_totp(cfg.totp_secret), delay=60)
        page.locator(SEL["twofa_submit"]).first.click()
        if wait_for_any(page, {"done": lambda: logged_in(page)}, 60) is None:
            if visible(page, SEL["totp_input"]):
                err = page_error_text(page)
                raise Fail("No-IP rejected the 2FA code - check the TOTP secret and that "
                           "the host clock is right" + (f" ({err})" if err else ""))
            if visible(page, SEL["username"]):
                raise Fail("No-IP sent us back to the login page after the 2FA step")
            log(f"Didn't recognise the page after 2FA ({page.url}); carrying on", "WARN")
            return

    log("Logged in")


def open_records(page: Page, cfg: Config, first: bool = False) -> None:
    page.goto(RECORDS_URL, wait_until="domcontentloaded")
    where = wait_for_any(page, {
        "records": lambda: visible(page, SEL["records"]),
        "login": lambda: visible(page, SEL["username"]),
    }, 60)
    if where == "login":
        login(page, cfg)
        page.goto(RECORDS_URL, wait_until="domcontentloaded")
        where = wait_for_any(page, {
            "records": lambda: visible(page, SEL["records"]),
            "login": lambda: visible(page, SEL["username"]),
        }, 60)
        if where == "login":
            raise Fail("Logged in, but No-IP sent us back to the login page")
    elif where == "records" and first:
        log("Saved session still valid")
    if where != "records":
        raise Fail("Couldn't load the hostnames page (layout may have changed)")
    settle(page)


# --------------------------------------------------------------------------- confirm

def describe(banner: Locator) -> tuple[str, str]:
    """Return (hostname, expiry text) from a banner like 'Expires in 5 days - foo.ddns.net'."""
    try:
        text = banner.locator("h4").first.inner_text(timeout=5_000).strip()
    except Exception:
        text = ""
    if " - " in text:
        expiry, host = text.rsplit(" - ", 1)
        return host.strip(), expiry.strip()
    if text:
        return text, ""
    ident = banner.get_attribute("id") or "unknown"
    return ident.removeprefix("expiration-banner-hostname-"), ""


def confirm_hosts(page: Page, cfg: Config, dry_run: bool) -> tuple[list[str], set[str]]:
    open_records(page, cfg, first=True)
    confirmed: list[str] = []
    seen: set[str] = set()

    for _ in range(50):
        banners = page.locator(SEL["banner"])
        todo = []
        for i in range(banners.count()):
            host, expiry = describe(banners.nth(i))
            if host not in seen:
                todo.append((banners.nth(i), host, expiry))
        if not todo:
            break

        banner, host, expiry = todo[0]
        seen.add(host)
        log(f'"{host}" needs confirmation ({expiry or "no expiry text"})')
        if dry_run:
            continue

        button = banner.get_by_role("button", name=CONFIRM_TEXT)
        if button.count() == 0:
            button = banner.locator("button, a").filter(has_text=re.compile(r"confirm", re.I))
        if button.count() == 0:
            raise Fail(f'"{host}" needs confirmation but there is no Confirm button '
                       "(page layout may have changed, or the account isn't in English)")
        button.first.click()
        page.wait_for_timeout(1500)
        confirmed.append(host)
        open_records(page, cfg)  # reload so the next pass sees the real state

    if not dry_run:
        still = {describe(page.locator(SEL["banner"]).nth(i))[0]
                 for i in range(page.locator(SEL["banner"]).count())}
        stuck = sorted(still & set(confirmed))
        if stuck:
            raise Fail("Clicked Confirm but these still need confirmation: " + ", ".join(stuck))
    elif seen:
        log(f"Dry run: would confirm {', '.join(sorted(seen))}")
    return confirmed, seen


# --------------------------------------------------------------------------- main

def run(cfg: Config, dry_run: bool) -> tuple[list[str], set[str]]:
    state = cfg.data_dir / "session.json"
    page = None
    with sync_playwright() as p:
        launcher = getattr(p, cfg.browser)
        opts = {"headless": True}
        if cfg.channel:
            opts["channel"] = cfg.channel
        if cfg.browser == "chromium":
            opts["args"] = ["--disable-dev-shm-usage"]
        browser = launcher.launch(**opts)
        context = browser.new_context(
            locale="en-US",
            viewport={"width": 1366, "height": 900},
            storage_state=str(state) if state.exists() else None,
        )
        page = context.new_page()
        page.set_default_timeout(30_000)
        try:
            result = confirm_hosts(page, cfg, dry_run)
            context.storage_state(path=str(state))
            state.chmod(0o600)
            return result
        except BaseException:
            save_debug(page, cfg.data_dir, "failure")
            raise
        finally:
            context.close()
            browser.close()


# --------------------------------------------------------------------------- schedule

def load_state(cfg: Config) -> dict:
    try:
        st = json.loads((cfg.data_dir / "state.json").read_text())
        return {"last_check": st.get("last_check"), "confirmed": dict(st.get("confirmed", {}))}
    except Exception:
        return {"last_check": None, "confirmed": {}}


def save_state(cfg: Config, st: dict) -> None:
    (cfg.data_dir / "state.json").write_text(json.dumps(st, indent=2, sort_keys=True) + "\n")


def next_check(cfg: Config, st: dict) -> tuple[datetime | None, str]:
    """When the next real check is due (None = now), and why."""
    if cfg.confirm_after_days == 0:
        return None, "CONFIRM_AFTER_DAYS=0"
    if not st["last_check"]:
        return None, "first check"
    due, why = None, "no confirmation recorded yet"
    if st["confirmed"]:
        oldest = min(datetime.fromisoformat(v) for v in st["confirmed"].values())
        due, why = oldest + timedelta(days=cfg.confirm_after_days), \
            f"{cfg.confirm_after_days} days after the last confirmation"
    if cfg.safety_check_days:
        safety = datetime.fromisoformat(st["last_check"]) + timedelta(days=cfg.safety_check_days)
        if due is None or safety < due:
            due, why = safety, f"safety check every {cfg.safety_check_days} days"
    if due is None:
        return None, why
    # compare by date so a 10:00 run counts as "day N" even if the last one was at 13:00
    return (None if due.date() <= datetime.now().date() else due), why


def record(cfg: Config, st: dict, confirmed: list[str], seen: set[str]) -> None:
    now = datetime.now()
    for host in confirmed:
        st["confirmed"][host] = now.isoformat(timespec="seconds")
    # A host we confirmed before, now past its window but with no banner, must have
    # been confirmed some other way (by hand, or the email link): restart its clock.
    for host, when in list(st["confirmed"].items()):
        if host not in seen and now - datetime.fromisoformat(when) >= timedelta(days=23):
            st["confirmed"][host] = now.isoformat(timespec="seconds")
    st["last_check"] = now.isoformat(timespec="seconds")
    save_state(cfg, st)


def _timeout(signum, frame):
    raise Fail("Run timed out")


def main() -> int:
    global _log_file
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true",
                    help="log in and list hostnames that need confirming, but don't click")
    ap.add_argument("--test-notify", action="store_true",
                    help="send a test notification and exit")
    ap.add_argument("--force", action="store_true",
                    help="check now even if no check is due")
    args = ap.parse_args()

    try:
        cfg = load_config()
    except ConfigError as e:
        print(f"Config error: {e}", file=sys.stderr)
        data = Path(os.getenv("DATA_DIR", "/data"))
        if data.is_dir():
            (data / "last-error.txt").write_text(f"Config error: {e}\n")
        return 2

    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    _log_file = open(cfg.data_dir / "last-run.log", "w")
    err_file = cfg.data_dir / "last-error.txt"

    if args.test_notify:
        notify(cfg, "No-IP", "Test notification from noip-confirm", "test")
        return 0

    st = load_state(cfg)
    if not (args.force or args.dry_run):
        due, why = next_check(cfg, st)
        if due is not None:
            log(f"No check due until {due:%a %d %b} ({why}); use --force to check now")
            err_file.unlink(missing_ok=True)
            return 0
        log(f"Check due: {why}")

    signal.signal(signal.SIGALRM, _timeout)
    signal.alarm(cfg.timeout)
    try:
        confirmed, seen = run(cfg, args.dry_run)
    except Fail as e:
        log(str(e), "ERROR")
        err_file.write_text(str(e) + "\n")
        return 1
    except Exception as e:
        msg = f"Unexpected error: {type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}"
        log(msg, "ERROR")
        err_file.write_text(msg + "\n")
        return 1
    finally:
        signal.alarm(0)

    err_file.unlink(missing_ok=True)
    if not args.dry_run:
        record(cfg, st, confirmed, seen)
    if confirmed:
        msg = "Confirmed " + ", ".join(confirmed)
        log(msg)
        if cfg.notify_on in ("confirm", "always"):
            notify(cfg, "No-IP hostnames confirmed", msg, "confirmed")
    elif not args.dry_run:
        log("Nothing needs confirming yet")
        if cfg.notify_on == "always":
            notify(cfg, "No-IP", "Checked - nothing needs confirming yet", "ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())

# noip-confirm

Keeps No-IP free hostnames from expiring. When a hostname is due, it logs in to
No-IP with headless Firefox (password + authenticator code), clicks **Confirm**,
and reloads to check it worked. You get a Home Assistant notification and/or an
email when a hostname is confirmed, and another if anything goes wrong.

It only opens No-IP when a check is due: from 22 days after the last
confirmation (No-IP's Confirm button appears on day 23), plus a safety check
every 6 days to catch hostnames confirmed by hand or added since. That's about
5 logins a month instead of 30. Both numbers are settings.

It runs as a rootless Podman container started by a systemd user timer. Run it
on a machine at home (a home server or VM), not a cloud runner such as GitHub
Actions: No-IP's login bot checks are much stricter for datacenter IPs.

## 1. On No-IP (one-off)

1. **Account > Security > Two-Factor Authentication > authenticator app.**
   When the QR code appears, also copy the **text key** (16 characters). If 2FA
   is already on and you don't have the key any more, turn it off and on again.
   Add the same key to your password manager or authenticator app so you can
   still log in yourself.
   *Without app 2FA, No-IP emails a code on every new login and the job can't get past it.*
2. Leave the account language on **English**, since the script looks for the word "Confirm".

## 2. Install

Needs Podman 4.9 or newer (e.g. RHEL/AlmaLinux 9+, Fedora, Debian 13, Ubuntu 24.04),
`curl`, and a normal user account.

```sh
git clone https://github.com/ssiuuk/noip-renewal.git
cd noip-renewal
./install.sh
```

It builds the image, asks for your username, password and authenticator key
(stored as Podman secrets, not in any file you edit), and turns on the timer.

## 3. Notifications and schedule

Everything is in `~/.config/noip-confirm/noip-confirm.env` (commented, created by
`install.sh`). Set either or both:

- **Home Assistant**: paste `homeassistant/noip-confirm-automation.yaml` into a new
  automation, set a random `webhook_id` and your phone's notify action, then
  `NOTIFY_WEBHOOK=http://192.168.x.x:8123/api/webhook/noip-confirm-<random>`
- **Email**: `SMTP_URL`, `SMTP_USER`, `SMTP_PASSWORD`, `EMAIL_TO`. For Gmail use
  `smtps://smtp.gmail.com:465` and an app password.

Failures always alert by every method you've set. `NOTIFY_ON` controls success
messages (`confirm` by default).

`CONFIRM_AFTER_DAYS` (default 22) and `SAFETY_CHECK_DAYS` (default 6) set how
often it checks. `CONFIRM_AFTER_DAYS=0` checks on every daily run.

## 4. Test

```sh
./run.sh --dry-run        # logs in, lists hostnames due, clicks nothing
./run.sh --test-notify    # phone should buzz / email should arrive
./run.sh --force          # a real check now, even if none is due
```

A dry run outside the confirmation window lists nothing. That still shows login
and 2FA work.

## Day to day

| | |
|---|---|
| Next run | `systemctl --user list-timers noip-confirm.timer` |
| Logs | `journalctl --user -u noip-confirm` |
| Last run | `~/.local/share/noip-confirm/last-run.log` |
| Failure screenshots | `~/.local/share/noip-confirm/debug/` (last 20 files) |
| Last check and confirmations | `~/.local/share/noip-confirm/state.json` |
| Saved login session | `~/.local/share/noip-confirm/session.json` (reused between checks) |

**Update** (newer Firefox/Playwright, or after changing the script): run `./install.sh` again.
It keeps your secrets and config.

**Change password or 2FA key:** `podman secret rm noip_password` (or `noip_totp`),
then `rm ~/.local/share/noip-confirm/session.json` and run `./install.sh` again.

**Remove:** `systemctl --user disable --now noip-confirm.timer`, delete the
three unit files from `~/.config/containers/systemd/` and `~/.config/systemd/user/`,
then `podman secret rm noip_username noip_password noip_totp`.

## When it breaks

The alert includes the reason. Common ones:

- **"rejected the 2FA code"**: wrong key, or the VM's clock has drifted (`timedatectl`).
- **"asked for a code sent by email"**: app 2FA isn't turned on (step 1).
- **"Login didn't go through"**: wrong password or a captcha. Check the screenshot in `debug/`.
- **"no Confirm button" / "layout may have changed"**: No-IP changed their site. All
  page selectors are in the `SEL` block at the top of `noip_confirm.py`. Compare with
  the screenshot/HTML in `debug/` (or with the current
  [simao-silva/noip-renewer](https://github.com/simao-silva/noip-renewer), which tracks
  the same pages), fix it, and run `./install.sh` again.

Hostnames can only be confirmed in days 23-30 and the job retries daily in that
window, so you have about a week to fix a failure. (No-IP also emails you twice
before a hostname expires.) If you run out of time, confirm by hand at
<https://my.noip.com/dns/records>.

Exit codes: `0` OK, `1` failed, `2` config error.

## Tests

`tests/` has a small fake of No-IP's login, 2FA and hostnames pages (same element
IDs as the real site) and a script that runs the job against it: hostnames due,
session reuse, the check schedule, dry run, wrong 2FA key, wrong password,
email-code account, a Confirm that doesn't stick, missing Confirm button, config
errors, webhook and email alerts, and the TOTP code against RFC 6238 vectors. It
doesn't touch the real No-IP.

```sh
pip install playwright pyotp aiosmtpd && playwright install chromium
tests/run_tests.sh
```

## Credits

Page selectors follow [simao-silva/noip-renewer](https://github.com/simao-silva/noip-renewer),
which has tracked No-IP's site changes for years. This project is a separate
implementation (Playwright, stdlib TOTP, session reuse, verification and alerting).

Licensed under GPL-3.0 (see LICENSE).

#!/usr/bin/env bash
# Runs noip_confirm.py against the fake No-IP site (tests/mock_noip.py).
# Needs: python3, playwright (+ a browser), pyotp.
#   BROWSER=chromium (default) or firefox; BROWSER_CHANNEL=chrome to use an installed Chrome.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
APP="$HERE/../noip_confirm.py"
T=$(mktemp -d)
PORT=${PORT:-8765}
trap 'kill $MOCK $SMTPD 2>/dev/null; rm -rf "$T"' EXIT

export BROWSER=${BROWSER:-chromium}
export NOIP_LOGIN_URL="http://127.0.0.1:$PORT/login?ref_url=console"
export NOIP_RECORDS_URL="http://127.0.0.1:$PORT/dns/records"
export NOIP_USERNAME=sam@example.com NOIP_PASSWORD="pa ss" NOIP_TOTP_SECRET="jbsw y3dp ehpk 3pxp"
export NOTIFY_WEBHOOK="http://127.0.0.1:$PORT/hook" RUN_TIMEOUT=180
export MOCK_STATE="$T/state.json" MOCK_HOOKS="$T/hooks.log" DATA_DIR="$T/data"
MOCK="" SMTPD="" FAILED=0

start() {
  [ -n "$MOCK" ] && kill "$MOCK" 2>/dev/null && wait "$MOCK" 2>/dev/null
  MOCK_SCENARIO=$1 python3 -I "$HERE/mock_noip.py" "$PORT" & MOCK=$!
  sleep 0.8
}
fresh() { rm -rf "$T/data" "$T/state.json" "$T/hooks.log"; mkdir -p "$T/data"; }
expect() {  # name want_exit got_exit [grep pattern] [file]
  local ok=1
  [ "$2" = "$3" ] || ok=0
  if [ $ok = 1 ] && [ -n "${4:-}" ]; then grep -qE "$4" "${5:-$T/out}" || ok=0; fi
  if [ $ok = 1 ]; then echo "PASS $1"; else echo "FAIL $1 (exit $3, want $2${4:+, pattern '$4'})"; FAILED=1; cat "$T/out"; fi
}
state() { python3 -c "import json,sys;print(json.load(open('$T/state.json'))$1)"; }
# appstate CONFIRMED_DAYS_AGO LAST_CHECK_DAYS_AGO [host]: write the job's own schedule state
appstate() { python3 -c "
import json, datetime as d
n = d.datetime.now()
ago = lambda x: (n - d.timedelta(days=float(x))).isoformat(timespec='seconds')
json.dump({'last_check': ago('$2'), 'confirmed': {'${3:-home-a.ddns.net}': ago('$1')}}, open('$T/data/state.json', 'w'))"; }

fresh; start normal
python3 "$APP" >"$T/out" 2>&1; expect "confirms due hostnames" 0 $? "Confirmed home-a.ddns.net, cams.hopto.org"
[ "$(state "['hosts']")" = "{'home-a.ddns.net': False, 'cams.hopto.org': False, 'fine.ddns.net': False}" ] \
  && echo "PASS  ...and the site shows them confirmed" || { echo "FAIL site state"; FAILED=1; }
expect "  ...and notifies" 0 0 '"status": "confirmed"' "$T/hooks.log"

python3 "$APP" >"$T/out" 2>&1; expect "skips the next run (nothing due for 22 days)" 0 $? "No check due until"
[ "$(state "['logins']")" = 1 ] && grep -q '"cams.hopto.org"' "$T/data/state.json" && echo "PASS  ...without opening No-IP, and recorded both" \
  || { echo "FAIL skip/record"; FAILED=1; }

python3 "$APP" --force >"$T/out" 2>&1; expect "--force checks, reusing saved session" 0 $? "Saved session still valid"
[ "$(state "['logins']")" = 1 ] && echo "PASS  ...without logging in again" || { echo "FAIL logged in twice"; FAILED=1; }

fresh; start none
appstate 22 1; python3 "$APP" >"$T/out" 2>&1; expect "checks 22 days after a confirmation" 0 $? "Check due: 22 days after"
appstate 10 7; python3 "$APP" >"$T/out" 2>&1; expect "safety check after 6 days" 0 $? "Check due: safety check"
appstate 10 2; python3 "$APP" >"$T/out" 2>&1; expect "otherwise skips" 0 $? "No check due until"
appstate 10 2; CONFIRM_AFTER_DAYS=0 python3 "$APP" >"$T/out" 2>&1; expect "CONFIRM_AFTER_DAYS=0 checks every run" 0 $? "Check due: CONFIRM_AFTER_DAYS=0"
appstate 25 1; python3 "$APP" >"$T/out" 2>&1
python3 -c "
import json, datetime as d
st = json.load(open('$T/data/state.json'))
assert d.datetime.fromisoformat(st['confirmed']['home-a.ddns.net']).date() == d.date.today()" \
  && echo "PASS restarts the clock for a hostname confirmed by hand" || { echo "FAIL manual-confirm reset"; FAILED=1; }

fresh; start normal
python3 "$APP" --dry-run >"$T/out" 2>&1; expect "dry run lists but doesn't click" 0 $? "Dry run: would confirm"
[ "$(state "['hosts']['home-a.ddns.net']")" = True ] && echo "PASS  ...site unchanged" || { echo "FAIL dry run clicked"; FAILED=1; }

fresh; start normal
NOIP_TOTP_SECRET=GEZDGNBVGY3TQOJQ python3 "$APP" >"$T/out" 2>&1
expect "wrong 2FA key fails" 1 $? "rejected the 2FA code" "$T/data/last-error.txt"
ls "$T/data/debug/"*.png >/dev/null 2>&1 && echo "PASS  ...and saves a screenshot" || { echo "FAIL no screenshot"; FAILED=1; }

fresh; start normal
NOIP_PASSWORD=nope python3 "$APP" >"$T/out" 2>&1
expect "wrong password fails" 1 $? "Invalid username or password" "$T/data/last-error.txt"

fresh; start email
python3 "$APP" >"$T/out" 2>&1; expect "email-code account fails clearly" 1 $? "code sent by email" "$T/data/last-error.txt"

fresh; start stuck
python3 "$APP" >"$T/out" 2>&1; expect "detects a Confirm that didn't stick" 1 $? "still need confirmation" "$T/data/last-error.txt"
[ ! -s "$T/hooks.log" ] && echo "PASS  ...and sends no success notification" || { echo "FAIL notified on failure"; FAILED=1; }

fresh; start nobutton
python3 "$APP" >"$T/out" 2>&1; expect "missing Confirm button fails" 1 $? "no Confirm button" "$T/data/last-error.txt"

fresh; start none
NOTIFY_ON=always python3 "$APP" >"$T/out" 2>&1; expect "nothing due (NOTIFY_ON=always)" 0 $? '"status": "ok"' "$T/hooks.log"

fresh
NOIP_TOTP_SECRET="" python3 "$APP" >"$T/out" 2>&1; expect "config error exits 2" 2 $? "missing NOIP_TOTP_SECRET"

fresh; start none
python3 "$APP" --test-notify >"$T/out" 2>&1; expect "test notification" 0 $? '"status": "test"' "$T/hooks.log"

echo "Bad key" > "$T/data/last-error.txt"; : > "$T/hooks.log"
NOIP_DATA="$T/data" "$HERE/../alert.sh"; expect "alert.sh sends the failure reason" 0 $? "Bad key" "$T/hooks.log"

if python3 -c "import aiosmtpd" 2>/dev/null; then
  mkdir -p "$T/mail"; python3 -m aiosmtpd -n -l 127.0.0.1:$((PORT+1)) -c aiosmtpd.handlers.Mailbox "$T/mail/box" 2>/dev/null & SMTPD=$!
  sleep 1
  export SMTP_URL="smtp+plain://127.0.0.1:$((PORT+1))" EMAIL_TO="me@example.com, other@example.com"
  fresh; start normal
  python3 "$APP" >"$T/out" 2>&1; expect "emails on confirmation" 0 $? "Subject: No-IP hostnames confirmed" "$T/mail/box/new/"*
  grep -q "Email sent to me@example.com, other@example.com" "$T/out" && echo "PASS  ...to both addresses" || { echo "FAIL recipients"; FAILED=1; }
  rm -f "$T/mail/box/new/"*; echo "Bad key" > "$T/data/last-error.txt"
  NOIP_DATA="$T/data" "$HERE/../alert.sh"; expect "alert.sh emails the failure reason" 0 $? "Bad key" "$T/mail/box/new/"*
  grep -q "Subject: No-IP confirmation FAILED" "$T/mail/box/new/"* && echo "PASS  ...with a FAILED subject" || { echo "FAIL subject"; FAILED=1; }
  SMTP_URL=http://x python3 "$APP" >"$T/out" 2>&1; expect "bad SMTP_URL is a config error" 2 $? "SMTP_URL must look like"
  unset SMTP_URL EMAIL_TO
else
  echo "SKIP email tests (pip install aiosmtpd to run them)"
fi

python3 - "$APP" <<'EOF' && echo "PASS TOTP matches RFC 6238 test vectors" || { echo "FAIL TOTP"; exit 1; }
import base64, importlib.util, sys
spec = importlib.util.spec_from_file_location("app", sys.argv[1]); app = importlib.util.module_from_spec(spec); sys.modules["app"] = app; spec.loader.exec_module(app)
key = base64.b32encode(b"12345678901234567890").decode()
for t, want in [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")]:
    assert app.totp(key, t, digits=8) == want, t
assert app.normalise_totp("otpauth://totp/No-IP:me?secret=JBSWY3DPEHPK3PXP&issuer=No-IP") == "JBSWY3DPEHPK3PXP"
EOF
[ $? = 0 ] || FAILED=1

[ $FAILED = 0 ] && echo "All tests passed" || { echo "Some tests FAILED"; exit 1; }

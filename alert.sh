#!/usr/bin/env bash
# Run by noip-confirm-alert.service whenever noip-confirm.service fails.
# Sends the reason (from last-error.txt) to the Home Assistant webhook and/or
# by email, using the settings in noip-confirm.env.
set -u

err="${NOIP_DATA:-$HOME/.local/share/noip-confirm}/last-error.txt"
if [ -f "$err" ] && [ -n "$(find "$err" -mmin -60 2>/dev/null)" ]; then
  reason=$(head -c 400 "$err")
else
  reason="The job didn't run properly${MONITOR_SERVICE_RESULT:+ (result: $MONITOR_SERVICE_RESULT)}. Check: journalctl --user -u noip-confirm"
fi
reason="$reason - confirm by hand at https://my.noip.com/dns/records if it keeps failing."
title="No-IP confirmation FAILED"
rc=0

if [ -n "${NOTIFY_WEBHOOK:-}" ]; then
  curl -fsS -m 15 -o /dev/null \
    --data-urlencode "title=$title" \
    --data-urlencode "message=$reason" \
    --data-urlencode "status=failed" \
    "$NOTIFY_WEBHOOK" || rc=1
fi

if [ -n "${SMTP_URL:-}" ] && [ -n "${EMAIL_TO:-}" ]; then
  from="${EMAIL_FROM:-${SMTP_USER:-noip-confirm@localhost}}"
  url="$SMTP_URL" tls=(--ssl-reqd)
  case "$url" in smtp+plain://*) url="smtp://${url#smtp+plain://}"; tls=() ;; esac
  rcpts=()
  IFS=',' read -ra to <<< "$EMAIL_TO"
  for a in "${to[@]}"; do rcpts+=(--mail-rcpt "${a// /}"); done
  auth=()
  [ -n "${SMTP_USER:-}" ] && auth=(--user "$SMTP_USER:${SMTP_PASSWORD:-}")
  printf 'From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\n\r\n%s\r\n' \
      "$from" "$EMAIL_TO" "$title" "$(date -R)" "$reason" |
    curl -fsS -m 30 "${tls[@]}" "${auth[@]}" --url "$url" \
      --mail-from "$from" "${rcpts[@]}" --upload-file - || rc=1
fi

exit $rc

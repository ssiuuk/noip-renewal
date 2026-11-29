#!/usr/bin/env bash
# Builds the image, stores your No-IP credentials as Podman secrets and installs
# a daily systemd timer for the current (rootless) user. Safe to re-run: it
# rebuilds the image with fresh base layers and keeps existing secrets/config.
set -euo pipefail
cd "$(dirname "$0")"
command -v podman >/dev/null || { echo "podman isn't installed"; exit 1; }

CFG="$HOME/.config/noip-confirm"
DATA="$HOME/.local/share/noip-confirm"
mkdir -p "$CFG" "$DATA" "$HOME/.config/containers/systemd" "$HOME/.config/systemd/user"

echo "==> Building image (a few minutes the first time)"
podman build --pull=newer -t localhost/noip-confirm:latest .

secret() {  # name prompt [hidden]
  if podman secret inspect "$1" >/dev/null 2>&1; then
    echo "==> Secret $1 already exists, keeping it"
    return
  fi
  local v
  if [ "${3:-}" = hidden ]; then read -rsp "$2: " v; echo; else read -rp "$2: " v; fi
  [ -n "$v" ] || { echo "$1 can't be empty"; exit 1; }
  printf '%s' "$v" | podman secret create "$1" - >/dev/null
}
secret noip_username "No-IP username or email"
secret noip_password "No-IP password" hidden
secret noip_totp "No-IP authenticator key (the text version of the 2FA QR code)" hidden

[ -f "$CFG/noip-confirm.env" ] || install -m 600 noip-confirm.env.example "$CFG/noip-confirm.env"
install -m 755 alert.sh "$CFG/alert.sh"
install -m 644 quadlet/noip-confirm.container "$HOME/.config/containers/systemd/"
install -m 644 systemd/noip-confirm.timer systemd/noip-confirm-alert.service "$HOME/.config/systemd/user/"

systemctl --user daemon-reload
systemctl --user enable --now noip-confirm.timer

if [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" != yes ]; then
  loginctl enable-linger "$USER" 2>/dev/null \
    || echo "!! Run: sudo loginctl enable-linger $USER   (so the timer runs when you're logged out)"
fi

echo
echo "Done. Next:"
echo "  1. Put your Home Assistant webhook in $CFG/noip-confirm.env"
echo "  2. ./run.sh --dry-run      (checks login works, clicks nothing)"
echo "  3. ./run.sh --test-notify"
echo
systemctl --user list-timers noip-confirm.timer --no-pager || true

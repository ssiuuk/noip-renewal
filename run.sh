#!/usr/bin/env bash
# Run the job once by hand, with the same secrets and settings as the timer.
#   ./run.sh --dry-run       log in and list what needs confirming, don't click
#   ./run.sh --test-notify   send a test notification
#   ./run.sh                 do a real run
set -euo pipefail
exec podman run --rm \
  --secret noip_username,type=env,target=NOIP_USERNAME \
  --secret noip_password,type=env,target=NOIP_PASSWORD \
  --secret noip_totp,type=env,target=NOIP_TOTP_SECRET \
  --env-file "$HOME/.config/noip-confirm/noip-confirm.env" \
  --volume "$HOME/.local/share/noip-confirm:/data:Z" \
  --shm-size=256m \
  localhost/noip-confirm:latest "$@"

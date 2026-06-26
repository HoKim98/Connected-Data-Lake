#!/usr/bin/env bash
# connect.sh — wait until VMn's sshd has finished starting, then log in.
#
# QEMU user-mode networking accepts the forwarded TCP port immediately, but the
# guest sshd is not listening until the guest finishes booting. Connecting in
# that window yields "kex_exchange_identification: Connection reset by peer" or a
# timeout. This script polls until the guest sshd actually answers the SSH banner
# (using an auth-less probe), then hands you an interactive login. No more racing
# the boot.
#
# usage:  ./connect.sh [1|2] [user|root]      (defaults: VM 1, account 'user')
# login passwords default to 'cxl' (root / cxl, user / cxl).

set -u
VM="${1:-1}"
LOGIN="${2:-user}"
case "$VM" in
  1) PORT="${VM1_SSH:-2222}" ;;
  2) PORT="${VM2_SSH:-2223}" ;;
  *) echo "usage: $0 [1|2] [user|root]" >&2; exit 1 ;;
esac
HOST=127.0.0.1
OPTS=(-p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)

echo ">>> waiting for VM${VM} sshd on ${HOST}:${PORT} (Ctrl-C to abort) ..."
for i in $(seq 1 180); do
  # auth-less probe: once the banner is exchanged the server replies with a
  # 'Permission denied'/'authentications' line — that means sshd is up.
  err="$(ssh "${OPTS[@]}" -o ConnectTimeout=4 -o PreferredAuthentications=none \
         "${LOGIN}@${HOST}" true 2>&1 || true)"
  case "$err" in
    *"Permission denied"*|*"authentications that can continue"*|*"Authentication"*|*"password"*)
      echo ">>> sshd is up after ~${i}s; logging in as ${LOGIN} (password: cxl)"
      exec ssh "${OPTS[@]}" "${LOGIN}@${HOST}"
      ;;
  esac
  sleep 2
done
echo "ERROR: timed out waiting for VM${VM} sshd. Is run-vm${VM}.sh running and booted?" >&2
echo "       You can always log in on the serial console in the run-vm${VM}.sh terminal" >&2
echo "       at the 'cxlguest login:' prompt (user / cxl)." >&2
exit 1

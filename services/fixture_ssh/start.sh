#!/bin/sh
set -eu
test "${ZTM_ENABLE_ATTACK_FIXTURES:-0}" = "1"
test -n "${LAB_SSH_PASSWORD:-}"
printf 'lab:%s\n' "$LAB_SSH_PASSWORD" | chpasswd
unset LAB_SSH_PASSWORD
ssh-keygen -A >/dev/null 2>&1
exec /usr/sbin/sshd -D -e -p 2222 \
  -o PasswordAuthentication=yes -o PermitRootLogin=no -o AllowUsers=lab \
  -o AllowTcpForwarding=no -o X11Forwarding=no -o PermitTunnel=no -o LogLevel=ERROR

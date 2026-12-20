#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash -n x-ui.sh install.sh
for marker in \
  'WATTUNNEL_VERSION="4.6.4"' \
  'RAKHSH_VERSION="0.2.0"' \
  'setup_exttunnel_for_lifecycle()' \
  'setup-wattunnel' 'setup-rakhsh' \
  '36.${plain} WatTunnel' '37.${plain} Rakhsh' \
  '37805172a005a34fab5ab35d41d1807bf458499482d5d70d4ddc912c99fb5513' \
  '87b8ae0b27222d950fd2b9f38abf62d53b7d2d539a3d58fbc856e9ca8e5308e0'; do
  grep -Fq "$marker" x-ui.sh || { echo "missing x-ui.sh marker: $marker" >&2; exit 1; }
done
for marker in \
  'XUI_INSTALL_WATTUNNEL' 'XUI_INSTALL_RAKHSH' \
  'setup_exttunnel wattunnel install' 'setup_exttunnel rakhsh install'; do
  grep -Fq "$marker" install.sh || { echo "missing install.sh marker: $marker" >&2; exit 1; }
done
# Regression: ext setup must use command install, never a bare install
# helper that could shadow coreutils (EZTunnel v3.12.7 loop bug).
if sed -n '/^setup_exttunnel_for_lifecycle()/,/^}/p' x-ui.sh | grep -E '^[[:space:]]*install[[:space:]]+-m'; then
  echo "bare install helper in ext tunnel setup" >&2; exit 1
fi
grep -Fq 'command install -m 0755' x-ui.sh
# Upstream installers / web panels must never be invoked.
if grep -Eq 'wattun panel on|rakhsh-control|JohnWatsoon/WatTunnel.*install\.sh|CluvexStudio/rakhsh.*install\.sh' x-ui.sh install.sh; then
  echo "upstream installer/panel invocation found" >&2; exit 1
fi
echo "exttunnel installer test ok"

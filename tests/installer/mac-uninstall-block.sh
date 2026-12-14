#!/bin/sh
# The Mac `kern uninstall` block must be the same in install.sh and uninstall.sh.
cd "$(dirname "$0")/../.." || exit 1
x() { sed -n '/^# >>> kern_mac_uninstall/,/^# <<< kern_mac_uninstall/p' "$1"; }
[ -n "$(x install.sh)" ] || { echo "no block in install.sh" >&2; exit 1; }
if [ "$(x install.sh)" = "$(x uninstall.sh)" ]; then echo "mac uninstall block: same in install.sh and uninstall.sh"; else
  echo "the Mac uninstall block differs between install.sh and uninstall.sh:" >&2
  diff <(x install.sh) <(x uninstall.sh) >&2 2>/dev/null; exit 1; fi

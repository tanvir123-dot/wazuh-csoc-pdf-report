#!/usr/bin/env bash
# Update the installed Wazuh CSOC PDF report tool (format update).  Run on the DASHBOARD server as root.
#   ./update_report.sh            replace the program (old one is backed up)
#   ./update_report.sh --test     ... and also make a test PDF (weekly + monthly) in the Downloads folder
set -u
OPT=${OPT:-/opt/wazuh-report}; CONF=${CONF:-/etc/wazuh-report/config.yaml}
HERE=$(cd "$(dirname "$0")" && pwd); TEST=0
[ "${1:-}" = "--test" ] && TEST=1
ok(){ echo "[ OK ] $*"; }; bad(){ echo "[FAIL] $*"; exit 1; }
[ "$(id -u)" = 0 ] || [ -n "${ALLOW_NONROOT:-}" ] || bad "run as root:  sudo -i"
[ -f "$OPT/wazuh_report.py" ] || bad "$OPT/wazuh_report.py not found - the tool is not installed here (use the full install guide)"
[ -f "$HERE/wazuh_report.py" ] || bad "wazuh_report.py is not next to this script"
PY="$OPT/venv/bin/python"; [ -x "$PY" ] || PY=python3
"$PY" -m py_compile "$HERE/wazuh_report.py" || bad "new wazuh_report.py has a syntax error"
cp "$OPT/wazuh_report.py" "$OPT/wazuh_report.py.bak.$(date +%Y%m%d%H%M)" && ok "old program backed up"
cp "$HERE/wazuh_report.py" "$OPT/wazuh_report.py" && ok "new program installed in $OPT"
org=$(grep -E '^\s*organization:' "$CONF" 2>/dev/null | head -1)
echo "       footer name in config: ${org:-<none - add  organization: \"YOUR_ORG\"  under report:>}"
if [ $TEST = 1 ]; then
  "$PY" "$OPT/wazuh_report.py" -c "$CONF" report --period both || bad "test report failed"
  ok "test PDF created - see /home/Downloads"; ls -lt /home/Downloads | head -4
fi
echo "Done. Timers need no change: the next weekly/monthly run uses the new format."

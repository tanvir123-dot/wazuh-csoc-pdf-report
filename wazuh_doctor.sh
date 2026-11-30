#!/usr/bin/env bash
# wazuh_doctor.sh - run ON THE DASHBOARD SERVER. Tells you exactly why the tool cannot reach Wazuh.
# Usage: ./wazuh_doctor.sh MANAGER_IP INDEXER_IP      (or:  ./wazuh_doctor.sh show   to print logins the Dashboard uses)
SCHEME=${SCHEME:-https}; MP=${MGR_PORT:-55000}; IP_=${IDX_PORT:-9200}
if [ "$1" = "show" ]; then
  DCFG=${DASH_CFG:-/etc/wazuh-dashboard/opensearch_dashboards.yml}
  echo "== Is this the Wazuh Dashboard server? =="
  if rpm -q wazuh-dashboard >/dev/null 2>&1 || systemctl list-unit-files 2>/dev/null | grep -q '^wazuh-dashboard'; then
    echo "  yes: wazuh-dashboard is installed here"
  else
    echo "  NO: wazuh-dashboard is NOT installed on this server."
    echo "  -> Run './wazuh_doctor.sh show' on the server that runs the Wazuh Dashboard (the one you open in the browser)."
  fi
  echo; echo "== Wazuh API connection used by the Dashboard (wazuh.yml) =="
  WYML=""
  for f in ${WYML_PATH:-/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml /usr/share/kibana/data/wazuh/config/wazuh.yml}; do [ -f "$f" ] && { WYML=$f; break; }; done
  [ -z "$WYML" ] && WYML=$(find /usr /etc /opt /var -maxdepth 8 -name wazuh.yml -not -path '*/node_modules/*' 2>/dev/null | head -1)
  if [ -n "$WYML" ]; then
    echo "  file: $WYML"
    awk '/^hosts:/{f=1} f' "$WYML" | grep -vE '^\s*#|^\s*$' | head -14 | sed 's/^/  /'
    echo "  -> url + port = MANAGER address; username/password = Manager API login."
    echo "     (If the lines above are empty, the file only has comments: use the 'Alternative' below.)"
  else
    echo "  wazuh.yml was NOT found on this server. See 'Alternative' below."
    echo "  (folder check: ls /usr/share/wazuh-dashboard/data/wazuh/config/ )"
  fi
  echo; echo "== Indexer address used by the Dashboard ($DCFG) =="
  if [ -f "$DCFG" ]; then grep -E '^opensearch\.(hosts|username)' "$DCFG" | sed 's/^/  /'; echo "  -> opensearch.hosts = INDEXER address (the login is the one you type on the Dashboard web page)."
  else echo "  not found: $DCFG"; fi
  cat <<'ALT'

== Alternative (when the file is missing / empty) ==
  You do not need that file. Use logins you choose yourself, in the Dashboard web page:
  1) Manager API:  Dashboard menu > Server management > Security > Users > Create user
     (e.g. csoc_report + your own password) > then Roles mapping: give it role 'readonly'.
  2) Indexer:      use the same user and password you type on the Dashboard login page (usually admin).
  3) The installer password file (if it still exists) lists the default ones:
       find / -name wazuh-install-files.tar 2>/dev/null
       tar -O -xvf <that file> wazuh-install-files/wazuh-passwords.txt
ALT
  exit 0
fi
M=${1:?usage: $0 MANAGER_IP INDEXER_IP}; I=${2:?usage: $0 MANAGER_IP INDEXER_IP}
ask(){ local v=$1 prompt=$2 sec=$3; [ -n "${!v}" ] && return; if [ "$sec" = 1 ]; then read -rsp "$prompt: " x; echo; else read -rp "$prompt: " x; fi; printf -v "$v" '%s' "$x"; }
ask API_USER "Manager API user (e.g. wazuh-wui)"; ask API_PASS "Manager API password" 1
ask IDX_USER "Indexer user (e.g. admin)"; ask IDX_PASS "Indexer password" 1
ok(){ echo -e "  [ OK ] $*"; }; bad(){ echo -e "  [FAIL] $*"; FAIL=1; }
tcp(){ timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }
echo; echo "1) Network: can THIS server reach the ports?"
tcp "$M" "$MP" && ok "Manager $M:$MP reachable" || bad "Manager $M:$MP NOT reachable -> firewall on Manager server / wrong IP / API not listening (Guide: Case B)"
tcp "$I" "$IP_" && ok "Indexer $I:$IP_ reachable" || bad "Indexer $I:$IP_ NOT reachable -> firewall on Indexer server / wrong IP (Guide: Case B)"
echo; echo "2) Manager API login"
code=$(curl -sk -m 20 -o /tmp/.wd_tok -w '%{http_code}' -u "$API_USER:$API_PASS" -X POST "$SCHEME://$M:$MP/security/user/authenticate?raw=true")
case $code in 200) ok "API login works"; TOK=$(cat /tmp/.wd_tok);;
 401) bad "HTTP 401 = wrong API user or password (Guide: Case C)";;
 000) bad "No answer / TLS problem (see step 1)";; *) bad "HTTP $code from API: $(head -c 200 /tmp/.wd_tok)";; esac
if [ -n "$TOK" ]; then
  n=$(curl -sk -m 30 -H "Authorization: Bearer $TOK" "$SCHEME://$M:$MP/agents/summary/status" | tr -d '\n ' | grep -o '"total":[0-9]*' | head -1)
  ok "agent summary: ${n:-unknown}"; fi
rm -f /tmp/.wd_tok
echo; echo "3) Indexer login + alerts"
code=$(curl -sk -m 30 -o /tmp/.wd_idx -w '%{http_code}' -u "$IDX_USER:$IDX_PASS" "$SCHEME://$I:$IP_/wazuh-alerts-*/_count")
case $code in 200) ok "Indexer login works, alerts index readable: $(tr -d '\n ' </tmp/.wd_idx | head -c 80)";;
 401) bad "HTTP 401 = wrong Indexer user or password (Guide: Case C)";;
 403) bad "HTTP 403 = user has no read permission on wazuh-alerts-*";;
 000) bad "No answer / TLS problem (see step 1)";; *) bad "HTTP $code: $(head -c 200 /tmp/.wd_idx)";; esac
rm -f /tmp/.wd_idx
echo; [ -z "$FAIL" ] && echo "ALL GOOD - continue with the next step of the guide." || echo "SOME CHECKS FAILED - follow the Case shown in the guide for each [FAIL]."

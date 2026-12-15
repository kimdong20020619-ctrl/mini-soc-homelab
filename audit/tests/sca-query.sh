#!/usr/bin/env bash
# Task 6 3단: wazuh-server에서 target-web(agent 002)의 SCA(CIS Ubuntu 22.04) 결과를 읽기만 한다.
# KISA '상' 항목과 주제가 겹치는 점검만 키워드로 고른다.
/var/ossec/framework/python/bin/python3 - <<'PY'
import re
from wazuh.core.wdb import WazuhDBConnection
w = WazuhDBConnection()
def q(sql):
    try: return w.execute(f"agent 002 sql {sql}")
    except Exception as e: print("QUERY-ERR", sql, "->", e); return []
for r in q("select policy_id, start_scan, end_scan, pass, fail, invalid, total_checks, score from sca_scan_info"):
    print("SCAN |", r)
kw = re.compile(r"PermitRootLogin|root login|password (creation|quality|length|complex|reuse|history|expir)|pwquality|pwhistory|faillock|lockout|failed password|\bsu\b|pam_wheel|/etc/shadow|/etc/passwd\b|rsyslog|cron|crontab|ufw|firewall|world writable|unowned|ungrouped|SUID|SGID|updates|patches|PATH", re.I)
rows = q("select id, title, result from sca_check")
print("TOTAL checks", len(rows))
for r in sorted(rows, key=lambda x: x.get("id", 0)):
    t = r.get("title", "")
    if kw.search(t): print(f"SCA | {r.get('id')} | {r.get('result')} | {t[:110]}")
PY
echo "SUMMARY | SCA 조회 완료"

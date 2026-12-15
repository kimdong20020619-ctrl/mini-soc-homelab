#!/usr/bin/env bash
# Task 9 경보 조회(wazuh-server, root): T0 이후 target-web 경보와 방화벽 차단(100110)을 룰별로 센다.
# T0는 실행기에서 인자로 넘기지 않고 아래 줄을 바꿔 쓴다(실행 묶음을 만들 때 치환).
T0="__T0__"
# 큰 alerts.json을 전부 JSON 파싱하면 느리므로, 대상 룰 ID와 T0 날짜가 든 줄만 grep으로 먼저 거른다
grep -E '"id":"(5710|5712|5503|5551|5760|5763|100120|31103|31104|31105|31106|31152|100130|554|553|550|100110)"' /var/ossec/logs/alerts/alerts.json \
  | grep -F "\"timestamp\":\"${T0:0:10}" > /tmp/.alertq.$$ 
python3 - "$T0" /tmp/.alertq.$$ <<'PY'
import sys, json, collections
t0 = sys.argv[1]
want = {'5710','5712','5503','5551','5760','5763','100120','31103','31104','31105','31106','31152','100130','554','553','550','100110'}
c = collections.OrderedDict()
with open(sys.argv[2], encoding='utf-8', errors='replace') as f:
    for l in f:
        try: a = json.loads(l)
        except Exception: continue
        ts = a.get('timestamp','')[:19]
        if ts < t0: continue
        r = a['rule']; rid = r['id']; agent = a.get('agent',{}).get('name','')
        if rid not in want: continue
        if agent != 'target-web' and rid != '100110': continue
        k = (rid, r['level'], r['description'][:60])
        e = c.setdefault(k, [0, ts, ts, set()]); e[0] += 1; e[2] = ts
        p = a.get('syscheck',{}).get('path') or a.get('data',{}).get('url') or a.get('data',{}).get('srcuser') or ''
        if p and len(e[3]) < 3: e[3].add(str(p)[:60])
for (rid, lv, d), (n, a, b, s) in sorted(c.items(), key=lambda x: x[1][1]):
    print(f"ALERT | {rid} L{lv} x{n} | {a}~{b} | {d} | {' '.join(sorted(s))}")
PY
rm -f /tmp/.alertq.$$
echo "manager: $(systemctl is-active wazuh-manager) / alerts.json 마지막 수정 $(date -u -r /var/ossec/logs/alerts/alerts.json +%FT%T)"
echo "SUMMARY | 경보 조회 완료(T0=$T0)"

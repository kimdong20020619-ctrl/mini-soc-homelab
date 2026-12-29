#!/usr/bin/env bash
# M-10 재현 결과 조회(wazuh-server, root, 읽기만 한다). rule100140-forms.ps1과 웹 요청 시험의 경보를 하나씩 보인다.
# T0·T1(UTC)은 실행 전에 아래 줄을 바꿔 쓴다.
T0="__T0__"; T1="__T1__"
LOGS="${LOGS:-/var/ossec/logs/alerts/alerts.json}"
echo "manager $(systemctl is-active wazuh-manager), 룰 파일 $(sha256sum < "${RULES:-/var/ossec/etc/rules/local_rules.xml}" | cut -c1-16)"
python3 -I - "$LOGS" "$T0" "$T1" <<'PY'
import collections, json, sys
path, t0, t1 = sys.argv[1], *(x[:19] for x in sys.argv[2:])
count, bad, last = collections.Counter(), 0, ''
base = lambda p: (p or '').replace('\\\\', '\\').split('\\')[-1]
with open(path, 'rb') as fh:
    for raw in fh:
        # 서버가 갑자기 꺼지면 NUL 바이트가 남는다
        try: a = json.loads(raw.replace(b'\0', b'').decode('utf-8', 'replace'))
        except ValueError: bad += 1; continue
        ts, who = a.get('timestamp', '')[:19], a.get('agent', {}).get('name')
        if who not in ('win11-target', 'target-web') or not t0 <= ts <= t1: continue
        r, last = a['rule'], ts; count[(who, r['id'], r['level'], r['description'][:70])] += 1
        w = a.get('data', {}).get('win', {}); e, eid = w.get('eventdata', {}), w.get('system', {}).get('eventID')
        if who == 'target-web' and a.get('data', {}).get('url'): print('WEB', ts[11:], r['id'], f"L{r['level']}", a['data']['url'][:110])
        elif eid == '1': print('EID1', ts[11:], r['id'], f"L{r['level']}", base(e.get('image')), '부모=' + base(e.get('parentImage')), '|', (e.get('commandLine') or '')[:150])
        elif eid == '11': print('EID11', ts[11:], r['id'], f"L{r['level']}", base(e.get('image')), '|', (e.get('targetFilename') or '')[-75:])
print('== 룰별 경보 수')
for (w, i, l, d), c in sorted(count.items()): print(f'   {w} {i} L{l} x{c} {d}')
print('마지막 경보', last or '없음', '/ 읽지 못한 줄', bad)
PY
echo "SUMMARY | M-10 재현 조회 $T0 ~ $T1"

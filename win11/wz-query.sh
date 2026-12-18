#!/usr/bin/env bash
# win11-target 수집·경보 확인(wazuh-server, root). T0는 실행 전에 아래 줄을 바꿔 쓴다.
# 수집(이벤트가 서버에 도착)과 경보(룰이 alerts.json에 남김)를 따로 본다:
#  - 아카이브(logall)가 켜져 있으면 archives.json에서 도착 여부를 본다
#  - 꺼져 있으면 레벨 0 룰에 걸린 이벤트는 저장되지 않으므로 "수집 확인 불가"로 적는다
T0="__T0__"
A=win11-target
echo "== 에이전트"; /var/ossec/bin/agent_control -l | grep -F "$A" || echo "목록에 없음"
echo "== 매니저 $(systemctl is-active wazuh-manager), logall=$(grep -oE '<logall(_json)?>[a-z]+' /var/ossec/etc/ossec.conf | tr '\n' ' ')"
for f in /var/ossec/logs/alerts/alerts.json /var/ossec/logs/archives/archives.json; do
  [ -s "$f" ] || { echo "== $(basename "$f"): 없음/비어 있음"; continue; }
  echo "== $(basename "$f") (T0=$T0 이후, agent=$A)"
  grep -F "\"name\":\"$A\"" "$f" | grep -F "\"timestamp\":\"${T0:0:10}" > /tmp/.wq.$$
  python3 - "$T0" /tmp/.wq.$$ <<'PY'
import sys, json, collections
t0 = sys.argv[1]; c = collections.OrderedDict(); n = 0; p1 = collections.Counter()
for l in open(sys.argv[2], encoding='utf-8', errors='replace'):
    try: a = json.loads(l)
    except Exception: continue
    ts = a.get('timestamp', '')[:19]
    if ts < t0: continue
    n += 1
    w = a.get('data', {}).get('win', {}); sysd = w.get('system', {}); ed = w.get('eventdata', {})
    eid = sysd.get('eventID', '-'); ch = sysd.get('channel', '-').split('/')[0][-12:]
    r = a.get('rule', {}); rid = r.get('id', '-'); lv = r.get('level', '-')
    img = (ed.get('image') or ed.get('newProcessName') or '').split('\\')[-1]
    if eid == '1' and 'Sysmon' in sysd.get('channel', ''): p1[img.lower()] += 1
    # 같은 룰이라도 무엇 때문에 걸렸는지 보이게: EID 11은 만든 파일, EID 1은 명령줄 앞부분
    if eid == '11': img = img + '>' + (ed.get('targetFilename') or '').split('\\')[-1]
    elif eid == '1': img = img + ':' + (ed.get('commandLine') or '')[:50]
    e = c.setdefault((ch, eid, rid, lv), [0, ts, ts, set()]); e[0] += 1; e[2] = ts
    if img and len(e[3]) < 3: e[3].add(img[:90])
print(f"   이벤트 {n}건")
# EID 1은 표본 3개로는 특정 프로세스(notepad 등) 도착 여부를 못 가리므로 실행 파일별로 전부 센다
for (img, k) in sorted(p1.items(), key=lambda x: -x[1]): print(f"   [EID1 이미지] {img} x{k}")
for (ch, eid, rid, lv), (k, a1, b1, s) in sorted(c.items(), key=lambda x: (-x[1][0])):
    print(f"   {ch:>12} EID {eid:>5} | rule {rid} L{lv} x{k} | {a1}~{b1} | {' '.join(sorted(s))}")
PY
  rm -f /tmp/.wq.$$
done
echo "SUMMARY | win11-target 조회 T0=$T0"

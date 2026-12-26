#!/usr/bin/env bash
# win11-target의 프로세스 생성(Sysmon EID 1) 경보를 하나씩 명령줄과 함께 보인다(wazuh-server, root, 읽기 전용).
# wz-query.sh는 룰별로 묶고 명령줄을 50자에서 자르므로, 어떤 옵션 형태가 걸렸는지 볼 때 이것을 쓴다.
# T0·T1(UTC)은 실행 전에 아래 줄을 바꿔 쓴다.
T0="__T0__"; T1="__T1__"
A="${ALERTS:-/var/ossec/logs/alerts/alerts.json}"
echo "manager $(systemctl is-active wazuh-manager), 룰 파일 $(sha256sum < "${RULES:-/var/ossec/etc/rules/local_rules.xml}" | cut -c1-16)"
# 서버가 갑자기 꺼지면 경보 파일에 NUL 바이트가 남아 grep이 이진 파일로 보고 줄을 내보내지 않는다 → -a로 읽고 NUL은 지운다
read -r NB NL < <(tr -cd '\000' < "$A" | wc -c | tr '\n' ' '; grep -aobP '\x00' "$A" | head -1 | cut -d: -f1)
echo "경보 파일 NUL 바이트 ${NB:-0}개${NL:+, 첫 위치 $NL}, 크기 $(stat -c %s "$A")"
grep -aF '"name":"win11-target"' "$A" | tr -d '\000' | python3 -c '
import sys, json, collections
t0, t1 = (x[:19] for x in sys.argv[1:]); n = collections.Counter(); bad = 0
for l in sys.stdin.buffer:
    l = l.decode("utf-8", "replace")
    try: a = json.loads(l)
    except Exception: bad += 1; continue
    ts = a.get("timestamp", "")[:19]
    if not t0 <= ts <= t1: continue
    w = a.get("data", {}).get("win", {}); e = w.get("eventdata", {}); r = a["rule"]; n[(r["id"], r["level"])] += 1
    if w.get("system", {}).get("eventID") != "1": continue
    base = lambda p: (p or "").split("\\")[-1]
    print("HIT", ts[11:], r["id"], "L%s" % r["level"], base(e.get("image")), "부모=" + base(e.get("parentImage")), "|", (e.get("commandLine") or "")[:110])
print("== 룰별 경보 수(EID 1 외 포함)"); [print("  ", i, "L%s" % l, "x%d" % c) for (i, l), c in sorted(n.items())]
print("읽지 못한 줄", bad)
' "$T0" "$T1"
echo "SUMMARY | 경보 조회 $T0 ~ $T1"

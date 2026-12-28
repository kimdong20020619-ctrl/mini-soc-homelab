#!/usr/bin/env bash
# 2026-12-26에 한 번 쓴 기록이다. 이후 룰 반영은 시험을 먼저 돌리는 rules/rule-test.ps1 -Apply로 한다.
# 레포의 rules/local_rules.xml을 wazuh-server에 반영한다(root). RULES_B64는 실행 전에 gzip+base64 값으로 바꿔 쓴다.
# 100101의 명령줄 조건과 주석 말고 다른 차이가 있으면 덮어쓰지 않는다(서버에서 따로 고친 룰을 지우지 않으려고).
RULES_B64="__RULES_B64__"
O="${OSSEC:-/var/ossec}"; F="$O/etc/rules/local_rules.xml"; TS="$(date -u +%Y%m%dT%H%M%SZ)"
# 백업은 rules/ 밖에 둔다. 안에 두면 룰 파일로 읽혀 ID가 겹칠 수 있다.
B="$O/etc/local_rules.xml.bak-$TS"
N="$(mktemp)"; trap 'rm -f "$N"' EXIT
printf '%s' "$RULES_B64" | base64 -d | gunzip > "$N" && [ -s "$N" ] || { echo "룰 파일 풀기 실패"; exit 2; }
echo "서버(이전) $(sha256sum < "$F" | cut -c1-16) / 레포 $(sha256sum < "$N" | cut -c1-16)"
python3 - "$F" "$N" <<'PY' || { echo "SUMMARY | 반영 안 함(다른 차이 있음)"; exit 3; }
import re, sys
# 룰 하나씩 비교한다. 주석·들여쓰기·그룹을 나눈 위치는 동작에 영향이 없어 무시하고, 그룹 이름은 비교한다.
SAMPLE = '<if_sid>5716</if_sid> <srcip>1.1.1.1</srcip>'   # Wazuh 설치 때 들어 있는 예시 룰 100001
def rules(p):
    t = re.sub(r'<!--.*?-->', '', open(p, encoding='utf-8').read(), flags=re.S); d = {}
    for g, body in re.findall(r'<group name="([^"]*)">(.*?)</group>\s*(?=<group name=|\Z)', t, flags=re.S):
        for r in re.findall(r'<rule .*?</rule>', body, flags=re.S): d[re.search(r'id="(\d+)"', r).group(1)] = g + ' ' + ' '.join(r.split())
    assert len(d) == t.count('<rule '), '룰을 모두 읽지 못함'
    return d
a, b = rules(sys.argv[1]), rules(sys.argv[2]); bad = []
if '100001' in a and '100001' not in b and SAMPLE in a['100001']: print('예시 룰 100001은 뺀다'); del a['100001']
mask = lambda s: re.sub(r'(commandLine"[^>]*>).*?(</field>)', r'\1X\2', s)
for k in sorted(set(a) | set(b)):
    x, y = a.get(k, '없음'), b.get(k, '없음')
    if x != y and not (k == '100101' and mask(x) == mask(y)): bad.append(f'{k}\n  서버: {x}\n  레포: {y}')
for n, d in (('이전', a), ('이후', b)): print('100101', n, *re.findall(r'commandLine"[^>]*>(.*?)</field>', d.get('100101', '')))
print('비교한 룰', len(b), '/ 100101 외 차이:', '없음' if not bad else ''); print('\n'.join(bad)); sys.exit(1 if bad else 0)
PY
cp -p "$F" "$B" || exit 2
back() { cat "$B" > "$F"; systemctl restart wazuh-manager; echo "이전 룰로 되돌림: manager $(systemctl is-active wazuh-manager)"; echo "SUMMARY | 반영 실패($1)"; exit 4; }
cat "$N" > "$F"
"$O/bin/wazuh-analysisd" -t || back "설정 검사"
systemctl restart wazuh-manager && [ "$(systemctl is-active wazuh-manager)" = active ] || back "재시작"
echo "백업 $B"
echo "manager: active, 적용 시각 $(date -u +%FT%TZ), 서버(이후) $(sha256sum < "$F" | cut -c1-16)"
"$O/bin/agent_control" -l | grep 'ID:'
echo "SUMMARY | 룰 반영 완료"

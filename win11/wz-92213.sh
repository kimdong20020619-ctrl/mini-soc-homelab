#!/usr/bin/env bash
# 92213 오탐 조정(M-10)의 근거 조회(wazuh-server, root, 읽기만 한다).
# 보관된 경보와 전체 로그에 룰 100140·100141·100142의 조건을 미리 대어 본다.
#  1) 92213 경보 가운데 100140이 빼는 것과 남기는 것
#  2) PowerShell 정책 확인 파일(__PSScriptPolicyTest_)로 난 경보를 룰·프로세스·폴더별로 센 것
#  3) 과거 프로세스 생성 기록 가운데 100141·100142가 잡았을 것(정상 동작을 잡는지 본다)
# 결과를 공개 레포에 두므로 명령줄, 사용자 이름, 다른 프로그램의 이름은 출력하지 않는다.
LOGS="${LOGS:-/var/ossec/logs}"
python3 -I - "$LOGS" <<'PY'
import collections, gzip, json, re, sys
from pathlib import Path

root = Path(sys.argv[1]); MARK = '__psscriptpolicytest_'
# 룰과 같은 정규식이어야 한다(rules/local_rules.xml)
IMAGE = r'(?i)^C:\\\\Windows\\\\(System32|SysWOW64)\\\\WindowsPowerShell\\\\v1\.0\\\\powershell\.exe$'
TARGET = r'(?i)^C:\\\\Users\\\\[^\\]+\\\\AppData\\\\Local\\\\Temp\\\\__PSScriptPolicyTest_[a-z0-5]{8}\.[a-z0-5]{3}\.ps1$'
ABUSE = r'(?i)__PSScriptPolicyTest_[a-z0-5]{8}\.[a-z0-5]{3}\.ps1'
base, policy, abuse, eid1 = (collections.Counter() for _ in range(4))
names, seen, days = set(), set(), []; files = broken = 0
PLACES = (('사용자 Temp', r'(?i)^C:\\+Users\\+[^\\]+\\+AppData\\+Local\\+Temp\\+[^\\]+$'), ('사용자 LocalLow', r'(?i)\\+AppData\\+LocalLow\\+Temp\\+[^\\]+$'),
          ('앱 샌드박스', r'(?i)\\+AppData\\+Local\\+Packages\\+'), ('SystemTemp', r'(?i)^C:\\+Windows\\+SystemTemp\\+[^\\]+$'))


def program(s):
    n = re.split(r'\\+', s)[-1].lower()
    if re.search(IMAGE, s): return 'Windows PowerShell' + (' 32비트' if 'syswow64' in s.lower() else '')
    return n + '(다른 경로)' if n in ('powershell.exe', 'pwsh.exe') else '그 밖의 프로그램'


for kind in ('alerts', 'archives'):
    for f in sorted(p for p in (root / kind).rglob('*') if re.search(r'\.json(\.gz)?$', p.name) and p.stat().st_size):
        files += 1
        try:
            with (gzip.open if f.suffix == '.gz' else open)(f, 'rt', encoding='utf-8', errors='replace') as fh:
                for line in fh:
                    if '"win"' not in line: continue
                    try: a = json.loads(line)
                    except ValueError: broken += 1; continue
                    w = a.get('data', {}).get('win', {}); s, e = w.get('system', {}), w.get('eventdata', {})
                    if 'Sysmon' not in s.get('channel', ''): continue
                    # 오늘 파일과 날짜별 보관본, 경보와 전체 로그에 겹친 같은 이벤트는 한 번만 센다(경보를 먼저 읽는다)
                    uid = (s.get('computer'), s.get('eventRecordID'), s.get('systemTime'))
                    if uid in seen: continue
                    seen.add(uid)
                    r = a.get('rule', {}); rid = f"{r['id']} L{r.get('level')}" if 'id' in r else '경보 아님'
                    host = 'win11-target' if a.get('agent', {}).get('name') == 'win11-target' else '노트북'
                    if s.get('eventID') == '1':
                        eid1[kind] += 1; c = e.get('commandLine', '')
                        if re.search(ABUSE, c): abuse[(host, program(e.get('image', '')), rid)] += 1
                    elif s.get('eventID') == '11':
                        t, i = e.get('targetFilename', ''), e.get('image', '')
                        if r.get('id') == '92213':
                            days.append(a.get('timestamp', '')[:10])
                            base[(host, '100140이 뺌' if re.search(IMAGE, i) and re.search(TARGET, t) else '정책 확인 파일이지만 남김' if MARK in t.lower() else '다른 파일이라 남김')] += 1
                        if MARK in t.lower():
                            names.add(re.split(r'\\+', t)[-1])
                            policy[(host, rid, program(i), next((n for n, p in PLACES if re.search(p, t)), '다른 폴더'))] += 1
        except (OSError, EOFError) as x: print(f'읽기 오류 {f.name}: {x}')
print(f'== 읽은 파일 {files}개, 해석 못 한 줄 {broken}')
total = sum(base.values()); cut = sum(v for k, v in base.items() if k[1] == '100140이 뺌')
print(f"== 1) 92213 {total}건 ({min(days, default='-')} ~ {max(days, default='-')})")
for title, d in ((None, base), ('== 2) 정책 확인 파일', policy), ('== 3) 100141·100142 조건에 맞는 과거 프로세스 생성', abuse)):
    if title: print(f'{title} {sum(d.values())}건')
    for k, n in sorted(d.items(), key=lambda x: (x[0][0], -x[1])): print(f'   {n:>6} |', ' | '.join(k))
print('== 살펴본 프로세스 생성:', ', '.join(f'{k} {v}건' for k, v in eid1.items()) or '없음', '(alerts에는 경보가 된 것만 있음)')
odd = sum(not re.fullmatch(ABUSE.replace('ps1', '(ps1|psm1)'), n) for n in names)
print(f'== 서로 다른 이름 {len(names)}개, 룰의 이름 형식과 다른 것 {odd}개')
print(f'SUMMARY | 92213 {total}건 중 {cut}건 제외 대상, {total - cut}건 유지, 우회 룰에 걸리는 과거 기록 {sum(abuse.values())}건')
PY

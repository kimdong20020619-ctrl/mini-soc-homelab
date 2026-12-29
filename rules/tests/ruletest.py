#!/usr/bin/env python3
"""탐지 룰 시험기(M-18). 표준 라이브러리만 쓴다.

노트북: ruletest.py pack --out 파일 [--apply]   서버에서 돌릴 스크립트 하나로 묶는다
        ruletest.py status                      지금 룰·시험 입력이 시험을 통과한 것과 같은지 본다
서버:   ruletest.py server [--apply]            룰 파일을 사본에서 시험하고, --apply면 통과했을 때만 반영한다

운영 중인 룰은 시험에 쓰지 않는다. /var/ossec에서 룰·디코더·설정만 임시 폴더로 복사하고
wazuh-logtest-legacy를 그 폴더에서 돌린다(-D). 비밀번호·키 파일은 복사하지 않는다.
"""
import argparse, base64, gzip, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sha = lambda b: hashlib.sha256(b).hexdigest()[:16]
strip_comments = lambda t: re.sub(r'<!--.*?-->', '', t, flags=re.S)

# logtest는 Windows 이벤트와 파일 감시 이벤트를 원래 형식으로 받지 못한다. 사본의 기본 룰 두 개만 JSON을 받게 바꾼다.
# 60000을 바꾸는 방법은 Wazuh 공식 룰 시험(ruleset/testing/runtests.py)과 같고, 554는 같은 방법을 응용한 것이다.
BASE_EDITS = [
    ('0575-win-base_rules.xml', r'<category>ossec</category>\s*<decoded_as>windows_eventchannel</decoded_as>',
     '<decoded_as>json</decoded_as>'),
    ('0015-ossec_rules.xml', r'<category>ossec</category>\s*<decoded_as>syscheck_new_entry</decoded_as>',
     r'<decoded_as>json</decoded_as><field name="file">\\.+</field>'),
]


def rule_ids(xml):
    return re.findall(r'<rule id="(\d+)"', strip_comments(xml))


def event(case):
    """시험 입력을 logtest에 넣을 한 줄로 바꾼다."""
    if 'log' in case:
        return case['log']
    if 'file' in case:
        return json.dumps({'file': case['file']})
    # Wazuh는 Windows 필드의 따옴표와 역슬래시 앞에 역슬래시를 붙여 저장한다(실제 경보로 확인)
    esc = lambda s: s.replace('\\', '\\\\').replace('"', '\\"')
    eid = '11' if 'target' in case else '1'
    data = {'image': case['image'], 'targetFilename': case['target']} if eid == '11' else {
            'image': case['image'], 'originalFileName': case['image'].split('\\')[-1], 'commandLine': case['cmd'],
            'parentImage': case['parent'], 'parentCommandLine': case.get('parentCmd', '"%s"' % case['parent'])}
    return json.dumps({'win': {
        'system': {'providerName': 'Microsoft-Windows-Sysmon', 'eventID': eid, 'severityValue': 'INFORMATION',
                   'channel': 'Microsoft-Windows-Sysmon/Operational', 'computer': 'ruletest'},
        'eventdata': {k: esc(v) for k, v in data.items()}}})


def coverage(xml, spec):
    """룰마다 잡아야 하는 입력, 잡으면 안 되는 입력, 틀린 룰이 하나 이상 있는지 본다."""
    bad = []
    ids = rule_ids(xml)
    # 아래에서 <rule id="..."> 모양만 찾으므로, 다른 모양의 태그가 시험 없이 지나가지 않게 막는다
    if len(ids) != len(re.findall(r'<rule\s', strip_comments(xml))):
        bad.append('<rule id="번호" ...> 모양이 아닌 룰이 있음')
    if len(set(ids)) != len(ids):
        bad.append('룰 번호가 겹침')
    names = [c['name'] for c in spec['cases']]
    if len(set(names)) != len(names):
        bad.append('시험 이름이 겹침')
    for i in ids:
        if not any(c.get('rule') == i and not c.get('known') for c in spec['cases']): bad.append(f'{i}: 잡아야 하는 입력이 없음')
        if not any(c.get('not') == i and not c.get('known') for c in spec['cases']): bad.append(f'{i}: 잡으면 안 되는 입력이 없음')
        if not any(m['rule'] == i for m in spec['mutants']): bad.append(f'{i}: 틀린 룰이 없음')
    for m in spec['mutants']:
        if m['rule'] not in ids: bad.append(f"{m['name']}: 없는 룰 {m['rule']}")
        if not m['fails']: bad.append(f"{m['name']}: 실패해야 할 시험이 없음")
        for n in m['fails']:
            if n not in names: bad.append(f"{m['name']}: 없는 시험 {n}")
    return bad


def mutate(xml, m):
    """룰 하나만 일부러 틀리게 바꾼다. 바꿀 글자가 그 룰 안에 정확히 한 번 있어야 한다."""
    blocks = [b for b in re.finditer(r'<rule id="%s".*?</rule>' % m['rule'], xml, re.S)]
    if len(blocks) != 1 or blocks[0].group(0).count(m['find']) != 1:
        raise ValueError(f"{m['name']}: 바꿀 곳을 찾지 못함")
    b = blocks[0]
    return xml[:b.start()] + b.group(0).replace(m['find'], m['replace']) + xml[b.end():]


def run_rules(xml, cases, ossec, logtest):
    """룰 파일을 사본에 넣고 모든 입력을 돌린다. (오류, [(룰, 레벨, 설명) 또는 None])을 돌려준다."""
    box = Path(tempfile.mkdtemp(prefix='ruletest-'))
    try:
        for d in ('etc/rules', 'etc/decoders', 'etc/lists', 'ruleset/rules', 'ruleset/decoders'):
            if (ossec / d).is_dir(): shutil.copytree(ossec / d, box / d)
        for f in ('ossec.conf', 'internal_options.conf', 'local_internal_options.conf'):
            shutil.copyfile(ossec / 'etc' / f, box / 'etc' / f)
        for d in ('queue/fts', 'queue/diff', 'logs', 'tmp', 'var/run'): (box / d).mkdir(parents=True)
        for name, pat, new in BASE_EDITS:
            p = box / 'ruleset/rules' / name
            t, n = re.subn(pat, new, p.read_text(encoding='utf-8'))
            if n != 1: return f'기본 룰 {name}의 모양이 달라져 시험용으로 바꾸지 못함({n}곳)', []
            p.write_text(t, encoding='utf-8')
        (box / 'etc/rules/local_rules.xml').write_bytes(xml.encode())
        if hasattr(os, 'geteuid') and os.geteuid() == 0:
            for root, _, files in os.walk(box):
                shutil.chown(root, 'wazuh', 'wazuh')
                for f in files: shutil.chown(os.path.join(root, f), 'wazuh', 'wazuh')
        p = subprocess.run([*logtest, '-D', str(box)], input=('\n'.join(map(event, cases)) + '\n').encode(),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        out = p.stdout.decode('utf-8', 'replace')
        parts = out.split('**Phase 1')[1:]
        if len(parts) != len(cases):
            err = [l for l in out.splitlines() if re.search(r'ERROR|CRITICAL', l)]
            return '룰을 읽지 못함: ' + ' / '.join(err[-3:] or out.splitlines()[-3:] or [f'종료 코드 {p.returncode}']), []
        res = []
        for x in parts:
            m = re.search(r"Rule id: '(\d+)'\s+Level: '(\d+)'\s+Description: '(.*)'", x)
            res.append(m.groups() if m else None)
        return None, res
    finally:
        shutil.rmtree(box, ignore_errors=True)


def judge(case, got):
    """통과면 None, 아니면 이유."""
    if got is None: return '어느 룰에도 걸리지 않음(입력을 해석하지 못했을 수 있음)'
    i, lv, desc = got
    if 'not' in case: return f'{i}이 잘못 잡음' if i == case['not'] else None
    if i != case['rule']: return f"{case['rule']} 대신 {i}(레벨 {lv})"
    if int(lv) != case['level']: return f"레벨 {lv}(기대 {case['level']})"
    if case.get('desc', '') not in desc: return f'설명이 다름: {desc}'
    return None


def test_all(xml, spec, ossec, logtest, say=print):
    """틀린 곳 수를 돌려준다. 룰 시험이 실패하면 틀린 룰 시험은 하지 않는다."""
    bad = coverage(xml, spec)
    for b in bad: say('FAIL 시험 구성 |', b)
    if bad: return len(bad)
    cases = spec['cases']
    err, res = run_rules(xml, cases, ossec, logtest)
    if err: say('FAIL', err); return 1
    for c, g in zip(cases, res):
        why = judge(c, g)
        bad += [why] if why else []
        say('FAIL' if why else 'OK  ', c['name'], '|', why or f'{g[0]} 레벨 {g[1]}', '(알려진 한계)' if c.get('known') else '')
    say(f'룰 시험 {len(cases)}건, 실패 {len(bad)}건')
    if bad: return len(bad)

    def one(m):
        try: text = xml.replace('</rule>', '', 1) if m.get('broken') else mutate(xml, m)
        except ValueError as e: return str(e)
        e, r = run_rules(text, cases, ossec, logtest)
        if m.get('broken'): return None if e and '룰을 읽지 못함' in e else '깨진 룰 파일을 통과시킴'
        if e: return e
        failed = [c['name'] for c, g in zip(cases, r) if judge(c, g)]
        miss = [n for n in m['fails'] if n not in failed]
        return '틀린 룰인데 통과한 시험: ' + ', '.join(miss) if miss else None
    muts = spec['mutants'] + [{'name': '닫는 태그가 빠진 파일', 'broken': True}]
    with ThreadPoolExecutor(2) as ex:
        for m, why in zip(muts, ex.map(one, muts)):
            bad += [why] if why else []
            say('FAIL' if why else 'OK  ', '틀린 룰 |', m.get('rule', '-'), m['name'], '|', why or '시험이 실패로 잡아냄')
    say(f'틀린 룰 {len(muts)}개, 못 잡은 것 {len(bad)}개')
    return len(bad)


def apply_rules(xml, known, ossec, ctl, say=print):
    """시험을 통과한 룰을 운영에 넣는다. 실패하면 되돌린다."""
    live = ossec / 'etc/rules/local_rules.xml'
    old, new = live.read_bytes(), xml.encode()
    if old == new: say('서버 룰이 레포와 이미 같음'); return 0
    if sha(old) not in known:
        say(f'FAIL 서버 룰 {sha(old)}이 레포의 어느 커밋과도 다름. 서버에서 따로 고친 내용을 먼저 확인할 것'); return 1
    a, b = old.decode(), xml
    get = lambda t: {i: ' '.join(re.search(r'<rule id="%s".*?</rule>' % i, strip_comments(t), re.S).group(0).split()) for i in rule_ids(t)}
    x, y = get(a), get(b)
    say('바뀌는 룰:', ', '.join(i for i in sorted({*x, *y}) if x.get(i) != y.get(i)) or '없음(주석만)')
    # rules/ 안에 두면 룰 파일로 읽히므로 밖에 둔다
    bak = ossec / 'etc' / ('local_rules.xml.bak-' + time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()))
    shutil.copy2(live, bak); say('백업', bak)
    tried = False
    try:
        live.write_bytes(new)   # 같은 파일에 덮어써 소유자와 권한을 유지한다
        ok = ctl('check')
        if ok: tried = True; ok = ctl('restart')
    except (OSError, subprocess.SubprocessError) as e: say('오류', e); ok = False
    if ok:
        say('반영', time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), f'{sha(old)} -> {sha(live.read_bytes())}'); return 0
    try: live.write_bytes(old)
    except OSError as e: say(f'FAIL 되돌리지도 못함({e}). 직접 {bak}을 {live}에 복사하고 manager를 재시작할 것'); return 1
    if not tried: say('FAIL 반영 실패, 이전 룰로 되돌림. manager는 재시작하지 않아 이전 룰로 계속 동작'); return 1
    try: back = ctl('restart')
    except (OSError, subprocess.SubprocessError) as e: say('오류', e); back = False
    say('FAIL 반영 실패, 이전 룰로 되돌림. manager 재시작', '성공' if back else '실패 — 직접 확인할 것')
    return 1


def make_ctl(ossec, run=subprocess.run):
    def ctl(what):
        if what == 'check': return run([ossec / 'bin/wazuh-analysisd', '-t'], timeout=120).returncode == 0
        # 재시작 명령이 실패해도 이전 프로세스가 살아 있으면 is-active는 성공이므로 둘 다 본다
        return (run(['systemctl', 'restart', 'wazuh-manager'], timeout=300).returncode == 0
                and run(['systemctl', 'is-active', '--quiet', 'wazuh-manager'], timeout=60).returncode == 0)
    return ctl


def server(apply):
    os.environ['LC_ALL'] = 'C.UTF-8'
    ossec, xml = Path('/var/ossec'), (HERE / 'local_rules.xml').read_text(encoding='utf-8')
    spec, meta = json.loads((HERE / 'cases.json').read_text(encoding='utf-8')), json.loads((HERE / 'meta.json').read_text())
    tool = ossec / 'bin/wazuh-logtest-legacy'
    live = sha((ossec / 'etc/rules/local_rules.xml').read_bytes())
    print(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), '서버 룰', live, '/ 레포 룰', sha(xml.encode()), '같음' if live == sha(xml.encode()) else '다름')
    if not tool.exists(): print(f'FAIL {tool}이 없음'); print('SUMMARY | 룰 시험 못 함'); return 2
    n = test_all(xml, spec, ossec, [str(tool)])
    if n: print('SUMMARY | 룰 시험 실패', f'{n}건,', '반영하지 않음' if apply else '운영 룰은 그대로'); return 1
    print('PASSED', meta['key'])
    if apply and apply_rules(xml, meta['known'], ossec, make_ctl(ossec)): print('SUMMARY | 룰 시험 통과, 반영 실패'); return 1
    now = sha((ossec / 'etc/rules/local_rules.xml').read_bytes())
    print('SUMMARY | 룰 시험 통과,', f'서버 룰 {now}', '레포와 같음' if now == sha(xml.encode()) else '레포와 다름(반영 전)')
    return 0


def key(root=HERE):
    """룰·시험 입력·시험기 중 하나라도 바뀌면 달라지는 값. 줄 끝 차이는 무시한다."""
    lf = lambda p: p.read_bytes().replace(b'\r\n', b'\n')
    return ' '.join(f'{n}={sha(lf(p))}' for n, p in
                    (('rules', root.parent / 'local_rules.xml'), ('cases', root / 'cases.json'), ('tool', root / 'ruletest.py')))


def pack(out, apply):
    rules, spec = HERE.parent / 'local_rules.xml', HERE / 'cases.json'
    xml = rules.read_bytes().replace(b'\r\n', b'\n')
    bad = coverage(xml.decode('utf-8'), json.loads(spec.read_text(encoding='utf-8')))
    if bad: print('\n'.join(bad)); return 1
    git = lambda *a: subprocess.run(['git', '-C', str(HERE), *a], stdout=subprocess.PIPE, check=True).stdout
    # 시험 입력이나 시험기를 느슨하게 고친 채로도 반영되지 않게 셋 다 본다
    lf = lambda b: b.replace(b'\r\n', b'\n')
    dirty = [f for f, p in (('local_rules.xml', rules), ('tests/cases.json', spec), ('tests/ruletest.py', Path(__file__)))
             if lf(git('show', 'HEAD:rules/' + f)) != lf(p.read_bytes())] if apply else []
    if dirty:
        print('커밋하지 않은 파일이 있어 반영하지 않는다:', ', '.join(dirty), '- 먼저 시험만 돌리고 커밋한 뒤 다시 실행한다.'); return 1
    commits = git('log', '--format=%H', '--', ':/rules/local_rules.xml').decode().split()
    known = sorted({sha(lf(git('show', c + ':rules/local_rules.xml'))) for c in commits})
    files = {'local_rules.xml': xml, 'cases.json': spec.read_bytes(), 'ruletest.py': Path(__file__).read_bytes().replace(b'\r\n', b'\n'),
             'meta.json': json.dumps({'key': key(HERE), 'known': known}).encode()}
    blob = base64.b85encode(gzip.compress(json.dumps({k: v.decode('utf-8') for k, v in files.items()}, ensure_ascii=False).encode(), 9)).decode()
    sh = ('#!/usr/bin/env bash\nset -eu\nT=$(mktemp -d); trap \'rm -rf "$T"\' EXIT\n'
          "python3 -I - \"$T\" <<'PY'\nimport sys,json,gzip,base64,pathlib\n"
          f'd=json.loads(gzip.decompress(base64.b85decode({blob!r})))\n'
          'for k,v in d.items(): pathlib.Path(sys.argv[1],k).write_bytes(v.encode())\nPY\n'
          f'python3 -I "$T/ruletest.py" server{" --apply" if apply else ""} </dev/null\n')
    Path(out).write_bytes(sh.encode()); return 0


def status():
    """가장 최근 시험이 통과했고 그때의 룰·시험 입력·시험기가 지금과 같은지 본다."""
    logs = sorted((HERE.parents[1] / 'audit/results').glob('ruletest-*.txt'), key=lambda f: f.name[-20:])
    if not logs: print('시험 기록이 없음'); return 1
    done = [l[7:].strip() for l in logs[-1].read_text(encoding='utf-8').splitlines() if l.startswith('PASSED ')]
    if not done: print('가장 최근 시험이 실패함:', logs[-1].name); return 1
    if done[0] == key(HERE): print('시험 통과한 룰과 같음:', logs[-1].name); return 0
    print('룰·시험 입력·시험기 중 하나가 마지막 시험 뒤에 바뀜. rules\\rule-test.ps1을 실행할 것'); return 1


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8')
    ap = argparse.ArgumentParser(); ap.add_argument('cmd', choices=['pack', 'server', 'status'])
    ap.add_argument('--out'); ap.add_argument('--apply', action='store_true'); o = ap.parse_args()
    sys.exit(status() if o.cmd == 'status' else server(o.apply) if o.cmd == 'server' else pack(o.out, o.apply))

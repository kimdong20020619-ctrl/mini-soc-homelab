"""시험기 자체를 시험할 때만 쓰는 가짜 wazuh-logtest-legacy. 이 레포의 룰에 쓰인 조건만 흉내 낸다.

기본 룰은 고정된 표로 대신하므로, 이것으로 통과해도 실제 Wazuh에서 통과한다는 뜻은 아니다.
"""
import json, re, sys
import xml.etree.ElementTree as ET
from pathlib import Path

box = Path(sys.argv[sys.argv.index('-D') + 1])
assert not (box / 'etc/client.keys').exists(), '키 파일이 사본에 들어감'
try: tree = ET.fromstring('<r>' + (box / 'etc/rules/local_rules.xml').read_text(encoding='utf-8') + '</r>')
except ET.ParseError as e: sys.exit(f'wazuh-testrule: ERROR: {e}')
json_ok = all('<decoded_as>json</decoded_as>' in (box / 'ruleset/rules' / f).read_text() for f in ('0575-win-base_rules.xml', '0015-ossec_rules.xml'))


def base(line):
    """(기본 룰, 레벨, 걸린 상위 룰들, 필드)"""
    if line.startswith('{'):
        d = json.loads(line)
        if not json_ok: return None
        if 'file' in d: return '554', 5, {'554'}, d
        e = {'win.eventdata.' + k: v for k, v in d['win']['eventdata'].items()}
        if 'win.eventdata.targetFilename' in e:
            hit = re.search(r'(?i)[c-z]:\\\\Users\\\\.+\\\\AppData\\\\Local\\\\Temp\\\\.+\.(exe|com|dll|vbs|js|bat|cmd|pif|wsh|ps1|msi|vbe)', e['win.eventdata.targetFilename'])
            return ('92213', 15, {'sysmon_event_11', '92213'}, e) if hit else ('61613', 0, {'sysmon_event_11'}, e)
        c, p = e['win.eventdata.commandLine'], e['win.eventdata.parentImage']
        # 레벨 0인 92028이 같은 층의 다른 룰보다 먼저 걸리고, 그 뒤에는 92028의 하위 룰만 본다(실제 서버에서 확인)
        if re.search(r'(?i)powershell\.exe$', e['win.eventdata.originalFileName']) and re.search(r'(?i)\.(bat|cmd|lnk|pif|vbs|vbe|js|wsh|ps1)', c):
            hit = re.search(r'(?i)[c-z]:\\\\(Windows\\\\Temp|Users)\\.+\.(bat|cmd|lnk|pif|vbs|vbe|js|wsh|ps1)', c)
            return ('92029' if hit else '92028'), 6 if hit else 0, {'92028'}, e
        if re.search(r'(?i)powershell\.exe', p) and re.search(r'(?i)powershell\.exe.+-\b(encodedcommand|e|ea|ec|encodeda|encode|en|enco)\b', c): return '92057', 12, {'sysmon_event1'}, e
        return '61603', 0, {'sysmon_event1'}, e
    if 'filterlog' in line:
        f = line.split('filterlog: ')[1].split(',')
        v = dict(srcip=f[18], dstip=f[19], dstport=f[21], protocol=f[16])
        return ('87701', 5, {'87700', '87701'}, v) if f[6] == 'block' else ('87700', 0, {'87700'}, v)
    if 'sshd' in line: return '5710', 5, set(), {}
    url = re.search(r'"GET (\S+)', line).group(1)
    return ('31106', 6, set(), {'url': url}) if re.search('(?i)union', url) else ('31100', 0, {'31100'}, {'url': url})


for line in sys.stdin.buffer.read().decode('utf-8').splitlines():
    print('\n**Phase 1: Completed pre-decoding.')
    b = base(line)
    if not b: continue
    i, lv, parents, f = b; desc = 'base'
    for r in tree.iter('rule'):
        up = {(r.findtext('if_sid') or r.findtext('if_group'))}
        conds = [(c.get('name', 'url'), c.text) for c in r if c.tag in ('field', 'url')]
        if up & parents and (int(r.get('level')) >= lv or r.findtext('if_sid') == i) and all(re.search(p, f.get(n, '')) for n, p in conds):
            i, lv, desc = r.get('id'), int(r.get('level')), re.sub(r'\$\((\w+)\)', lambda m: f.get(m.group(1), ''), r.findtext('description'))
    print(f"\n**Phase 3: Completed filtering (rules).\n       Rule id: '{i}'\n       Level: '{lv}'\n       Description: '{desc}'")

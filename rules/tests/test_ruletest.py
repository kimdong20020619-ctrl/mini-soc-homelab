"""시험기의 시험. 실행: python -I -m unittest discover -s rules/tests"""
import contextlib, io, json, subprocess, sys, tempfile, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.dont_write_bytecode = True
import ruletest as rt

XML = (HERE.parent / 'local_rules.xml').read_text(encoding='utf-8')
SPEC = json.loads((HERE / 'cases.json').read_text(encoding='utf-8'))
LOGTEST = [sys.executable, '-X', 'utf8', '-I', str(HERE / 'fake_logtest.py')]


class T(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.o = Path(t.name); self.log = []
        for d in ('etc/rules', 'etc/decoders', 'etc/lists', 'ruleset/rules', 'ruleset/decoders'): (self.o / d).mkdir(parents=True)
        for f in ('ossec.conf', 'internal_options.conf', 'local_internal_options.conf', 'client.keys'): (self.o / 'etc' / f).write_text('x')
        self.live = self.o / 'etc/rules/local_rules.xml'; self.live.write_bytes(b'<group name="old,"></group>')
        for f, d in (('0575-win-base_rules.xml', 'windows_eventchannel'), ('0015-ossec_rules.xml', 'syscheck_new_entry')):
            (self.o / 'ruleset/rules' / f).write_text(f'<category>ossec</category>\n    <decoded_as>{d}</decoded_as>')

    say = lambda self, *a: self.log.append(' '.join(map(str, a)))
    def run_all(self, xml=XML, spec=SPEC): return rt.test_all(xml, spec, self.o, LOGTEST, self.say)

    def test_현재_룰은_통과하고_운영_파일은_그대로(self):
        before = self.live.read_bytes()
        self.assertEqual(self.run_all(), 0, '\n'.join(l for l in self.log if 'FAIL' in l))
        self.assertEqual(self.live.read_bytes(), before)

    def test_틀린_룰이면_실패(self):
        self.assertGreater(self.run_all(rt.mutate(XML, SPEC['mutants'][0])), 0)
        self.assertFalse(any('틀린 룰 |' in l for l in self.log))

    def test_약한_시험은_틀린_룰을_못_잡아_실패(self):
        weak = json.loads(json.dumps(SPEC))
        weak['mutants'][0].update(find='T1059.001 - Encoded', replace='T1059.001 - encoded')
        self.assertGreater(self.run_all(spec=weak), 0)

    def test_시험_입력이_없는_룰은_실패(self):
        new = XML.replace('</group>', '<rule id="100199" level="3"><if_sid>1</if_sid><description>x</description></rule></group>', 1)
        self.assertEqual(self.run_all(new), 3)

    def test_기본_룰_모양이_바뀌면_실패(self):
        (self.o / 'ruleset/rules/0015-ossec_rules.xml').write_text('<decoded_as>other</decoded_as>')
        self.assertEqual(self.run_all(), 1)

    def test_해석되지_않은_입력은_통과가_아님(self):
        self.assertIsNotNone(rt.judge({'not': '100101'}, None))

    def apply(self, known=None, results=()):
        r = iter(results); calls = []
        def ctl(w): calls.append(w); return next(r, True)
        return rt.apply_rules(XML, known if known is not None else [rt.sha(self.live.read_bytes())], self.o, ctl, self.say), calls

    def test_반영과_백업(self):
        old = self.live.read_bytes(); rc, calls = self.apply()
        self.assertEqual((rc, calls, self.live.read_bytes()), (0, ['check', 'restart'], XML.encode()))
        self.assertEqual([p.read_bytes() for p in (self.o / 'etc').glob('*.bak-*')], [old])

    def test_검사나_재시작이_실패하면_되돌림(self):
        # 검사에서 걸리면 서비스는 이전 룰로 계속 돌고 있으므로 재시작하지 않는다
        for res, want in (([False], ['check']), ([True, False], ['check', 'restart', 'restart'])):
            old = self.live.read_bytes(); rc, calls = self.apply(results=res)
            self.assertEqual((rc, self.live.read_bytes(), calls), (1, old, want))

    def test_서버에서_따로_고친_룰은_덮어쓰지_않음(self):
        old = self.live.read_bytes(); rc, calls = self.apply(known=['0' * 16])
        self.assertEqual((rc, calls, self.live.read_bytes()), (1, [], old))

    def test_커밋하지_않은_파일이_있으면_반영용으로_묶지_않음(self):
        root = self.o / 'repo'; here = root / 'rules/tests'; here.mkdir(parents=True)
        files = {'rules/local_rules.xml': XML, 'rules/tests/cases.json': json.dumps(SPEC), 'rules/tests/ruletest.py': '# 시험기\n'}
        for f, s in files.items(): (root / f).write_bytes(s.encode())
        git = lambda *a: subprocess.run(['git', '-C', str(root), '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', *a],
                                        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        git('init'); git('add', '.'); git('commit', '-m', 'x')
        self.addCleanup(setattr, rt, 'HERE', rt.HERE); self.addCleanup(setattr, rt, '__file__', rt.__file__)
        rt.HERE, rt.__file__ = here, str(here / 'ruletest.py')
        def pack(apply):
            with contextlib.redirect_stdout(io.StringIO()): return rt.pack(self.o / 'out.sh', apply)
        self.assertEqual(pack(True), 0)
        for f, s in files.items():
            with self.subTest(f):
                (root / f).write_bytes((s + '\n').encode())
                self.assertEqual((pack(True), pack(False)), (1, 0))   # 시험만 하는 것은 막지 않는다
                (root / f).write_bytes(s.replace('\n', '\r\n').encode())
                self.assertEqual(pack(True), 0)   # 줄 끝만 다른 것은 같은 파일로 본다
                (root / f).write_bytes(s.encode())

    def test_모양이_다른_룰_태그도_빠뜨리지_않음(self):
        for tag in ('<rule level="3" id="100199">', "<rule id='100199' level='3'>", '<rule  id="100199" level="3">'):
            with self.subTest(tag):
                new = XML.replace('</group>', tag + '<if_sid>1</if_sid><description>x</description></rule></group>', 1)
                self.assertTrue(rt.coverage(new, SPEC))

    def test_빈_틀린_룰과_알려진_한계는_시험으로_세지_않음(self):
        weak = json.loads(json.dumps(SPEC)); weak['mutants'][0]['fails'] = []
        self.assertTrue(rt.coverage(XML, weak))
        weak = json.loads(json.dumps(SPEC))
        for c in weak['cases']:
            if c.get('not') == '100101': c['known'] = True
        self.assertTrue(rt.coverage(XML, weak))

    def test_이미지_조건을_빼면_실패(self):
        for i, f in (('100101', '(?i)(powershell|pwsh)\\.exe$'), ('100102', '(?i)schtasks\\.exe$')):
            with self.subTest(i):
                self.assertGreater(self.run_all(rt.mutate(XML, {'rule': i, 'name': 'x', 'find': f, 'replace': '.'})), 0)

    def test_쓰기가_실패하면_백업_위치를_알리고_실패로_끝남(self):
        old = self.live.read_bytes(); real = Path.write_bytes
        self.addCleanup(setattr, Path, 'write_bytes', real)
        for times, msg in ((1, '이전 룰로 되돌림'), (9, '직접')):   # 새 룰 쓰기만 실패 / 되돌리기도 실패
            with self.subTest(times):
                n = []; self.log.clear(); real(self.live, old)
                def fail(p, b):
                    n.append(1)
                    if len(n) <= times: raise OSError('No space left on device')
                    return real(p, b)
                Path.write_bytes = fail
                try: rc = rt.apply_rules(XML, [rt.sha(old)], self.o, lambda w: True, self.say)
                finally: Path.write_bytes = real
                self.assertEqual(rc, 1)
                self.assertTrue(any('FAIL' in l and msg in l for l in self.log), self.log)
                self.assertEqual(any('FAIL' in l and 'bak-' in l for l in self.log), times == 9)

    def test_재시작이_예외여도_이전_룰로_남음(self):
        old = self.live.read_bytes()
        def ctl(w):
            if w == 'restart': raise subprocess.TimeoutExpired('systemctl', 300)
            return True
        self.assertEqual(rt.apply_rules(XML, [rt.sha(old)], self.o, ctl, self.say), 1)
        self.assertEqual(self.live.read_bytes(), old)
        self.assertTrue(any('직접 확인' in l for l in self.log))

    def test_재시작_명령이_실패하면_서비스가_살아_있어도_실패(self):
        def run(cmd, **k): return subprocess.CompletedProcess(cmd, 1 if 'restart' in cmd else 0)
        ctl = rt.make_ctl(self.o, run)
        self.assertEqual((ctl('check'), ctl('restart')), (True, False))

    def test_status는_가장_최근_시험을_본다(self):
        root = self.o / 'st'; res = root / 'audit/results'; res.mkdir(parents=True)
        here = root / 'rules/tests'; here.mkdir(parents=True)
        for f in ('rules/local_rules.xml', 'rules/tests/cases.json', 'rules/tests/ruletest.py'): (root / f).write_text('x')
        self.addCleanup(setattr, rt, 'HERE', rt.HERE); rt.HERE = here
        def status():
            with contextlib.redirect_stdout(io.StringIO()): return rt.status()
        (res / 'ruletest-20260101T000000Z.txt').write_text('PASSED ' + rt.key(here))
        self.assertEqual(status(), 0)
        (res / 'ruletest-20260102T000000Z.txt').write_text('SUMMARY | 룰 시험 실패 1건', encoding='utf-8')
        self.assertEqual(status(), 1)


if __name__ == '__main__': unittest.main()

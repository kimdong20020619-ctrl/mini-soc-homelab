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
        for res in ([False], [True, False]):
            old = self.live.read_bytes(); rc, _ = self.apply(results=res)
            self.assertEqual((rc, self.live.read_bytes()), (1, old))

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


if __name__ == '__main__': unittest.main()

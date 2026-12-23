# -*- coding: utf-8 -*-
"""check_isms.py 단위 시험 — 표준 라이브러리 unittest만 쓴다.

실행: python -I -m unittest discover -s isms/tools -v
"""
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from check_isms import (  # noqa: E402
    check_criteria_match, check_cross, check_links, check_public, check_summary,
    check_sync, check_verdicts, count_verdicts, github_slug, load_criteria, main,
    parse_table, split_ids,
)

FIX = HERE / "fixtures"

ASSESS_MD = """# 점검

| 항목 | 항목명 | 판정 | 근거 | 위험 |
|---|---|---|---|---|
| 1.1.1 | 경영진의 참여 | 이행 | [승인](a.md) | R-01 |
| 1.1.2 | 최고책임자의 지정 | 미이행 | 지정 기록이 확인되지 않음 | R-02 |

| 다른 | 표 |
|---|---|
| x | y |
"""


class CheckIsmsTest(unittest.TestCase):
    def test_parse_table_finds_exact_header(self):
        rows = parse_table(ASSESS_MD, "| 항목 | 항목명 | 판정 | 근거 | 위험 |")
        self.assertEqual(rows[0]["판정"], "이행")
        self.assertEqual(len(rows), 2)
        self.assertEqual(parse_table(ASSESS_MD, "| 없는 | 머리줄 |"), [])

    def test_anchor_korean_heading(self):
        self.assertEqual(github_slug("5.3 판정 규칙 (확정)"), "53-판정-규칙-확정")
        self.assertEqual(check_links(FIX / "links_ok.md", FIX), [])
        self.assertEqual(len(check_links(FIX / "links_bad.md", FIX)), 2)  # 없는 파일 1, 없는 앵커 1

    def test_load_criteria_skips_header(self):
        c = load_criteria(FIX / "criteria.tsv")  # 머리줄 + 3행, 3열
        self.assertEqual(c[0], ("1.1.1", "경영진의 참여"))
        self.assertEqual(len(c), 3)

    def test_split_ids(self):
        self.assertEqual(split_ids("R-01, R-04"), ["R-01", "R-04"])
        self.assertEqual(split_ids("-"), [])
        self.assertEqual(split_ids(""), [])

    def test_criteria_name_mismatch(self):
        errs = check_criteria_match([{"항목": "1.1.1", "항목명": "경영진 의 참여"}],
                                    [("1.1.1", "경영진의 참여")])
        self.assertEqual(len(errs), 1)

    def test_verdict_rules(self):
        errs = check_verdicts([
            {"항목": "2.4.1", "판정": "해당 없음", "근거": ""},
            {"항목": "2.6.1", "판정": "이행", "근거": "방화벽 정책 운영"},
            {"항목": "2.9.1", "판정": "양호", "근거": "[x](a.md)"},
        ])
        self.assertEqual(len(errs), 3)

    def test_sync_missing_both_ways(self):
        assess = [{"항목": "1.1.1", "판정": "미이행", "위험": "R-01"},
                  {"항목": "2.6.1", "판정": "이행", "위험": ""}]
        cap = [{"항목": "2.9.1", "처리": "조치", "참조": "M-09",
                "수용 사유·보완 통제": "-", "재검토일": "-"}]
        errs = check_sync(assess, cap, {"R-01"}, {"M-01"})
        self.assertEqual(len(errs), 3)  # 1.1.1 조치 없음, 2.9.1 결함 아님, M-09 없음

    def test_sync_accept_needs_fields(self):
        assess = [{"항목": "1.1.1", "판정": "미이행", "위험": ""}]
        cap = [{"항목": "1.1.1", "처리": "위험 수용", "참조": "M-01",
                "수용 사유·보완 통제": "-", "재검토일": "-"}]
        errs = check_sync(assess, cap, set(), {"M-01"})
        self.assertEqual(len(errs), 3)  # 위험 칸 빔, 참조 종류 불일치(⊂ 검사 생략), 사유·재검토일 없음(합쳐 1건)

    def test_sync_without_cap(self):
        assess = [{"항목": "1.1.1", "판정": "미이행", "위험": "R-01"},
                  {"항목": "1.2.1", "판정": "부분 이행", "위험": ""}]
        self.assertEqual(len(check_sync(assess, None, {"R-01"}, set())), 1)  # 04 없음: 1.2.1 위험 칸 빔만

    def test_cross(self):
        errs = check_cross([{"자산": "A-01"}],
                           [{"위험": "R-01", "자산": "A-02", "처리": "감소", "대책": "-"}],
                           [{"항목": "2.3.1", "적용": "미적용"}],
                           [{"대책": "M-01", "관련 위험": "R-09"}],
                           [{"항목": "2.3.1", "판정": "미이행", "위험": "R-01"}])
        self.assertEqual(len(errs), 4)  # A-02 없음, 감소인데 대책 없음, R-09 없음, 미적용↔해당 없음 불일치

    def test_cross_unreferenced_risk_and_no_plan(self):
        risks = [{"위험": "R-01", "자산": "A-01", "처리": "감소", "대책": "-"},
                 {"위험": "R-02", "자산": "A-01", "처리": "수용", "대책": "-"}]
        assess = [{"항목": "1.1.1", "판정": "미이행", "위험": "R-01"}]
        # R-02 미참조만(02b 없어 대책 검사 건너뜀)
        self.assertEqual(len(check_cross([{"자산": "A-01"}], risks, [], [], assess)), 1)

    def test_count_verdicts(self):
        c = count_verdicts([{"항목": "1.1.1", "판정": "미이행"},
                            {"항목": "2.6.1", "판정": "이행"},
                            {"항목": "2.6.2", "판정": "이행"}])
        self.assertEqual(c["이행"], {"1장": 0, "2장": 2, "합계": 2})
        self.assertEqual(c["해당 없음"], {"1장": 0, "2장": 0, "합계": 0})

    def test_summary(self):
        counts = count_verdicts([{"항목": "1.1.1", "판정": "이행"}])
        ok = [{"판정": "이행", "1장": "1", "2장": "0", "합계": "1"},
              {"판정": "부분 이행", "1장": "0", "2장": "0", "합계": "0"},
              {"판정": "미이행", "1장": "0", "2장": "0", "합계": "0"},
              {"판정": "해당 없음", "1장": "0", "2장": "0", "합계": "0"},
              {"판정": "합계", "1장": "1", "2장": "0", "합계": "1"}]
        self.assertEqual(check_summary(ok, counts), [])
        ok[0]["합계"] = "2"
        self.assertGreaterEqual(len(check_summary(ok, counts)), 1)

    def test_public_ip_and_email(self):
        # 사설·NAT 주소와 버전 문자열은 통과, 8.8.8.8·이메일·휴대전화·금지어는 오류
        self.assertEqual(len(check_public([FIX / "public.md"], ["홍길동"])), 4)

    def test_main_skips_tools_and_missing(self):
        # fixtures/repo/: isms/00-scope.md(정상), isms/tools/bad.md(깨진 링크) — tools는 검사 제외
        self.assertEqual(main(["--root", str(FIX / "repo")]), 0)
        self.assertEqual(main(["--root", str(FIX / "repo"), "--require-all"]), 1)

    # ---- 전체 재검증(2026-12-23)에서 찾은 "검사가 조용히 통과"하던 경우 ----
    def _repo(self, tmp, name, text):
        isms = Path(tmp) / "isms"
        isms.mkdir()
        (isms / name).write_text(text, encoding="utf-8")
        return ["--root", tmp]

    def test_main_reports_unrecognized_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = self._repo(tmp, "02-risk-assessment.md", "| 위험번호 | 자산 |\n|---|---|\n| R-01 | A-01 |\n")
            self.assertEqual(main(args), 1)

    def test_cross_applic_measure_missing(self):
        errs = check_cross([], [], [{"항목": "2.6.1", "적용": "적용", "대책": "M-01, M-99"}],
                           [{"대책": "M-01", "관련 위험": "-"}], [])
        self.assertEqual(len(errs), 1)
        self.assertIn("M-99", errs[0])

    def test_cross_risk_measure_link_one_way(self):
        risks = [{"위험": "R-01", "자산": "", "처리": "감소", "대책": "M-01"},
                 {"위험": "R-02", "자산": "", "처리": "수용", "대책": "-"}]
        plan = [{"대책": "M-01", "관련 위험": "R-02"}]
        self.assertEqual(len(check_cross([], risks, [], plan, [])), 2)  # R-01→M-01, M-01→R-02 각각 한쪽만

    def test_cross_duplicate_ids(self):
        errs = check_cross([{"자산": "A-01"}, {"자산": "A-01"}], [], [], [], [])
        self.assertEqual(len(errs), 1)

    def test_public_ip_leading_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "a.md"
            p.write_text("8.8.08.8", encoding="utf-8")
            self.assertEqual(len(check_public([p], [])), 1)

    def test_public_forbidden_ignores_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "a.md"
            p.write_text("C:/Users/HongGD", encoding="utf-8")
            self.assertEqual(len(check_public([p], ["honggd"])), 1)


if __name__ == "__main__":
    unittest.main()

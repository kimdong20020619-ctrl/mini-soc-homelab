# 홈랩 ISMS 관리체계 수립·자가점검 실행 계획

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 홈랩을 1인 가상 조직으로 놓고 ISMS 인증기준 80개(1장 16 + 2장 64)를 기준으로 범위·자산·법규·위험평가·보호대책·정책·관리체계 점검·시정조치 문서를 만들고, 모든 판정을 레포 안 증적에 연결한다.

**Architecture:** 문서는 새 폴더 `isms/`의 마크다운이다. 문서 사이의 정합성(링크, 원문 항목명, 판정 값, 결함↔조치↔위험↔대책 번호, 요약 개수, 공개 정보)은 표준 라이브러리만 쓰는 검사 스크립트 `isms/tools/check_isms.py`가 기계적으로 확인하고, 그 스크립트는 `unittest`로 시험한다. 내용 판단은 agy 교차 검토와 사용자 확인 두 번으로 검증한다.

**Tech Stack:** Markdown, Python 3 표준 라이브러리(`unittest`, `re`, `hashlib`, `pathlib`), `pdftotext`(ucrt64, 원문 항목 추출), agy CLI(교차 검토)

**Spec:** `docs/superpowers/specs/2026-12-20-isms-self-assessment-design.md`

## Global Constraints

- 기준: 「정보보호 및 개인정보보호 관리체계 인증기준 안내서」 공공데이터포털 15105394(20231130판). ISMS 80개 = 1장 16 + 2장 64. 3장은 인증 유형상 미적용.
- 원문 PDF는 레포 밖 `%USERPROFILE%\homelab-iso\isms\`에 둔다. 레포에는 판본·SHA-256과 추출한 항목 번호·항목명 목록만 둔다.
- 판정 값은 정확히 네 가지: `이행`, `부분 이행`, `미이행`, `해당 없음`.
- 이행 = 문서·절차 + 수립 후 실제 실행 기록 1회 이상 + 범위 안 대상 자산 전부 적용. 새로 쓴 정책·지침에만 기대면 `부분 이행`.
- 해당 없음 = 업무·대상 자체가 범위에 없음. 대상이 있는데 통제가 없으면 미이행. 사유 필수.
- 겸직 결함은 분리·독립성이 핵심인 통제(직무 분리, 점검 독립성)에만. 승인 기록이 핵심인 통제는 운영자 겸 경영진 승인 기록이 있으면 충족 + 겸직 사실 기재.
- 법적 지위: 개인이 운영하는 비영리·비공개 학습 환경. 사업자 가정 조항은 참고 열, 판정에 쓰지 않음.
- 번호 체계: 자산 `A-01`, 위험 `R-01`, 보호대책 `M-01`, 결함 `D-01`(두 자리, 1부터).
- 개인정보(실명·이메일·연락처)와 공인 IP 금지. 사설 IP(10.10.10.0/24, 192.168.56.0/24)와 VirtualBox NAT 주소(10.0.2.15)는 허용. 역할명은 "운영자".
- 인증기준 원문 문장을 길게 옮기지 않는다(항목 번호·항목명은 그대로, 요구사항은 짧게 요약).
- 문서 UTF-8(BOM 없음), 줄바꿈 LF. 커밋·푸시는 사용자가 한다: 각 Task 끝에 `git add`까지 하고 GitHub Desktop Summary 한 줄을 준다.
- VM은 켜지 않는다. 자산 값은 `docs/` 구축 기록·`firewall/`·`audit/` 결과 파일에서 가져오고, 거기 없는 값은 "미확인"으로 쓴다.
- 자기 작업 검증에 서브에이전트를 쓰지 않는다. 내용 검토는 agy로 한다(번들 UTF-8 확인 후 `agy -p … --mode plan --print-timeout 600s`).
- 작업 폴더(git 제외): `.superpowers/sdd/2026-12-20-isms-self-assessment/`. 진행 기록 `progress.md`(첫 줄 `# SDD ledger — plan: docs/superpowers/plans/2026-12-20-isms-self-assessment.md`), agy 번들·결과 `agy-<대상>-r<N>-bundle.txt`/`-out.txt`(대상: risk·assess·final 등). 설계 단계 파일은 `.superpowers/sdd/2026-12-20-isms/`에 그대로 둔다.
- 매 Task 끝: 진행 기록에 `Task N: complete — <요약>` 한 줄, 계획과 달리 한 것은 `Task N: Ruling: <무엇> — <왜> — <틀리면 비용>`.
- 문서를 고친 뒤(agy 반영·사용자 확인 반영 포함)에는 반드시 `python -I isms/tools/check_isms.py`를 다시 돌려 종료 0을 확인한다.

## Review Focus

1. **증적 링크가 존재하지만 내용이 판정을 뒷받침하지 않는 경우** — 링크 검사는 통과해도 "이행" 근거가 엉뚱한 파일이면 거짓 이행이다. 기대: agy 검토(Task 8)가 이행 판정 전부를 근거 파일과 대조해 보고한다.
2. **절(앵커) 링크의 대상 제목이 바뀌거나 한글·괄호·점이 섞인 경우** — GitHub 앵커 규칙과 다르게 만들면 GitHub에서 깨진다. 기대: `check_links`가 GitHub 방식 슬러그로 대조한다(Task 1 테스트 `test_anchor_korean_heading`).
3. **원문 항목명의 띄어쓰기·가운뎃점(·)·괄호 차이** — 눈으로는 같아 보여도 다르다. 기대: `check_criteria_match`가 글자 단위로 다르면 실패한다(Task 1 테스트 `test_criteria_name_mismatch`).
4. **결함은 있는데 조치 계획에 없거나, 조치 계획이 없는 결함·없는 대책 번호를 참조하는 경우** — 기대: `check_sync`가 양방향으로 실패한다(Task 1 테스트 `test_sync_missing_both_ways`).
5. **공개 레포에 이메일·실명·공인 IP가 섞이는 경우**(예: 자산 목록에 노트북 사용자명, 로그 예시의 공인 DNS 주소) — 기대: `check_public`이 실패하고, 사설·NAT 주소는 통과한다(Task 1 테스트 `test_public_ip_and_email`).

---

## 파일 구조

| 파일 | 책임 |
|---|---|
| `isms/tools/check_isms.py` | 문서 정합성 검사(CLI + 함수) |
| `isms/tools/test_check_isms.py` | 검사 스크립트 단위 시험 |
| `isms/tools/fixtures/` | 시험용 작은 마크다운·TSV |
| `isms/criteria-isms-80.tsv` | 원문에서 추출한 `번호\t항목명\t분야` 80행 + 머리줄 |
| `isms/00-scope.md` | 범위·조직·역할·ISMS 선택 근거·원문 판본/해시 |
| `isms/00-legal-requirements.md` | 법적 요구사항 목록과 준수 검토 |
| `isms/01-asset-inventory.md` | 자산 목록(A-번호) |
| `isms/02-risk-assessment.md` | 방법론·DoA·위험 목록(R-번호) |
| `isms/02b-protection-measures.md` | 80개 적용 여부 + 보호대책 구현 계획(M-번호) |
| `isms/policies/00-information-security-policy.md` | 최상위 정책 + 관리체계 운영 절차 + 2장 분야↔지침 대응표 |
| `isms/policies/NN-*.md` | 지침 5~6개 |
| `isms/03-self-assessment.md` | 80개 관리체계 점검표 |
| `isms/04-corrective-action-plan.md` | 결함 시정조치 계획(D-번호) |
| `isms/README.md` | 목차·요약 개수·한계 |

표 머리줄(검사 스크립트가 이 문자열로 표를 찾는다 — 정확히 이대로):

- 자산: `| 자산 | 분류 | 이름 | 위치 | 운영체제·버전 | 용도 | 담당 | C | I | A | 중요도 |`
- 위험: `| 위험 | 자산 | 위협 | 취약성 | 자산 중요도 | 위협 수준 | 취약성 수준 | 위험도 | DoA 초과 | 처리 | 대책 |`
- 적용 여부: `| 항목 | 항목명 | 적용 | 사유 | 대책 |`
- 구현 계획: `| 대책 | 내용 | 관련 위험 | 담당 | 일정 | 상태 |`
- 점검표: `| 항목 | 항목명 | 판정 | 근거 | 위험 |`
- 시정조치: `| 결함 | 항목 | 판정 | 내용 | 처리 | 참조 | 수용 사유·보완 통제 | 재검토일 | 우선순위 | 목표일 | 상태 |`

번호 칸에 여러 번호가 들어가면 `, `(쉼표+공백)로 구분한다(예: `R-01, R-04`). 빈 칸은 `-`.
- README 요약: `| 판정 | 1장 | 2장 | 합계 |`

---

### Task 1: 정합성 검사 스크립트

**Files:**
- Create: `isms/tools/check_isms.py`, `isms/tools/test_check_isms.py`, `isms/tools/fixtures/*`

**Interfaces:**
- Produces (모두 `check_isms.py`):
  - `parse_table(md_text: str, header: str) -> list[dict[str, str]]` — `header`와 정확히 같은 머리줄의 표를 찾아 행을 dict로. 셀 앞뒤 공백 제거. 표가 없으면 `[]`.
  - `github_slug(heading: str) -> str` — GitHub 앵커 규칙: 소문자화, 영숫자·한글·`-`·`_`·공백 외 제거, 공백→`-`.
  - `check_links(md_path: Path, repo_root: Path) -> list[str]` — 상대 링크 대상 존재, `#앵커`가 대상 파일 제목 슬러그와 일치. 외부 `http(s)` 링크는 건너뜀.
  - `load_criteria(tsv_path: Path) -> list[tuple[str, str]]` — 첫 줄(머리줄 `번호\t항목명\t분야`)을 건너뛰고 1·2열만 `(번호, 항목명)`으로. 3열(분야)은 무시.
  - `split_ids(cell: str) -> list[str]` — `"R-01, R-04"` → `["R-01","R-04"]`, `"-"`·빈 칸 → `[]`.
  - `check_criteria_match(rows: list[dict], criteria: list[tuple[str, str]]) -> list[str]` — `항목`·`항목명` 열이 원문과 순서·글자 모두 일치.
  - `check_verdicts(rows: list[dict]) -> list[str]` — 판정 값 4종, `해당 없음`은 근거 비어 있으면 실패, `이행`은 근거에 마크다운 링크가 1개 이상 없으면 실패.
  - `check_sync(assess: list[dict], cap: list[dict] | None, risk_ids: set[str], measure_ids: set[str]) -> list[str]` — `cap is None`(04 없음)이면 ②만 검사한다. ① 점검표의 `미이행`·`부분 이행` 항목 집합 = 시정조치 `항목` 집합(양방향) ② 점검표 결함 행의 `위험` 칸이 비어 있으면 오류, `위험`의 번호 ⊂ risk_ids ③ 시정조치 `처리`=`조치`이면 `참조`는 M-번호만(1개 이상, ⊂ measure_ids), `위험 수용`이면 R-번호만(1개 이상, ⊂ risk_ids)이고 `수용 사유·보완 통제`·`재검토일`이 `-`가 아님. 오류 세는 법: "참조 종류·개수가 처리와 맞지 않음"이 1건이고 이때는 ⊂ 검사를 하지 않는다. 종류가 맞으면 없는 번호마다 1건. `수용 사유·보완 통제`나 `재검토일` 중 하나라도 `-`이면 합쳐서 1건.
  - `check_cross(assets: list[dict], risks: list[dict], applic: list[dict], plan: list[dict], assess: list[dict]) -> list[str]` — 위험 `자산` ⊂ 자산 번호, 위험 `대책` ⊂ 구현 계획 `대책` 번호, 구현 계획 `관련 위험` ⊂ 위험 번호, 처리=`감소`인 위험은 `대책`이 1개 이상(구현 계획 목록이 비어 있지 않을 때만 — 02b가 아직 없으면 건너뜀), 위험 번호마다 점검표 `위험` 칸 어딘가에 한 번 이상 나옴(점검표가 있을 때만 — 설계 5.4 "위험 번호 = 자가점검표 참조 번호"), 적용 여부 `미적용` 항목 집합 = 점검표 `해당 없음` 항목 집합. 인자 중 빈 목록(문서 없음)이 있으면 그 문서가 필요한 검사만 건너뛴다.
  - `check_summary(readme_rows: list[dict], counts: dict) -> list[str]` — README 요약 표의 판정 4행(+`합계` 행은 열 합과 비교)을 `count_verdicts` 결과와 비교. 0건 판정도 4종 모두 키로 존재한다.
  - `count_verdicts(rows: list[dict]) -> dict[str, dict[str, int]]` — `{판정: {"1장": n, "2장": n, "합계": n}}`, 판정 4종 모두 키(0 포함), 항목 번호 첫 글자로 장 구분.
  - `load_forbidden() -> list[str]` — 금지어(실명·계정명)를 **레포 밖** 파일 `Path.home() / "homelab-iso" / "isms" / "forbidden.txt"`(한 줄 한 단어; 환경 변수 `ISMS_FORBIDDEN_FILE`이 있으면 그 경로. **코드에 사용자 폴더 이름을 쓰지 않는다**)에서 읽는다. 파일이 없으면 `[]`과 경고 1줄. **금지어를 코드·픽스처에 쓰지 않는다**(쓰면 그 자체가 공개 레포 유출).
  - `check_public(paths: list[Path], forbidden: list[str]) -> list[str]` — 이메일 패턴, 휴대전화 패턴(`01[0-9]-?\d{3,4}-?\d{4}`), 금지어, 공인 IPv4(사설 10/8·172.16/12·192.168/16, 127/8, 0.0.0.0, 그리고 버전 문자열처럼 IP 형태가 아닌 맥락은 제외 — 앞뒤가 숫자·점이 아닌 정확히 4옥텟이고 각 옥텟 ≤255인 것만 IP로 본다).
  - `main(argv: list[str]) -> int` — `--root <경로>`(기본: 스크립트 기준 두 단계 위 = 레포 루트) 기준 `isms/`의 `.md` 파일(단 `isms/tools/` 아래 전체 제외)과 레포 `README.md`에 대해: 모든 파일 `check_links`·`check_public`; `02b`가 있으면 적용 여부 표 `check_criteria_match`; `03`이 있으면 `check_criteria_match`·`check_verdicts`; `03`과 `04`가 둘 다 있으면 `check_sync`(04가 없으면 ②만 — 결함 행 `위험` 칸 검사); 있는 문서끼리 `check_cross`; `isms/README.md`와 `03`이 있으면 `check_summary`. 없는 문서는 "건너뜀"으로 표시. 오류 0이면 0, 아니면 1. `--require-all`이면 다음이 없을 때 오류: `00-scope.md`, `00-legal-requirements.md`, `01-asset-inventory.md`, `02-risk-assessment.md`, `02b-protection-measures.md`, `03-self-assessment.md`, `04-corrective-action-plan.md`, `README.md`, `criteria-isms-80.tsv`, `policies/00-information-security-policy.md`, 그리고 `policies/`의 다른 `.md` 5개 이상.

- [ ] **Step 1: 실패하는 시험 작성** — `isms/tools/test_check_isms.py`(`unittest`), 픽스처는 `fixtures/`에 작은 파일로:
  오류 개수 규칙: **행 하나가 규칙 하나를 어기면 오류 1건**(같은 행이 규칙 둘을 어기면 2건). 아래 기대 개수는 이 규칙으로 센 값이다.

```python
def test_parse_table_finds_exact_header(self):
    rows = parse_table(md, "| 항목 | 항목명 | 판정 | 근거 | 위험 |")
    self.assertEqual(rows[0]["판정"], "이행"); self.assertEqual(len(rows), 2)
def test_anchor_korean_heading(self):
    self.assertEqual(github_slug("5.3 판정 규칙 (확정)"), "53-판정-규칙-확정")
    self.assertEqual(check_links(FIX/"links_ok.md", FIX), [])
    self.assertEqual(len(check_links(FIX/"links_bad.md", FIX)), 2)  # 없는 파일 1, 없는 앵커 1
def test_load_criteria_skips_header(self):
    c = load_criteria(FIX/"criteria.tsv")   # 머리줄 + 3행, 3열
    self.assertEqual(c[0], ("1.1.1","경영진의 참여")); self.assertEqual(len(c), 3)
def test_split_ids(self):
    self.assertEqual(split_ids("R-01, R-04"), ["R-01","R-04"]); self.assertEqual(split_ids("-"), [])
def test_criteria_name_mismatch(self):
    errs = check_criteria_match([{"항목":"1.1.1","항목명":"경영진 의 참여"}], [("1.1.1","경영진의 참여")])
    self.assertEqual(len(errs), 1)
def test_verdict_rules(self):
    errs = check_verdicts([{"항목":"2.4.1","판정":"해당 없음","근거":""},
                           {"항목":"2.6.1","판정":"이행","근거":"방화벽 정책 운영"},
                           {"항목":"2.9.1","판정":"양호","근거":"[x](a.md)"}])
    self.assertEqual(len(errs), 3)
def test_sync_missing_both_ways(self):
    assess=[{"항목":"1.1.1","판정":"미이행","위험":"R-01"},{"항목":"2.6.1","판정":"이행","위험":""}]
    cap=[{"항목":"2.9.1","처리":"조치","참조":"M-09","수용 사유·보완 통제":"-","재검토일":"-"}]
    errs = check_sync(assess, cap, {"R-01"}, {"M-01"})
    self.assertEqual(len(errs), 3)  # 1.1.1 조치 없음, 2.9.1 결함 아님, M-09 없음
def test_sync_accept_needs_fields(self):
    assess=[{"항목":"1.1.1","판정":"미이행","위험":""}]
    cap=[{"항목":"1.1.1","처리":"위험 수용","참조":"M-01","수용 사유·보완 통제":"-","재검토일":"-"}]
    errs = check_sync(assess, cap, set(), {"M-01"})
    self.assertEqual(len(errs), 3)  # 위험 칸 빔, 참조 종류 불일치(⊂ 검사 생략), 사유·재검토일 없음(합쳐 1건)
def test_sync_without_cap(self):
    assess=[{"항목":"1.1.1","판정":"미이행","위험":"R-01"},{"항목":"1.2.1","판정":"부분 이행","위험":""}]
    self.assertEqual(len(check_sync(assess, None, {"R-01"}, set())), 1)  # 04 없음: 1.2.1 위험 칸 빔만
def test_cross(self):
    errs = check_cross([{"자산":"A-01"}], [{"위험":"R-01","자산":"A-02","처리":"감소","대책":"-"}],
                       [{"항목":"2.3.1","적용":"미적용"}], [{"대책":"M-01","관련 위험":"R-09"}],
                       [{"항목":"2.3.1","판정":"미이행","위험":"R-01"}])
    self.assertEqual(len(errs), 4)  # A-02 없음, 감소인데 대책 없음, R-09 없음, 미적용↔해당 없음 불일치
def test_cross_unreferenced_risk_and_no_plan(self):
    risks=[{"위험":"R-01","자산":"A-01","처리":"감소","대책":"-"},{"위험":"R-02","자산":"A-01","처리":"수용","대책":"-"}]
    assess=[{"항목":"1.1.1","판정":"미이행","위험":"R-01"}]
    self.assertEqual(len(check_cross([{"자산":"A-01"}], risks, [], [], assess)), 1)  # R-02 미참조만(02b 없어 대책 검사 건너뜀)
def test_summary(self):
    counts = count_verdicts([{"항목":"1.1.1","판정":"이행"}])
    ok = [{"판정":"이행","1장":"1","2장":"0","합계":"1"},{"판정":"부분 이행","1장":"0","2장":"0","합계":"0"},
          {"판정":"미이행","1장":"0","2장":"0","합계":"0"},{"판정":"해당 없음","1장":"0","2장":"0","합계":"0"},
          {"판정":"합계","1장":"1","2장":"0","합계":"1"}]
    self.assertEqual(check_summary(ok, counts), [])
    ok[0]["합계"]="2"; self.assertGreaterEqual(len(check_summary(ok, counts)), 1)
def test_count_verdicts(self):
    c = count_verdicts([{"항목":"1.1.1","판정":"미이행"},{"항목":"2.6.1","판정":"이행"},{"항목":"2.6.2","판정":"이행"}])
    self.assertEqual(c["이행"], {"1장":0,"2장":2,"합계":2})
def test_public_ip_and_email(self):
    # fixture: 10.10.10.20, 192.168.56.10, 10.0.2.15, "Wazuh 4.14.11", 8.8.8.8, user@example.com, 010-0000-0000, "홍길동"
    self.assertEqual(len(check_public([FIX/"public.md"], ["홍길동"])), 4)
def test_main_skips_tools_and_missing(self):
    # fixtures/repo/: isms/00-scope.md(정상), isms/tools/bad.md(깨진 링크) — tools는 검사 제외
    self.assertEqual(main(["--root", str(FIX/"repo")]), 0)
    self.assertEqual(main(["--root", str(FIX/"repo"), "--require-all"]), 1)
```

- [ ] **Step 2: 실패 확인**
Run: `python -I -m unittest discover -s isms/tools -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'check_isms'`(또는 ImportError)

- [ ] **Step 3: `isms/tools/check_isms.py` 구현** — 위 Interfaces 시그니처대로. 시험 파일은 `sys.path.insert(0, 스크립트 폴더)`로 임포트한다.

- [ ] **Step 4: 통과 확인**
Run: `python -I -m unittest discover -s isms/tools -v`
Expected: `Ran 15 tests … OK`
Run: `python -I isms/tools/check_isms.py`
Expected: 종료 코드 0, 모든 문서 "건너뜀"

- [ ] **Step 5: 스테이징** — `git add isms/tools/`, Summary: `ISMS 자가점검 정합성 검사 스크립트 - 링크·원문 항목명·판정·문서 간 번호·공개 정보 검사, 시험 15개`
  스테이징 전 `git diff --cached`에 금지어 파일 내용이나 실제 실명이 없는지 확인한다(픽스처는 `홍길동`·`example.com`·`010-0000-0000`만).

---

### Task 2: 범위 정의서와 법적 요구사항

**Files:**
- Create: `isms/00-scope.md`, `isms/00-legal-requirements.md`

**Interfaces:**
- Produces: 범위 안 자산 경계(Task 3이 따름), 법적 검토 결과(Task 4 위험·Task 6 1.4.1 근거)

- [ ] **Step 1: `00-scope.md` 작성** — 절: 1 인증 범위(서비스·망 2개·VM 4대·운영 노트북=관리 단말 겸 VirtualBox 호스트·물리 위치는 "운영자 거주지 1곳"까지만), 2 조직과 역할(운영자 1명 겸직 표: 최고책임자·담당자·시스템 관리자·경영진), 3 적용 기준(판본·SHA-256은 Task 5 후 채움 — 그 전에는 "원문 수령 대기"), 4 ISMS 유형 선택 근거(개인정보 처리 여부 검토 표: 웹 서비스 / 운영자 계정 / Wazuh·nginx·방화벽 로그의 사설 IP·계정명 — 각각 판단과 근거 파일), 5 범위 제외(3장, 이유 한 줄), 6 법적 지위(개인·비영리·비공개 학습 환경).
- [ ] **Step 2: `00-legal-requirements.md` 작성** — 표 `| 법령 | 관련 조항 | 적용 여부 | 판단 근거 | 사업자라면(참고) |`. 최소: 정보통신망법, 개인정보 보호법, 정보통신기반 보호법, 전자금융거래법(해당 없음 확인용), 소프트웨어 라이선스(Windows 평가판 사용 조건 — 근거 `audit/pc/pc-management-procedure.md`). 조항 문구는 국가법령정보센터 원문으로 확인하고 확인 URL을 단다. 확인 못 한 조항은 "원문 미확인".
- [ ] **Step 3: 검사**
Run: `python -I isms/tools/check_isms.py`
Expected: 종료 0(두 문서 링크·공개 정보 통과)
- [ ] **Step 4: 스테이징** — Summary: `ISMS 범위 정의서·법적 요구사항 검토 - 1인 겸직 조직, ISMS 유형 선택 근거(개인정보 처리 검토)`

---

### Task 3: 자산 목록

**Files:**
- Create: `isms/01-asset-inventory.md`

**Interfaces:**
- Consumes: Task 2 범위 경계
- Produces: 자산 표(머리줄은 파일 구조 절), `A-01`… 번호. 마지막 자산은 분류 `조직·관리체계 공통`.

- [ ] **Step 1: 작성** — 절: 1 분류 기준, 2 중요도 산정(C·I·A 각 1~3, 합계 → 상 7~9 / 중 5~6 / 하 3~4; 기준 근거 한 줄씩), 3 자산 표. 자산 최소: target-web, win11-target, wazuh-server, fw-opnsense, 운영 노트북(관리 단말 겸 하이퍼바이저), 업무망·관리망(네트워크), 정보 자산(탐지 룰 `rules/local_rules.xml`, 방화벽 설정, Wazuh 경보·아카이브 로그, VM 스냅샷), 조직·관리체계 공통 1건(중요도 = 범위 안 최고 등급). 각 행의 값 출처를 표 아래 각주나 `용도` 칸 링크로 단다(`docs/01-setup.md`, `docs/05-win11-target-setup.md`, `firewall/policy.md` 등). 출처에 없는 값은 `미확인`.
- [ ] **Step 2: 검사**
Run: `python -I isms/tools/check_isms.py`
Expected: 종료 0
- [ ] **Step 3: 스테이징** — Summary: `ISMS 자산 목록 - 자산 N개(조직 공통 포함), CIA 중요도 산정 기준`

---

### Task 4: 위험평가 + 사용자 확인 1

**Files:**
- Create: `isms/02-risk-assessment.md`

**Interfaces:**
- Consumes: Task 3 `A-` 번호
- Produces: 위험 표, `R-01`… 번호, DoA 값. Task 6이 `대책` 열(M-번호)을 채운다 — 이 Task에서는 `대책` 칸을 `-`로 둔다.

- [ ] **Step 1: 작성** — 절: 1 방법론(위험도 = 자산 중요도(1~3) × 위협 수준(1~3) × 취약성 수준(1~3), 1~27; 척도 근거), 2 DoA(제안값과 근거), 3 위협 목록, 4 위험 표, 5 처리 방식 요약(감소·수용·전가·회피 개수). 취약성 입력은 반드시 포함: 서버·PC 점검 잔여 위험(`audit/server-audit-report.md`, `audit/pc-audit-report.md`의 잔여 위험 절), 방화벽 시험(`firewall/tests.md`), 탐지 미탐(`detections/atomic-revalidation-2026-12.md`), 미점검 자산(Wazuh·OPNsense·노트북), 운영 노트북의 개인·업무 용도 혼용, target-web NTP 차단(`firewall/policy.md`), win11 평가판 만료 2027-03-16(`audit/pc/pc-management-procedure.md`), 겸직·백업 복구 절차 부재·물리 위치. 각 위험의 취약성 칸에 근거 링크.
- [ ] **Step 2: 검사**
Run: `python -I isms/tools/check_isms.py`
Expected: 종료 0
- [ ] **Step 3: agy 검토** — 번들: 검토 요청 + `02-risk-assessment.md` + `01-asset-inventory.md` + 근거 파일. 요청: 근거 없는 수준 산정, 빠진 위험(특히 관리적·물리적), DoA·처리 방식의 일관성, 링크 근거가 주장을 뒷받침하는지. 지적 반영 → 새 지적 없을 때까지 반복. 결과 파일: 작업 폴더의 `agy-risk-rN-out.txt`
- [ ] **Step 4: 사용자 확인 1** — DoA 값과 DoA 초과 위험의 처리 방식(감소/수용/전가/회피)을 표로 제시하고 확인받는다. 바뀐 값은 문서에 반영하고 "사용자 확인 YYYY-MM-DD"를 적는다.
- [ ] **Step 5: 스테이징** — Summary: `ISMS 위험평가 - 위험 N건, DoA X, agy 검토 N회, 처리 방식 사용자 확인`

---

### Task 5: 원문 수령과 항목 목록 추출 (게이트: 원문 PDF)

**Files:**
- Create: `isms/criteria-isms-80.tsv`
- Modify: `isms/00-scope.md`(3절 판본·해시)

**Interfaces:**
- Produces: `criteria-isms-80.tsv` — 머리줄 `번호\t항목명\t분야`, 80행, 1.1.1부터 원문 순서. Task 6·8이 `load_criteria`로 쓴다.

- [ ] **Step 1: 원문 확인** — `%USERPROFILE%\homelab-iso\isms\`에 PDF가 없으면 사용자에게 받아 달라고 하고 이 Task에서 멈춘다(Task 1~4는 끝난 상태로 둔다).
- [ ] **Step 2: 해시와 판본 기록** — `certutil -hashfile <pdf> SHA256` 결과와 표지 판본(연월)을 `00-scope.md` 3절에 쓴다.
- [ ] **Step 3: 추출** — `pdftotext -layout`로 텍스트를 레포 밖 스크래치에 뽑고, 인증기준 목록 표에서 1.x.x·2.x.x 번호와 항목명을 뽑아 TSV로 저장한다. 분야 열은 원문 분야명(예: `1.1 관리체계 기반 마련`).
- [ ] **Step 4: 검증**
Run: `python -I -c "import sys;sys.path.insert(0,'isms/tools');from check_isms import load_criteria as L;c=L(__import__('pathlib').Path('isms/criteria-isms-80.tsv'));print(len(c),sum(n.startswith('1.') for n,_ in c),sum(n.startswith('2.') for n,_ in c),len({n for n,_ in c}))"`
Expected: `80 16 64 80`
그리고 원문 PDF의 목록 쪽을 눈으로 대조해 무작위 10개 항목명이 글자까지 같은지 확인하고, 대조한 항목 번호를 `00-scope.md` 3절에 적는다. 개수가 다르면 원문을 기준으로 하고 설계와 다르다는 사실을 범위 정의서와 진행 기록에 Ruling으로 남긴다.
- [ ] **Step 5: 스테이징** — Summary: `ISMS 인증기준 원문 항목 목록 - 80개(1장 16·2장 64) 추출, 원문 판본·SHA-256 기록`

---

### Task 6: 보호대책 명세

**Files:**
- Create: `isms/02b-protection-measures.md`
- Modify: `isms/02-risk-assessment.md`(`대책` 열)

**Interfaces:**
- Consumes: `criteria-isms-80.tsv`, `R-` 번호
- Produces: 적용 여부 표 80행, 구현 계획 표 `M-01`…. Task 7 지침과 Task 9 시정조치가 M-번호를 참조.

- [ ] **Step 1: 작성** — 적용 여부 표 80행(`적용`: `적용`/`미적용`, 미적용은 사유 = 업무·대상 부재만). 구현 계획 표: 위험 처리 방식이 `감소`인 위험마다 대책, 담당 `운영자`, 일정, 상태(`계획`/`구현됨` — 구현됨은 기존 산출물 링크).
- [ ] **Step 2: 검사 연결** — `check_isms.py main()`에 적용 여부 표를 `check_criteria_match`로 대조하는 호출이 있는지 확인(Task 1에서 문서가 있으면 돌도록 구현됨).
Run: `python -I isms/tools/check_isms.py`
Expected: 종료 0
- [ ] **Step 3: 스테이징** — Summary: `ISMS 보호대책 명세 - 80개 적용 여부, 구현 계획 M-N건`

---

### Task 7: 정책·지침

**Files:**
- Create: `isms/policies/00-information-security-policy.md`, `isms/policies/01-…md` ~ `06-…md`(5~6개)

**Interfaces:**
- Consumes: 2장 분야명(`criteria-isms-80.tsv`), M-번호
- Produces: 지침 파일과 절 제목(Task 8 근거 링크의 앵커 대상)

- [ ] **Step 1: 최상위 정책** — 절: 목적·적용 범위, 역할과 책임(겸직), 관리체계 운영 절차(위험평가 연 1회+중대 변경 시, 관리체계 점검 연 1회, 시정조치, 정책 검토 연 1회, 승인 방식 = 운영자 겸 경영진 승인 기록), 2장 분야 12개 ↔ 지침 대응표(모든 분야가 한 지침에 대응), 제·개정 이력(수립 2026-12-xx).
- [ ] **Step 2: 지침 5~6개** — 설계 예시 구성을 출발점으로 2장 분야에 맞춘다. 기존 문서(`audit/patch-policy.md`, `audit/pc/pc-management-procedure.md`, `firewall/change-log.md`, `firewall/policy.md`)는 링크로 참조하고 내용을 복사하지 않는다. 각 지침 끝에 "관련 보호대책: M-…".
- [ ] **Step 3: 검사**
Run: `python -I isms/tools/check_isms.py`
Expected: 종료 0
- [ ] **Step 4: 스테이징** — Summary: `ISMS 정보보호 정책·지침 N개 - 2장 12개 분야 대응, 관리체계 운영 절차`

---

### Task 8: 관리체계 점검(80개 자가점검)

**Files:**
- Create: `isms/03-self-assessment.md`
- Modify: `isms/02-risk-assessment.md`, `isms/02b-protection-measures.md`(되먹임 시)

**Interfaces:**
- Consumes: 앞 Task의 모든 번호·문서
- Produces: 점검표 80행(머리줄은 파일 구조 절). 미이행·부분 이행 항목이 Task 9 결함이 된다.

- [ ] **Step 1: 작성** — 첫머리에 "점검자 = 운영자 본인, 독립성 없음" 한계. 80행 판정은 Global Constraints 판정 규칙대로. 근거 칸: 이행은 증적 링크(절 앵커까지), 결함은 심사 결함 문체 문장. 새로 드러난 위험은 02에 R-번호와 처리 방식을 추가한다. 처리가 `감소`이면 02b 구현 계획에 M-번호를 추가하고 02 `대책` 칸에 적는다. `수용`이면 M-번호를 만들지 않는다(시정조치에서 R-번호로 참조). 적용 여부 표가 바뀌면(미적용↔적용) 02b도 고친다.
- [ ] **Step 2: 검사**
Run: `python -I isms/tools/check_isms.py`
Expected: 종료 0(원문 대조 80/80, 판정 값·근거 규칙 통과)
- [ ] **Step 3: agy 검토** — 번들: 점검표 + 02·02b·정책·지침 + 이행 판정이 링크한 근거 파일 + 판정 규칙. 요청: ① 이행 판정마다 근거가 실제로 요구사항을 충족하는지(Review Focus 1) ② 해당 없음 오용 ③ 겸직 규칙 적용 일관성 ④ 원문 요구사항 해석 오류. 새 지적 없을 때까지 반복. 결과: 작업 폴더의 `agy-assess-rN-out.txt`.
- [ ] **Step 4: 스테이징** — Summary: `ISMS 관리체계 점검 80개 - 이행 N·부분 N·미이행 N·해당 없음 N, agy 검토 N회`

---

### Task 9: 시정조치 계획 + 사용자 확인 2

**Files:**
- Create: `isms/04-corrective-action-plan.md`
- Modify: `isms/02-risk-assessment.md`, `isms/02b-protection-measures.md`, `isms/03-self-assessment.md`(사용자 확인에서 처리 방식이 바뀌면)

**Interfaces:**
- Consumes: 점검표 결함, M-·R-번호
- Produces: 시정조치 표 `D-01`….

- [ ] **Step 1: 작성** — 결함마다 1행. `처리`: `조치`/`위험 수용`. `참조`: 조치는 M-번호, 위험 수용은 R-번호. 위험 수용은 사유·보완 통제·재검토일. 목표일은 가상 조직 일정(2027-03 이후 허용).
- [ ] **Step 2: 검사**
Run: `python -I isms/tools/check_isms.py`
Expected: 종료 0(`check_sync` 양방향 통과)
- [ ] **Step 3: 사용자 확인 2** — 결함 목록(D-번호·항목·내용)과 위험 수용 대상(되먹임으로 추가된 위험 처리 방식 포함)을 제시하고 확인받는다. 결과를 문서에 "사용자 확인 YYYY-MM-DD"로. 처리 방식이 바뀐 것은 02·02b·04를 함께 고치고 `check_isms.py`를 다시 돌려 종료 0을 확인한다.
- [ ] **Step 4: 스테이징** — Summary: `ISMS 시정조치 계획 - 결함 D-N건(조치 N·위험 수용 N), 사용자 확인`

---

### Task 10: README·최종 검토

**Files:**
- Create: `isms/README.md`
- Modify: `README.md`(진행 기록 체크리스트 1줄, "이 레포가 보여 주는 것" 표 1행)

- [ ] **Step 1: `isms/README.md`** — 목차(문서 링크), 요약 표(머리줄 `| 판정 | 1장 | 2장 | 합계 |`), 결함 상위 5개, 한계(운영 기간 짧음·2개월 관행 원문 미확인, 점검 독립성 없음, 3장 미적용, 2026-04 강화 인증기준 미반영, 설정 변경 없음), 검증 방법.
- [ ] **Step 2: 요약 개수 대조** — `main()`이 README 요약 표와 `count_verdicts(점검표)`를 비교한다.
Run: `python -I isms/tools/check_isms.py --require-all`
Expected: 종료 0
Run: `python -I -m unittest discover -s isms/tools -v`
Expected: `OK`
- [ ] **Step 3: 레포 README** — 체크리스트에 `- [x] ISMS 관리체계 수립·자가점검 → isms/README.md (…, 2026-12-xx)`, 업무 표에 "관리체계(정책·지침, 위험평가, 인증 대응)" 행.
- [ ] **Step 4: agy 전체 검토** — 번들: `isms/` 전체 + 레포 README 변경분. 요청: 문서 간 숫자·번호 불일치, 근거 없는 단정, 개인정보, 원문과 다른 해석. 새 지적 없을 때까지 반복. 결과: 작업 폴더의 `agy-final-rN-out.txt`.
- [ ] **Step 5: 공개 전 점검**
Run: `python -I isms/tools/check_isms.py --require-all` 그리고 `git diff --cached --name-only`로 PDF·원문 텍스트가 스테이징되지 않았는지 확인
Expected: 종료 0, `isms/` 아래 `.pdf`·`.txt` 원문 없음
- [ ] **Step 6: 스테이징** — Summary: `ISMS 관리체계 자가점검 완료 - 80개 판정·결함 N건 시정조치, agy 검토 수렴, README 반영`

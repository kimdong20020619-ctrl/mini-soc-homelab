# -*- coding: utf-8 -*-
"""ISMS 자가점검 문서 정합성 검사.

문서 내용의 옳고 그름은 사람과 교차 검토가 판단한다. 이 스크립트는 기계로 확인할 수
있는 것만 본다: 링크가 살아 있는가, 항목명이 원문과 글자까지 같은가, 판정 값이 정해진
네 가지인가, 문서 사이의 번호(A·R·M·D)가 서로 맞는가, 공개하면 안 되는 정보가 섞였는가.

실행: python -I isms/tools/check_isms.py [--root <레포 루트>] [--require-all]
"""
import argparse
import ipaddress
import os
import re
import sys
from collections import Counter
from pathlib import Path

VERDICTS = ("이행", "부분 이행", "미이행", "해당 없음")
DEFECTS = ("미이행", "부분 이행")

H_ASSET = "| 자산 | 분류 | 이름 | 위치 | 운영체제·버전 | 용도 | 담당 | C | I | A | 중요도 |"
H_RISK = "| 위험 | 자산 | 위협 | 취약성 | 자산 중요도 | 위협 수준 | 취약성 수준 | 위험도 | DoA 초과 | 처리 | 대책 |"
H_APPLIC = "| 항목 | 항목명 | 적용 | 사유 | 대책 |"
H_PLAN = "| 대책 | 내용 | 관련 위험 | 담당 | 일정 | 상태 |"
H_ASSESS = "| 항목 | 항목명 | 판정 | 근거 | 위험 |"
H_CAP = "| 결함 | 항목 | 판정 | 내용 | 처리 | 참조 | 수용 사유·보완 통제 | 재검토일 | 우선순위 | 목표일 | 상태 |"
H_SUMMARY = "| 판정 | 1장 | 2장 | 합계 |"

ACCEPT_REASON = "수용 사유·보완 통제"

LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)\)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<!\d)01[0-9]-?\d{3,4}-?\d{4}(?!\d)")
# 앞뒤가 숫자·점이 아닌 정확히 4옥텟 — "4.14.11" 같은 버전 문자열이나 더 긴 숫자열은 제외
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.]*\d)")


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def parse_table(md_text: str, header: str) -> list[dict[str, str]]:
    """머리줄이 header와 정확히 같은 첫 표를 dict 목록으로 읽는다."""
    lines = md_text.splitlines()
    want = _cells(header)
    for i, line in enumerate(lines):
        if line.strip().startswith("|") and _cells(line) == want:
            rows = []
            for row in lines[i + 2:]:  # 머리줄 다음은 구분줄(|---|)
                if not row.strip().startswith("|"):
                    break
                vals = _cells(row)
                vals += [""] * (len(want) - len(vals))
                rows.append(dict(zip(want, vals)))
            return rows
    return []


def github_slug(heading: str) -> str:
    """GitHub 마크다운 앵커 규칙(소문자화, 영숫자·한글·-·_·공백 외 제거, 공백→-)."""
    s = heading.strip().lower()
    s = re.sub(r"[^\w\- ]", "", s)  # \w는 유니코드 문자(한글 포함)·숫자·_
    return s.replace(" ", "-")


def _heading_slugs(md_path: Path) -> set[str]:
    slugs, seen = set(), {}
    in_code = False
    for line in md_path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            in_code = not in_code
            continue
        m = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if m and not in_code:
            base = github_slug(m.group(1))
            n = seen.get(base, 0)
            slugs.add(base if n == 0 else f"{base}-{n}")
            seen[base] = n + 1
    return slugs


def check_links(md_path: Path, repo_root: Path) -> list[str]:
    """상대 링크 대상 파일과 #앵커가 실제로 있는지 본다. 외부 http(s) 링크는 건너뛴다."""
    errs = []
    text = md_path.read_text(encoding="utf-8")
    text = re.sub(r"```.*?```", "", text, flags=re.S)  # 코드 블록 안 예시는 링크가 아니다
    for target in LINK_RE.findall(text):
        if re.match(r"^[a-z]+:", target):
            continue
        path_part, _, anchor = target.partition("#")
        dest = (md_path.parent / path_part).resolve() if path_part else md_path.resolve()
        if not dest.exists():
            errs.append(f"{md_path}: 링크 대상 없음 → {target}")
            continue
        if anchor and dest.is_file() and dest.suffix == ".md":
            if anchor not in _heading_slugs(dest):
                errs.append(f"{md_path}: 앵커 없음 → {target}")
    return errs


def load_criteria(tsv_path: Path) -> list[tuple[str, str]]:
    lines = tsv_path.read_text(encoding="utf-8").splitlines()[1:]
    out = []
    for line in lines:
        if line.strip():
            cols = line.split("\t")
            out.append((cols[0].strip(), cols[1].strip()))
    return out


def split_ids(cell: str) -> list[str]:
    cell = (cell or "").strip()
    if cell in ("", "-"):
        return []
    return [x.strip() for x in cell.split(",") if x.strip()]


def check_criteria_match(rows: list[dict], criteria: list[tuple[str, str]]) -> list[str]:
    errs = []
    got = [(r.get("항목", ""), r.get("항목명", "")) for r in rows]
    if len(got) != len(criteria):
        errs.append(f"항목 수 {len(got)} ≠ 원문 {len(criteria)}")
    for i, (g, c) in enumerate(zip(got, criteria)):
        if g != c:
            errs.append(f"{i + 1}번째 행 {g[0]} '{g[1]}' ≠ 원문 {c[0]} '{c[1]}'")
    return errs


def check_verdicts(rows: list[dict]) -> list[str]:
    errs = []
    for r in rows:
        item, v, basis = r.get("항목", "?"), r.get("판정", ""), r.get("근거", "").strip()
        if v not in VERDICTS:
            errs.append(f"{item}: 판정 값 '{v}'는 허용되지 않음")
        elif v == "해당 없음" and basis in ("", "-"):
            errs.append(f"{item}: 해당 없음인데 사유가 없음")
        elif v == "이행" and not LINK_RE.search(basis):
            errs.append(f"{item}: 이행인데 근거 링크가 없음")
    return errs


def check_sync(assess: list[dict], cap: list[dict] | None,
               risk_ids: set[str], measure_ids: set[str]) -> list[str]:
    errs = []
    defects = [r for r in assess if r.get("판정") in DEFECTS]
    # ② 결함 행은 관련 위험이 있어야 한다
    for r in defects:
        ids = split_ids(r.get("위험", ""))
        if not ids:
            errs.append(f"{r.get('항목')}: 결함인데 위험 칸이 비어 있음")
        for rid in ids:
            if rid not in risk_ids:
                errs.append(f"{r.get('항목')}: 위험 {rid} 없음")
    if cap is None:
        return errs
    # ① 결함 집합 = 시정조치 항목 집합
    want = {r.get("항목") for r in defects}
    have = {c.get("항목") for c in cap}
    for item in sorted(want - have):
        errs.append(f"{item}: 결함인데 시정조치가 없음")
    for item in sorted(have - want):
        errs.append(f"{item}: 시정조치가 있는데 점검표에서 결함이 아님")
    # ③ 처리 방식과 참조 종류
    for c in cap:
        tag = c.get("결함") or c.get("항목")
        refs = split_ids(c.get("참조", ""))
        mode = c.get("처리", "")
        if mode == "조치":
            prefix, pool = "M-", measure_ids
        elif mode == "위험 수용":
            prefix, pool = "R-", risk_ids
        else:
            errs.append(f"{tag}: 처리 '{mode}'는 조치/위험 수용이 아님")
            continue
        if not refs or any(not x.startswith(prefix) for x in refs):
            errs.append(f"{tag}: {mode}의 참조는 {prefix}번호만 1개 이상이어야 함")
        else:
            for x in refs:
                if x not in pool:
                    errs.append(f"{tag}: 참조 {x} 없음")
        if mode == "위험 수용":
            if split_ids(c.get(ACCEPT_REASON, "")) == [] or split_ids(c.get("재검토일", "")) == []:
                errs.append(f"{tag}: 위험 수용인데 수용 사유·보완 통제 또는 재검토일이 없음")
    return errs


def check_cross(assets: list[dict], risks: list[dict], applic: list[dict],
                plan: list[dict], assess: list[dict]) -> list[str]:
    errs = []
    asset_ids = {a.get("자산") for a in assets}
    risk_ids = {r.get("위험") for r in risks}
    plan_ids = {p.get("대책") for p in plan}
    for rows, key in ((assets, "자산"), (risks, "위험"), (plan, "대책")):
        for i, n in Counter(r.get(key) for r in rows).items():
            if n > 1:
                errs.append(f"{i}: {key} 번호가 {n}번 나옴")
    if assets:
        for r in risks:
            for a in split_ids(r.get("자산", "")):
                if a not in asset_ids:
                    errs.append(f"{r.get('위험')}: 자산 {a} 없음")
    if plan:
        for r in risks:
            ms = split_ids(r.get("대책", ""))
            if r.get("처리") == "감소" and not ms:
                errs.append(f"{r.get('위험')}: 처리가 감소인데 대책이 없음")
            for m in ms:
                if m not in plan_ids:
                    errs.append(f"{r.get('위험')}: 대책 {m} 없음")
        if risks:
            for p in plan:
                for rid in split_ids(p.get("관련 위험", "")):
                    if rid not in risk_ids:
                        errs.append(f"{p.get('대책')}: 관련 위험 {rid} 없음")
            by_risk = {(r.get("위험"), m) for r in risks for m in split_ids(r.get("대책", "")) if m in plan_ids}
            by_plan = {(x, p.get("대책")) for p in plan for x in split_ids(p.get("관련 위험", "")) if x in risk_ids}
            for rid, m in sorted(by_risk ^ by_plan):
                errs.append(f"{rid}↔{m}: 위험평가와 대책 표 중 한쪽에만 연결됨")
        for a in applic:
            for m in split_ids(a.get("대책", "")):
                if m not in plan_ids:
                    errs.append(f"{a.get('항목')}: 적용표의 대책 {m} 없음")
    if assess and risks:
        used = {x for a in assess for x in split_ids(a.get("위험", ""))}
        for rid in sorted(risk_ids - used):
            errs.append(f"{rid}: 점검표 어디에서도 참조되지 않음")
    if applic and assess:
        na_applic = {a.get("항목") for a in applic if a.get("적용") == "미적용"}
        na_assess = {a.get("항목") for a in assess if a.get("판정") == "해당 없음"}
        for item in sorted(na_applic ^ na_assess):
            errs.append(f"{item}: 보호대책 명세의 미적용과 점검표의 해당 없음이 다름")
    return errs


def count_verdicts(rows: list[dict]) -> dict[str, dict[str, int]]:
    out = {v: {"1장": 0, "2장": 0, "합계": 0} for v in VERDICTS}
    for r in rows:
        v = r.get("판정")
        if v in out:
            ch = "1장" if r.get("항목", "").startswith("1") else "2장"
            out[v][ch] += 1
            out[v]["합계"] += 1
    return out


def check_summary(readme_rows: list[dict], counts: dict) -> list[str]:
    errs = []
    by = {r.get("판정"): r for r in readme_rows}
    total = {"1장": 0, "2장": 0, "합계": 0}
    for v in VERDICTS:
        row = by.get(v)
        if row is None:
            errs.append(f"README 요약에 '{v}' 행이 없음")
            continue
        for col in total:
            total[col] += counts[v][col]
            if str(row.get(col, "")).strip() != str(counts[v][col]):
                errs.append(f"README 요약 '{v}' {col} {row.get(col)} ≠ 점검표 {counts[v][col]}")
    if "합계" in by:
        for col in total:
            if str(by["합계"].get(col, "")).strip() != str(total[col]):
                errs.append(f"README 요약 합계 {col} {by['합계'].get(col)} ≠ {total[col]}")
    return errs


def load_forbidden() -> list[str]:
    """금지어는 레포 밖 파일에만 둔다 — 코드에 실명을 쓰면 그 자체가 유출이다."""
    p = Path(os.environ.get("ISMS_FORBIDDEN_FILE") or Path.home() / "homelab-iso" / "isms" / "forbidden.txt")
    if not p.exists():
        print(f"경고: 금지어 파일 없음({p.name}) — 금지어 검사 생략", file=sys.stderr)
        return []
    return [w.strip() for w in p.read_text(encoding="utf-8").splitlines() if w.strip()]


def _is_public_ip(octets: tuple[str, ...]) -> bool:
    if any(int(o) > 255 for o in octets):
        return False
    ip = ipaddress.ip_address(".".join(str(int(o)) for o in octets))  # "08" 같은 앞자리 0은 ipaddress가 거부한다
    return not (ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local)


def check_public(paths: list[Path], forbidden: list[str]) -> list[str]:
    errs = []
    for p in paths:
        text = p.read_text(encoding="utf-8")
        folded = text.casefold()
        for m in EMAIL_RE.finditer(text):
            errs.append(f"{p}: 이메일 {m.group()}")
        for m in PHONE_RE.finditer(text):
            errs.append(f"{p}: 전화번호 {m.group()}")
        for w in forbidden:
            if w.casefold() in folded:
                errs.append(f"{p}: 금지어 포함")
        for m in IPV4_RE.finditer(text):
            if _is_public_ip(m.groups()):
                errs.append(f"{p}: 공인 IP {m.group()}")
    return errs


REQUIRED = ["00-scope.md", "00-legal-requirements.md", "01-asset-inventory.md",
            "02-risk-assessment.md", "02b-protection-measures.md", "03-self-assessment.md",
            "04-corrective-action-plan.md", "README.md", "criteria-isms-80.tsv",
            "policies/00-information-security-policy.md"]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--require-all", action="store_true")
    a = ap.parse_args(argv)
    # Windows 콘솔 기본 인코딩(cp949)은 '—' 같은 문자를 못 찍어 검사 도중 죽는다
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    root = Path(a.root)
    isms = root / "isms"
    errs: list[str] = []

    docs = sorted(p for p in isms.rglob("*.md") if "tools" not in p.relative_to(isms).parts) if isms.exists() else []
    targets = docs + ([root / "README.md"] if (root / "README.md").exists() else [])
    for d in targets:
        errs += check_links(d, root)
    errs += check_public(targets, load_forbidden())

    def table(name: str, header: str) -> list[dict]:
        p = isms / name
        if not p.exists():
            print(f"건너뜀: {name}")
            return []
        rows = parse_table(p.read_text(encoding="utf-8"), header)
        if not rows:  # 머리줄이 바뀌면 그 표의 검사가 통째로 빠지므로 통과시키지 않는다
            errs.append(f"{name}: 표를 찾지 못함 → {header}")
        return rows

    tsv = isms / "criteria-isms-80.tsv"
    criteria = load_criteria(tsv) if tsv.exists() else []
    assets = table("01-asset-inventory.md", H_ASSET)
    risks = table("02-risk-assessment.md", H_RISK)
    applic = table("02b-protection-measures.md", H_APPLIC)
    plan = table("02b-protection-measures.md", H_PLAN)
    assess = table("03-self-assessment.md", H_ASSESS)
    cap_path = isms / "04-corrective-action-plan.md"
    cap = parse_table(cap_path.read_text(encoding="utf-8"), H_CAP) if cap_path.exists() else None

    if criteria and applic:
        errs += [f"02b: {e}" for e in check_criteria_match(applic, criteria)]
    if assess:
        if criteria:
            errs += [f"03: {e}" for e in check_criteria_match(assess, criteria)]
        errs += [f"03: {e}" for e in check_verdicts(assess)]
        errs += check_sync(assess, cap, {r.get("위험") for r in risks}, {p.get("대책") for p in plan})
    errs += check_cross(assets, risks, applic, plan, assess)
    readme = isms / "README.md"
    if readme.exists() and assess:
        errs += check_summary(parse_table(readme.read_text(encoding="utf-8"), H_SUMMARY), count_verdicts(assess))

    if a.require_all:
        for name in REQUIRED:
            if not (isms / name).exists():
                errs.append(f"필수 문서 없음: isms/{name}")
        pol = [p for p in (isms / "policies").glob("*.md") if p.name != "00-information-security-policy.md"] \
            if (isms / "policies").exists() else []
        if len(pol) < 5:
            errs.append(f"지침이 {len(pol)}개 — 5개 이상 필요")

    for e in errs:
        print(e)
    print(f"오류 {len(errs)}건")
    return 0 if not errs else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

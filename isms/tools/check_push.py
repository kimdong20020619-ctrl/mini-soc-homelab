# -*- coding: utf-8 -*-
"""공개하면 안 되는 정보가 커밋·푸시에 들어가는지 막는다(M-23). .githooks의 훅이 부른다.

--staged      커밋 전: 이번에 스테이징한 파일과 커밋 이메일
--push 원격   푸시 전: 새로 올라가는 모든 커밋(중간에 지운 내용 포함)과 마지막 상태의 레포 전체
--all         손으로 확인할 때: 스테이징 상태의 레포 전체

찾은 값은 화면에 다시 쓰지 않고 위치와 종류만 알린다. 속을 볼 수 없는 파일(그림·PDF·압축·오피스 문서)은 눈으로 확인하고 .githooks/allow.txt에 적은 것만 통과시킨다.
"""
import argparse
import codecs
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_isms import EMAIL_RE, IPV4_RE, PHONE_RE, _is_public_ip  # noqa: E402

# 압축돼 있어 글자를 찾을 수 없는 것: zip(docx·xlsx·pptx·hwpx 포함), 옛 오피스·hwp, gzip, 7z, rar, PDF
PACKED_MAGIC = (b"%PDF", b"PK\x03\x04", b"\xd0\xcf\x11\xe0", b"\x1f\x8b", b"7z\xbc\xaf", b"Rar!")
IMAGE_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8")
ALLOW_FILE = ".githooks/allow.txt"
OK_MAIL = re.compile(r"(?:.+@users\.noreply\.github\.com|noreply@github\.com)", re.I)
SECRET_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_\w{50,}|\bAKIA[0-9A-Z]{16}\b"
    r"|\$6\$[^$\s]{1,40}\$[./A-Za-z0-9]{86}|\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}|\$y\$[^$\s]+\$[^$\s]+\$[./A-Za-z0-9]{43}")
# .gitignore는 `git add -f`로 지나칠 수 있어 여기서 한 번 더 막는다
FILE_RE = re.compile(
    # 압축 파일은 속을 볼 수 없어 막는다
    r"\.(?:pcap|pcapng|evtx|vdi|ova|iso|msi|bz2|zip|7z|rar|gz|tgz|xz|tar|p12|pfx|key|kdbx|xml\.bak)$|(?:^|/)(?:config-[^/]*\.xml|wazuh-install-files\.tar|id_[a-z0-9]+)$", re.I)


def git(*args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(["git", "-c", "core.quotepath=off", *args], input=data, stdout=subprocess.PIPE, check=True).stdout


def load_words() -> list[str]:
    """금지어를 못 읽으면 막는다. 경고만 하고 지나가면 검사가 꺼진 것을 모른다."""
    p = Path(os.environ.get("ISMS_FORBIDDEN_FILE") or Path.home() / "homelab-iso" / "isms" / "forbidden.txt")
    words = [w.strip() for w in p.read_text(encoding="utf-8-sig").splitlines() if w.strip()] if p.exists() else []
    if not words:
        sys.exit(f"막음: 금지어 파일이 없거나 비어 있음({p.name})")
    return words


def load_allow(ref: str) -> tuple[set[tuple[str, str]], set[str]]:
    """blob은 내용 해시까지 같을 때만 통과시킨다. 그 파일을 고치면 다시 검사한다.

    작업 폴더가 아니라 ref(빈 문자열이면 스테이징 상태)에서 읽는다. 허용한 이유가 레포에 남지 않은 채 통과하지 않게 한다.
    """
    blobs, values = set(), set()
    r = subprocess.run(["git", "show", f"{ref}:{ALLOW_FILE}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    for line in r.stdout.decode("utf-8", "replace").splitlines() if r.returncode == 0 else []:
        part = line.split(None, 2)
        if len(part) == 3 and part[0] == "blob":
            blobs.add((part[2].strip(), part[1]))
        elif len(part) >= 2 and part[0] == "value":
            values.add(part[1])
    return blobs, values


def read_blobs(shas: list[str]) -> dict[str, bytes]:
    out, res, pos = git("cat-file", "--batch", data="\n".join(shas).encode() + b"\n") if shas else b"", {}, 0
    for _ in shas:
        end = out.index(b"\n", pos)
        sha, _kind, size = out[pos:end].decode().split()
        res[sha] = out[end + 1:end + 1 + int(size)]
        pos = end + 2 + int(size)
    return res


def views(data: bytes) -> list[str]:
    """글자로 읽을 수 있는 방법을 모두 돌려준다. PowerShell은 UTF-16, 옛 Windows 프로그램은 CP949로 저장한다."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return [data.decode("utf-16", "replace")]
    out = [data.decode("utf-8-sig", "replace")]
    if "\ufffd" in out[0]:
        out.append(data.decode("cp949", "replace"))
    # BOM 없는 UTF-16. 한글만 있으면 NUL이 없을 수 있어 UTF-8로 읽히지 않는 것도 본다
    if b"\0" in data or len(out) > 1:
        out += [data.decode("utf-16-le", "replace"), data.decode("utf-16-be", "replace")]
    return out


def scan(path: str, data: bytes, words: list[str], values: set[str]) -> list[str]:
    errs = [f"{path}: 올리지 않는 파일 종류"] if FILE_RE.search(path) else []
    if any(w.casefold() in path.casefold() for w in words):
        errs.append("파일 이름에 금지어가 있음")
    if data.startswith(PACKED_MAGIC + IMAGE_MAGIC):  # GitHub Desktop은 성공하면 안내를 보여 주지 않으므로 경고로 끝내지 않는다
        errs.append(f"{path}: 속을 볼 수 없는 파일. 눈으로 확인한 뒤 .githooks/allow.txt에 적는다: blob <git hash-object 값> {path}")
    if data.startswith(IMAGE_MAGIC):  # 압축된 그림에서는 이메일·주소 모양이 우연히 나오므로 금지어만 본다
        low = data.lower()
        if any((b := w.encode(enc, "ignore").lower()) and b in low for w in words for enc in ("utf-8", "utf-16-le", "cp949")):
            errs.append(f"{path}: 금지어(그림 파일)")
        return errs
    for n, line in ((n, x) for text in views(data) for n, x in enumerate(text.splitlines(), 1)):
        if any(w.casefold() in line.casefold() for w in words):
            errs.append(f"{path}:{n}: 금지어")
        for kind, rx in (("이메일", EMAIL_RE), ("전화번호", PHONE_RE), ("비밀 정보 모양", SECRET_RE)):
            if any(m.group() not in values for m in rx.finditer(line)):
                errs.append(f"{path}:{n}: {kind}")
        if any(_is_public_ip(m.groups()) and m.group() not in values for m in IPV4_RE.finditer(line)):
            errs.append(f"{path}:{n}: 공인 IP")
    return list(dict.fromkeys(errs))


def tree(ref: str) -> set[tuple[str, str]]:
    """(경로, 해시). ref가 빈 문자열이면 스테이징 상태다. 하위 모듈(160000)은 내용이 없어 뺀다."""
    raw = git("ls-tree", "-r", "-z", ref) if ref else git("ls-files", "-s", "-z")
    rows = [r.split("\t", 1) for r in raw.decode("utf-8", "replace").split("\0") if r]
    return {(p, m.split()[2 if ref else 1]) for m, p in rows if not m.startswith("160000")}


def changed(raw: bytes) -> set[tuple[str, str]]:
    f = raw.decode("utf-8", "replace").split("\0")
    return {(f[i + 1], f[i].split()[3]) for i in range(0, len(f) - 1, 2) if not f[i].split()[1].startswith(("000000", "160000"))}


def scan_all(items: set[tuple[str, str]], words: list[str], values: set[str]) -> list[str]:
    data = read_blobs(sorted({s for _, s in items}))
    return [e for path, sha in sorted(items) for e in scan(path, data[sha], words, values)]


def push_targets(remote: str, lines: list[str], words: list[str]) -> tuple[set[tuple[str, str]], list[str]]:
    total, errs = set(), []
    for line in lines:
        _, local, _, there = line.split()
        if not local.strip("0"):
            continue  # 원격 브랜치 삭제
        known = [f"^{there}"] if there.strip("0") and subprocess.run(
            ["git", "cat-file", "-e", there], stderr=subprocess.DEVNULL).returncode == 0 else []
        blobs, values = load_allow(local)
        items = tree(local)
        for c in git("rev-list", local, *known, "--not", f"--remotes={remote}").decode().split():
            items |= changed(git("diff-tree", "-r", "-m", "--root", "--no-commit-id", "--no-renames", "--no-abbrev", "-z", c))
            author, committer, msg = git("show", "-s", "--format=%ae%n%ce%n%an %cn%n%B", c).decode("utf-8", "replace").split("\n", 2)
            if not (OK_MAIL.fullmatch(author) and OK_MAIL.fullmatch(committer)):
                errs.append(f"{c[:7]}: 커밋 이메일이 GitHub 비공개 주소가 아님")
            # 첫 줄은 작성자 이름이다. 이름은 GitHub 프로필과 같이 공개돼 있어 보지 않는다
            if scan("", msg.split("\n", 1)[1].encode("utf-8"), words, set()):
                errs.append(f"{c[:7]}: 커밋 메시지에 금지어나 공개하면 안 되는 정보가 있음")
        errs += scan_all(items - blobs, words, values)
        total |= items - blobs
    return total, errs


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--staged", action="store_true")
    g.add_argument("--push", metavar="원격")
    g.add_argument("--all", action="store_true")
    a = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    words, errs = load_words(), []
    if a.push:
        items, errs = push_targets(a.push, sys.stdin.read().splitlines(), words)
    elif a.all:
        items = tree("")
    else:
        items = changed(git("diff", "--cached", "--raw", "--no-renames", "--no-abbrev", "-z"))
        for who in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
            if not OK_MAIL.fullmatch(git("var", who).decode("utf-8", "replace").split("<", 1)[1].split(">", 1)[0]):
                errs.append("커밋 이메일이 GitHub 비공개 주소가 아님")
                break
    if not a.push:
        blobs, values = load_allow("")
        items -= blobs
        errs += scan_all(items, words, values)
    for e in errs[:30]:
        print("막음:", e, file=sys.stderr)
    print(f"공개 정보 검사: 파일 {len(items)}개, 문제 {len(errs)}건", file=sys.stderr)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

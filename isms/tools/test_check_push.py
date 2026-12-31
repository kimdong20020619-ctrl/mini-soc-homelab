# -*- coding: utf-8 -*-
"""check_push.py 시험. 임시 저장소에서 실제 git과 훅으로 커밋·푸시해 본다. 금지어는 시험용 가짜 낱말이다."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORD = "Zzforbidden"
NOREPLY = "1+tester@users.noreply.github.com"


class PushCheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """저장소 틀을 한 번만 만들고 시험마다 복사한다(git init이 느리다)."""
        cls.base = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.base, ignore_errors=True)
        repo = cls.base / "repo"
        for f in ("isms/tools/check_push.py", "isms/tools/check_isms.py", ".githooks/pre-commit", ".githooks/pre-push"):
            (repo / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / f, repo / f)
            (repo / f).chmod(0o755)
        (repo / ".githooks/allow.txt").write_text("", encoding="utf-8")
        # 훅 안에서 돌릴 때 바깥 저장소의 GIT_* 값이 시험 저장소로 새지 않게 한다
        cls.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        cls.env["GIT_CONFIG_GLOBAL"] = os.devnull
        for args in (["init", "-q", "-b", "main"], ["init", "-q", "--bare", "../remote.git"], ["remote", "add", "origin", "../remote.git"],
                     ["config", "user.name", "tester"], ["config", "user.email", NOREPLY], ["config", "core.hooksPath", ".githooks"],
                     ["config", "core.autocrlf", "false"]):
            subprocess.run(["git", *args], cwd=repo, env=cls.env, check=True)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        shutil.copytree(self.base, self.tmp, dirs_exist_ok=True)
        self.repo = self.tmp / "repo"
        self.words = self.tmp / "words.txt"
        self.words.write_text(WORD + "\n", encoding="utf-8")
        self.env = {**self.env, "ISMS_FORBIDDEN_FILE": str(self.words)}

    def git(self, *args, ok=True):
        r = subprocess.run(["git", *args], cwd=self.repo, env=self.env, capture_output=True, text=True, encoding="utf-8")
        if ok:
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        return r

    def put(self, name, data):
        p = self.repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        self.git("add", "-f", name)

    def commit(self, *extra, ok=True):
        return self.git("commit", "-q", "-m", "시험", *extra, ok=ok)

    def blocked(self, r, text):
        self.assertNotEqual(r.returncode, 0, "막혀야 하는데 통과함")
        self.assertIn(text, r.stderr + r.stdout)

    def test_clean_commit_and_push_pass(self):
        self.put("a.md", "사설 주소 10.10.10.20\n")
        self.commit()
        self.git("push", "-q", "origin", "main")

    def test_forbidden_word_blocks_commit_without_printing_it(self):
        self.put("a.md", "첫 줄\n" + WORD.lower() + "\n")
        r = self.commit(ok=False)
        self.blocked(r, "a.md:2")
        self.assertNotIn(WORD.lower(), (r.stderr + r.stdout).lower())

    def test_other_kinds_block_commit(self):
        cases = {"mail.md": ("write person@corp-mail.kr", "이메일"), "ip.md": ("host 203.0.114.7", "공인 IP"),
                 "key.txt": ("-----BEGIN OPENSSH PRIVATE" + " KEY-----", "비밀"), "tok.txt": ("ghp_" + "a1B2" * 9, "비밀"),
                 "hash.txt": ("$6$salt$" + "a" * 86, "비밀"), "cap.pcap": ("x", "파일 종류"),
                 "config-fw.xml": ("<a/>", "파일 종류"), WORD + ".md": ("x", "파일 이름")}
        for name, (data, kind) in cases.items():
            with self.subTest(name):
                self.put(name, data)
                self.blocked(self.commit(ok=False), kind)
                self.git("rm", "-q", "--cached", "-f", name)

    def test_utf16_and_binary_are_searched(self):
        for name, data in (("ps.txt", ("로그 " + WORD).encode("utf-16")), ("img.png", b"\x89PNG\0\0" + WORD.encode() + b"\0")):
            with self.subTest(name):
                self.put(name, data)
                self.blocked(self.commit(ok=False), "금지어")
                self.git("rm", "-q", "--cached", "-f", name)

    def test_nul_and_utf16_without_bom_get_every_check(self):
        key = "-----BEGIN OPENSSH PRIVATE" + " KEY-----"
        for name, data, kind in (("zero.txt", b"\0" + key.encode(), "비밀"), ("u16.txt", "person@corp-mail.kr".encode("utf-16-le"), "이메일"),
                                 ("u16b.txt", "203.0.114.7".encode("utf-16-be"), "공인 IP"), ("a.zip", b"PK\0", "파일 종류"),
                                 ("doc.xlsx", b"PK\3\4\0\0", "속을 볼 수 없는"), ("old.hwp", b"\xd0\xcf\x11\xe0\0", "속을 볼 수 없는")):
            with self.subTest(name):
                self.put(name, data)
                self.blocked(self.commit(ok=False), kind)
                self.git("rm", "-q", "--cached", "-f", name)

    def test_korean_word_in_cp949(self):
        self.words.write_text("가나다라", encoding="utf-8")
        for name, data in (("a.csv", "이름,가나다라\n".encode("cp949")), ("b.bin", b"\0\1" + "가나다라".encode("cp949")),
                           ("be.txt", "이름: 가나다라".encode("utf-16-be")), ("le.txt", "이름: 가나다라".encode("utf-16-le"))):
            with self.subTest(name):
                self.put(name, data)
                self.blocked(self.commit(ok=False), "금지어")
                self.git("rm", "-q", "--cached", "-f", name)

    def test_image_and_pdf_need_review(self):
        for name, data in (("p.pdf", b"%PDF-1.7\n"), ("p.png", b"\x89PNG\0"), ("p.jpg", b"\xff\xd8\xff\0"), ("p.svgz", b"\x1f\x8b\0")):
            with self.subTest(name):
                self.put(name, data)
                self.blocked(self.commit(ok=False), "속을 볼 수 없는")
                sha = self.git("rev-parse", ":" + name).stdout.strip()
                self.put(".githooks/allow.txt", f"blob {sha} {name}\n")
                self.commit()

    def test_korean_word_in_image_metadata(self):
        self.words.write_text("안동홍학", encoding="utf-8")  # UTF-16 바이트가 영문 대문자 범위와 겹치는 글자
        self.put("p.jpg", b"\xff\xd8\xff\0" + "안동홍학".encode("utf-16-le"))
        self.blocked(self.commit(ok=False), "금지어(그림")

    def test_allow_list_must_be_staged_and_pushed(self):
        (self.repo / ".githooks/allow.txt").write_text("value 203.0.114.7 시험\n", encoding="utf-8")
        self.put("ip.md", "203.0.114.7")
        self.blocked(self.commit(ok=False), "공인 IP")
        self.commit("--no-verify")
        self.blocked(self.git("push", "-q", "origin", "main", ok=False), "공인 IP")
        self.git("add", ".githooks/allow.txt")
        self.commit()
        self.git("push", "-q", "origin", "main")

    def test_personal_email_blocks_commit(self):
        self.git("config", "user.email", "person@corp-mail.kr")
        self.put("a.md", "x")
        self.blocked(self.commit(ok=False), "커밋 이메일")

    def test_push_checks_word_removed_in_later_commit(self):
        self.put("a.md", WORD)
        self.commit("--no-verify")
        self.put("a.md", "지움")
        self.commit()
        self.blocked(self.git("push", "-q", "origin", "main", ok=False), "a.md")

    def test_push_checks_message_and_email(self):
        self.put("a.md", "x")
        self.git("commit", "-q", "-m", "고침 " + WORD)
        self.blocked(self.git("push", "-q", "origin", "main", ok=False), "커밋 메시지")
        self.git("-c", "user.email=person@corp-mail.kr", "commit", "-q", "--amend", "--no-verify", "--reset-author", "-m", "고침")
        self.blocked(self.git("push", "-q", "origin", "main", ok=False), "커밋 이메일")

    def test_already_pushed_history_is_not_checked_again(self):
        self.put("a.md", "x")
        self.git("-c", "user.email=person@corp-mail.kr", "commit", "-q", "--no-verify", "-m", "옛 커밋")
        self.git("push", "-q", "--no-verify", "origin", "main")
        self.put("b.md", "y")
        self.commit()
        self.git("push", "-q", "origin", "main")

    def test_push_checks_whole_tree_not_only_new_files(self):
        self.put("old.md", WORD)
        self.commit("--no-verify")
        self.git("push", "-q", "--no-verify", "origin", "main")
        self.put("b.md", "y")
        self.commit()
        self.blocked(self.git("push", "-q", "origin", "main", ok=False), "old.md")

    def test_allowed_blob_passes_but_changed_copy_does_not(self):
        self.put("raw.txt", WORD)
        sha = self.git("rev-parse", ":raw.txt").stdout.strip()
        self.put(".githooks/allow.txt", f"# 설명\nblob {sha} raw.txt\nvalue 1.1.1.1\n")
        self.put("ip.md", "1.1.1.1")
        self.commit()
        self.put("raw.txt", WORD + " 더함")
        self.blocked(self.commit(ok=False), "raw.txt")

    def test_missing_or_empty_word_file_blocks(self):
        self.put("a.md", "x")
        self.words.write_text("\n", encoding="utf-8")
        self.blocked(self.commit(ok=False), "금지어 파일")
        self.words.unlink()
        self.blocked(self.commit(ok=False), "금지어 파일")

    def test_branch_delete_passes(self):
        self.put("a.md", "x")
        self.commit()
        self.git("push", "-q", "origin", "main", "main:old")
        self.git("push", "-q", "origin", "--delete", "old")


if __name__ == "__main__":
    unittest.main()

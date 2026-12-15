# Task 7 역변조 시험 — kisa-u-audit.sh 뒤에 이어 붙여 root로 한 번에 실행한다(make-tamper-bundle 참고).
# 반드시 스냅샷(before-tamper) 위에서만. 모든 변경은 trap으로 되돌린다. 끝나면 스냅샷을 복원한다.
# 출력: TAMPER | 사례 | 기대 | 실제 | OK/NG, 마지막 줄 SUMMARY.
set -u
OKN=0; NGN=0
verdict_of() { "$1" | head -1 | awk -F' \\| ' '{print $2}'; }
expect() { # expect <사례> <check함수> <기대판정>
  unset PKGS UNITS SOCKS SVC_INV_OK   # 서비스 목록 캐시를 매번 비운다(리스너 변화 반영)
  local got; got=$(verdict_of "$2")
  if [[ "$got" == "$3" ]]; then OKN=$((OKN+1)); r=OK; else NGN=$((NGN+1)); r=NG; fi
  printf 'TAMPER | %s | %s | %s | %s\n' "$1" "$3" "$got" "$r"
}

restore_all() {
  chmod 644 /etc/passwd 2>/dev/null
  rm -f /etc/ssh/sshd_config.d/00-tamper.conf
  [[ -n "${NCPID:-}" ]] && kill "$NCPID" 2>/dev/null
  rm -f /etc/xinetd.d/tamper; rmdir /etc/xinetd.d 2>/dev/null
  id toor >/dev/null 2>&1 && userdel -f toor 2>/dev/null
  [[ -f /etc/login.defs.tamperbak ]] && mv -f /etc/login.defs.tamperbak /etc/login.defs
}
trap restore_all EXIT

echo "TAMPER 시작 $(date -u +%FT%TZ)"

# 1) 파일 권한
expect "passwd 원래" check_U16 양호
chmod 666 /etc/passwd;               expect "passwd 666" check_U16 취약
chmod 644 /etc/passwd;               expect "passwd 644 복구" check_U16 양호

# 2) 설정 값(sshd -T는 재시작 없이 설정을 다시 파싱한다)
expect "sshd 원래" check_U01 취약
printf 'PermitRootLogin no\n' > /etc/ssh/sshd_config.d/00-tamper.conf
expect "drop-in PermitRootLogin no" check_U01 양호
rm -f /etc/ssh/sshd_config.d/00-tamper.conf
expect "drop-in 삭제" check_U01 취약

# 3) 서비스 — 포트만 있는 경우(패키지·유닛 없이도 존재로 판정되는지)
expect "finger 원래" check_U34 해당없음
nc -l 0.0.0.0 79 >/dev/null 2>&1 & NCPID=$!; sleep 1
expect "79/tcp 리스너" check_U34 취약
kill "$NCPID" 2>/dev/null; wait "$NCPID" 2>/dev/null; NCPID=""; sleep 1
expect "리스너 종료" check_U34 해당없음

# 4) 서비스 설정 파일 — xinetd.d 더미
expect "xinetd 원래" check_U20 해당없음
mkdir -p /etc/xinetd.d; printf 'service tamper { disable = yes }\n' > /etc/xinetd.d/tamper; chmod 644 /etc/xinetd.d/tamper
expect "xinetd.d 644" check_U20 취약
chmod 600 /etc/xinetd.d/tamper;      expect "xinetd.d 600" check_U20 양호
rm -f /etc/xinetd.d/tamper; rmdir /etc/xinetd.d
expect "xinetd.d 삭제" check_U20 해당없음

# 5) 계정 — UID 0 추가
expect "UID0 원래" check_U05 양호
useradd -o -u 0 -g 0 -M -s /usr/sbin/nologin toor
expect "toor UID0 추가" check_U05 취약
userdel -f toor 2>/dev/null
expect "toor 삭제" check_U05 양호

# 6) fail-closed — 필수 파일이 사라지면 점검불가
mv /etc/login.defs /etc/login.defs.tamperbak
expect "login.defs 없음" check_U02 점검불가
mv /etc/login.defs.tamperbak /etc/login.defs
expect "login.defs 복구" check_U02 취약

restore_all; trap - EXIT
echo "TAMPER 끝 $(date -u +%FT%TZ)"
echo "SUMMARY | 역변조 OK=$OKN NG=$NGN"

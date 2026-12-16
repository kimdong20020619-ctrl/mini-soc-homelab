#!/usr/bin/env bash
# 조치 스크립트 — target-web(Ubuntu 22.04)의 KISA '상' 취약 항목 조치. root로 실행.
# 반드시 스냅샷(VM 끈 상태) 위에서. 바꾸는 파일은 먼저 /root/kisa-backup-<시각>/에 백업한다(백업 폴더 700, 특수 비트 제거).
# 실행: powershell -ExecutionPolicy Bypass -File audit\run-audit.ps1 -Label harden -ScriptPath audit\harden.sh
# 출력: HARDEN | UTC시각 | 항목 | 조치 | OK/NG(사유) — FIM 550 경보를 조치와 구분하는 기준 시각으로 쓴다.
#
# 이력: 2026-12-15 05:59 UTC 1차 실행은 이 파일의 이전 판(git 이력)이다. 이후 agy 코드 검토(2026-12-15)를 반영해
# 재실행 안전성(주석 줄 오판·중복 삽입·SSH 잠금 방지·drop-in 롤백)을 고치고, 테스트(tests/harden-tests.sh)를 붙였다.
# HARDEN_ROOT: 테스트용 가짜 루트(모든 경로 앞에 붙음). HARDEN_NO_MAIN=1이면 함수만 정의하고 실행하지 않는다.
set -u
export DEBIAN_FRONTEND=noninteractive
HR="${HARDEN_ROOT:-}"
OKN=0; NGN=0
log() { printf 'HARDEN | %s | %s | %s | %s\n' "$(date -u +%T)" "$1" "$2" "$3"; }
step() { # step <항목> <설명> <명령…>
  local id="$1" desc="$2"; shift 2
  local out; if out=$("$@" 2>&1); then OKN=$((OKN+1)); log "$id" "$desc" OK
  else NGN=$((NGN+1)); log "$id" "$desc" "NG($(tail -1 <<<"$out"))"; fi
}
# 백업 — cp -a는 SUID·SGID 비트까지 복사하므로 백업본에서는 특수 비트를 지운다(12-15 1차 실행에서 SUID 사본이 생긴 결함)
bk() { local f; for f in "$@"; do [[ -e "$f" ]] && cp -a --parents "$f" "$BK/"; done
  find "$BK" -type f -perm /6000 -exec chmod u-s,g-s {} + ; return 0; }

# 주석이 아닌 줄에서만 찾는다(주석 예시 줄 때문에 '이미 적용'으로 오판하지 않게)
has_active() { grep -qE "^[[:space:]]*[^#[:space:]].*$1" "$2"; }

set_kv() { # set_kv <파일> <키> <값> : 활성 줄이 있으면 그 줄만, 없으면 첫 주석 예시 1줄만 바꾸고, 둘 다 없으면 추가
  local f="$1" k="$2" v="$3"
  if grep -qE "^[[:space:]]*${k}[[:space:]]*=" "$f"; then
    sed -i -E "s|^[[:space:]]*${k}[[:space:]]*=.*|${k} = ${v}|" "$f"
  elif grep -qE "^[[:space:]]*#[[:space:]]*${k}[[:space:]]*=" "$f"; then
    sed -i -E "0,/^[[:space:]]*#[[:space:]]*${k}[[:space:]]*=.*/s||${k} = ${v}|" "$f"
  else printf '%s = %s\n' "$k" "$v" >> "$f"; fi
}

u02_pwquality() {
  local f="$HR/etc/security/pwquality.conf" k
  set_kv "$f" minlen 8; for k in dcredit ucredit lcredit ocredit; do set_kv "$f" "$k" -1; done
  grep -qE '^[[:space:]]*enforce_for_root' "$f" || echo enforce_for_root >> "$f"
}
u02_history() { # pam_pwhistory를 pam_unix 바로 위에(원문: pam_unix보다 위에 있어야 적용). pam_pwquality가 먼저 있어야 use_authtok가 동작
  local f="$HR/etc/pam.d/common-password"
  has_active 'pam_pwhistory\.so' "$f" && return 0
  has_active 'pam_pwquality\.so' "$f" || { echo "pam_pwquality가 활성화돼 있지 않음 — pwhistory(use_authtok) 넣지 않음"; return 1; }
  sed -i -E '0,/^password[[:space:]].*pam_unix\.so/s//password\trequired\t\t\tpam_pwhistory.so remember=4 use_authtok enforce_for_root\n&/' "$f"
  [[ $(grep -cE '^password[[:space:]]+required[[:space:]]+pam_pwhistory\.so remember=4' "$f") -eq 1 ]]
}
u02_logindefs() {
  local f="$HR/etc/login.defs"
  sed -i -E 's/^PASS_MAX_DAYS[[:space:]]+.*/PASS_MAX_DAYS\t90/; s/^PASS_MIN_DAYS[[:space:]]+.*/PASS_MIN_DAYS\t1/' "$f"
  grep -qE '^PASS_MAX_DAYS[[:space:]]+90$' "$f" && grep -qE '^PASS_MIN_DAYS[[:space:]]+1$' "$f"
}
# 기존 관리 계정에도 적용(agy 검토·사용자 결정 2026-12-15): 비밀번호를 쓰는 계정은 chage, 잠긴 계정(root)은 예외로 증빙
u02_existing() { # 한 계정이라도 실패(상태 확인 불가·chage 실패)하면 1 — step이 OK로 숨기지 않게
  local u st rc=0
  for u in $(awk -F: '$3==0 || ($3>=1000 && $3!=65534) {print $1}' "$HR/etc/passwd"); do
    st=$(passwd -S "$u" 2>/dev/null | awk '{print $2}')
    case "$st" in
      P) if chage -M 90 -m 1 "$u"; then echo "$u: chage -M 90 -m 1"; else echo "$u: chage 실패"; rc=1; fi ;;
      L|NP) echo "$u: 비밀번호 상태 $st(L=잠김·NP=없음) — chage 대상 아님(예외 증빙)" ;;
      *) echo "$u: 비밀번호 상태 확인 실패"; rc=1 ;;
    esac
  done
  return $rc
}

u03_faillock() { # Debian pam_faillock 표준 순서. 순서가 틀리면 전체 로그인이 막히므로 형식이 예상과 다르면 손대지 않는다
  set_kv "$HR/etc/security/faillock.conf" deny 10
  set_kv "$HR/etc/security/faillock.conf" unlock_time 120
  local ca="$HR/etc/pam.d/common-auth" ac="$HR/etc/pam.d/common-account"
  if ! has_active 'pam_faillock\.so' "$ca"; then
    grep -qE '^auth[[:space:]]+\[success=1 default=ignore\][[:space:]]+pam_unix\.so' "$ca" || { echo "common-auth 형식이 예상과 다름 — 수정 안 함"; return 1; }
    sed -i -E 's/^(auth[[:space:]]+\[success=1 default=ignore\][[:space:]]+pam_unix\.so.*)$/auth\trequisite\t\t\tpam_faillock.so preauth\n\1\nauth\t[default=die]\t\t\tpam_faillock.so authfail\nauth\tsufficient\t\t\tpam_faillock.so authsucc/' "$ca"
  fi
  has_active 'pam_faillock\.so' "$ac" || printf 'account\trequired\t\t\tpam_faillock.so\n' >> "$ac"
  [[ $(grep -cE '^[[:space:]]*auth[[:space:]].*pam_faillock\.so' "$ca") -eq 3 ]]
}

u01_ssh() { # drop-in을 쓰고 문법이 틀리면 즉시 지운다(다음 sshd 재기동 때 잠금 방지). 앞 번호 drop-in이 덮어쓰는지도 확인
  local d="$HR/etc/ssh/sshd_config.d" f
  f="$d/10-kisa.conf"
  printf '# KISA U-01\nPermitRootLogin no\n' > "$f"
  if ! sshd -t; then rm -f "$f"; echo "sshd -t 실패 — drop-in 삭제"; return 1; fi
  systemctl reload ssh || return 1
  [[ "$(sshd -T | awk '$1=="permitrootlogin"{print $2}')" == no ]] || { echo "유효값이 no가 아님(앞 번호 drop-in이 덮어씀?)"; return 1; }
}

u06_wheel() {
  local f="$HR/etc/pam.d/su"
  grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' "$f" && return 0
  sed -i -E '0,/^#[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so[[:space:]]*$/s//auth       required   pam_wheel.so group=sudo/' "$f"
  [[ $(grep -cE '^auth[[:space:]]+required[[:space:]]+pam_wheel\.so group=sudo' "$f") -eq 1 ]]
}

u37_cron() { # 원문 p80~82: crontab 실행 파일 root·750(SGID 제거), 관련 파일 640, cron.* 디렉터리 700(KISA 750 이하 + CIS 700)
  # 디렉터리는 GNU chmod가 숫자 4자리로는 SGID·sticky를 남기므로 00700(5자리)으로 특수 비트까지 지운다. 실패는 모두 1로
  local d rc=0
  if [[ -e "$HR/usr/bin/crontab" ]]; then chmod 750 "$HR/usr/bin/crontab" || rc=1; fi
  chmod 640 "$HR/etc/crontab" || rc=1
  if [[ -d "$HR/etc/cron.d" ]]; then find "$HR/etc/cron.d" -maxdepth 1 -type f -exec chmod 640 {} + || rc=1; fi
  for d in cron.hourly cron.daily cron.weekly cron.monthly cron.d; do
    if [[ -d "$HR/etc/$d" ]]; then chmod 00700 "$HR/etc/$d" || rc=1; fi
  done
  return $rc
}

# SSH 잠금 방지: 지금 열린 SSH 연결의 출발지가 모두 관리망(192.168.56.0/24)일 때만 ufw를 켠다
mgmt_ssh_ok() {
  local peers p; peers=$(ss -tnH state established '( sport = :22 )' 2>/dev/null | awk '{print $4}' | sed -E 's/^\[?(::ffff:)?//; s/\]?:[0-9]+$//')
  [[ -n "$peers" ]] || { echo "SSH 연결 출발지를 확인 못 함"; return 1; }
  for p in $peers; do [[ "$p" == 192.168.56.* ]] || { echo "관리망 밖 SSH 연결($p) — ufw 활성화 중단"; return 1; }; done
}
u28_ufw() { # 인바운드만 제한. 아웃바운드는 열어 둔다(에이전트 1514/tcp, OPNsense 차단 탐지 100110 시험 유지)
  mgmt_ssh_ok || return 1
  ufw default deny incoming && ufw default allow outgoing \
  && ufw allow from 192.168.56.0/24 to any port 22 proto tcp comment 'KISA U-28 mgmt ssh' \
  && ufw allow 80/tcp comment 'KISA U-28 web' \
  && ufw --force enable && grep -qE '^ENABLED=yes' /etc/ufw/ufw.conf
}

main_harden() {
  TS=$(date -u +%Y%m%dT%H%M%SZ); BK="/root/kisa-backup-$TS"; mkdir -p "$BK"; chmod 700 "$BK"
  echo "HARDEN 시작 $TS 백업 $BK"
  bk /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/pam.d/common-password /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/su \
     /etc/security/pwquality.conf /etc/security/faillock.conf /etc/login.defs /etc/shadow /etc/rsyslog.conf \
     /etc/crontab /etc/cron.d /etc/ufw /usr/bin/crontab /usr/bin/pkexec
  # 백업한 shadow 사본은 원본과 같은 기준(400)으로
  [[ -f "$BK/etc/shadow" ]] && chmod 400 "$BK/etc/shadow"
  step U-64 "apt-get update" apt-get update -q
  step U-64 "apt-get full-upgrade(설정 유지, 보류 패키지 포함)" apt-get -y -q -o Dpkg::Options::=--force-confold full-upgrade
  # pam-auth-update가 common-* 파일을 다시 쓰므로 PAM 수동 편집은 패키지 설치 뒤에 한다
  step U-02 "libpam-pwquality 설치" apt-get -y -q install libpam-pwquality
  step U-02 "pwquality.conf minlen 8, d/u/l/ocredit -1, enforce_for_root" u02_pwquality
  step U-02 "common-password에 pam_pwhistory remember=4" u02_history
  step U-02 "login.defs MAX 90 / MIN 1" u02_logindefs
  step U-02 "기존 계정 chage(비밀번호 사용 계정만)" u02_existing
  step U-03 "faillock deny=10 unlock_time=120 + common-auth·common-account" u03_faillock
  step U-01 "sshd_config.d/10-kisa.conf PermitRootLogin no + reload" u01_ssh
  step U-06 "pam.d/su pam_wheel group=sudo" u06_wheel
  step U-18 "chmod 400 /etc/shadow" chmod 400 /etc/shadow
  step U-21 "chmod 640 /etc/rsyslog.conf" chmod 640 /etc/rsyslog.conf
  step U-23 "chmod u-s /usr/bin/pkexec" chmod u-s /usr/bin/pkexec
  step U-37 "crontab 750, /etc/crontab·cron.d 파일 640, cron.* 디렉터리 700" u37_cron
  step U-28 "ufw 인바운드 기본 거부 + 22(관리망)·80 허용, 활성화" u28_ufw
  echo "재부팅 필요 여부: $([[ -f /var/run/reboot-required ]] && echo 예 || echo 아니오)"
  echo "에이전트: $(systemctl is-active wazuh-agent)"
  echo "HARDEN 끝 $(date -u +%FT%TZ) 백업 $BK"
  echo "SUMMARY | 조치 OK=$OKN NG=$NGN"
}

if [[ -z "${HARDEN_NO_MAIN:-}" ]]; then main_harden; fi

#!/usr/bin/env bash
# harden.sh 함수 테스트 — 가짜 루트(HARDEN_ROOT)에 Ubuntu 22.04 기본 파일을 만들어 편집 결과를 확인한다.
# root·sshd·ufw가 필요한 명령은 셸 함수로 흉내 낸다. 사용: bash harden-tests.sh <harden.sh 경로>
set -u
HSCRIPT="${1:?harden.sh 경로}"
PASS=0; FAIL=0
check() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  기대: %s\n  실제: %s\n' "$1" "$2" "$3"; fi; }
new_root() { HRT=$(mktemp -d); mkdir -p "$HRT"/etc/{pam.d,security,ssh/sshd_config.d,cron.d/sub}; }
put() { printf '%s\n' "$2" > "$HRT/$1"; }
hrun() { HARDEN_ROOT="$HRT" HARDEN_NO_MAIN=1 bash -c "source '$HSCRIPT'; $1"; }
done_root() { rm -rf "$HRT"; }

CP_NOPWQ=$'password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt\npassword\trequisite\t\t\tpam_deny.so\npassword\trequired\t\t\tpam_permit.so'
CP_PWQ=$'password\trequisite\t\t\tpam_pwquality.so retry=3\npassword\t[success=1 default=ignore]\tpam_unix.so obscure use_authtok try_first_pass yescrypt\npassword\trequisite\t\t\tpam_deny.so\npassword\trequired\t\t\tpam_permit.so'
CA_DEF=$'auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\nauth\toptional\t\t\tpam_cap.so'
SU_DEF=$'auth       sufficient pam_rootok.so\n# auth       required   pam_wheel.so\n# auth       sufficient pam_wheel.so trust\n# auth       required   pam_wheel.so deny group=nosu'

t_set_kv_commented_examples() { new_root; put etc/security/pwquality.conf $'# minlen = 9\n# minlen = 10'
  hrun 'set_kv "$HR/etc/security/pwquality.conf" minlen 8'
  check t_set_kv_commented_examples "1:1" "$(grep -c '^minlen = 8$' "$HRT/etc/security/pwquality.conf"):$(grep -c '^# minlen' "$HRT/etc/security/pwquality.conf")"; done_root; }
t_set_kv_active_replace() { new_root; put etc/security/pwquality.conf $'# minlen = 9\nminlen = 5'
  hrun 'set_kv "$HR/etc/security/pwquality.conf" minlen 8'
  check t_set_kv_active_replace "1:0" "$(grep -c '^minlen = 8$' "$HRT/etc/security/pwquality.conf"):$(grep -c '^minlen = 5' "$HRT/etc/security/pwquality.conf")"; done_root; }
t_u02_history_requires_pwquality() { new_root; put etc/pam.d/common-password "$CP_NOPWQ"; local before; before=$(md5sum < "$HRT/etc/pam.d/common-password")
  hrun 'u02_history' >/dev/null; local rc=$?
  check t_u02_history_requires_pwquality "1:same" "$rc:$([[ "$(md5sum < "$HRT/etc/pam.d/common-password")" == "$before" ]] && echo same || echo changed)"; done_root; }
t_u02_history_above_unix_once() { new_root; put etc/pam.d/common-password "$CP_PWQ"
  hrun 'u02_history; u02_history' >/dev/null
  local h u; h=$(grep -n pam_pwhistory "$HRT/etc/pam.d/common-password" | cut -d: -f1); u=$(grep -n pam_unix "$HRT/etc/pam.d/common-password" | cut -d: -f1)
  check t_u02_history_above_unix_once "1:above" "$(grep -c pam_pwhistory "$HRT/etc/pam.d/common-password"):$([[ "${h:-99}" -lt "${u:-0}" ]] && echo above || echo below)"; done_root; }
t_u02_history_comment_not_blocking() { new_root; put etc/pam.d/common-password "# password required pam_pwhistory.so remember=5"$'\n'"$CP_PWQ"
  hrun 'u02_history' >/dev/null
  check t_u02_history_comment_not_blocking 1 "$(grep -cE '^password[[:space:]]+required[[:space:]]+pam_pwhistory\.so remember=4' "$HRT/etc/pam.d/common-password")"; done_root; }
t_u02_logindefs() { new_root; put etc/login.defs $'PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0'; hrun 'u02_logindefs'; local rc=$?
  check t_u02_logindefs "0:90:1" "$rc:$(awk '/^PASS_MAX_DAYS/{print $2}' "$HRT/etc/login.defs"):$(awk '/^PASS_MIN_DAYS/{print $2}' "$HRT/etc/login.defs")"; done_root; }
t_u02_existing_lock_exempt() { new_root; put etc/passwd $'root:x:0:0::/root:/bin/bash\nwebadmin:x:1000:1000::/home/webadmin:/bin/bash'
  local out; out=$(hrun 'passwd() { case "$2" in root) echo "root L 12/01/2026";; *) echo "$2 P 12/01/2026";; esac; }; chage() { echo "chage $*"; }; u02_existing')
  check t_u02_existing_lock_exempt "chage:예외" "$(grep -q 'chage -M 90 -m 1 webadmin' <<<"$out" && echo chage):$(grep -q 'root: 비밀번호 상태 L' <<<"$out" && echo 예외)"; done_root; }
t_u03_order_idempotent() { new_root; put etc/pam.d/common-auth "$CA_DEF"; put etc/pam.d/common-account $'account\t[success=1 new_authtok_reqd=done default=ignore]\tpam_unix.so'
  put etc/security/faillock.conf $'# deny = 3\n# unlock_time = 600'
  hrun 'u03_faillock; u03_faillock' >/dev/null; local rc=$?
  local seq; seq=$(awk '/^auth/{print $NF=="nullok"?"unix":$3" "$4}' "$HRT/etc/pam.d/common-auth" | head -5 | tr '\n' '|')
  check t_u03_order_sequence 'pam_faillock.so preauth|unix|pam_faillock.so authfail|pam_faillock.so authsucc|pam_deny.so |' "$seq"
  check t_u03_idempotent "0:3:1:1" "$rc:$(grep -c pam_faillock "$HRT/etc/pam.d/common-auth"):$(grep -c pam_faillock "$HRT/etc/pam.d/common-account"):$(grep -c '^deny = 10$' "$HRT/etc/security/faillock.conf")"; done_root; }
t_u03_unexpected_untouched() { new_root; put etc/pam.d/common-auth 'auth required pam_unix.so nullok'; put etc/pam.d/common-account ''; put etc/security/faillock.conf ''
  hrun 'u03_faillock' >/dev/null; local rc=$?
  check t_u03_unexpected_untouched "1:0" "$rc:$(grep -c pam_faillock "$HRT/etc/pam.d/common-auth")"; done_root; }
t_u06_wheel_once() { new_root; put etc/pam.d/su "$SU_DEF"; hrun 'u06_wheel; u06_wheel'
  check t_u06_wheel_once "1:2" "$(grep -cE '^auth[[:space:]]+required[[:space:]]+pam_wheel\.so group=sudo' "$HRT/etc/pam.d/su"):$(grep -c '^# auth.*pam_wheel' "$HRT/etc/pam.d/su")"; done_root; }
t_u37_cron_files_only() { new_root; mkdir -p "$HRT/usr/bin" "$HRT/etc/cron.daily"; put usr/bin/crontab x; put etc/crontab x; put etc/cron.d/job x
  chmod 2755 "$HRT/usr/bin/crontab"; chmod 644 "$HRT/etc/crontab" "$HRT/etc/cron.d/job"; chmod 755 "$HRT/etc/cron.d/sub" "$HRT/etc/cron.daily"
  hrun 'u37_cron'; check t_u37_cron_files_only "750:640:640:755:700:700" "$(stat -c %a "$HRT/usr/bin/crontab"):$(stat -c %a "$HRT/etc/crontab"):$(stat -c %a "$HRT/etc/cron.d/job"):$(stat -c %a "$HRT/etc/cron.d/sub"):$(stat -c %a "$HRT/etc/cron.daily"):$(stat -c %a "$HRT/etc/cron.d")"; chmod -R u+rwx "$HRT"; done_root; }
t_u01_rollback_on_bad_config() { new_root
  hrun 'sshd() { [[ "$1" == -t ]] && return 1; }; systemctl() { return 0; }; u01_ssh' >/dev/null; local rc=$?
  check t_u01_rollback_on_bad_config "1:gone" "$rc:$([[ -e "$HRT/etc/ssh/sshd_config.d/10-kisa.conf" ]] && echo left || echo gone)"; done_root; }
t_u01_detects_override() { new_root
  hrun 'sshd() { [[ "$1" == -t ]] && return 0; echo "permitrootlogin yes"; }; systemctl() { return 0; }; u01_ssh' >/dev/null; local rc=$?
  check t_u01_detects_override 1 "$rc"; done_root; }
t_mgmt_ssh_ok() {
  local a b c
  a=$(HARDEN_NO_MAIN=1 bash -c "source '$HSCRIPT'; ss() { echo '0 0 10.10.10.20:22 192.168.56.1:51000'; }; mgmt_ssh_ok >/dev/null; echo \$?")
  b=$(HARDEN_NO_MAIN=1 bash -c "source '$HSCRIPT'; ss() { printf '0 0 10.10.10.20:22 192.168.56.1:51000\n0 0 10.10.10.20:22 10.10.10.5:40000\n'; }; mgmt_ssh_ok >/dev/null; echo \$?")
  c=$(HARDEN_NO_MAIN=1 bash -c "source '$HSCRIPT'; ss() { :; }; mgmt_ssh_ok >/dev/null; echo \$?")
  check t_mgmt_ssh_ok "0:1:1" "$a:$b:$c"; }

t_u28_aborts_outside_mgmt() { # 관리망 밖 SSH 연결이 있으면 ufw를 아예 건드리지 않는다
  local out; out=$(HARDEN_NO_MAIN=1 bash -c "source '$HSCRIPT'; ss() { echo '0 0 10.10.10.20:22 10.10.10.5:40000'; }; ufw() { echo UFW-CALLED; }; u28_ufw; echo rc=\$?")
  check t_u28_aborts_outside_mgmt "rc=1:no-ufw" "$(grep -o 'rc=[0-9]' <<<"$out"):$(grep -q UFW-CALLED <<<"$out" && echo ufw-called || echo no-ufw)"; }

t_u02_existing_failure_propagates() { new_root; put etc/passwd $'webadmin:x:1000:1000::/home/webadmin:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash'
  local rc; hrun 'passwd() { echo "$2 P 12/01/2026"; }; chage() { [[ "$*" == *webadmin* ]] && return 1; return 0; }; u02_existing' >/dev/null; rc=$?
  check t_u02_existing_failure_propagates 1 "$rc"; done_root; }
t_u37_dir_special_bits() { new_root; mkdir -p "$HRT/etc/cron.daily"; put etc/crontab x; chmod 2755 "$HRT/etc/cron.daily"
  hrun 'u37_cron'; check t_u37_dir_special_bits 700 "$(stat -c %a "$HRT/etc/cron.daily")"; chmod -R u+rwx "$HRT"; done_root; }

for t in $(declare -F | awk '{print $3}' | grep '^t_'); do "$t"; done
printf 'HARDEN-TESTS PASS %d / FAIL %d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]

#!/usr/bin/env bash
# 점검 스크립트 픽스처 테스트. 점검 실행과는 별개 — 임시 디렉터리(AUDIT_ROOT)를 가짜 루트로 쓴다.
# 사용: bash run-tests.sh <kisa-u-audit.sh 경로>
set -u
SCRIPT="${1:?kisa-u-audit.sh 경로를 주세요}"
PASS=0; FAIL=0

# 테스트마다 새 셸에서 스크립트를 불러와 전역 상태(카운터)가 섞이지 않게 한다.
run_in_audit() { AUDIT_NO_MAIN=1 bash -c "source '$SCRIPT'; $1"; }

check() { # check <테스트명> <기대값> <실제값>
  if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); printf 'FAIL %s\n  기대: %s\n  실제: %s\n' "$1" "$2" "$3"; fi
}

t_emit_format() {
  check t_emit_format 'U-01 | 양호 | x' "$(run_in_audit 'FORMAT=text; emit U-01 양호 x')"
}
t_emit_rejects_bad_verdict() {
  check t_emit_rejects_bad_verdict 'U-01 | 점검불가 | x; invalid-verdict=좋음' "$(run_in_audit 'FORMAT=text; emit U-01 좋음 x')"
}
t_missing_file_is_unknown() {
  local root; root=$(mktemp -d)
  local out; out=$(AUDIT_ROOT="$root" run_in_audit '
    check_UT1() { probe stat -c %a "$AUDIT_ROOT/etc/nofile" || { emit U-T1 점검불가 "$PROBE_ERR"; return; }; emit U-T1 양호 "$PROBE_OUT"; }
    FORMAT=text; check_UT1' | cut -d'|' -f2 | tr -d ' ')
  rm -rf "$root"
  check t_missing_file_is_unknown '점검불가' "$out"
}
t_only_filter() {
  local out; out=$(run_in_audit '
    check_U01() { emit U-01 양호 a; }; check_U02() { emit U-02 취약 b; }
    main --only U-01')
  check t_only_filter_lines 2 "$(printf '%s\n' "$out" | wc -l | tr -d ' ')"
  check t_only_filter_first 'U-01 | 양호 | a' "$(printf '%s\n' "$out" | head -1)"
}
t_summary_excludes_na() {
  local out; out=$(run_in_audit '
    check_U01() { emit U-01 양호 a; }; check_U02() { emit U-02 취약 b; }
    check_U03() { emit U-03 해당없음 c; }; check_U04() { emit U-04 해당없음 d; }
    main --only U-01,U-02,U-03,U-04' | tail -1)
  check t_summary_excludes_na 'SUMMARY | 양호=1 취약=1 수동확인=0 해당없음=2 점검불가=0 | 양호율=50%' "$out"
}
t_csv_format() {
  local out; out=$(run_in_audit 'check_U01() { emit U-01 양호 "a,b"; }; main --format csv' | head -1)
  check t_csv_format '"U-01","양호","a,b"' "$out"
}


# ---- 픽스처 도구: fx_new → 임시 루트, fx <상대경로> <내용> → 파일 생성 ----
fx_new() { FXR=$(mktemp -d); }
fx() { mkdir -p "$(dirname "$FXR/$1")"; printf '%s\n' "$2" > "$FXR/$1"; }
fx_run() { AUDIT_ROOT="$FXR" run_in_audit "FORMAT=text; $1" | cut -d'|' -f2 | tr -d ' '; rm -rf "$FXR"; }
SS_HDR='Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port'

# U-01 root 원격 접속 제한
t_U01_dropin_first_wins() { fx_new; fx usr/sbin/sshd x; fx _ss_tuln.txt "$SS_HDR"
  fx etc/ssh/sshd_config $'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes'
  fx etc/ssh/sshd_config.d/50-local.conf 'PermitRootLogin no'
  check t_U01_dropin_first_wins 양호 "$(fx_run check_U01)"; }
t_U01_prohibit_password_is_vuln() { fx_new; fx usr/sbin/sshd x; fx _ss_tuln.txt "$SS_HDR"
  fx etc/ssh/sshd_config 'PermitRootLogin prohibit-password'
  check t_U01_prohibit_password_is_vuln 취약 "$(fx_run check_U01)"; }
t_U01_default_unset_is_vuln() { fx_new; fx usr/sbin/sshd x; fx _ss_tuln.txt "$SS_HDR"
  fx etc/ssh/sshd_config '# 아무 설정 없음'
  check t_U01_default_unset_is_vuln 취약 "$(fx_run check_U01)"; }
t_U01_telnet_listening_is_vuln() { fx_new; fx _ss_tuln.txt "$SS_HDR"$'\ntcp LISTEN 0 128 0.0.0.0:23 0.0.0.0:*'
  check t_U01_telnet_listening_is_vuln 취약 "$(fx_run check_U01)"; }
t_U01_missing_config_unknown() { fx_new; fx usr/sbin/sshd x; fx _ss_tuln.txt "$SS_HDR"
  check t_U01_missing_config_unknown 점검불가 "$(fx_run check_U01)"; }

# U-02 비밀번호 관리정책
U02_PWQ=$'minlen = 8\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1'
U02_CP=$'password requisite pam_pwquality.so retry=3\npassword required pam_pwhistory.so remember=4\npassword [success=1 default=ignore] pam_unix.so obscure use_authtok yescrypt'
t_U02_good() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"; fx etc/pam.d/common-password "$U02_CP"
  fx etc/login.defs $'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1'
  check t_U02_good 양호 "$(fx_run check_U02)"; }
t_U02_max_days_too_long() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"; fx etc/pam.d/common-password "$U02_CP"
  fx etc/login.defs $'PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 1'
  check t_U02_max_days_too_long 취약 "$(fx_run check_U02)"; }
t_U02_credit_not_minus1() { fx_new; fx etc/security/pwquality.conf $'minlen = 8\ndcredit = 0\nucredit = -1\nlcredit = -1\nocredit = -1'
  fx etc/pam.d/common-password "$U02_CP"; fx etc/login.defs $'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1'
  check t_U02_credit_not_minus1 취약 "$(fx_run check_U02)"; }
t_U02_module_missing() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"
  fx etc/pam.d/common-password 'password [success=1 default=ignore] pam_unix.so obscure yescrypt'
  fx etc/login.defs $'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1'
  check t_U02_module_missing 취약 "$(fx_run check_U02)"; }
t_U02_missing_pam_unknown() { fx_new; fx etc/login.defs $'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1'
  check t_U02_missing_pam_unknown 점검불가 "$(fx_run check_U02)"; }

# U-03 계정 잠금 임계값
t_U03_faillock_conf_10() { fx_new; fx etc/pam.d/common-auth $'auth requisite pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so nullok\nauth [default=die] pam_faillock.so authfail'
  fx etc/security/faillock.conf 'deny = 10'
  check t_U03_faillock_conf_10 양호 "$(fx_run check_U03)"; }
t_U03_inline_deny_11() { fx_new; fx etc/pam.d/common-auth 'auth required pam_faillock.so preauth deny=11'
  check t_U03_inline_deny_11 취약 "$(fx_run check_U03)"; }
t_U03_commented_module() { fx_new; fx etc/pam.d/common-auth $'#auth required pam_faillock.so preauth deny=5\nauth [success=1 default=ignore] pam_unix.so nullok'
  check t_U03_commented_module 취약 "$(fx_run check_U03)"; }
t_U03_missing_unknown() { fx_new; check t_U03_missing_unknown 점검불가 "$(fx_run check_U03)"; }

# U-04 비밀번호 파일 보호
t_U04_shadow_used() { fx_new; fx etc/passwd $'root:x:0:0:root:/root:/bin/bash\ndongwoo:x:1000:1000::/home/dongwoo:/bin/bash'; fx etc/shadow 'root:*:1::::::'
  check t_U04_shadow_used 양호 "$(fx_run check_U04)"; }
t_U04_hash_in_passwd() { fx_new; fx etc/passwd $'root:$6$abc$def:0:0:root:/root:/bin/bash'; fx etc/shadow 'root:*:1::::::'
  check t_U04_hash_in_passwd 취약 "$(fx_run check_U04)"; }
t_U04_missing_unknown() { fx_new; check t_U04_missing_unknown 점검불가 "$(fx_run check_U04)"; }

# U-05 root 외 UID 0
t_U05_only_root() { fx_new; fx etc/passwd $'root:x:0:0:root:/root:/bin/bash\nbin:x:2:2::/bin:/usr/sbin/nologin'
  check t_U05_only_root 양호 "$(fx_run check_U05)"; }
t_U05_extra_uid0() { fx_new; fx etc/passwd $'root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash'
  check t_U05_extra_uid0 취약 "$(fx_run check_U05)"; }
t_U05_missing_unknown() { fx_new; check t_U05_missing_unknown 점검불가 "$(fx_run check_U05)"; }

# U-06 su 사용 제한
U06_PW=$'root:x:0:0:root:/root:/bin/bash\ndongwoo:x:1000:1000::/home/dongwoo:/bin/bash'
t_U06_wheel_enabled() { fx_new; fx etc/passwd "$U06_PW"; fx etc/pam.d/su 'auth       required   pam_wheel.so group=sudo'
  check t_U06_wheel_enabled 양호 "$(fx_run check_U06)"; }
t_U06_wheel_commented() { fx_new; fx etc/passwd "$U06_PW"; fx etc/pam.d/su '# auth       required   pam_wheel.so'
  check t_U06_wheel_commented 취약 "$(fx_run check_U06)"; }
t_U06_root_only_system() { fx_new; fx etc/passwd 'root:x:0:0:root:/root:/bin/bash'; fx etc/pam.d/su '# auth required pam_wheel.so'
  check t_U06_root_only_system 양호 "$(fx_run check_U06)"; }
t_U06_missing_unknown() { fx_new; fx etc/passwd "$U06_PW"; check t_U06_missing_unknown 점검불가 "$(fx_run check_U06)"; }

for t in $(declare -F | awk '{print $3}' | grep '^t_'); do "$t"; done
printf 'PASS %d / FAIL %d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]

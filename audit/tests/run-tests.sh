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
fx_run() { AUDIT_ROOT="$FXR" run_in_audit "FORMAT=text; $1" | cut -d'|' -f2 | tr -d ' '; chmod -R u+rwx "$FXR" 2>/dev/null; rm -rf "$FXR"; }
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
t_U04_shadow_used() { fx_new; fx etc/passwd $'root:x:0:0:root:/root:/bin/bash\nwebadmin:x:1000:1000::/home/webadmin:/bin/bash'; fx etc/shadow 'root:*:1::::::'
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
U06_PW=$'root:x:0:0:root:/root:/bin/bash\nwebadmin:x:1000:1000::/home/webadmin:/bin/bash'
t_U06_wheel_enabled() { fx_new; fx etc/passwd "$U06_PW"; fx etc/pam.d/su 'auth       required   pam_wheel.so group=sudo'
  check t_U06_wheel_enabled 양호 "$(fx_run check_U06)"; }
t_U06_wheel_commented() { fx_new; fx etc/passwd "$U06_PW"; fx etc/pam.d/su '# auth       required   pam_wheel.so'
  check t_U06_wheel_commented 취약 "$(fx_run check_U06)"; }
t_U06_root_only_system() { fx_new; fx etc/passwd 'root:x:0:0:root:/root:/bin/bash'; fx etc/pam.d/su '# auth required pam_wheel.so'
  check t_U06_root_only_system 양호 "$(fx_run check_U06)"; }
t_U06_missing_unknown() { fx_new; fx etc/passwd "$U06_PW"; check t_U06_missing_unknown 점검불가 "$(fx_run check_U06)"; }


# ---- Task 4 픽스처 도구 ----
# 픽스처에서는 root 소유 파일을 만들 수 없으므로 <파일>.__owner 사이드카에 소유자를 적는다(스크립트가 테스트 모드에서만 읽음).
fxo() { fx "$1" "$2"; printf '%s' "$3" > "$FXR/$1.__owner"; chmod "$4" "$FXR/$1"; }   # fxo <경로> <내용> <소유자> <권한>
fxscan() { printf '%s' "$2" > "$FXR/_find_$1.txt"; }                                    # find 결과 주입(빈 문자열=발견 없음)

# U-14 root PATH
t_U14_dot_in_middle() { fx_new; fx etc/profile 'export PATH=/usr/bin:.:/bin'; check t_U14_dot_in_middle 취약 "$(fx_run check_U14)"; }
t_U14_dot_at_end_ok() { fx_new; fx etc/profile 'PATH="$PATH:."'; check t_U14_dot_at_end_ok 양호 "$(fx_run check_U14)"; }
t_U14_empty_entry_front() { fx_new; fx root/.profile 'PATH=:/usr/bin:/bin'; fx etc/profile '# x'; check t_U14_empty_entry_front 취약 "$(fx_run check_U14)"; }
t_U14_none_readable() { fx_new; check t_U14_none_readable 점검불가 "$(fx_run check_U14)"; }

# U-15 소유자 없는 파일
t_U15_none() { fx_new; fxscan U15 ''; check t_U15_none 양호 "$(fx_run check_U15)"; }
t_U15_found() { fx_new; fxscan U15 '/opt/x'; check t_U15_found 취약 "$(fx_run check_U15)"; }
t_U15_scan_fail() { fx_new; check t_U15_scan_fail 점검불가 "$(fx_run check_U15)"; }

# 단일 파일 소유자·권한 (U-16·18·19·21·22)
t_U16_ok() { fx_new; fxo etc/passwd 'root:x:0:0::/root:/bin/bash' root 644; check t_U16_ok 양호 "$(fx_run check_U16)"; }
t_U16_too_wide() { fx_new; fxo etc/passwd 'root:x:0:0::/root:/bin/bash' root 666; check t_U16_too_wide 취약 "$(fx_run check_U16)"; }
t_U16_wrong_owner() { fx_new; fxo etc/passwd 'root:x:0:0::/root:/bin/bash' webadmin 644; check t_U16_wrong_owner 취약 "$(fx_run check_U16)"; }
t_U16_missing() { fx_new; check t_U16_missing 점검불가 "$(fx_run check_U16)"; }
t_U18_640_is_vuln() { fx_new; fxo etc/shadow 'root:*:1::::::' root 640; check t_U18_640_is_vuln 취약 "$(fx_run check_U18)"; }
t_U18_400_ok() { fx_new; fxo etc/shadow 'root:*:1::::::' root 400; check t_U18_400_ok 양호 "$(fx_run check_U18)"; }
t_U19_ok() { fx_new; fxo etc/hosts '127.0.0.1 localhost' root 644; check t_U19_ok 양호 "$(fx_run check_U19)"; }
t_U21_644_is_vuln() { fx_new; fxo etc/rsyslog.conf 'x' root 644; check t_U21_644_is_vuln 취약 "$(fx_run check_U21)"; }
t_U21_bin_owner_ok() { fx_new; fxo etc/rsyslog.conf 'x' bin 640; check t_U21_bin_owner_ok 양호 "$(fx_run check_U21)"; }
t_U22_ok() { fx_new; fxo etc/services 'ssh 22/tcp' root 644; check t_U22_ok 양호 "$(fx_run check_U22)"; }
t_U22_setuid_bit_is_vuln() { fx_new; fxo etc/services 'ssh 22/tcp' root 4644; check t_U22_setuid_bit_is_vuln 취약 "$(fx_run check_U22)"; }

# U-17 시작 스크립트
t_U17_none() { fx_new; fxscan U17 ''; check t_U17_none 양호 "$(fx_run check_U17)"; }
t_U17_found() { fx_new; fxscan U17 '/etc/init.d/bad'; check t_U17_found 취약 "$(fx_run check_U17)"; }
t_U17_scan_fail() { fx_new; check t_U17_scan_fail 점검불가 "$(fx_run check_U17)"; }

# U-20 (x)inetd.conf
t_U20_absent_na() { fx_new; check t_U20_absent_na 해당없음 "$(fx_run check_U20)"; }
t_U20_present_ok() { fx_new; fxo etc/xinetd.conf 'x' root 600; check t_U20_present_ok 양호 "$(fx_run check_U20)"; }
t_U20_present_wide() { fx_new; fxo etc/inetd.conf 'x' root 644; check t_U20_present_wide 취약 "$(fx_run check_U20)"; }

# U-23 SUID·SGID (수동)
t_U23_none() { fx_new; fxscan U23 ''; check t_U23_none 양호 "$(fx_run check_U23)"; }
t_U23_found_manual() { fx_new; fxscan U23 $'/usr/bin/passwd\n/usr/bin/su'; check t_U23_found_manual 수동확인 "$(fx_run check_U23)"; }
t_U23_scan_fail() { fx_new; check t_U23_scan_fail 점검불가 "$(fx_run check_U23)"; }

# U-24 홈 환경변수 파일
U24_PW=$'root:x:0:0::/root:/bin/bash\nwebadmin:x:1000:1000::/home/webadmin:/bin/bash'
t_U24_ok() { fx_new; fx etc/passwd "$U24_PW"; fxo home/webadmin/.bashrc x webadmin 644; fxo root/.profile x root 644; check t_U24_ok 양호 "$(fx_run check_U24)"; }
t_U24_group_writable() { fx_new; fx etc/passwd "$U24_PW"; fxo home/webadmin/.profile x webadmin 664; check t_U24_group_writable 취약 "$(fx_run check_U24)"; }
t_U24_foreign_owner() { fx_new; fx etc/passwd "$U24_PW"; fxo home/webadmin/.bashrc x nobody 644; check t_U24_foreign_owner 취약 "$(fx_run check_U24)"; }
t_U24_no_passwd() { fx_new; check t_U24_no_passwd 점검불가 "$(fx_run check_U24)"; }

# U-25 world writable (수동)
t_U25_none() { fx_new; fxscan U25 ''; check t_U25_none 양호 "$(fx_run check_U25)"; }
t_U25_found_manual() { fx_new; fxscan U25 '/tmp/x'; check t_U25_found_manual 수동확인 "$(fx_run check_U25)"; }

# U-26 /dev 일반 파일 (수동)
t_U26_none() { fx_new; fxscan U26 ''; check t_U26_none 양호 "$(fx_run check_U26)"; }
t_U26_found_manual() { fx_new; fxscan U26 '/dev/abc'; check t_U26_found_manual 수동확인 "$(fx_run check_U26)"; }

# U-27 .rhosts·hosts.equiv (+ r 서비스 3근거)
U27_PW=$'root:x:0:0::/root:/bin/bash\nwebadmin:x:1000:1000::/home/webadmin:/bin/bash'
t_U27_absent_na() { fx_new; fx etc/passwd "$U27_PW"; fx _dpkg.txt 'openssh-server'; fx _units.txt 'ssh.service'; fx _ss_tuln.txt "$SS_HDR"
  check t_U27_absent_na 해당없음 "$(fx_run check_U27)"; }
t_U27_service_plus_is_vuln() { fx_new; fx etc/passwd "$U27_PW"; fx _dpkg.txt 'rsh-server'; fx _units.txt ''; fx _ss_tuln.txt "$SS_HDR"
  fxo etc/hosts.equiv '+' root 600; check t_U27_service_plus_is_vuln 취약 "$(fx_run check_U27)"; }
t_U27_socket_only_counts() { fx_new; fx etc/passwd "$U27_PW"; fx _dpkg.txt ''; fx _units.txt 'rlogin.socket'; fx _ss_tuln.txt "$SS_HDR"
  fxo home/webadmin/.rhosts 'host1 webadmin' webadmin 600; check t_U27_socket_only_counts 양호 "$(fx_run check_U27)"; }
t_U27_inventory_fail() { fx_new; fx etc/passwd "$U27_PW"; check t_U27_inventory_fail 점검불가 "$(fx_run check_U27)"; }


# 부모 디렉터리에 못 들어가면 '없음'이 아니라 '못 읽음' — 숨은 가짜 양호 방지(12-15 -NoSudo 실측에서 발견)
t_U14_unreadable_root_dir() { fx_new; fx etc/profile '# x'; fx root/.profile 'PATH=.:/bin'; chmod 000 "$FXR/root"
  check t_U14_unreadable_root_dir 점검불가 "$(fx_run check_U14)"; }
t_U24_unreadable_home() { fx_new; fx etc/passwd "$U24_PW"; fxo home/webadmin/.bashrc x webadmin 644; mkdir -p "$FXR/root"; chmod 000 "$FXR/root"
  check t_U24_unreadable_home 점검불가 "$(fx_run check_U24)"; }


# ---- Task 5: 서비스·패치 ----
# 기본 픽스처: target-web과 같은 상태(ssh·nginx만, 로컬 DNS 스텁 127.0.0.53)
SVC_BASE_SS="$SS_HDR"$'\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\nudp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\ntcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*'
svc_base() { fx_new; fx _dpkg.txt $'openssh-server\nnginx\ncron\nufw\nbind9-dnsutils\ntelnet'; fx _units.txt $'ssh.service\nnginx.service\ncron.service\nufw.service\nsystemd-resolved.service'; fx _ss_tuln.txt "$SVC_BASE_SS"; }

t_U34_absent_na() { svc_base; check t_U34_absent_na 해당없음 "$(fx_run check_U34)"; }
t_U34_port_listening_vuln() { svc_base; fx _ss_tuln.txt "$SVC_BASE_SS"$'\ntcp LISTEN 0 5 0.0.0.0:79 0.0.0.0:*'; check t_U34_port_listening_vuln 취약 "$(fx_run check_U34)"; }
t_U34_package_only_manual() { svc_base; fx _dpkg.txt $'openssh-server\nfingerd'; check t_U34_package_only_manual 수동확인 "$(fx_run check_U34)"; }
t_U34_inventory_fail() { fx_new; check t_U34_inventory_fail 점검불가 "$(fx_run check_U34)"; }
for _id in U35 U36 U39 U40 U41 U42 U43 U44 U45 U46 U47 U49 U50 U59 U61; do
  eval "t_${_id}_absent_na() { svc_base; check t_${_id}_absent_na 해당없음 \"\$(fx_run check_${_id})\"; }"
done
t_U49_bind_wildcard_vuln_or_manual() { svc_base; fx _dpkg.txt $'bind9'; fx _ss_tuln.txt "$SVC_BASE_SS"$'\nudp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*'
  check t_U49_bind_wildcard_vuln_or_manual 수동확인 "$(fx_run check_U49)"; }
t_U59_snmp_listening_manual() { svc_base; fx _dpkg.txt snmpd; fx _ss_tuln.txt "$SVC_BASE_SS"$'\nudp UNCONN 0 0 0.0.0.0:161 0.0.0.0:*'
  check t_U59_snmp_listening_manual 수동확인 "$(fx_run check_U59)"; }

# U-38 DoS 취약 서비스(적용 항목: 없으면 양호)
t_U38_none_ok() { svc_base; check t_U38_none_ok 양호 "$(fx_run check_U38)"; }
t_U38_chargen_vuln() { svc_base; fx _ss_tuln.txt "$SVC_BASE_SS"$'\ntcp LISTEN 0 5 0.0.0.0:19 0.0.0.0:*'; check t_U38_chargen_vuln 취약 "$(fx_run check_U38)"; }
t_U38_ntp_server_vuln() { svc_base; fx _ss_tuln.txt "$SVC_BASE_SS"$'\nudp UNCONN 0 0 0.0.0.0:123 0.0.0.0:*'; check t_U38_ntp_server_vuln 취약 "$(fx_run check_U38)"; }

# U-37 crontab·at 권한
t_U37_ok() { fx_new; fxo usr/bin/crontab x root 750; fxo etc/crontab x root 640; mkdir -p "$FXR/etc/cron.daily"; chmod 700 "$FXR/etc/cron.daily"; printf root > "$FXR/etc/cron.daily.__owner"; check t_U37_ok 양호 "$(fx_run check_U37)"; }
t_U37_crontab_other_exec() { fx_new; fxo usr/bin/crontab x root 2755; fxo etc/crontab x root 640; check t_U37_crontab_other_exec 취약 "$(fx_run check_U37)"; }
t_U37_etc_crontab_644() { fx_new; fxo usr/bin/crontab x root 750; fxo etc/crontab x root 644; check t_U37_etc_crontab_644 취약 "$(fx_run check_U37)"; }
t_U37_spool_wide() { fx_new; fxo usr/bin/crontab x root 750; fxo etc/crontab x root 640; fxo var/spool/cron/crontabs/webadmin x webadmin 644
  check t_U37_spool_wide 취약 "$(fx_run check_U37)"; }
t_U37_no_cron_na() { fx_new; check t_U37_no_cron_na 해당없음 "$(fx_run check_U37)"; }

# U-28 접속 IP·포트 제한
t_U28_ufw_enabled() { fx_new; fx etc/default/ufw 'DEFAULT_INPUT_POLICY="DROP"'; fx etc/ufw/ufw.conf 'ENABLED=yes'; fx etc/ufw/user.rules $'### tuple ### allow tcp 22 0.0.0.0/0 any 192.168.56.0/24 in\n-A ufw-user-input -p tcp --dport 22 -s 192.168.56.0/24 -j ACCEPT'
  check t_U28_ufw_enabled 양호 "$(fx_run check_U28)"; }
t_U28_ufw_disabled() { fx_new; fx etc/ufw/ufw.conf 'ENABLED=no'; fx etc/ufw/user.rules ''; check t_U28_ufw_disabled 취약 "$(fx_run check_U28)"; }
t_U28_tcpwrappers() { fx_new; fx etc/hosts.deny 'ALL: ALL'; fx etc/hosts.allow 'sshd: 192.168.56.0/24'; check t_U28_tcpwrappers 수동확인 "$(fx_run check_U28)"; }
t_U28_ufw_enabled_no_rules() { fx_new; fx etc/ufw/ufw.conf 'ENABLED=yes'; fx etc/ufw/user.rules '# empty'; check t_U28_ufw_enabled_no_rules 취약 "$(fx_run check_U28)"; }

# U-64 패치 관리(수동: 근거 수집)
t_U64_manual_with_evidence() { fx_new; fx etc/apt/apt.conf.d/20auto-upgrades 'APT::Periodic::Unattended-Upgrade "1";'
  fx var/log/dpkg.log '2026-12-14 05:43:28 upgrade libc6:amd64 2.35-0ubuntu3.17 2.35-0ubuntu3.18'; fx _apt_upgradable.txt $'Listing...\nopenssl/jammy-security 3.0.2-0ubuntu1.20 amd64 [upgradable from: 3.0.2-0ubuntu1.19]'
  check t_U64_manual_with_evidence 수동확인 "$(fx_run check_U64)"; }
t_U64_no_evidence_unknown() { fx_new; check t_U64_no_evidence_unknown 점검불가 "$(fx_run check_U64)"; }


# ---- agy 코드 검토(2026-12-15) 재현 테스트 ----
# F2 서비스 목록 일부 수집 실패 → 이후 항목도 점검불가(해당없음으로 떨어지면 안 됨)
t_svc_partial_inventory_unknown() {
  local out; out=$(run_in_audit 'dpkg-query() { echo nginx; }; systemctl() { return 1; }; ss() { echo hdr; }
    FORMAT=text; check_U34; check_U35' | cut -d'|' -f2 | tr -d ' ' | tr '\n' ',')
  check t_svc_partial_inventory_unknown '점검불가,점검불가,' "$out"; }
# F3 faillock.conf를 못 읽으면 기본값 3으로 양호 처리하지 않음
t_U03_faillock_conf_unreadable() { fx_new; fx etc/pam.d/common-auth 'auth requisite pam_faillock.so preauth'; fx etc/security/faillock.conf 'deny = 20'; chmod 000 "$FXR/etc/security/faillock.conf"
  check t_U03_faillock_conf_unreadable 점검불가 "$(fx_run check_U03)"; }
# F4 디렉터리를 못 읽으면 glob이 비어 양호·해당없음이 되면 안 됨
t_U37_spool_unreadable() { fx_new; fxo usr/bin/crontab x root 750; fxo etc/crontab x root 640; fxo var/spool/cron/crontabs/webadmin x webadmin 644; chmod 000 "$FXR/var/spool/cron/crontabs"
  check t_U37_spool_unreadable 점검불가 "$(fx_run check_U37)"; }
t_U20_xinetd_dir_unreadable() { fx_new; fxo etc/xinetd.d/x 'x' root 644; chmod 000 "$FXR/etc/xinetd.d"; check t_U20_xinetd_dir_unreadable 점검불가 "$(fx_run check_U20)"; }
t_U14_profiled_unreadable() { fx_new; fx etc/profile '# x'; fx etc/profile.d/a.sh 'PATH=.:/bin'; chmod 000 "$FXR/etc/profile.d"; check t_U14_profiled_unreadable 점검불가 "$(fx_run check_U14)"; }
t_U02_pwqd_unreadable() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"; fx etc/security/pwquality.conf.d/x.conf 'minlen = 4'; chmod 000 "$FXR/etc/security/pwquality.conf.d/x.conf"
  fx etc/pam.d/common-password "$U02_CP"; fx etc/login.defs $'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1'
  check t_U02_pwqd_unreadable 점검불가 "$(fx_run check_U02)"; }
# F5 존재 확인·포함 파일 못 읽음
t_U01_sshd_dir_unreadable() { fx_new; fx usr/sbin/sshd x; fx _ss_tuln.txt "$SS_HDR"; chmod 000 "$FXR/usr/sbin"; check t_U01_sshd_dir_unreadable 점검불가 "$(fx_run check_U01)"; }
t_U01_include_unreadable() { fx_new; fx usr/sbin/sshd x; fx _ss_tuln.txt "$SS_HDR"; fx etc/ssh/sshd_config $'Include /etc/ssh/sshd_config.d/*.conf'
  fx etc/ssh/sshd_config.d/10.conf 'PermitRootLogin yes'; chmod 000 "$FXR/etc/ssh/sshd_config.d/10.conf"; check t_U01_include_unreadable 점검불가 "$(fx_run check_U01)"; }
t_U27_rhosts_unreadable() { fx_new; fx etc/passwd "$U27_PW"; fx _dpkg.txt ''; fx _units.txt ''; fx _ss_tuln.txt "$SS_HDR"; fx home/webadmin/.rhosts '+'; chmod 000 "$FXR/home/webadmin"
  check t_U27_rhosts_unreadable 점검불가 "$(fx_run check_U27)"; }
# F6 /etc/passwd 못 읽음·빈 파일
t_U06_passwd_unreadable() { fx_new; fx etc/pam.d/su '# auth required pam_wheel.so'; fx etc/passwd "$U06_PW"; chmod 000 "$FXR/etc/passwd"; check t_U06_passwd_unreadable 점검불가 "$(fx_run check_U06)"; }
t_U04_empty_passwd() { fx_new; : > "$FXR/etc_tmp"; mkdir -p "$FXR/etc"; : > "$FXR/etc/passwd"; fx etc/shadow 'root:*:1::::::'; check t_U04_empty_passwd 점검불가 "$(fx_run check_U04)"; }
t_U05_empty_passwd() { fx_new; mkdir -p "$FXR/etc"; : > "$FXR/etc/passwd"; check t_U05_empty_passwd 점검불가 "$(fx_run check_U05)"; }
t_U24_none_checked_unknown() { fx_new; fx etc/passwd 'root:x:0:0::/root:/bin/bash'; mkdir -p "$FXR/root"; check t_U24_none_checked_unknown 점검불가 "$(fx_run check_U24)"; }
# F8 U-28 기본 인바운드 정책·hosts.allow ALL
t_U28_default_input_accept() { fx_new; fx etc/default/ufw 'DEFAULT_INPUT_POLICY="ACCEPT"'; fx etc/ufw/ufw.conf 'ENABLED=yes'; fx etc/ufw/user.rules '### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in'
  check t_U28_default_input_accept 취약 "$(fx_run check_U28)"; }
t_U28_hosts_allow_all() { fx_new; fx etc/hosts.deny 'ALL: ALL'; fx etc/hosts.allow 'ALL: ALL'; check t_U28_hosts_allow_all 취약 "$(fx_run check_U28)"; }
t_U28_quoted_enabled() { fx_new; fx etc/default/ufw 'DEFAULT_INPUT_POLICY="DROP"'; fx etc/ufw/ufw.conf 'ENABLED="yes"'; fx etc/ufw/user.rules '### tuple ### allow tcp 22 0.0.0.0/0 any 192.168.56.0/24 in'
  check t_U28_quoted_enabled 양호 "$(fx_run check_U28)"; }
# F9 U-02 순서·범위·더 엄격한 credit
t_U02_pwhistory_below_unix() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"; fx etc/login.defs $'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1'
  fx etc/pam.d/common-password $'password requisite pam_pwquality.so retry=3\npassword [success=1 default=ignore] pam_unix.so obscure yescrypt\npassword required pam_pwhistory.so remember=4'
  check t_U02_pwhistory_below_unix 취약 "$(fx_run check_U02)"; }
t_U02_max_days_zero() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"; fx etc/pam.d/common-password "$U02_CP"; fx etc/login.defs $'PASS_MAX_DAYS 0\nPASS_MIN_DAYS 1'
  check t_U02_max_days_zero 취약 "$(fx_run check_U02)"; }
t_U02_credit_minus2_ok() { fx_new; fx etc/security/pwquality.conf $'minlen = 8\ndcredit = -2\nucredit = -1\nlcredit = -1\nocredit = -1'; fx etc/pam.d/common-password "$U02_CP"; fx etc/login.defs $'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1'
  check t_U02_credit_minus2_ok 양호 "$(fx_run check_U02)"; }
t_U02_non_numeric() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"; fx etc/pam.d/common-password "$U02_CP"; fx etc/login.defs $'PASS_MAX_DAYS abc\nPASS_MIN_DAYS 1'
  check t_U02_non_numeric 취약 "$(fx_run check_U02)"; }
# F10 U-14 경계
t_U14_single_dot() { fx_new; fx etc/profile 'PATH="."'; check t_U14_single_dot 취약 "$(fx_run check_U14)"; }
t_U14_double_colon_end() { fx_new; fx etc/profile 'PATH=/usr/bin::'; check t_U14_double_colon_end 취약 "$(fx_run check_U14)"; }
# F11 정규식·경계
t_U27_plus_second_field() { fx_new; fx etc/passwd "$U27_PW"; fx _dpkg.txt 'rsh-server'; fx _units.txt ''; fx _ss_tuln.txt "$SS_HDR"; fxo home/webadmin/.rhosts 'host1 +' webadmin 600
  check t_U27_plus_second_field 취약 "$(fx_run check_U27)"; }
t_U37_crontab_other_write() { fx_new; fxo usr/bin/crontab x root 2752; fxo etc/crontab x root 640; check t_U37_crontab_other_write 취약 "$(fx_run check_U37)"; }
t_U37_crontab_wrong_owner() { fx_new; fxo usr/bin/crontab x webadmin 750; fxo etc/crontab x root 640; check t_U37_crontab_wrong_owner 취약 "$(fx_run check_U37)"; }
t_U03_multiple_deny() { fx_new; fx etc/pam.d/common-auth $'auth requisite pam_faillock.so preauth deny=5\nauth [default=die] pam_faillock.so authfail deny=20'
  check t_U03_multiple_deny 취약 "$(fx_run check_U03)"; }
t_U03_negative_deny() { fx_new; fx etc/pam.d/common-auth 'auth required pam_faillock.so preauth deny=-1'; check t_U03_negative_deny 취약 "$(fx_run check_U03)"; }
t_U01_include_multi() { fx_new; fx usr/sbin/sshd x; fx _ss_tuln.txt "$SS_HDR"; fx etc/ssh/sshd_config $'Include /etc/ssh/a/*.conf /etc/ssh/b/*.conf\nPermitRootLogin yes'
  fx etc/ssh/b/1.conf 'PermitRootLogin no'; check t_U01_include_multi 양호 "$(fx_run check_U01)"; }
t_U01_key_equals() { fx_new; fx usr/sbin/sshd x; fx _ss_tuln.txt "$SS_HDR"; fx etc/ssh/sshd_config 'PermitRootLogin=no'; check t_U01_key_equals 양호 "$(fx_run check_U01)"; }
# F12 인자·판정 검증
t_main_missing_value() { local out; out=$(timeout 5 bash -c "AUDIT_NO_MAIN=1; source '$SCRIPT'; main --only; echo rc=\$?" 2>/dev/null | tail -1); check t_main_missing_value 'rc=2' "$out"; }
t_emit_space_verdict() { check t_emit_space_verdict '점검불가' "$(run_in_audit 'FORMAT=text; emit U-01 "양호 취약" x' 2>/dev/null | cut -d'|' -f2 | tr -d ' ')"; }

# U-37 원문 대조(2026-12-15, p80~82): 특수 비트 불가, cron.hourly·daily·weekly·monthly 디렉터리 포함, 작업 목록 소유자 root
t_U37_crontab_sgid_vuln() { fx_new; fxo usr/bin/crontab x root 2750; fxo etc/crontab x root 640; check t_U37_crontab_sgid_vuln 취약 "$(fx_run check_U37)"; }
t_U37_cron_dir_755_vuln() { fx_new; fxo usr/bin/crontab x root 750; fxo etc/crontab x root 640; mkdir -p "$FXR/etc/cron.daily"; chmod 755 "$FXR/etc/cron.daily"; printf root > "$FXR/etc/cron.daily.__owner"
  check t_U37_cron_dir_755_vuln 취약 "$(fx_run check_U37)"; }
t_U37_spool_user_owner_vuln() { fx_new; fxo usr/bin/crontab x root 750; fxo etc/crontab x root 640; fxo var/spool/cron/crontabs/webadmin x webadmin 600
  check t_U37_spool_user_owner_vuln 취약 "$(fx_run check_U37)"; }

# ---- agy 3차 코드 확인(2026-12-16) 재현 테스트 ----
t_U03_nonint_deny() { fx_new; fx etc/pam.d/common-auth 'auth requisite pam_faillock.so preauth deny=abc'; fx etc/security/faillock.conf 'deny = 5'
  check t_U03_nonint_deny 취약 "$(fx_run check_U03)"; }
t_U03_partial_deny() { fx_new; fx etc/pam.d/common-auth $'auth requisite pam_faillock.so preauth deny=5\nauth [default=die] pam_faillock.so authfail'; fx etc/security/faillock.conf 'deny = 20'
  check t_U03_partial_deny 취약 "$(fx_run check_U03)"; }
t_U03_octal_conf() { fx_new; fx etc/pam.d/common-auth 'auth requisite pam_faillock.so preauth'; fx etc/security/faillock.conf 'deny = 012'
  check t_U03_octal_conf 취약 "$(fx_run check_U03)"; }
t_U02_octal_max_days() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"; fx etc/pam.d/common-password "$U02_CP"; fx etc/login.defs $'PASS_MAX_DAYS 0120\nPASS_MIN_DAYS 1'
  check t_U02_octal_max_days 취약 "$(fx_run check_U02)"; }
t_U02_inline_minlen_nonint() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"; fx etc/login.defs $'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1'
  fx etc/pam.d/common-password $'password requisite pam_pwquality.so retry=3 minlen=8abc\npassword required pam_pwhistory.so remember=4\npassword [success=1 default=ignore] pam_unix.so obscure yescrypt'
  check t_U02_inline_minlen_nonint 취약 "$(fx_run check_U02)"; }
t_U02_inline_remember_neg() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"; fx etc/security/pwhistory.conf 'remember = 5'; fx etc/login.defs $'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1'
  fx etc/pam.d/common-password $'password requisite pam_pwquality.so retry=3\npassword required pam_pwhistory.so remember=-4\npassword [success=1 default=ignore] pam_unix.so obscure yescrypt'
  check t_U02_inline_remember_neg 취약 "$(fx_run check_U02)"; }
t_U14_empty_single_quote() { fx_new; fx etc/profile "PATH=''"; check t_U14_empty_single_quote 취약 "$(fx_run check_U14)"; }
t_U14_export_empty() { fx_new; fx etc/profile 'export PATH='; check t_U14_export_empty 취약 "$(fx_run check_U14)"; }
for _v in 'Include=/etc/ssh/sshd_config.d/*.conf' 'INCLUDE /etc/ssh/sshd_config.d/*.conf' 'Include "/etc/ssh/sshd_config.d/*.conf"'; do
  _n=$(( ${_n:-0} + 1 ))
  eval "t_U01_include_variant_${_n}() { fx_new; fx usr/sbin/sshd x; fx _ss_tuln.txt \"\$SS_HDR\"; fx etc/ssh/sshd_config \$'${_v}\\nPermitRootLogin no'; fx etc/ssh/sshd_config.d/10.conf 'PermitRootLogin yes'
    check t_U01_include_variant_${_n} 취약 \"\$(fx_run check_U01)\"; }"
done

# ---- 전체 재검증(2026-12-23) 재현 테스트: 취약한 설정이 양호로 나오던 경우 ----
UFW_ON() { fx etc/default/ufw 'DEFAULT_INPUT_POLICY="DROP"'; fx etc/ufw/ufw.conf 'ENABLED=yes'; }
UFW_MGMT='### tuple ### allow tcp 22 0.0.0.0/0 any 192.168.56.0/24 in'
t_U28_allow_any_any() { fx_new; UFW_ON; fx etc/ufw/user.rules '### tuple ### allow any any 0.0.0.0/0 any 0.0.0.0/0 in'
  check t_U28_allow_any_any 취약 "$(fx_run check_U28)"; }
t_U28_ssh_from_anywhere() { fx_new; UFW_ON; fx etc/ufw/user.rules '### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in'
  check t_U28_ssh_from_anywhere 취약 "$(fx_run check_U28)"; }
t_U28_ssh_in_range_app_rule() { fx_new; UFW_ON; fx etc/ufw/user.rules '### tuple ### limit tcp 20:25,80 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in'
  check t_U28_ssh_in_range_app_rule 취약 "$(fx_run check_U28)"; }
t_U28_v6_open() { fx_new; UFW_ON; fx etc/ufw/user.rules "$UFW_MGMT"; fx etc/ufw/user6.rules '### tuple ### allow tcp 22 ::/0 any ::/0 in'
  check t_U28_v6_open 취약 "$(fx_run check_U28)"; }
t_U28_out_rule_only() { fx_new; UFW_ON; fx etc/ufw/user.rules '### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 out'
  check t_U28_out_rule_only 취약 "$(fx_run check_U28)"; }
t_U28_target_web_rules_ok() { fx_new; UFW_ON   # harden.sh u28_ufw가 만드는 상태: 22는 관리망만, 80은 공개
  fx etc/ufw/user.rules "$UFW_MGMT comment=4b495341"$'\n### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in comment=4b495341'
  fx etc/ufw/user6.rules '### tuple ### allow tcp 80 ::/0 any ::/0 in comment=4b495341'
  check t_U28_target_web_rules_ok 양호 "$(fx_run check_U28)"; }
t_U06_wheel_optional() { fx_new; fx etc/passwd "$U06_PW"; fx etc/pam.d/su 'auth optional pam_wheel.so'; check t_U06_wheel_optional 취약 "$(fx_run check_U06)"; }
t_U06_wheel_sufficient_trust() { fx_new; fx etc/passwd "$U06_PW"; fx etc/pam.d/su 'auth sufficient pam_wheel.so trust'; check t_U06_wheel_sufficient_trust 취약 "$(fx_run check_U06)"; }
t_U06_wheel_deny_group_only() { fx_new; fx etc/passwd "$U06_PW"; fx etc/pam.d/su 'auth required pam_wheel.so deny group=nosu'; check t_U06_wheel_deny_group_only 취약 "$(fx_run check_U06)"; }
U03_UNIX='auth [success=1 default=ignore] pam_unix.so nullok'
t_U03_no_authfail() { fx_new; fx etc/security/faillock.conf 'deny = 10'; fx etc/pam.d/common-auth $'auth requisite pam_faillock.so preauth\n'"$U03_UNIX"
  check t_U03_no_authfail 취약 "$(fx_run check_U03)"; }
t_U03_preauth_optional() { fx_new; fx etc/security/faillock.conf 'deny = 10'; fx etc/pam.d/common-auth $'auth optional pam_faillock.so preauth\n'"$U03_UNIX"$'\nauth [default=die] pam_faillock.so authfail'
  check t_U03_preauth_optional 취약 "$(fx_run check_U03)"; }
t_U03_authfail_above_unix() { fx_new; fx etc/security/faillock.conf 'deny = 10'; fx etc/pam.d/common-auth $'auth requisite pam_faillock.so preauth\nauth [default=die] pam_faillock.so authfail\n'"$U03_UNIX"
  check t_U03_authfail_above_unix 취약 "$(fx_run check_U03)"; }
t_U03_preauth_below_unix() { fx_new; fx etc/security/faillock.conf 'deny = 10'; fx etc/pam.d/common-auth "$U03_UNIX"$'\nauth requisite pam_faillock.so preauth\nauth [default=die] pam_faillock.so authfail'
  check t_U03_preauth_below_unix 취약 "$(fx_run check_U03)"; }
t_U03_tally_optional() { fx_new; fx etc/pam.d/common-auth $'auth optional pam_tally2.so deny=5\n'"$U03_UNIX"; check t_U03_tally_optional 취약 "$(fx_run check_U03)"; }
t_U14_path_in_comment() { fx_new; fx etc/profile 'export PATH=".:/usr/bin" # default PATH=/usr/bin'; check t_U14_path_in_comment 취약 "$(fx_run check_U14)"; }
t_U14_two_assignments() { fx_new; fx etc/profile 'PATH=.:/bin; PATH=/usr/bin'; check t_U14_two_assignments 취약 "$(fx_run check_U14)"; }
t_U14_comment_dot_ignored() { fx_new; fx etc/profile 'PATH=/usr/bin:/bin # 예: PATH=.:/bin'; check t_U14_comment_dot_ignored 양호 "$(fx_run check_U14)"; }
t_U02_pwquality_optional() { fx_new; fx etc/security/pwquality.conf "$U02_PWQ"; fx etc/login.defs $'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1'
  fx etc/pam.d/common-password "${U02_CP/password requisite pam_pwquality/password optional pam_pwquality}"
  check t_U02_pwquality_optional 취약 "$(fx_run check_U02)"; }
t_U64_commented_setting() { fx_new; fx etc/apt/apt.conf.d/20auto-upgrades '// APT::Periodic::Unattended-Upgrade "1";'
  local out; out=$(AUDIT_ROOT="$FXR" run_in_audit 'FORMAT=text; check_U64'); rm -rf "$FXR"
  check t_U64_commented_setting 1 "$(grep -c '설정 없음' <<<"$out")"; }
# 2026-12-23 교차 검토 2차 지적
t_U03_bracket_die_ok() { fx_new; fx etc/pam.d/common-auth $'auth [success=ok ignore=ignore default=die] pam_faillock.so preauth deny=5\n'"$U03_UNIX"$'\nauth [default=die] pam_faillock.so authfail deny=5'
  check t_U03_bracket_die_ok 양호 "$(fx_run check_U03)"; }
t_U03_bracket_ignore() { fx_new; fx etc/pam.d/common-auth $'auth [default=ignore] pam_faillock.so preauth deny=5\n'"$U03_UNIX"$'\nauth [default=die] pam_faillock.so authfail deny=5'
  check t_U03_bracket_ignore 취약 "$(fx_run check_U03)"; }
t_U03_unix_requisite() { fx_new; fx etc/pam.d/common-auth $'auth requisite pam_faillock.so preauth deny=5\nauth requisite pam_unix.so nullok\nauth [default=die] pam_faillock.so authfail deny=5'
  check t_U03_unix_requisite 취약 "$(fx_run check_U03)"; }
t_U03_tally_below_unix() { fx_new; fx etc/pam.d/common-auth "$U03_UNIX"$'\nauth required pam_tally2.so deny=5'
  check t_U03_tally_below_unix 취약 "$(fx_run check_U03)"; }
t_U06_bracket_die_ok() { fx_new; fx etc/pam.d/su 'auth [success=ok default=die] pam_wheel.so group=sudo'; fx etc/passwd 'u:x:1000:1000::/home/u:/bin/bash'
  check t_U06_bracket_die_ok 양호 "$(fx_run check_U06)"; }
t_U06_bracket_auth_err_ignored() { fx_new; fx etc/pam.d/su 'auth [perm_denied=ignore default=die] pam_wheel.so group=sudo'; fx etc/passwd 'u:x:1000:1000::/home/u:/bin/bash'
  check t_U06_bracket_auth_err_ignored 취약 "$(fx_run check_U06)"; }
t_U14_escaped_quote() { fx_new; fx etc/profile 'echo "a \" # b"; PATH=.:/usr/bin'; check t_U14_escaped_quote 취약 "$(fx_run check_U14)"; }
t_U14_partial_quote() { fx_new; fx etc/profile 'PATH="/opt/my app":.:/usr/bin'; check t_U14_partial_quote 취약 "$(fx_run check_U14)"; }
t_U14_comment_after_semicolon() { fx_new; fx etc/profile 'PATH=/usr/bin;# 예;PATH=.:/bin'; check t_U14_comment_after_semicolon 양호 "$(fx_run check_U14)"; }
fx_ufw() { fx_new; fx etc/ufw/ufw.conf 'ENABLED=yes'; fx etc/default/ufw 'DEFAULT_INPUT_POLICY="DROP"'; fx etc/ufw/user.rules "$1"; }
t_U28_portless_proto_ok() { fx_ufw $'### tuple ### allow tcp 22 0.0.0.0/0 any 192.168.56.0/24 in\n### tuple ### allow esp any 0.0.0.0/0 any 0.0.0.0/0 in'
  check t_U28_portless_proto_ok 양호 "$(fx_run check_U28)"; }
t_U28_route_only() { fx_ufw '### tuple ### route:allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in_eth0!out_eth1'; check t_U28_route_only 취약 "$(fx_run check_U28)"; }
t_U28_app_named_in_out_only() { fx_ufw '### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in_proxy - out'; check t_U28_app_named_in_out_only 취약 "$(fx_run check_U28)"; }
t_U28_app_named_out_open() { fx_ufw '### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 out_ssh - in comment=6f7574'; check t_U28_app_named_out_open 취약 "$(fx_run check_U28)"; }
t_U28_counts_ipv6_rules() { fx_ufw '# 규칙 없음'; fx etc/ufw/user6.rules '### tuple ### allow tcp 80 ::/0 any ::/0 in'
  local out; out=$(AUDIT_ROOT="$FXR" run_in_audit 'FORMAT=text; check_U28'); rm -rf "$FXR"
  check t_U28_counts_ipv6_rules 1 "$(grep -c '규칙 1개' <<<"$out")"; }
t_U64_trailing_comment() { fx_new; fx etc/apt/apt.conf.d/20auto-upgrades $'APT::Periodic::Update-Package-Lists "1"; // Unattended-Upgrade "1";\n/* APT::Periodic::Unattended-Upgrade "1"; */\n/*\nAPT::Periodic::Unattended-Upgrade "1";\n*/'
  local out; out=$(AUDIT_ROOT="$FXR" run_in_audit 'FORMAT=text; check_U64'); rm -rf "$FXR"
  check t_U64_trailing_comment 1 "$(grep -c '설정 없음' <<<"$out")"; }
t_U03_deny_before_authfail() { fx_new; fx etc/pam.d/common-auth $'auth requisite pam_faillock.so preauth deny=5\nauth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\nauth [default=die] pam_faillock.so authfail deny=5'
  check t_U03_deny_before_authfail 취약 "$(fx_run check_U03)"; }
t_U03_bracket_default_first() { fx_new; fx etc/pam.d/common-auth $'auth [default=die success=ok] pam_faillock.so preauth deny=5\n'"$U03_UNIX"$'\nauth [default=die] pam_faillock.so authfail deny=5'
  check t_U03_bracket_default_first 양호 "$(fx_run check_U03)"; }
t_U06_bracket_default_first() { fx_new; fx etc/pam.d/su 'auth [default=bad success=ok] pam_wheel.so group=sudo'; fx etc/passwd 'u:x:1000:1000::/home/u:/bin/bash'
  check t_U06_bracket_default_first 양호 "$(fx_run check_U06)"; }
t_U06_bracket_ignore_after_default() { fx_new; fx etc/pam.d/su 'auth [default=bad perm_denied=ignore] pam_wheel.so group=sudo'; fx etc/passwd 'u:x:1000:1000::/home/u:/bin/bash'
  check t_U06_bracket_ignore_after_default 취약 "$(fx_run check_U06)"; }
t_U14_double_hash_comment() { fx_new; fx etc/profile 'export PATH="/usr/bin:/bin" ## 이전: PATH=.:/usr/bin # 제거'; check t_U14_double_hash_comment 양호 "$(fx_run check_U14)"; }
t_U14_param_expansion_hash() { fx_new; fx etc/profile 'x=${0##*/}; PATH=.:/usr/bin'; check t_U14_param_expansion_hash 취약 "$(fx_run check_U14)"; }
t_U03_authfail_first_no_error() { fx_new; fx etc/pam.d/common-auth $'auth [default=die] pam_faillock.so authfail deny=5\n'"$U03_UNIX"
  local err; err=$(AUDIT_ROOT="$FXR" run_in_audit 'FORMAT=text; check_U03' 2>&1 >/dev/null); rm -rf "$FXR"; check t_U03_authfail_first_no_error '' "$err"; }

for t in $(declare -F | awk '{print $3}' | grep '^t_'); do "$t"; done
printf 'PASS %d / FAIL %d\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]

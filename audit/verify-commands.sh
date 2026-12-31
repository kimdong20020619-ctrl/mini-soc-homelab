#!/usr/bin/env bash
# Task 6 1단 독립 대조: 점검 스크립트와 "다른 방법"으로 실제 상태를 확인한다(읽기 전용).
# 실행: powershell -ExecutionPolicy Bypass -File audit\run-audit.ps1 -Label verify -ScriptPath audit\verify-commands.sh
# 각 절의 명령은 audit/verification.md 표의 "독립 확인" 칸과 같다. 직접 한 줄씩 다시 쳐 봐도 된다.
set -u
# 로그인 계정: sudo로 돌리면 sudo를 부른 계정
U=${SUDO_USER:-$(id -un)}
sec() { printf '### %s\n' "$1"; }

sec "U-01 설정 파일 직접 열람(스크립트는 sshd -T)"
grep -rniE '^[[:space:]]*PermitRootLogin' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ || echo "(PermitRootLogin 설정 없음 → OpenSSH 기본값 prohibit-password)"
sec "U-02 계정 실제 만료 정책·패키지(스크립트는 설정 파일 파싱)"
chage -l "$U" | grep -E 'Maximum|Minimum'
dpkg-query -W -f '${Package} ${Status}\n' libpam-pwquality 2>/dev/null || echo "libpam-pwquality 미설치"
grep -nE 'pwquality|pwhistory|cracklib' /etc/pam.d/common-password || echo "(common-password에 pwquality·pwhistory 없음)"
sec "U-03 PAM 전체 검색(스크립트는 common-auth만)"
grep -rnE 'pam_(faillock|tally2?)' /etc/pam.d/ || echo "(PAM 어디에도 faillock·tally 없음)"
sec "U-04 passwd 두 번째 필드 분포(스크립트는 x가 아닌 계정 목록)"
getent passwd | cut -d: -f2 | sort | uniq -c
sec "U-05 getent로 UID 0 조회(스크립트는 /etc/passwd 직접)"
getent passwd | awk -F: '$3==0 {print $1}'
sec "U-06 su 권한·pam_wheel 줄 원문"
ls -l /usr/bin/su; grep -n pam_wheel /etc/pam.d/su
sec "U-14 root 로그인 셸의 실제 PATH(스크립트는 설정 파일 파싱)"
su - root -c 'echo "$PATH"'
sec "U-15 소유자 없는 파일(printf로 소유 UID 표시)"
find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /dev \) -prune -o \( -nouser -o -nogroup \) -printf '%p uid=%U gid=%G\n' 2>/dev/null | head -5; echo "(끝)"
sec "U-16·18·19·21·22 ls -l(스크립트는 stat)"
ls -l /etc/passwd /etc/shadow /etc/hosts /etc/rsyslog.conf /etc/services
sec "U-17 시작 스크립트: 그룹·기타 쓰기 비트 또는 root 외 소유"
find /etc/init.d /etc/systemd/system /lib/systemd/system -type f \( -perm /022 -o ! -user root \) -printf '%m %u:%g %p\n' 2>/dev/null | head; echo "(끝)"
sec "U-20 inetd·xinetd 파일"
ls -l /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d 2>&1
sec "U-23 SUID·SGID 파일의 패키지 소유(사람이 판정할 근거)"
find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /dev -o -path /snap \) -prune -o -type f -perm /6000 -print 2>/dev/null \
  | while read -r f; do printf '%s %s\n' "$(stat -c %a "$f")" "$(dpkg -S "$f" 2>/dev/null | cut -d: -f1 || echo 패키지없음) $f"; done
sec "U-24 홈 환경변수 파일 ls"
ls -l /root/.profile /root/.bashrc "/home/$U"/.profile "/home/$U"/.bashrc "/home/$U"/.bash_logout 2>&1
sec "U-25 world writable 개수(-perm -o+w 표현)"
find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /dev -o -path /snap \) -prune -o -type f -perm -o+w -print 2>/dev/null | wc -l
sec "U-26 /dev 일반 파일 개수"
find /dev -type f 2>/dev/null | wc -l
sec "U-27 r 서비스·신뢰 파일"
ls -l /etc/hosts.equiv /root/.rhosts "/home/$U"/.rhosts 2>&1
sec "U-28 ufw 서비스 상태·설정(스크립트는 ufw.conf·user.rules)"
systemctl is-active ufw; systemctl is-enabled ufw; grep -E '^ENABLED' /etc/ufw/ufw.conf; ls -l /etc/hosts.allow /etc/hosts.deny 2>&1
sec "U-37 cron 파일 권한"
ls -l /usr/bin/crontab /etc/crontab; ls -l /etc/cron.d/; ls -l /var/spool/cron/crontabs/ 2>&1
sec "U-38·해당없음 18개: 프로세스 이름까지 리슨 소켓(스크립트는 ss -tuln)"
ss -tulpn
sec "해당없음 18개: 실제 구동 중인 서비스(스크립트는 유닛 파일 목록)"
systemctl list-units --type=service,socket --state=running --no-legend | awk '{print $1}' | tr '\n' ' '; echo
sec "U-64 패치 이력·자동 업데이트"
cat /etc/apt/apt.conf.d/20auto-upgrades; grep -h 'Start-Date' /var/log/apt/history.log 2>/dev/null | tail -3
sec "SCA(3단 대조 가능 여부)"
grep -A3 '<sca>' /var/ossec/etc/ossec.conf; grep -i 'sca:' /var/ossec/logs/ossec.log | tail -4; ls /var/ossec/ruleset/sca/ 2>&1 | head
sec "최종 조치 확인(2026-12-15 보정2 이후 추가 절)"
ls -ld /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d
passwd -S root; passwd -S "$U"; chage -l "$U" | grep -E 'Maximum|Minimum|Password expires'
grep -E '^DEFAULT_(INPUT|OUTPUT)_POLICY' /etc/default/ufw
grep -nE 'pam_(faillock|pwquality|pwhistory)' /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password
dpkg-query -W -f '${Package}\n' | grep -E '^(gnome-screensaver|xscreensaver|light-locker|xserver-xorg-core|gdm3|lightdm)$' || echo "데스크톱·화면 잠금 패키지 없음"
echo "SUMMARY | 독립 대조 명령 실행 완료"

#!/usr/bin/env bash
# Task 8 보정(2026-12-15) — harden.sh 1차 실행 결함 2건 보정 후 같은 세션에서 전체 점검을 이어서 실행한다.
#  1) 백업본(/root/kisa-backup-*)에 남은 SUID·SGID 비트 제거
#  2) apt-get upgrade가 보류한 패키지(보안 3개 포함)를 full-upgrade로 적용
# 실행 묶음: harden-fix.sh + kisa-u-audit.sh (뒤의 점검이 SUMMARY를 내므로 실행기가 저장한다)
set -u
export DEBIAN_FRONTEND=noninteractive
echo "FIX 시작 $(date -u +%FT%TZ)"
echo "FIX | 백업 SUID 제거 전: $(find /root -path '/root/kisa-backup-*' -type f -perm /6000 2>/dev/null | tr '\n' ' ')"
find /root -path '/root/kisa-backup-*' -type f -perm /6000 -exec chmod u-s,g-s {} + && echo "FIX | U-23 | 백업 SUID 제거 | OK"
echo "FIX | 백업 SUID 제거 후: $(find /root -path '/root/kisa-backup-*' -type f -perm /6000 2>/dev/null | wc -l)개"
echo "FIX | 보류 패키지: $(apt-get -s -o Dpkg::Options::=--force-confold full-upgrade 2>/dev/null | grep -c '^Inst ')개"
if apt-get -y -q -o Dpkg::Options::=--force-confold full-upgrade >/dev/null 2>&1; then echo "FIX | U-64 | full-upgrade | OK"; else echo "FIX | U-64 | full-upgrade | NG"; fi
echo "FIX | 재부팅 필요: $([[ -f /var/run/reboot-required ]] && echo 예 || echo 아니오), 설치된 커널: $(ls /boot/vmlinuz-* | xargs -n1 basename | tr '\n' ' ')"
echo "FIX 끝 $(date -u +%FT%TZ) — 이어서 전체 점검"

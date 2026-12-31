# 보정 2(2026-12-15, agy 2차 검토·원문 대조 반영) — harden.sh 함수를 불러 쓴 뒤 같은 세션에서 최종 점검을 이어서 실행한다.
# 실행 묶음: (HARDEN_NO_MAIN=1) harden.sh + harden-fix2.sh + kisa-u-audit.sh
U=${SUDO_USER:-$(id -un)}   # 로그인 계정
echo "FIX2 시작 $(date -u +%FT%TZ) (부팅 $(uptime -s), 커널 $(uname -r))"
step U-37 "원문 기준: crontab 750(SGID 제거), cron.* 디렉터리 700" u37_cron
step U-02 "기존 계정 chage(비밀번호 사용 계정만, 잠긴 계정은 예외 증빙)" u02_existing
echo "FIX2 | 증빙 | $(passwd -S root) / $(passwd -S "$U")"
echo "FIX2 | 증빙 | $U $(chage -l "$U" | grep -E 'Maximum|Minimum' | tr -s '\t ' ' ' | tr '\n' ';')"
echo "FIX2 | 증빙 | $(stat -c '%n %U %a' /usr/bin/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d | tr '\n' ';')"
echo "FIX2 | 백업 삭제 전: $(ls -d /root/kisa-backup-* 2>/dev/null | tr '\n' ' ')"
rm -rf /root/kisa-backup-* && echo "FIX2 | 백업 삭제 | OK(되돌릴 지점은 스냅샷 before-hardening)"
echo "FIX2 | 백업 삭제 후: $(ls -d /root/kisa-backup-* 2>/dev/null | wc -l)개"
echo "FIX2 끝 $(date -u +%FT%TZ) — 이어서 최종 전체 점검"

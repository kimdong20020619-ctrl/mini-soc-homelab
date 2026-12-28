#!/usr/bin/env bash
# target-web 정기 업데이트(root). 먼저 VM을 끄고 스냅샷을 찍는다. 적용 뒤 확인까지 한다(patch-policy.md 2절).
# SSH가 끊겨도 중간에 멈추지 않게 systemd 임시 서비스로 돌린다. 자세한 출력은 서버의 /var/log/tw-upgrade-*.log에 남는다.
B=$(mktemp /root/tw-upgrade.XXXXXX)
cat > "$B" <<'IN'
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a LC_ALL=C.UTF-8 HOME=/root
LOG=/var/log/tw-upgrade-$(date -u +%Y%m%dT%H%M%SZ).log; bad=0
say(){ echo "$(date -u +%T) $*"; }
ck(){ if [ "$2" = "$3" ]; then say "OK $1: $2"; else say "FAIL $1: $2 (기대 $3)"; bad=$((bad+1)); fi; }
apt-get(){ command apt-get -o DPkg::Lock::Timeout=300 "$@"; }
pend(){ apt-get -s upgrade --with-new-pkgs | grep -c '^Inst'; }
apt-get update >>"$LOG" 2>&1 || { tail -5 "$LOG"; echo "SUMMARY | 중단: 패키지 목록 갱신 실패"; exit 1; }
say "업데이트 $(pend)개(보안 $(apt-get -s upgrade --with-new-pkgs | grep '^Inst' | grep -c -- -security)개) 시작, PAM 패키지 $(apt-get -s upgrade --with-new-pkgs | grep -c '^Inst libpam')개"
apt-get upgrade -y --with-new-pkgs -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold >>"$LOG" 2>&1 || { tail -5 "$LOG"; echo "SUMMARY | 중단: 업데이트 실패"; exit 1; }
ck "남은 업데이트" "$(pend)" 0
ck "설정이 덜 끝난 패키지" "$(dpkg --audit | wc -l)" 0
for s in wazuh-agent ssh nginx; do ck "서비스 $s" "$(systemctl is-active $s)" active; done
ck "웹 응답" "$(curl -s -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1/)" 200
say "재부팅 $([ -e /var/run/reboot-required ] && echo 필요 || echo 불필요)"
echo "SUMMARY | 업데이트 끝, 실패 $bad건"
IN
systemd-run --quiet --collect --wait --pipe --unit="tw-upgrade-$$" bash "$B"; rc=$?
rm -f "$B"; exit $rc

#!/usr/bin/env bash
# 수집 확인용으로 아카이브(logall_json)를 잠시 켜거나 끈다(wazuh-server, root). MODE는 실행 전에 on/off로 바꿔 쓴다.
# 경보 룰에 안 걸리는 이벤트(레벨 0)는 alerts.json에 안 남아서, 서버 도착 여부를 보려면 아카이브가 필요하다.
MODE="__MODE__"
C=/var/ossec/etc/ossec.conf
case "$MODE" in on) v=yes ;; off) v=no ;; *) echo "MODE 오류"; exit 2 ;; esac
cp -p "$C" "$C.bak-logall-$(date -u +%Y%m%dT%H%M%SZ)"
sed -i "0,/<logall_json>[a-z]*<\/logall_json>/s//<logall_json>$v<\/logall_json>/" "$C"
grep -n '<logall_json>' "$C"
/var/ossec/bin/wazuh-control restart >/dev/null 2>&1; sleep 5
echo "manager: $(systemctl is-active wazuh-manager), 적용 시각 $(date -u +%FT%TZ)"
echo "SUMMARY | logall_json=$v"

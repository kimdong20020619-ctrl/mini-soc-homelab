#!/usr/bin/env bash
# wazuh-server 업데이트 후 확인(root). wz-upgrade.sh가 돌고 있으면 끝날 때까지 기다린다(최대 20분).
# 모두 통과하고 재부팅이 필요하면 1분 뒤 재부팅을 예약한다. 그 밖에는 읽기만 한다.
export LC_ALL=C.UTF-8 HOME=/root; bad=0
say(){ echo "$(date -u +%T) $*"; }
ck(){ if [ "$2" = "$3" ]; then say "OK $1: $2"; else say "FAIL $1: $2 (기대 $3)"; bad=$((bad+1)); fi; }
for i in $(seq 1 120); do u=$(systemctl list-units 'wz-upgrade*' --state=active,activating --no-legend --no-pager | wc -l); [ "$u" = 0 ] && break; [ $((i%6)) = 1 ] && say "업데이트가 아직 진행 중 — 기다림"; sleep 10; done
ck "진행 중인 업데이트" "$u" 0
f=$(ls -t /var/log/wz-upgrade-*.log | head -1); say "$f 오류 줄: $(grep -cE '^(E:|dpkg: error)' "$f")"; grep -E '^(E:|dpkg: error)' "$f" | head -5
for p in wazuh-indexer wazuh-manager wazuh-dashboard; do ck "$p" "$(dpkg-query -W -f '${Version} ${db:Status-Abbrev}' $p | tr -d ' ')" "4.14.12-1ii"; done
ck "설정이 덜 끝난 패키지" "$(dpkg --audit | wc -l)" 0
say "남은 업데이트 $(apt-get -s upgrade --with-new-pkgs | grep -c '^Inst')개, 커널 $(uname -r), 설치된 최신 커널 $(ls /boot/vmlinuz-* | sort -V | tail -1 | sed 's/.*vmlinuz-//')"
for s in wazuh-indexer wazuh-manager filebeat wazuh-dashboard; do ck "서비스 $s" "$(systemctl is-active $s)" active; done
C=/etc/wazuh-indexer/certs; h=$(curl -sk -m 20 --cert $C/admin.pem --key $C/admin-key.pem https://127.0.0.1:9200/_cluster/health | grep -oE '"status":"[a-z]+"|"unassigned_shards":[0-9]+' | paste -sd' '); say "인덱서 $h"; case "$h" in *green*|*yellow*) ;; *) bad=$((bad+1));; esac
a=$(curl -sk -m 20 --cert $C/admin.pem --key $C/admin-key.pem https://127.0.0.1:9200/_cluster/settings | grep -oE '"enable":"[a-z]+"'); ck "샤드 배치" "$a" '"enable":"all"'
ck "대시보드 HTTP" "$(curl -sk -m 15 -o /dev/null -w '%{http_code}' https://127.0.0.1/app/login)" 200
o=$(timeout 40 filebeat test output 2>&1); ck "Filebeat 오류" "$(echo "$o" | grep -c ERROR)" 0
ck "룰 파일 해시" "$(sha256sum /var/ossec/etc/rules/local_rules.xml | cut -c1-16)" d4b47d0efd7e9929
ck "룰 시험(없는 계정 SSH 실패)" "$(echo 'Dec 28 05:00:00 host sshd[1]: Failed password for invalid user tester from 10.10.10.20 port 40000 ssh2' | timeout 30 /var/ossec/bin/wazuh-logtest 2>&1 | sed -nE "s/.*id: '([0-9]+)'.*/\1/p" | head -1)" 5710
ck "등록 암호 목록에 !kRSA" "$(grep '<ciphers>' /var/ossec/etc/ossec.conf | grep -c '!kRSA')" 1
ck "켜져 있는 Wazuh 저장소" "$(grep -rhsE '^deb .*wazuh' /etc/apt/sources.list /etc/apt/sources.list.d | wc -l)" 0
ck "target-web 에이전트" "$(/var/ossec/bin/agent_control -l | grep target-web | grep -oE '(Active|Disconnected|Pending)' | head -1)" Active
say "부팅 $(uptime -s) UTC, 이번 부팅의 디스크 I/O 오류 $(dmesg | grep -c 'I/O error')건"
/var/ossec/bin/agent_control -l | grep -E 'ID: 0' | sed -E 's/, IP: [^,]+//'
# 부팅 뒤 들어온 방화벽 차단 알림(룰 100110). 경보 파일에 NUL이 섞여 있을 수 있어 지우고 읽는다
grep -aF '"id":"100110"' /var/ossec/logs/alerts/alerts.json | tr -d '\000' | B="$(date -u -d "$(uptime -s)" +%FT%T)" python3 -c '
import sys,json,os,collections
n=collections.Counter()
for l in sys.stdin.buffer:
    try: a=json.loads(l)
    except Exception: continue
    if a["timestamp"][:19]<os.environ["B"]: continue
    d=a.get("data",{}); n[(d.get("srcip"),d.get("dstip"),d.get("dstport"))]+=1
print("부팅 뒤 방화벽 차단 알림",sum(n.values()),"건")
for k,c in sorted(n.items(),key=str):
    if k[2]!="123": print("  ",*k,"x%d"%c)'
# 디스크 오류가 있었으면 그 자리를 다시 읽고, 설치된 파일의 체크섬을 대조한다
for s in $(dmesg | sed -nE 's/.*I\/O error, dev sda, sector ([0-9]+).*/\1/p' | sort -u); do dd if=/dev/sda of=/dev/null bs=512 skip=$s count=256 iflag=direct 2>/dev/null; ck "오류 났던 섹터 $s 다시 읽기" $? 0; done
# "missing"은 설치 뒤 지우는 파일일 수 있어 내용이 바뀐 것(5)과 나눠 센다. 코어 2개로 나눠 읽는다
v=$(dpkg-query -W -f '${Package}:${Architecture}\n' | sed 's/:all$//' | xargs -P2 -n40 dpkg -V 2>/dev/null | grep -vE '^\S+ +c ')
say "다시 만들어진 파이썬 캐시(.pyc, 정상): $(printf '%s\n' "$v" | grep -E '^..5' | grep -c '\.pyc$')개"
m=$(printf '%s\n' "$v" | grep -E '^..5' | grep -vE '\.pyc$| /var/ossec/(etc/(rules/local_rules\.xml|ossec\.conf|client\.keys|localtime)|api/configuration/api\.yaml)$'); ck "내용이 바뀐 설치 파일(설정·키·시간대 파일과 .pyc 제외)" "$(printf '%s' "$m" | grep -c .)" 0; printf '%s\n' "$m" | head -60
x=$(printf '%s\n' "$v" | grep '^missing' | grep -vE ' /var/ossec/(packages_files|ruleset/sca/|tmp/)'); ck "없는 설치 파일(설치 뒤 정리되는 packages_files·sca·tmp 제외)" "$(printf '%s' "$x" | grep -c .)" 0
printf '%s\n' "$x" | awk 'NF{print $NF}' | awk -F/ '{print "/"$2"/"$3"/"$4"/"$5}' | sort | uniq -c | sort -rn | head -12; printf '%s\n' "$x" | head -5
if [ $bad = 0 ] && [ -e /var/run/reboot-required ]; then shutdown -r +1 >/dev/null 2>&1; say "재부팅 예약(1분 뒤)"; else say "재부팅 $([ -e /var/run/reboot-required ] && echo '필요하지만 예약하지 않음' || echo 불필요)"; fi
echo "SUMMARY | 확인 끝, 실패 $bad건"

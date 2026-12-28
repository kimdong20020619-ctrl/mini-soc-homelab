#!/usr/bin/env bash
# wazuh-server(All-in-One, 노드 1대) 4.14.x 패치 업데이트 + Ubuntu 패키지 업데이트. root로 실행. 먼저 VM을 끄고 스냅샷을 찍는다.
# 순서는 공식 절차를 따른다: https://documentation.wazuh.com/4.14/upgrade-guide/upgrading-central-components.html
# SSH가 끊겨도 업데이트가 중간에 멈추지 않게 systemd 임시 서비스로 돌린다. 자세한 출력은 서버의 /var/log/wz-upgrade-*.log에 남는다.
B=$(mktemp /root/wz-upgrade.XXXXXX)
cat > "$B" <<'EOF'
VER=4.14.12; PKG=$VER-1
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l LC_ALL=C.UTF-8 HOME=/root
umask 022; TS=$(date -u +%Y%m%dT%H%M%SZ); LOG=/var/log/wz-upgrade-$TS.log; BK=/root/wz-backup-$TS; install -d -m 700 "$BK"
apt-get(){ command apt-get -o DPkg::Lock::Timeout=300 "$@"; }
say(){ echo "$(date -u +%T) $*"; }
die(){ say "실패: $*"; tail -5 "$LOG" | cut -c1-200; for s in wazuh-indexer wazuh-manager filebeat wazuh-dashboard; do systemctl start $s >>"$LOG" 2>&1; done; echo "SUMMARY | 업데이트 중단: $*"; exit 1; }
vers(){ dpkg-query -W -f '${Package} ${Version}\n' wazuh-indexer wazuh-manager filebeat wazuh-dashboard | paste -sd, ; }
inst(){ apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" >>"$LOG" 2>&1; }
C=/etc/wazuh-indexer/certs; api(){ curl -sk -m 30 --cert $C/admin.pem --key $C/admin-key.pem -H 'Content-Type: application/json' "$@"; }
IP=$(sed -nE 's/^network\.host: *"?([^" ]+)"?.*/\1/p' /etc/wazuh-indexer/opensearch.yml); [ -z "$IP" ] || [ "$IP" = 0.0.0.0 ] && IP=127.0.0.1; U=https://$IP:9200
health(){ api "$U/_cluster/health" | grep -oE '"status":"[a-z]+"|"unassigned_shards":[0-9]+' | paste -sd' '; }
waitidx(){ for _ in $(seq 1 60); do health | grep -qE 'green|yellow' && return 0; sleep 3; done; return 1; }
rules(){ sha256sum /var/ossec/etc/rules/local_rules.xml | cut -c1-16; }

say "전: $(vers)"; say "룰 해시 $(rules), 디스크 여유 $(df -h --output=avail / | tail -1 | tr -d ' ')"
[ "$(df --output=avail -m / | tail -1)" -gt 6000 ] || die "디스크 여유가 6GB보다 적음"
[ -f $C/admin.pem ] && [ -f $C/admin-key.pem ] || die "인덱서 관리자 인증서가 없음"
waitidx || die "인덱서가 응답하지 않음"; say "인덱서 $(health)"

L=/etc/apt/sources.list.d/wazuh.list
if ! grep -qsE '^deb .*packages\.wazuh\.com/4\.x/apt' $L; then
  curl -fsS -m 30 https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --batch --yes --dearmor -o /usr/share/keyrings/wazuh.gpg 2>>"$LOG" || die "서명 키를 받지 못함"
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > $L; chmod 644 $L; say "Wazuh 4.x 저장소 켬"
fi
apt-get update >>"$LOG" 2>&1 || die "패키지 목록 갱신"
for p in indexer manager dashboard; do apt-cache madison wazuh-$p | grep -qF " $PKG " || die "저장소에 wazuh-$p $PKG 없음"; done
T=$BK/template.json; curl -fsS -m 30 -o $T https://raw.githubusercontent.com/wazuh/wazuh/v$VER/extensions/elasticsearch/7.x/wazuh-template.json && python3 -m json.tool $T >/dev/null || die "알림 템플릿"
curl -fsS -m 60 -o $BK/module.tgz https://packages.wazuh.com/4.x/filebeat/wazuh-filebeat-0.5.tar.gz && tar -tzf $BK/module.tgz >/dev/null || die "Filebeat 모듈"
cp -a /etc/wazuh-indexer/jvm.options /etc/filebeat/filebeat.yml /etc/filebeat/wazuh-template.json /etc/wazuh-dashboard/opensearch_dashboards.yml /var/ossec/etc/ossec.conf /var/ossec/etc/rules/local_rules.xml "$BK/" || die "설정 백업"
say "준비 끝(설정 백업 $BK)"

systemctl stop filebeat wazuh-dashboard
/usr/share/wazuh-indexer/bin/indexer-security-init.sh --options "-backup /etc/wazuh-indexer/opensearch-security -icl -nhnv" > $BK/sec-backup.log 2>&1
n=$(grep -c SUCC $BK/sec-backup.log); [ "$n" -ge 10 ] || die "인증 설정 백업(${n}/10)"
say "인증 설정 백업 ${n}개"
api -X PUT "$U/_cluster/settings" -d '{"persistent":{"cluster.routing.allocation.enable":"primaries"}}' >>"$LOG"; api -X POST "$U/_flush" >>"$LOG"
systemctl stop wazuh-manager; systemctl stop wazuh-indexer
inst wazuh-indexer=$PKG || die "인덱서 설치"
systemctl daemon-reload; systemctl enable --now wazuh-indexer >>"$LOG" 2>&1; waitidx || die "인덱서 기동"
/usr/share/wazuh-indexer/bin/indexer-security-init.sh > $BK/sec-apply.log 2>&1; grep -q 'Done with success' $BK/sec-apply.log || die "인증 설정 적용"
api -X PUT "$U/_cluster/settings" -d '{"persistent":{"cluster.routing.allocation.enable":"all"}}' >>"$LOG"
say "인덱서 끝: $(health)"

inst wazuh-manager=$PKG || die "매니저 설치"
O=/var/ossec/etc/ossec.conf
if grep -q '<ciphers>' $O && ! grep '<ciphers>' $O | grep -q '!kRSA'; then sed -i '/<ciphers>/s/@STRENGTH/!kRSA:@STRENGTH/; /<ciphers>/s/::/:/' $O; fi
say "등록 암호 목록: $(grep -o '<ciphers>.*</ciphers>' $O)"
/var/ossec/bin/wazuh-analysisd -t >>"$LOG" 2>&1 || die "매니저 설정 검사"
systemctl daemon-reload; systemctl enable wazuh-manager >>"$LOG" 2>&1; systemctl restart wazuh-manager || die "매니저 기동"
say "매니저 끝"

tar -xzf $BK/module.tgz -C /usr/share/filebeat/module || die "Filebeat 모듈 풀기"
install -m 644 $T /etc/filebeat/wazuh-template.json
inst filebeat || die "Filebeat 설치"; cp -a $BK/filebeat.yml /etc/filebeat/filebeat.yml
systemctl daemon-reload; systemctl enable filebeat >>"$LOG" 2>&1; systemctl start filebeat
filebeat setup --pipelines >>"$LOG" 2>&1 || die "Filebeat 파이프라인"
filebeat setup --index-management -E output.logstash.enabled=false >>"$LOG" 2>&1 || die "Filebeat 템플릿"
say "Filebeat 끝: $(filebeat test output 2>&1 | grep -c 'OK') 항목 OK"

inst wazuh-dashboard=$PKG || die "대시보드 설치"
systemctl daemon-reload; systemctl enable wazuh-dashboard >>"$LOG" 2>&1; systemctl restart wazuh-dashboard
sed -i 's/^deb /#deb /' $L; say "대시보드 끝, Wazuh 저장소 끔(의도하지 않은 업그레이드 방지)"

for _ in $(seq 1 40); do c=$(curl -sk -m 5 -o /dev/null -w '%{http_code}' https://127.0.0.1/app/login); [ "$c" = 200 ] || [ "$c" = 302 ] && break; sleep 3; done
bad=0; for s in wazuh-indexer wazuh-manager filebeat wazuh-dashboard; do a=$(systemctl is-active $s); say "서비스 $s $a"; [ "$a" = active ] || bad=1; done
say "후: $(vers)"; say "룰 해시 $(rules), 인덱서 $(health), 대시보드 HTTP $c"
[ $bad = 0 ] || die "멈춘 서비스가 있음"
find /etc/wazuh-indexer /etc/wazuh-dashboard /etc/filebeat -name '*.dpkg-dist' -newer $BK/module.tgz | sed 's/^/새 기본 설정이 따로 남음: /'

apt-get update >>"$LOG" 2>&1 || die "Ubuntu 목록 갱신"
n=$(apt-get -s upgrade --with-new-pkgs | grep -c '^Inst'); say "Ubuntu 패키지 $n개 업데이트 시작"
apt-get upgrade -y --with-new-pkgs -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold >>"$LOG" 2>&1 || die "Ubuntu 패키지 업데이트"
say "Ubuntu 끝, 남은 업데이트 $(apt-get -s upgrade --with-new-pkgs | grep -c '^Inst')개, 재부팅 $([ -e /var/run/reboot-required ] && echo 필요 || echo 불필요)"
r=$(echo 'Dec 28 05:00:00 host sshd[1]: Failed password for invalid user tester from 10.10.10.20 port 40000 ssh2' | timeout 20 /var/ossec/bin/wazuh-logtest 2>&1 | sed -nE "s/.*id: '([0-9]+)'.*/\1/p" | head -1); say "룰 시험(없는 계정 SSH 실패): $r (기대 5710)"
for _ in $(seq 1 20); do /var/ossec/bin/agent_control -l | grep -q 'target-web.*Active' && break; sleep 3; done
/var/ossec/bin/agent_control -l | grep -E 'ID: 0' | sed -E 's/, IP: [^,]+//'
echo "SUMMARY | 업데이트 완료 $VER"
EOF
systemd-run --quiet --collect --wait --pipe --unit="wz-upgrade-$$" bash "$B"; rc=$?
rm -f "$B"; exit $rc

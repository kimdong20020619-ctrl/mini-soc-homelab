#!/usr/bin/env bash
# 방화벽 허용·차단 시험 13건(노트북 4, target-web 9). 동시에 돌려 약 10초. 연결만 시도한다.
# 실행: TW=<계정>@10.10.10.20 bash firewall/check.sh
# 차단은 "시간 초과"일 때만 OK다. 상대가 거부하면(RST) 패킷이 지나간 것일 수 있어 FAIL로 본다.
# 시간 초과만으로는 방화벽이 막았는지 상대가 응답하지 않는지 구분하지 못한다. 1.1.1.1:50과
# wazuh-server가 꺼져 있을 때의 192.168.56.10:22가 그렇다. 이 둘은 룰 100110 알림이나 WAN 패킷으로 확인한다.
F='t(){ timeout 5 bash -c "exec 3<>/dev/tcp/$3/$4" 2>/dev/null; case $? in 0) r=연결됨;; 124) r="시간 초과";; *) r=거부됨;; esac
 case "$5/$r" in "허용/연결됨"|"차단/시간 초과") k=OK;; *) k=FAIL;; esac; echo "$k $1 $2 -> $3:$4 기대 $5 결과 $r"; }'
eval "$F"
[ "${1:-}" = --lib ] && return 0 2>/dev/null
T="ssh -i $HOME/.ssh/homelab_ed25519 -o BatchMode=yes -o ConnectTimeout=6 ${TW:?target-web 접속 주소}"
date -u +"== %FT%TZ"
t P1 노트북 192.168.56.2 443 허용 & t P2 노트북 192.168.56.2 22 차단 & t P3 노트북 10.10.10.20 22 허용 & t P5 노트북 10.10.10.20 3306 차단 &
wait
{ echo "$F"; cat <<'R'
w=target-web
t P6 $w 1.1.1.1 80 허용 & t P6 $w 1.1.1.1 443 허용 & t P6 $w 10.10.10.1 53 허용 & t P7 $w 1.1.1.1 50 차단 & t P7 $w 1.1.1.1 8080 차단 & t P7 $w 1.1.1.1 53 차단 & t P8 $w 10.10.10.1 443 차단 & t P8 $w 192.168.56.10 22 차단 &
# 캐시에 남은 답으로 통과하지 않게 캐시를 쓰지 않는다
(timeout 8 resolvectl query --cache=no www.example.com >/dev/null 2>&1 && echo "OK P6 $w 이름 조회(캐시 안 씀) 기대 허용" || echo "FAIL P6 $w 이름 조회(캐시 안 씀) 기대 허용") &
wait
R
} | $T 'bash -s'

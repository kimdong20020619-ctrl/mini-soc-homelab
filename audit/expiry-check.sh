#!/usr/bin/env bash
# 서버의 만료일을 읽어 한 줄씩 보인다(M-01). 읽기만 한다. 비밀번호·키 내용은 읽지 않는다.
# 실행: run-audit.ps1 -ScriptPath audit\expiry-check.sh -Label <이름>. root가 아니면 자기 계정만 나온다.
# 계정 이름은 공개 저장소에 남지 않게 "로그인 계정 N"으로만 적는다.
export LC_ALL=C TZ=UTC
echo "만료일 확인 $(hostname) $(date -u +%FT%TZ) $( [ "$(id -u)" = 0 ] && echo root || echo '일반 권한')"
. /etc/os-release; echo "OS | $PRETTY_NAME"
n=0; miss=0
if [ "$(id -u)" = 0 ]; then users=$(getent passwd | awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1}'); else users=$(id -un); fi
for u in $users; do
  if ! c=$(chage -l "$u" 2>/dev/null); then echo "계정 | 읽지 못함"; miss=$((miss + 1)); continue; fi
  if [ "$u" = root ]; then name=root; else n=$((n + 1)); name="로그인 계정 $n"; fi
  f() { printf '%s\n' "$c" | sed -n "s/^$1[[:space:]]*:[[:space:]]*//p"; }
  lock=''; [ "$(id -u)" = 0 ] && lock=" / 상태 $(passwd -S "$u" | awk '{print $2}')"
  echo "계정 | $name | 마지막 변경 $(f 'Last password change') | 비밀번호 만료 $(f 'Password expires') | 계정 만료 $(f 'Account expires') | 최대 $(f 'Maximum number of days between password change')일$lock"
done
# 배포판이 넣은 공개 루트 인증서(/etc/ssl/certs)는 패키지 업데이트로 바뀌므로 뺀다
certs=0
while IFS= read -r p; do
  e=$(openssl x509 -in "$p" -noout -enddate 2>/dev/null) || continue
  certs=$((certs + 1)); echo "인증서 | $p | $(date -u -d "${e#notAfter=}" +%F)"
done < <(find /etc/wazuh-indexer /etc/wazuh-dashboard /etc/filebeat /var/ossec/etc /etc/nginx /etc/ssl/private /etc/letsencrypt -type f \( -name '*.pem' -o -name '*.crt' -o -name '*.cert' \) 2>/dev/null | sort)
echo "SUMMARY | $(hostname) 로그인 계정 ${n}개, 인증서 ${certs}개, 읽지 못한 계정 ${miss}개"

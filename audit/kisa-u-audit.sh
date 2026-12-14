#!/usr/bin/env bash
# KISA 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026년판) Unix '상' 항목 점검
# 대상: target-web(Ubuntu 22.04). 읽기 전용 — 파일 쓰기·서비스 변경·패키지 설치·apt update·자기 포트 프로빙 금지.
# 결과는 표준출력으로만 낸다(노트북 run-audit.ps1이 받아 저장).
# 사용: sudo bash kisa-u-audit.sh [--only U-01,U-02] [--format text|csv]
set -u
set -o pipefail   # -e는 쓰지 않는다: 한 항목이 실패해도 나머지는 계속 점검해야 한다.

AUDIT_ROOT="${AUDIT_ROOT:-}"   # 테스트만 바꾼다. 모든 파일 경로 앞에 붙는다.
FORMAT="text"
VERDICTS="양호 취약 수동확인 해당없음 점검불가"
declare -A COUNT=([양호]=0 [취약]=0 [수동확인]=0 [해당없음]=0 [점검불가]=0)
PROBE_OUT=""; PROBE_ERR=""

# emit <ID> <판정> <근거> — 모든 판정은 여기로만 나간다. 허용되지 않은 판정은 점검불가로 바꾼다(fail-closed).
emit() {
  local id="$1" verdict="$2" evidence="${3:-}"
  if [[ " $VERDICTS " != *" $verdict "* ]]; then
    evidence="${evidence}; invalid-verdict=${verdict}"; verdict="점검불가"
  fi
  COUNT[$verdict]=$(( ${COUNT[$verdict]} + 1 ))
  evidence="${evidence//$'\n'/ / }"
  if [[ "$FORMAT" == csv ]]; then
    printf '"%s","%s","%s"\n' "$id" "$verdict" "${evidence//\"/\"\"}"
  else
    printf '%s | %s | %s\n' "$id" "$verdict" "$evidence"
  fi
}

# probe <명령…> — 성공(종료코드 0)이고 출력이 있을 때만 0. 출력은 PROBE_OUT, 실패 사유는 PROBE_ERR.
# 호출한 check는 실패 시 반드시 점검불가를 emit한다 — 실패가 양호로 떨어지지 않게 하는 장치.
probe() {
  local rc
  PROBE_OUT=$("$@" 2>/dev/null); rc=$?
  if (( rc != 0 )); then PROBE_ERR="실패(rc=$rc): $*"; return 1; fi
  if [[ -z "$PROBE_OUT" ]]; then PROBE_ERR="출력 없음: $*"; return 1; fi
  PROBE_ERR=""; return 0
}

summary() {
  local total=0 v denom pct
  for v in $VERDICTS; do total=$(( total + COUNT[$v] )); done
  denom=$(( total - COUNT[해당없음] ))
  if (( denom > 0 )); then pct=$(( COUNT[양호] * 100 / denom )); else pct=0; fi
  printf 'SUMMARY | 양호=%d 취약=%d 수동확인=%d 해당없음=%d 점검불가=%d | 양호율=%d%%\n' \
    "${COUNT[양호]}" "${COUNT[취약]}" "${COUNT[수동확인]}" "${COUNT[해당없음]}" "${COUNT[점검불가]}" "$pct"
}

main() {
  local only=""
  while (( $# )); do
    case "$1" in
      --only) only="${2:-}"; shift 2 ;;
      --format) FORMAT="${2:-text}"; shift 2 ;;
      *) echo "알 수 없는 인자: $1" >&2; return 2 ;;
    esac
  done
  local fn id
  for fn in $(declare -F | awk '{print $3}' | grep -E '^check_U[0-9]{2}$' | sort); do
    id="U-${fn#check_U}"
    if [[ -n "$only" && ",$only," != *",$id,"* ]]; then continue; fi
    "$fn"
  done
  summary
}

# ---- 공통 도구 ----
rf() { printf '%s%s' "$AUDIT_ROOT" "$1"; }   # 실제 경로(테스트 때는 가짜 루트 아래)

# 설정 파일 읽기 상태: 0=읽을 수 있음, 2=없음, 3=있는데 못 읽음(→ 점검불가)
fstate() { [[ -e "$1" ]] || return 2; [[ -r "$1" ]] || return 3; return 0; }

# 주석·빈 줄 제외한 줄만
active_lines() { grep -vE '^[[:space:]]*(#|$)' "$1" 2>/dev/null; }

# key=value 또는 "key value" 형식에서 마지막 값(pwquality·login.defs·faillock은 뒤에 나온 값이 적용)
conf_last() { # conf_last <키> <파일…>
  local key="$1"; shift
  cat "$@" 2>/dev/null | grep -vE '^[[:space:]]*#' \
    | sed -nE "s/^[[:space:]]*${key}[[:space:]]*(=|[[:space:]])[[:space:]]*([^[:space:]#]+).*/\2/p" | tail -1
}

# 리슨 소켓 목록. 테스트 때는 가짜 루트의 _ss_tuln.txt를 쓴다.
ss_tuln() { if [[ -n "$AUDIT_ROOT" ]]; then cat "$AUDIT_ROOT/_ss_tuln.txt"; else ss -tuln; fi; }

# 일반 사용자(UID 1000 이상, nobody 제외, 로그인 가능한 셸) 목록
regular_users() {
  awk -F: '$3>=1000 && $3!=65534 && $7!~/(nologin|false)$/ {print $1}' "$(rf /etc/passwd)" 2>/dev/null
}

# ---- 1. 계정 관리 ----

# U-01 root 원격 접속 제한 (원문 p12). 원문 조치값 "PermitRootLogin No" — no만 양호로 본다.
# prohibit-password(Ubuntu 기본)는 키로 root 직접 접속이 가능하므로 취약.
sshd_first_value() { # sshd는 같은 키가 여러 번 나오면 처음 값이 이긴다. Include는 그 자리에서 펼친다.
  local key="$1" main; main="$(rf /etc/ssh/sshd_config)"
  fstate "$main" || return 1
  local line f
  while IFS= read -r line; do
    if [[ "$line" =~ ^[[:space:]]*[Ii]nclude[[:space:]]+(.+)$ ]]; then
      for f in $(rf "${BASH_REMATCH[1]}"); do
        [[ -r "$f" ]] || continue
        local v; v=$(active_lines "$f" | awk -v k="$key" 'tolower($1)==k {print $2; exit}')
        [[ -n "$v" ]] && { printf '%s' "$v"; return 0; }
      done
    elif [[ "$line" =~ ^[[:space:]]*([A-Za-z]+)[[:space:]]+([^[:space:]]+) ]] && [[ "${BASH_REMATCH[1],,}" == "$key" ]]; then
      printf '%s' "${BASH_REMATCH[2]}"; return 0
    fi
  done < <(active_lines "$main")
  return 0
}
check_U01() {
  probe ss_tuln || { emit U-01 점검불가 "$PROBE_ERR"; return; }
  if awk 'NR>1 && $5 ~ /:23$/' <<<"$PROBE_OUT" | grep -q .; then
    emit U-01 취약 "Telnet(23/tcp) 리슨 중"; return
  fi
  if [[ ! -e "$(rf /usr/sbin/sshd)" ]]; then emit U-01 양호 "원격 터미널 서버(SSH·Telnet) 없음"; return; fi
  local val src
  if [[ -z "$AUDIT_ROOT" ]]; then
    probe sshd -T || { emit U-01 점검불가 "$PROBE_ERR"; return; }
    val=$(awk '$1=="permitrootlogin"{print $2}' <<<"$PROBE_OUT"); src="sshd -T(유효값)"
    [[ -n "$val" ]] || { emit U-01 점검불가 "sshd -T 출력에 permitrootlogin 없음"; return; }
  else
    val=$(sshd_first_value permitrootlogin) || { emit U-01 점검불가 "sshd_config 없음/못 읽음"; return; }
    src="설정 파일"; [[ -n "$val" ]] || val="prohibit-password(미설정 기본값)"
  fi
  if [[ "${val,,}" == no ]]; then emit U-01 양호 "PermitRootLogin $val ($src)"
  else emit U-01 취약 "PermitRootLogin $val ($src) — root 직접 접속 가능"; fi
}

# U-02 비밀번호 관리정책 (원문 p15~18, Debian 예시). 원문 조치 기준을 모두 만족해야 양호:
# minlen≥8, d/u/l/ocredit=-1(원문 "반드시 -1"), pam_pwquality가 pam_unix보다 위, remember≥4, MAX_DAYS≤90, MIN_DAYS≥1
check_U02() {
  local cp ld pwq pwh; cp="$(rf /etc/pam.d/common-password)"; ld="$(rf /etc/login.defs)"
  pwq="$(rf /etc/security/pwquality.conf)"; pwh="$(rf /etc/security/pwhistory.conf)"
  fstate "$cp" || { emit U-02 점검불가 "common-password 없음/못 읽음"; return; }
  fstate "$ld" || { emit U-02 점검불가 "login.defs 없음/못 읽음"; return; }
  local pwqfiles=("$pwq"); local d; for d in "$(rf /etc/security/pwquality.conf.d)"/*.conf; do [[ -r "$d" ]] && pwqfiles+=("$d"); done
  local lines qline uline hline problems=() ev=()
  lines=$(active_lines "$cp")
  qline=$(grep -nE 'pam_(pwquality|cracklib)\.so' <<<"$lines" | head -1)
  uline=$(grep -nE 'pam_unix\.so' <<<"$lines" | head -1)
  hline=$(grep -nE 'pam_pwhistory\.so' <<<"$lines" | head -1)
  if [[ -z "$qline" ]]; then problems+=("pam_pwquality 미적용")
  elif [[ -n "$uline" && ${qline%%:*} -gt ${uline%%:*} ]]; then problems+=("pam_pwquality가 pam_unix 아래")
  fi
  local k v
  for k in minlen dcredit ucredit lcredit ocredit; do
    v=$(sed -nE "s/.*[[:space:]]${k}=(-?[0-9]+).*/\1/p" <<<"${qline#*:}")      # 모듈 줄 옵션이 우선
    [[ -n "$v" ]] || v=$(conf_last "$k" "${pwqfiles[@]}")
    ev+=("$k=${v:-미설정}")
    if [[ "$k" == minlen ]]; then [[ -n "$v" && "$v" -ge 8 ]] || problems+=("minlen<8 또는 미설정")
    else [[ "$v" == -1 ]] || problems+=("$k≠-1"); fi
  done
  v=$(sed -nE 's/.*[[:space:]]remember=([0-9]+).*/\1/p' <<<"${hline#*:}")
  [[ -n "$v" ]] || v=$(conf_last remember "$pwh")
  ev+=("remember=${v:-미설정}")
  if [[ -z "$hline" ]]; then problems+=("pam_pwhistory 미적용")
  elif [[ -z "$v" || "$v" -lt 4 ]]; then problems+=("remember<4"); fi
  local mx mn; mx=$(conf_last PASS_MAX_DAYS "$ld"); mn=$(conf_last PASS_MIN_DAYS "$ld")
  ev+=("PASS_MAX_DAYS=${mx:-미설정}" "PASS_MIN_DAYS=${mn:-미설정}")
  [[ -n "$mx" && "$mx" -le 90 ]] || problems+=("PASS_MAX_DAYS>90")
  [[ -n "$mn" && "$mn" -ge 1 ]] || problems+=("PASS_MIN_DAYS<1")
  if (( ${#problems[@]} == 0 )); then emit U-02 양호 "${ev[*]}"
  else emit U-02 취약 "$(IFS=,; echo "${problems[*]}") / ${ev[*]}"; fi
}

# U-03 계정 잠금 임계값 (원문 p21~24): common-auth에 faillock(또는 tally/tally2)이 적용되고 deny≤10이면 양호.
# deny를 어디에도 안 적었으면 pam_faillock 기본값 3(faillock.conf(5))을 쓴다 — 근거에 '기본값'으로 표시.
check_U03() {
  local ca fl; ca="$(rf /etc/pam.d/common-auth)"; fl="$(rf /etc/security/faillock.conf)"
  fstate "$ca" || { emit U-03 점검불가 "common-auth 없음/못 읽음"; return; }
  local mods; mods=$(active_lines "$ca" | grep -E '^[[:space:]]*auth[[:space:]].*pam_(faillock|tally2?)\.so')
  [[ -n "$mods" ]] || { emit U-03 취약 "common-auth에 계정 잠금 모듈(faillock/tally) 없음"; return; }
  local deny src
  deny=$(grep -oE 'deny=[0-9]+' <<<"$mods" | head -1 | cut -d= -f2); src="common-auth 옵션"
  if [[ -z "$deny" ]]; then deny=$(conf_last deny "$fl"); src="faillock.conf"; fi
  if [[ -z "$deny" ]] && grep -q pam_faillock <<<"$mods"; then deny=3; src="pam_faillock 기본값"; fi
  [[ -n "$deny" ]] || { emit U-03 취약 "잠금 모듈은 있으나 deny 미설정"; return; }
  if (( deny >= 1 && deny <= 10 )); then emit U-03 양호 "deny=$deny ($src)"
  else emit U-03 취약 "deny=$deny ($src) — 10회 초과 또는 0"; fi
}

# U-04 비밀번호 파일 보호 (원문 p25): /etc/passwd 둘째 필드가 x(쉐도우 사용)이고 /etc/shadow가 있으면 양호.
check_U04() {
  local pw sh; pw="$(rf /etc/passwd)"; sh="$(rf /etc/shadow)"
  fstate "$pw" || { emit U-04 점검불가 "/etc/passwd 없음/못 읽음"; return; }
  local bad; bad=$(awk -F: '$2!="x" {print $1}' "$pw" | tr '\n' ' ')
  if [[ -n "$bad" ]]; then emit U-04 취약 "passwd 둘째 필드가 x가 아닌 계정: $bad"; return; fi
  fstate "$sh"; case $? in
    0) emit U-04 양호 "모든 계정 x, /etc/shadow 사용" ;;
    2) emit U-04 취약 "passwd는 x인데 /etc/shadow 없음" ;;
    *) emit U-04 점검불가 "/etc/shadow 못 읽음" ;;
  esac
}

# U-05 root 이외 UID 0 금지 (원문 p27)
check_U05() {
  local pw; pw="$(rf /etc/passwd)"
  fstate "$pw" || { emit U-05 점검불가 "/etc/passwd 없음/못 읽음"; return; }
  local extra; extra=$(awk -F: '$3==0 && $1!="root" {print $1}' "$pw" | tr '\n' ' ')
  if [[ -z "$extra" ]]; then emit U-05 양호 "UID 0은 root뿐"; else emit U-05 취약 "UID 0 계정: $extra"; fi
}

# U-06 su 사용 제한 (원문 p29): pam_wheel 적용 또는 su 실행 파일의 기타 사용자 실행 권한 제거면 양호.
# 일반 사용자 없이 root만 쓰는 시스템은 원문 주석대로 양호.
check_U06() {
  local su; su="$(rf /etc/pam.d/su)"
  fstate "$su" || { emit U-06 점검불가 "/etc/pam.d/su 없음/못 읽음"; return; }
  local wheel; wheel=$(active_lines "$su" | grep -E '^[[:space:]]*auth[[:space:]].*pam_wheel\.so' | head -1)
  if [[ -n "$wheel" ]]; then emit U-06 양호 "pam_wheel 적용: $(tr -s ' ' <<<"$wheel")"; return; fi
  local bin mode; bin="$(rf /usr/bin/su)"
  if [[ -e "$bin" ]] && mode=$(stat -c %a "$bin" 2>/dev/null) && (( (8#$mode & 1) == 0 )); then
    emit U-06 양호 "su 실행 파일 권한 $mode(기타 사용자 실행 불가)"; return
  fi
  local users; users=$(regular_users | tr '\n' ' ')
  if [[ -z "$users" ]]; then emit U-06 양호 "일반 사용자 없음(root만 사용)"; return; fi
  emit U-06 취약 "pam_wheel 미적용, su 실행 권한 ${mode:-확인불가}, 일반 사용자: $users"
}

# ---- 점검 항목 (Task 4~5에서 추가) ----

if [[ -z "${AUDIT_NO_MAIN:-}" ]]; then main "$@"; fi

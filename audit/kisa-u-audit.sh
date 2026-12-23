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
  case "$verdict" in
    양호|취약|수동확인|해당없음|점검불가) ;;
    *) evidence="${evidence}; invalid-verdict=${verdict}"; verdict="점검불가" ;;
  esac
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
      --only|--format)
        (( $# >= 2 )) || { echo "값 누락: $1" >&2; return 2; }
        if [[ "$1" == --only ]]; then only="$2"; else FORMAT="$2"; fi
        shift 2 ;;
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

# 설정 파일 읽기 상태: 0=읽을 수 있음, 2=없음, 3=못 읽음(→ 점검불가)
# 파일이 안 보여도 가장 가까운 상위 디렉터리에 못 들어가면 '없음'이 아니라 '못 읽음'으로 본다(숨은 가짜 양호 방지).
fstate() {
  if [[ -e "$1" ]]; then [[ -r "$1" ]] || return 3; return 0; fi
  local d; d=$(dirname "$1")
  while [[ ! -e "$d" && "$d" != / && "$d" != . ]]; do d=$(dirname "$d"); done
  [[ -x "$d" && -r "$d" ]] || return 3
  return 2
}

# dir_glob <디렉터리> <패턴>: 디렉터리 안 파일을 GLOB 배열에. 0=정상(0개일 수 있음), 2=디렉터리 없음, 3=못 읽음(→ 점검불가)
# 못 읽는 디렉터리에서 glob이 조용히 비어 '양호·해당없음'이 되는 것을 막는다.
GLOB=()
dir_glob() {
  local d="$1" pat="$2" f; GLOB=()
  if [[ ! -e "$d" ]]; then fstate "$d"; return $?; fi
  [[ -r "$d" && -x "$d" ]] || return 3
  for f in "$d"/$pat; do
    [[ -e "$f" ]] || continue
    [[ -n "$AUDIT_ROOT" && "$f" == *.__owner ]] && continue   # 테스트용 소유자 사이드카는 대상이 아니다
    GLOB+=("$f")
  done
  return 0
}
isint() { [[ "${1:-}" =~ ^-?[0-9]+$ ]]; }
# dec <값>: 정수면 10진수로 정규화해 출력(0120 → 120), 아니면 1. 산술 비교는 반드시 이 값으로 한다
dec() { isint "${1:-}" || return 1; local n="${1#-}"; n=$((10#$n)); [[ "$1" == -* ]] && n=$((-n)); printf '%s' "$n"; }
# 모듈 줄에서 key=토큰 전체(숫자만 잘라 오지 않는다 — minlen=8abc를 8로 읽지 않게)
optval() { sed -nE "s/.*[[:space:]]$1=([^[:space:]]+).*/\1/p" <<<"$2" | head -1; }

# /etc/passwd를 쓰는 항목 공통: 못 읽거나 비어 있으면 점검불가를 내고 1을 돌려준다
need_passwd() {
  local pw; pw="$(rf /etc/passwd)"
  fstate "$pw" || { emit "$1" 점검불가 "/etc/passwd 없음/못 읽음"; return 1; }
  [[ -s "$pw" ]] || { emit "$1" 점검불가 "/etc/passwd 비어 있음"; return 1; }
}

# PAM 줄의 제어 플래그가 실패를 거부로 만드는 값인가. optional·sufficient는 모듈이 있어도 막지 못한다.
# 대괄호 제어는 default가 bad·die이고 성공은 ok, 나머지 값도 거부일 때만 인정한다(일부 실패를 ignore로 넘기면 막지 못한다).
PAM_ENFORCED_RE='(required|requisite|\[[[:space:]]*(((success|new_authtok_reqd)=ok|ignore=ignore|[a-z_]+=(bad|die))[[:space:]]+)*default=(bad|die)([[:space:]]+((success|new_authtok_reqd)=ok|ignore=ignore|[a-z_]+=(bad|die)))*[[:space:]]*\])'
pam_enforced() { grep -qE "^[[:space:]]*[a-z]+[[:space:]]+$PAM_ENFORCED_RE[[:space:]]" <<<"$1"; }

# 주석·빈 줄 제외한 줄만
active_lines() { grep -vE '^[[:space:]]*(#|$)' "$1" 2>/dev/null; }

# 셸 설정 줄에서 따옴표 밖의 " # 주석"을 지운다(주석 속 PATH= 를 설정으로 읽지 않게)
strip_inline_comment() { sed -E "s/^(([^\"'#\\\\]|\\\\.|\"([^\"\\\\]|\\\\.)*\"|'[^']*'|[^[:space:];\"'\\\\#]#+)*[[:space:];])#.*\$/\1/"; }

# key=value 또는 "key value" 형식에서 마지막 값(pwquality·login.defs·faillock은 뒤에 나온 값이 적용)
conf_last() { # conf_last <키> <파일…>
  local key="$1"; shift
  cat "$@" 2>/dev/null | grep -vE '^[[:space:]]*#' \
    | sed -nE "s/^[[:space:]]*${key}[[:space:]]*(=|[[:space:]])[[:space:]]*([^[:space:]#]+).*/\2/p" | tail -1 \
    | sed -E "s/^[\"']//; s/[\"']\$//"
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
# sshd 설정 한 줄에서 키 값 — "Keyword value"와 "Keyword=value" 둘 다(sshd_config(5))
sshd_kv() { # sshd_kv <키> <줄>
  if [[ "$2" =~ ^[[:space:]]*([A-Za-z]+)[[:space:]]*(=|[[:space:]])[[:space:]]*([^[:space:]]+) ]] && [[ "${BASH_REMATCH[1],,}" == "$1" ]]; then
    printf '%s' "${BASH_REMATCH[3]}"; return 0
  fi
  return 1
}
sshd_first_value() { # 같은 키가 여러 번 나오면 처음 값이 이긴다. Include는 그 자리에서 펼친다. 못 읽는 파일이 있으면 1.
  local key="$1" main; main="$(rf /etc/ssh/sshd_config)"
  fstate "$main" || return 1
  local line f pat v l pats
  while IFS= read -r line; do
    if [[ "${line,,}" =~ ^[[:space:]]*include([[:space:]]+|[[:space:]]*=[[:space:]]*)(.+)$ ]]; then
      local incl="${line:${#line}-${#BASH_REMATCH[2]}}"   # 경로 부분은 소문자로 바꾸기 전 원래 문자열에서 잘라 온다
      # read -a로 나눈다: 따옴표 없는 펼침은 glob을 실제 파일시스템에 먼저 풀어 버린다(테스트 모드에서 발견)
      read -r -a pats <<<"$incl"
      for pat in "${pats[@]}"; do
        pat="${pat#\"}"; pat="${pat%\"}"; pat="${pat#\'}"; pat="${pat%\'}"   # 따옴표 경로
        [[ "$pat" == /* ]] || pat="/etc/ssh/$pat"
        dir_glob "$(rf "$(dirname "$pat")")" "$(basename "$pat")"; [[ $? -eq 3 ]] && return 1
        for f in "${GLOB[@]}"; do
          [[ -r "$f" ]] || return 1
          while IFS= read -r l; do v=$(sshd_kv "$key" "$l") && { printf '%s' "$v"; return 0; }; done < <(active_lines "$f")
        done
      done
    else
      v=$(sshd_kv "$key" "$line") && { printf '%s' "$v"; return 0; }
    fi
  done < <(active_lines "$main")
  return 0
}
check_U01() {
  probe ss_tuln || { emit U-01 점검불가 "$PROBE_ERR"; return; }
  if awk 'NR>1 && $5 ~ /:23$/' <<<"$PROBE_OUT" | grep -q .; then
    emit U-01 취약 "Telnet(23/tcp) 리슨 중"; return
  fi
  fstate "$(rf /usr/sbin/sshd)"; case $? in
    2) emit U-01 양호 "원격 터미널 서버(SSH·Telnet) 없음"; return ;;
    3) emit U-01 점검불가 "/usr/sbin/sshd 확인 불가(상위 디렉터리 못 읽음)"; return ;;
  esac
  local val src
  if [[ -z "$AUDIT_ROOT" ]]; then
    probe sshd -T || { emit U-01 점검불가 "$PROBE_ERR"; return; }
    val=$(awk '$1=="permitrootlogin"{print $2}' <<<"$PROBE_OUT"); src="sshd -T(유효값)"
    [[ -n "$val" ]] || { emit U-01 점검불가 "sshd -T 출력에 permitrootlogin 없음"; return; }
  else
    val=$(sshd_first_value permitrootlogin) || { emit U-01 점검불가 "sshd_config 또는 Include 파일 없음/못 읽음"; return; }
    src="설정 파일"; [[ -n "$val" ]] || val="prohibit-password(미설정 기본값)"
  fi
  if [[ "${val,,}" == no ]]; then emit U-01 양호 "PermitRootLogin $val ($src)"
  else emit U-01 취약 "PermitRootLogin $val ($src) — root 직접 접속 가능"; fi
}

# U-02 비밀번호 관리정책 (원문 p15~18, Debian 예시). 원문 조치 기준을 모두 만족해야 양호:
# minlen≥8, d/u/l/ocredit≤-1(원문 "반드시 -1" — -2처럼 더 엄격한 값도 충족으로 봄), pam_pwquality·pam_pwhistory가 pam_unix보다 위,
# remember≥4, 1≤MAX_DAYS≤90, MIN_DAYS≥1. 값이 정수가 아니면 미충족.
check_U02() {
  local cp ld pwq pwh; cp="$(rf /etc/pam.d/common-password)"; ld="$(rf /etc/login.defs)"
  pwq="$(rf /etc/security/pwquality.conf)"; pwh="$(rf /etc/security/pwhistory.conf)"
  fstate "$cp" || { emit U-02 점검불가 "common-password 없음/못 읽음"; return; }
  fstate "$ld" || { emit U-02 점검불가 "login.defs 없음/못 읽음"; return; }
  fstate "$pwq"; [[ $? -eq 3 ]] && { emit U-02 점검불가 "pwquality.conf 못 읽음"; return; }
  fstate "$pwh"; [[ $? -eq 3 ]] && { emit U-02 점검불가 "pwhistory.conf 못 읽음"; return; }
  local pwqfiles=("$pwq") d
  dir_glob "$(rf /etc/security/pwquality.conf.d)" '*.conf'; [[ $? -eq 3 ]] && { emit U-02 점검불가 "pwquality.conf.d 못 읽음"; return; }
  for d in "${GLOB[@]}"; do [[ -r "$d" ]] || { emit U-02 점검불가 "${d#"$AUDIT_ROOT"} 못 읽음"; return; }; pwqfiles+=("$d"); done
  local lines qline uline hline problems=() ev=()
  lines=$(active_lines "$cp")
  qline=$(grep -nE 'pam_(pwquality|cracklib)\.so' <<<"$lines" | head -1)
  uline=$(grep -nE 'pam_unix\.so' <<<"$lines" | head -1)
  hline=$(grep -nE 'pam_pwhistory\.so' <<<"$lines" | head -1)
  if [[ -z "$qline" ]]; then problems+=("pam_pwquality 미적용")
  elif ! pam_enforced "${qline#*:}"; then problems+=("pam_pwquality가 required·requisite 아님")
  elif [[ -n "$uline" && ${qline%%:*} -gt ${uline%%:*} ]]; then problems+=("pam_pwquality가 pam_unix 아래")
  fi
  local k v
  for k in minlen dcredit ucredit lcredit ocredit; do
    v=$(optval "$k" "${qline#*:}")      # 모듈 줄 옵션이 우선(토큰 전체)
    [[ -n "$v" ]] || v=$(conf_last "$k" "${pwqfiles[@]}")
    ev+=("$k=${v:-미설정}")
    local n; n=$(dec "$v") || n=""
    if [[ "$k" == minlen ]]; then { [[ -n "$n" ]] && (( n >= 8 )); } || problems+=("minlen<8·미설정·정수 아님")
    else { [[ -n "$n" ]] && (( n <= -1 )); } || problems+=("$k>-1·미설정·정수 아님"); fi
  done
  v=$(optval remember "${hline#*:}")
  [[ -n "$v" ]] || v=$(conf_last remember "$pwh")
  ev+=("remember=${v:-미설정}")
  if [[ -z "$hline" ]]; then problems+=("pam_pwhistory 미적용")
  else
    pam_enforced "${hline#*:}" || problems+=("pam_pwhistory가 required·requisite 아님")
    [[ -n "$uline" && ${hline%%:*} -gt ${uline%%:*} ]] && problems+=("pam_pwhistory가 pam_unix 아래")
    { n=$(dec "$v") && (( n >= 4 )); } || problems+=("remember<4·미설정·정수 아님")
  fi
  local mx mn; mx=$(conf_last PASS_MAX_DAYS "$ld"); mn=$(conf_last PASS_MIN_DAYS "$ld")
  ev+=("PASS_MAX_DAYS=${mx:-미설정}" "PASS_MIN_DAYS=${mn:-미설정}")
  { n=$(dec "$mx") && (( n >= 1 && n <= 90 )); } || problems+=("PASS_MAX_DAYS 1~90 아님")
  { n=$(dec "$mn") && (( n >= 1 )); } || problems+=("PASS_MIN_DAYS<1")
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
  fstate "$fl"; [[ $? -eq 3 ]] && { emit U-03 점검불가 "faillock.conf 못 읽음"; return; }
  # 모듈 줄마다 실제로 적용되는 deny를 구한다: 줄 옵션 → 없으면 faillock.conf → 없으면 pam_faillock 기본값 3.
  # 일부 줄만 deny를 적어도 나머지 줄은 faillock.conf 값을 쓰므로 모두 평가한다. 하나라도 1~10 밖·정수 아님이면 취약.
  local conf_deny line tok n bad="" ev=()
  conf_deny=$(conf_last deny "$fl")
  while IFS= read -r line; do
    tok=$(optval deny "$line")
    if [[ -n "$tok" ]]; then ev+=("줄옵션 deny=$tok")
    elif [[ "$line" == *pam_faillock* ]]; then tok="${conf_deny:-3}"; ev+=("$( [[ -n "$conf_deny" ]] && echo "faillock.conf deny=$tok" || echo "기본값 deny=3")")
    else ev+=("tally 줄 deny 미설정"); bad=1; continue; fi
    { n=$(dec "$tok") && (( n >= 1 && n <= 10 )); } || bad=1
  done <<<"$mods"
  local deny src; deny=$(printf '%s, ' "${ev[@]}"); deny="${deny%, }"; src="줄별 적용값"
  # deny 값이 맞아도 잠금이 동작하려면 확인 줄(preauth)이 거부로 이어지고, 실패 기록 줄(authfail)이 pam_unix 아래에 있어야 한다.
  local broken=() all pre fail unix
  all=$(active_lines "$ca")
  if grep -q 'pam_faillock' <<<"$mods"; then
    pre=$(grep -nE 'pam_faillock\.so.*[[:space:]]preauth' <<<"$all" | head -1)
    fail=$(grep -nE 'pam_faillock\.so.*[[:space:]]authfail' <<<"$all" | head -1)
    unix=$(grep -nE 'pam_unix\.so' <<<"$all" | head -1)
    { [[ -n "$pre" ]] && pam_enforced "${pre#*:}"; } || broken+=("preauth 줄 없음·required/requisite 아님")
    [[ -n "$fail" ]] || broken+=("authfail 줄 없음")
    # pam_unix부터 authfail 앞까지에 실패 즉시 끝내는 줄(예: requisite pam_deny)이 있으면 authfail이 실행되지 않아 실패 횟수가 쌓이지 않는다
    [[ -n "$fail" && -n "$unix" && ${fail%%:*} -gt ${unix%%:*} ]] && sed -n "${unix%%:*},$((${fail%%:*}-1))p" <<<"$all" | grep -qE '^[[:space:]]*auth[[:space:]]+(requisite|\[[^]]*=die[^]]*\])[[:space:]]' && broken+=("authfail 앞에서 인증이 끝나 실패가 기록되지 않음")
    [[ -n "$pre" && -n "$unix" && ${pre%%:*} -gt ${unix%%:*} ]] && broken+=("preauth가 pam_unix 아래")
    [[ -n "$fail" && -n "$unix" && ${fail%%:*} -lt ${unix%%:*} ]] && broken+=("authfail이 pam_unix 위")
  else
    pre=$(grep -nE 'pam_tally2?\.so' <<<"$all" | head -1); unix=$(grep -nE 'pam_unix\.so' <<<"$all" | head -1)
    pam_enforced "${pre#*:}" || broken+=("tally 줄이 required/requisite 아님")
    [[ -n "$unix" && ${pre%%:*} -gt ${unix%%:*} ]] && broken+=("tally가 pam_unix 아래")
  fi
  if [[ -n "$bad" ]]; then emit U-03 취약 "$deny ($src) — 10회 초과·0 이하·정수 아님 포함"
  elif (( ${#broken[@]} )); then emit U-03 취약 "$deny ($src) — 잠금이 동작하지 않는 구성: $(IFS=,; echo "${broken[*]}")"
  else emit U-03 양호 "$deny ($src)"; fi
}

# U-04 비밀번호 파일 보호 (원문 p25): /etc/passwd 둘째 필드가 x(쉐도우 사용)이고 /etc/shadow가 있으면 양호.
check_U04() {
  local pw sh; pw="$(rf /etc/passwd)"; sh="$(rf /etc/shadow)"
  need_passwd U-04 || return
  local bad; bad=$(awk -F: '$2!="x" {print $1}' "$pw" | tr '\n' ' ') || { emit U-04 점검불가 "awk 실패"; return; }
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
  need_passwd U-05 || return
  local extra; extra=$(awk -F: '$3==0 && $1!="root" {print $1}' "$pw" | tr '\n' ' ') || { emit U-05 점검불가 "awk 실패"; return; }
  if [[ -z "$extra" ]]; then emit U-05 양호 "UID 0은 root뿐"; else emit U-05 취약 "UID 0 계정: $extra"; fi
}

# U-06 su 사용 제한 (원문 p29): pam_wheel 적용 또는 su 실행 파일의 기타 사용자 실행 권한 제거면 양호.
# 일반 사용자 없이 root만 쓰는 시스템은 원문 주석대로 양호.
check_U06() {
  local su; su="$(rf /etc/pam.d/su)"
  fstate "$su" || { emit U-06 점검불가 "/etc/pam.d/su 없음/못 읽음"; return; }
  # required·requisite만 막는다. deny 옵션 줄은 특정 그룹만 막고 나머지는 허용하므로 제외한다.
  local wheel; wheel=$(active_lines "$su" | grep -E "^[[:space:]]*auth[[:space:]]+$PAM_ENFORCED_RE[[:space:]]+([^[:space:]]*/)?pam_wheel\.so" \
    | grep -vE '[[:space:]]deny([[:space:]]|$)' | head -1)
  if [[ -n "$wheel" ]]; then emit U-06 양호 "pam_wheel 적용: $(tr -s ' ' <<<"$wheel")"; return; fi
  local bin mode; bin="$(rf /usr/bin/su)"
  if [[ -e "$bin" ]] && mode=$(stat -c %a "$bin" 2>/dev/null) && (( (8#$mode & 1) == 0 )); then
    emit U-06 양호 "su 실행 파일 권한 $mode(기타 사용자 실행 불가)"; return
  fi
  need_passwd U-06 || return
  local users; users=$(regular_users | tr '\n' ' ')
  if [[ -z "$users" ]]; then emit U-06 양호 "일반 사용자 없음(root만 사용)"; return; fi
  emit U-06 취약 "pam_wheel 미적용, su 실행 권한 ${mode:-확인불가}, 일반 사용자: $users"
}

# ---- 2. 파일·디렉터리 관리 공통 도구 ----

# 소유자: 테스트 모드에서는 <파일>.__owner 사이드카를 쓴다(픽스처에서 root 소유 파일을 만들 수 없어서).
owner_of() {
  if [[ -n "$AUDIT_ROOT" && -f "$1.__owner" ]]; then cat "$1.__owner"; else stat -c %U "$1" 2>/dev/null; fi
}
mode_of() { stat -c %a "$1" 2>/dev/null; }
# perm_within <권한8진수> <최대8진수>: 최대에 없는 비트가 하나라도 있으면(특수 비트 포함) 1
perm_within() { (( ( (8#$1) & 07777 & ~(8#$2) ) == 0 )); }

# file_mode_check <ID> <경로> <허용소유자(쉼표)> <최대권한> <파일없을때판정>
file_mode_check() {
  local id="$1" f; f="$(rf "$2")"; local owners="$3" max="$4" absent="$5"
  fstate "$f"; case $? in
    2) emit "$id" "$absent" "$2 없음"; return ;;
    3) emit "$id" 점검불가 "$2 못 읽음"; return ;;
  esac
  local o m; o=$(owner_of "$f"); m=$(mode_of "$f")
  [[ -n "$o" && -n "$m" ]] || { emit "$id" 점검불가 "$2 stat 실패"; return; }
  if [[ ",$owners," == *",$o,"* ]] && perm_within "$m" "$max"; then
    emit "$id" 양호 "$2 $o $m (기준 $owners, $max 이하)"
  else
    emit "$id" 취약 "$2 $o $m (기준 $owners, $max 이하)"
  fi
}

# fscan <이름> <find 인자…>: 전수 검색. 결과는 SCAN_OUT(빈 값=발견 없음). find가 0 이외로 끝나면 1(→ 점검불가).
# 테스트 모드에서는 _find_<이름>.txt를 결과로 쓴다(없으면 실패로 본다).
SCAN_OUT=""
fscan() {
  local name="$1"; shift
  if [[ -n "$AUDIT_ROOT" ]]; then
    [[ -f "$AUDIT_ROOT/_find_$name.txt" ]] || return 1
    SCAN_OUT=$(cat "$AUDIT_ROOT/_find_$name.txt"); return 0
  fi
  SCAN_OUT=$(find "$@" 2>/dev/null) || return 1
  return 0
}
# 루트 전체 검색 시 가상·런타임 파일시스템은 뺀다.
ROOTSCAN=( / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /dev -o -path /snap \) -prune -o )
list_head() { # 개수 + 앞 N개
  local n; n=$(grep -c . <<<"$1"); printf '%s개: %s' "$n" "$(head -"${2:-5}" <<<"$1" | tr '\n' ' ')"; (( n > ${2:-5} )) && printf '…'
  return 0
}

# 서비스 존재 3근거. svc_present <패키지 정규식> <유닛 정규식> <포트 정규식>
# 0=하나라도 있음, 1=셋 다 없음, 2=목록을 못 얻음(→ 점검불가). 근거는 SVC_EV.
SVC_EV=""
svc_inventory() { # 패키지·유닛·소켓 목록을 PKGS·UNITS·SOCKS에 채운다. 셋 다 성공해야 SVC_INV_OK=1
  SVC_INV_OK=""; PKGS=""; UNITS=""; SOCKS=""
  _svc_inventory || { PKGS=""; UNITS=""; SOCKS=""; return 1; }
  SVC_INV_OK=1
}
_svc_inventory() {
  if [[ -n "$AUDIT_ROOT" ]]; then
    [[ -f "$AUDIT_ROOT/_dpkg.txt" && -f "$AUDIT_ROOT/_units.txt" && -f "$AUDIT_ROOT/_ss_tuln.txt" ]] || return 1
    PKGS=$(cat "$AUDIT_ROOT/_dpkg.txt"); UNITS=$(cat "$AUDIT_ROOT/_units.txt"); SOCKS=$(cat "$AUDIT_ROOT/_ss_tuln.txt")
    return 0
  fi
  PKGS=$(dpkg-query -W -f '${Package}\n' 2>/dev/null) && [[ -n "$PKGS" ]] || return 1
  UNITS=$(systemctl list-unit-files --type=service,socket --no-legend 2>/dev/null | awk '{print $1}') && [[ -n "$UNITS" ]] || return 1
  SOCKS=$(ss -tuln 2>/dev/null) && [[ -n "$SOCKS" ]] || return 1
}
svc_present() {
  [[ "${SVC_INV_OK:-}" == 1 ]] || svc_inventory || { SVC_EV="패키지·유닛·포트 목록 수집 실패"; return 2; }
  local p u s
  p=$(grep -E "^(${1})$" <<<"$PKGS" | tr '\n' ' ')
  u=$(grep -E "^(${2})$" <<<"$UNITS" | tr '\n' ' ')
  s=$(ext_addrs <<<"$SOCKS" | grep -E "${3}" | tr '\n' ' ')
  SVC_EV="패키지[${p:-없음}] 유닛[${u:-없음}] 포트[${s:-없음}]"
  [[ -n "$p$u$s" ]]
}

# ss 출력에서 리슨 주소만, 루프백(127.x, ::1 — 예: resolved 스텁 127.0.0.53)은 뺀다
ext_addrs() { awk 'NR>1 {print $5}' | grep -vE '^(127\.|\[::1\])'; }

# 계정별 홈: "이름:홈" (root와 일반 사용자)
user_homes() { awk -F: '($3==0 || ($3>=1000 && $3!=65534)) {print $1":"$6}' "$(rf /etc/passwd)" 2>/dev/null; }

# ---- 2. 파일·디렉터리 관리 (U-14~18) ----

# U-14 root PATH (원문 p39): PATH 맨 앞·중간에 "." 또는 빈 항목(현재 디렉터리와 같음)이 있으면 취약. 맨 뒤 "."은 원문 기준상 양호.
check_U14() {
  local files=(/etc/environment /etc/profile /etc/bash.bashrc /root/.profile /root/.bashrc /root/.bash_profile)
  local f readable=0 bad=() unread=() val
  dir_glob "$(rf /etc/profile.d)" '*.sh'; [[ $? -eq 3 ]] && unread+=("/etc/profile.d")
  for f in "${GLOB[@]}"; do files+=("${f#"$AUDIT_ROOT"}"); done
  for f in "${files[@]}"; do
    fstate "$(rf "$f")"; case $? in 2) continue ;; 3) unread+=("$f"); continue ;; esac
    readable=$((readable+1))
    # 한 줄에 대입이 여러 개면 모두 본다. 값이 비어도(PATH="" · export PATH=) 현재 디렉터리 검색이라 평가한다
    while IFS= read -r val; do
      val="${val#*PATH=}"; val="${val//[\"\']/}"
      # 빈 항목(앞·중간·끝)을 그대로 살려 나눈다(IFS read는 끝의 빈 항목을 버린다)
      local rest="$val" ents=() i n
      while [[ "$rest" == *:* ]]; do ents+=("${rest%%:*}"); rest="${rest#*:}"; done; ents+=("$rest")
      n=${#ents[@]}
      if (( n == 1 )); then
        [[ "${ents[0]}" == "." || -z "${ents[0]}" ]] && bad+=("$f: PATH=$val")
      else
        for (( i=0; i<n-1; i++ )); do
          if [[ "${ents[$i]}" == "." || -z "${ents[$i]}" ]]; then bad+=("$f: PATH=$val"); break; fi
        done
      fi
    done < <(active_lines "$(rf "$f")" | strip_inline_comment \
      | grep -oE "(^|[[:space:];])PATH=(\"[^\"]*\"|'[^']*'|[^[:space:];\"'])*")
  done
  (( readable > 0 )) || { emit U-14 점검불가 "PATH 설정 파일을 하나도 못 읽음"; return; }
  if (( ${#bad[@]} == 0 && ${#unread[@]} )); then emit U-14 점검불가 "못 읽음: ${unread[*]}"; return; fi
  if (( ${#bad[@]} == 0 )); then emit U-14 양호 "PATH 앞·중간에 . 없음 (파일 ${readable}개 확인)"
  else emit U-14 취약 "${bad[*]}"; fi
}

# U-15 소유자 없는 파일·디렉터리 (원문 p40)
check_U15() {
  fscan U15 "${ROOTSCAN[@]}" \( -nouser -o -nogroup \) -print || { emit U-15 점검불가 "find 실패"; return; }
  if [[ -z "$SCAN_OUT" ]]; then emit U-15 양호 "소유자·그룹 없는 파일 없음"
  else emit U-15 취약 "$(list_head "$SCAN_OUT")"; fi
}

check_U16() { file_mode_check U-16 /etc/passwd root 644 점검불가; }   # 원문 p41

# U-17 시작 스크립트 권한 (원문 p42): 소유자 root, 일반 사용자 쓰기 불가.
# 대상(Ubuntu): /etc/init.d, systemd 유닛 디렉터리. 기타 쓰기 또는 root가 아닌 그룹의 그룹 쓰기를 위반으로 본다.
check_U17() {
  fscan U17 /etc/init.d /etc/systemd/system /lib/systemd/system -type f \
    \( ! -user root -o -perm -0002 -o \( -perm -0020 ! -group root \) \) -print \
    || { emit U-17 점검불가 "find 실패"; return; }
  if [[ -z "$SCAN_OUT" ]]; then emit U-17 양호 "init.d·systemd 유닛: root 소유, 일반 사용자 쓰기 없음"
  else emit U-17 취약 "$(list_head "$SCAN_OUT")"; fi
}

check_U18() { file_mode_check U-18 /etc/shadow root 400 점검불가; }   # 원문 p44

# ---- 3. 서비스 관리 — 파일 권한 계열 (U-19~27) ----

check_U19() { file_mode_check U-19 /etc/hosts root 644 점검불가; }   # 원문 p45

# U-20 (x)inetd.conf (원문 p46): 파일이 하나도 없으면 해당없음. 있으면 모두 root·600 이하.
check_U20() {
  local cands=(/etc/inetd.conf /etc/xinetd.conf) f found=() bad=()
  dir_glob "$(rf /etc/xinetd.d)" '*'; [[ $? -eq 3 ]] && { emit U-20 점검불가 "/etc/xinetd.d 못 읽음"; return; }
  for f in "${GLOB[@]}"; do [[ -f "$f" ]] && cands+=("${f#"$AUDIT_ROOT"}"); done
  for f in "${cands[@]}"; do
    fstate "$(rf "$f")"; case $? in 2) continue ;; 3) emit U-20 점검불가 "$f 못 읽음"; return ;; esac
    local o m; o=$(owner_of "$(rf "$f")"); m=$(mode_of "$(rf "$f")"); found+=("$f $o $m")
    { [[ "$o" == root ]] && perm_within "$m" 600; } || bad+=("$f $o $m")
  done
  if (( ${#found[@]} == 0 )); then emit U-20 해당없음 "inetd.conf·xinetd.conf·xinetd.d 없음"
  elif (( ${#bad[@]} == 0 )); then emit U-20 양호 "${found[*]}"
  else emit U-20 취약 "${bad[*]} (기준 root, 600 이하)"; fi
}

# U-21 (r)syslog.conf (원문 p48): root·bin·sys, 640 이하. rsyslog.conf가 없으면 syslog.conf를 본다.
check_U21() {
  if fstate "$(rf /etc/rsyslog.conf)" || [[ $? -eq 3 ]]; then file_mode_check U-21 /etc/rsyslog.conf root,bin,sys 640 점검불가
  else file_mode_check U-21 /etc/syslog.conf root,bin,sys 640 점검불가; fi
}

check_U22() { file_mode_check U-22 /etc/services root,bin,sys 644 점검불가; }   # 원문 p49

# U-23 SUID·SGID (원문 p50): "주요 실행 파일" 판단은 사람이 한다 → 발견 시 수동확인 + 목록.
check_U23() {
  fscan U23 "${ROOTSCAN[@]}" -type f -perm /6000 -print || { emit U-23 점검불가 "find 실패"; return; }
  if [[ -z "$SCAN_OUT" ]]; then emit U-23 양호 "SUID·SGID 파일 없음"
  else emit U-23 수동확인 "$(list_head "$SCAN_OUT" 40)"; fi
}

# U-24 홈 환경변수 파일 (원문 p51): 소유자 root 또는 해당 계정, 그룹·기타 쓰기 없음.
check_U24() {
  need_passwd U-24 || return
  local envf=(.profile .bashrc .bash_profile .bash_login .bash_logout .cshrc .kshrc .login .exrc .netrc)
  local ent user home f p o m checked=0 bad=() unread=()
  while IFS= read -r ent; do
    user="${ent%%:*}"; home="${ent#*:}"
    for f in "${envf[@]}"; do
      p="$(rf "$home/$f")"
      fstate "$p"; case $? in 2) continue ;; 3) unread+=("$home/$f"); continue ;; esac
      o=$(owner_of "$p"); m=$(mode_of "$p"); checked=$((checked+1))
      if ! { [[ "$o" == root || "$o" == "$user" ]] && perm_within "$m" 755 && (( (8#$m & 022) == 0 )); }; then
        bad+=("$home/$f $o $m")
      fi
    done
  done < <(user_homes)
  if (( ${#bad[@]} )); then emit U-24 취약 "${bad[*]}"
  elif (( ${#unread[@]} )); then emit U-24 점검불가 "못 읽음: ${unread[*]}"
  elif (( checked == 0 )); then emit U-24 점검불가 "확인한 환경변수 파일 0개(홈 디렉터리 확인 필요)"
  else emit U-24 양호 "환경변수 파일 ${checked}개: 소유자·쓰기 권한 정상"; fi
}

# U-25 world writable 파일 (원문 p52): 있으면 "설정 이유 인지" 판단이 필요 → 수동확인.
check_U25() {
  fscan U25 "${ROOTSCAN[@]}" -type f -perm -0002 -print || { emit U-25 점검불가 "find 실패"; return; }
  if [[ -z "$SCAN_OUT" ]]; then emit U-25 양호 "world writable 일반 파일 없음"
  else emit U-25 수동확인 "$(list_head "$SCAN_OUT" 20)"; fi
}

# U-26 /dev의 일반 파일 (원문 p53): device가 아닌 파일은 사람이 확인 → 수동확인.
check_U26() {
  fscan U26 /dev -type f -print || { emit U-26 점검불가 "find 실패"; return; }
  if [[ -z "$SCAN_OUT" ]]; then emit U-26 양호 "/dev에 일반 파일 없음"
  else emit U-26 수동확인 "$(list_head "$SCAN_OUT" 20)"; fi
}

# U-27 $HOME/.rhosts·hosts.equiv (원문 p54): r 서비스 미사용이면 양호(파일도 없으면 해당없음).
# 사용 시 파일 소유자 root/해당 계정, 600 이하, "+" 없음.
check_U27() {
  need_passwd U-27 || return
  svc_present 'rsh-server|rsh-redone-server|inetutils-(rshd|rlogind|rexecd)|rlogind|rexecd' \
              'r(sh|login|exec)(@)?\.(service|socket)' ':(512|513|514)$'
  local rc=$?
  (( rc == 2 )) && { emit U-27 점검불가 "$SVC_EV"; return; }
  local files=() f p o m bad=() ent
  local st
  fstate "$(rf /etc/hosts.equiv)"; st=$?
  (( st == 3 )) && { emit U-27 점검불가 "/etc/hosts.equiv 못 읽음"; return; }
  (( st == 0 )) && files+=("/etc/hosts.equiv:root")
  while IFS= read -r ent; do
    fstate "$(rf "${ent#*:}/.rhosts")"; st=$?
    (( st == 3 )) && { emit U-27 점검불가 "${ent#*:}/.rhosts 확인 불가(홈 디렉터리 못 읽음)"; return; }
    (( st == 0 )) && files+=("${ent#*:}/.rhosts:${ent%%:*}")
  done < <(user_homes)
  if (( rc == 1 )); then
    if (( ${#files[@]} == 0 )); then emit U-27 해당없음 "r 서비스 없음 — $SVC_EV, hosts.equiv·.rhosts 없음"
    else emit U-27 양호 "r 서비스 미사용 — $SVC_EV (파일 존재: ${files[*]%%:*})"; fi
    return
  fi
  for f in "${files[@]}"; do
    p="$(rf "${f%%:*}")"; o=$(owner_of "$p"); m=$(mode_of "$p")
    if ! { [[ "$o" == root || "$o" == "${f##*:}" ]] && perm_within "$m" 600 && ! grep -qE '(^|[[:space:]])\+([[:space:]]|$)' "$p"; }; then
      bad+=("${f%%:*} $o $m")
    fi
  done
  if (( ${#bad[@]} )); then emit U-27 취약 "r 서비스 사용 — $SVC_EV / 위반: ${bad[*]}"
  else emit U-27 양호 "r 서비스 사용 — $SVC_EV / 파일 ${#files[@]}개 정상"; fi
}

# ---- 3. 서비스 관리 — 서비스 구동 계열 ----

# svc_item <ID> <설명> <패키지 정규식> <유닛 정규식> <포트 정규식>
# 3근거 모두 없음 → 해당없음, 포트 리슨 → 취약, 설치·유닛 흔적만 → 수동확인(비활성 여부를 사람이 확인)
NOPORT='^$^'   # 포트 근거가 없는 서비스용(아무것도 맞지 않음)
svc_item() {
  local id="$1" desc="$2" p="$3" u="$4" port="$5"
  svc_present "$p" "$u" "$port"; local rc=$?
  case $rc in
    1) emit "$id" 해당없음 "$desc 없음 — $SVC_EV" ;;
    2) emit "$id" 점검불가 "$SVC_EV" ;;
    0) if [[ "$SVC_EV" != *"포트[없음]"* ]]; then emit "$id" 취약 "$desc 구동(포트 리슨) — $SVC_EV"
       else emit "$id" 수동확인 "$desc 설치·유닛 흔적(비활성 여부 확인 필요) — $SVC_EV"; fi ;;
  esac
}
# 포트 정규식(주소의 끝). 루프백 주소는 ext_addrs가 먼저 걸러 낸다.
extport() { printf ':(%s)$' "$1"; }

# U-28 접속 IP·포트 제한 (원문 p56): ufw 활성 + 사용자 규칙, 또는 TCP Wrapper(hosts.deny 기본 거부 + hosts.allow 허용)면 양호.
# ufw 상태는 파일로 판단한다 — `ufw status`·`iptables -L`은 커널 모듈을 올릴 수 있어 쓰지 않는다(읽기 전용 원칙).
# 모든 출발지(0.0.0.0/0·::/0)에 전체 포트나 관리 포트(22)를 여는 인바운드 허용 규칙을 "프로토콜/포트"로 출력한다.
# tuple 형식: 동작 프로토콜 목적지포트 목적지 출발지포트 출발지 [앱 앱] 방향 [comment=…]
# 인바운드 허용 규칙 줄만 고른다. 방향은 (comment= 를 뺀) 마지막 칸이다 — 앱 이름도 in_·out_으로 시작할 수 있어 위치로 본다.
ufw_in_rules() {
  cat "$@" 2>/dev/null | awk '
    /^### tuple ###/ {
      last = NF; while (last > 10 && $last ~ /^comment=/) last--
      if ($4 ~ /^(allow|limit)/ && $last ~ /^in(_|$)/) print
    }'
}
ufw_open_rules() {
  ufw_in_rules "$@" | awk '
    {
      proto=$5; port=$6; src=$9
      if (src != "0.0.0.0/0" && src != "::/0" && src != "any") next
      hit = (port == "any" && proto ~ /^(any|tcp|udp)$/); n = split(port, ps, ",")
      for (i=1; i<=n; i++) { m = split(ps[i], r, ":"); lo = r[1]+0; hi = (m > 1 ? r[2] : r[1])+0; if (lo <= 22 && 22 <= hi) hit = 1 }
      if (hit) print proto "/" port
    }'
}
check_U28() {
  local conf rules rules6 allow deny ev=() ok=0
  conf="$(rf /etc/ufw/ufw.conf)"; rules="$(rf /etc/ufw/user.rules)"; rules6="$(rf /etc/ufw/user6.rules)"; allow="$(rf /etc/hosts.allow)"; deny="$(rf /etc/hosts.deny)"
  local f; for f in "$conf" "$rules" "$rules6" "$allow" "$deny"; do fstate "$f"; [[ $? -eq 3 ]] && { emit U-28 점검불가 "${f#"$AUDIT_ROOT"} 못 읽음"; return; }; done
  local defu; defu="$(rf /etc/default/ufw)"
  fstate "$defu"; [[ $? -eq 3 ]] && { emit U-28 점검불가 "/etc/default/ufw 못 읽음"; return; }
  local en pol; en=$(conf_last ENABLED "$conf"); pol=$(conf_last DEFAULT_INPUT_POLICY "$defu")
  local nrule; nrule=$(cat "$rules" "$rules6" 2>/dev/null | grep -cE '^### tuple ###'); nrule=${nrule:-0}
  local open nin; open=$(ufw_open_rules "$rules" "$rules6")
  nin=$(ufw_in_rules "$rules" "$rules6" | grep -c .)
  ev+=("ufw ENABLED=${en:-없음} 인바운드 기본=${pol:-없음} 규칙 ${nrule}개")
  [[ -n "$open" ]] && ev+=("모든 출발지에 열린 규칙: ${open//$'\n'/, }")
  if [[ "${en,,}" == yes && -z "$open" ]] && (( nin > 0 )); then
    case "${pol^^}" in
      DROP|REJECT) ok=1 ;;
      "") emit U-28 점검불가 "ufw는 켜져 있으나 기본 인바운드 정책 확인 불가 — ${ev[*]}"; return ;;
    esac
  fi
  # TCP Wrapper: hosts.deny 기본 거부 + hosts.allow 허용(ALL:ALL 허용은 제외). Ubuntu 22.04 sshd의 libwrap 지원은 미확인 → 단독이면 수동확인
  local d a aall wrap=0; d=$(active_lines "$deny" | grep -ciE '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL'); a=$(active_lines "$allow" | grep -c .)
  aall=$(active_lines "$allow" | grep -ciE '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL')
  ev+=("hosts.deny ALL:ALL ${d:-0}건, hosts.allow ${a:-0}줄(ALL:ALL ${aall:-0})")
  (( ${d:-0} > 0 && ${a:-0} > 0 && ${aall:-0} == 0 )) && wrap=1
  if (( ok )); then emit U-28 양호 "${ev[*]}"
  elif (( wrap )); then emit U-28 수동확인 "TCP Wrapper만 설정 — 서비스별 libwrap 적용 여부 확인 필요 — ${ev[*]}"
  else emit U-28 취약 "접근 제한 미설정 — ${ev[*]}"; fi
}

check_U34() { svc_item U-34 Finger 'finger|fingerd|cfingerd|efingerd' 'finger.*\.(service|socket)' "$(extport 79)"; }
check_U35() { svc_item U-35 '공유 서비스(FTP·Samba)' 'vsftpd|proftpd(-basic)?|pure-ftpd|samba' '(vsftpd|proftpd|pure-ftpd|smbd|nmbd)\.service' "$(extport '21|139|445')"; }
check_U36() { svc_item U-36 'r 계열' 'rsh-server|rsh-redone-server|inetutils-(rshd|rlogind|rexecd)|rlogind|rexecd' 'r(sh|login|exec)(@)?\.(service|socket)' "$(extport '512|513|514')"; }

# U-37 crontab·at 권한 (원문 p80~82, 2026-12-15 원문 대조):
#  - crontab·at 실행 파일: 소유자 root, 750 이하(SUID·SGID 등 특수 비트도 불가 — 원문 "SUID 설정 제거 필요")
#  - cron·at 관련 파일(원문 p82 표): /etc/crontab, cron.allow·deny, at.allow·deny, /etc/cron.d/*, 작업 목록
#    (/var/spool/cron/crontabs/*, /var/spool/cron/atjobs/*) — 소유자 root, 640 이하
#  - cron.hourly·daily·weekly·monthly는 Linux에서 디렉터리 → 소유자 root, 기타 사용자 권한 없음(750 이하)으로 해석
#    (640은 디렉터리에 실행 비트가 없어 의미가 없음 — 해석 Ruling)
check_U37() {
  local bins=(/usr/bin/crontab /usr/bin/at) files=(/etc/crontab /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny)
  local dirs=(/etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly)
  local f dd
  for dd in /etc/cron.d /var/spool/cron/crontabs /var/spool/cron/atjobs; do
    dir_glob "$(rf "$dd")" '*'; [[ $? -eq 3 ]] && { emit U-37 점검불가 "$dd 못 읽음"; return; }
    for f in "${GLOB[@]}"; do [[ -f "$f" ]] && files+=("${f#"$AUDIT_ROOT"}"); done
  done
  local seen=0 bad=() ev=() p o m st
  for f in "${bins[@]}"; do
    p="$(rf "$f")"; fstate "$p"; case $? in 2) continue ;; 3) emit U-37 점검불가 "$f 못 읽음"; return ;; esac
    seen=$((seen+1)); m=$(mode_of "$p"); o=$(owner_of "$p")
    if [[ "$o" == root ]] && perm_within "$m" 750; then ev+=("$f $o $m"); else bad+=("$f $o $m(기준 root·750 이하, 특수 비트 불가)"); fi
  done
  for f in "${files[@]}"; do
    p="$(rf "$f")"; fstate "$p"; case $? in 2) continue ;; 3) emit U-37 점검불가 "$f 못 읽음"; return ;; esac
    seen=$((seen+1)); o=$(owner_of "$p"); m=$(mode_of "$p")
    if [[ "$o" == root ]] && perm_within "$m" 640; then ev+=("$f $o $m"); else bad+=("$f $o $m(기준 root·640 이하)"); fi
  done
  for f in "${dirs[@]}"; do
    p="$(rf "$f")"; fstate "$p"; st=$?; case $st in 2) continue ;; 3) emit U-37 점검불가 "$f 못 읽음"; return ;; esac
    seen=$((seen+1)); o=$(owner_of "$p"); m=$(mode_of "$p")
    if [[ "$o" == root ]] && perm_within "$m" 750; then ev+=("$f $o $m"); else bad+=("$f $o $m(디렉터리 기준 root·750 이하)"); fi
  done
  if (( seen == 0 )); then emit U-37 해당없음 "cron·at 실행 파일과 설정 파일 없음"
  elif (( ${#bad[@]} )); then emit U-37 취약 "${bad[*]}"
  else emit U-37 양호 "${ev[*]}"; fi
}

# U-38 DoS 취약 서비스 (원문 p83): echo·discard·daytime·chargen(7·9·13·19), ntp(123)·dns(53)·snmp(161)가 외부로 리슨하면 취약.
check_U38() {
  probe ss_tuln || { emit U-38 점검불가 "$PROBE_ERR"; return; }
  local hit; hit=$(ext_addrs <<<"$PROBE_OUT" | grep -E "$(extport '7|9|13|19|53|123|161')" | tr '\n' ' ')
  if [[ -z "$hit" ]]; then emit U-38 양호 "외부 리슨 없음(7·9·13·19·53·123·161). 로컬 전용(127.0.0.53 등)은 제외"
  else emit U-38 취약 "외부 리슨: $hit"; fi
}

check_U39() { svc_item U-39 NFS 'nfs-kernel-server|nfs-common' 'nfs-(server|kernel-server|mountd)\.service|rpc-statd\.service' "$(extport 2049)"; }
# U-40 NFS 접근 통제: NFS·/etc/exports 둘 다 없으면 해당없음, 있으면 수동확인(접근 통제·644 이하 확인)
check_U40() {
  svc_present 'nfs-kernel-server' 'nfs-(server|kernel-server)\.service' "$(extport 2049)"; local rc=$?
  (( rc == 2 )) && { emit U-40 점검불가 "$SVC_EV"; return; }
  fstate "$(rf /etc/exports)"; local ex=$?
  (( ex == 3 )) && { emit U-40 점검불가 "/etc/exports 못 읽음"; return; }
  if (( rc == 1 && ex == 2 )); then emit U-40 해당없음 "NFS 서버 없음 — $SVC_EV, /etc/exports 없음"
  else emit U-40 수동확인 "NFS 흔적 — $SVC_EV, /etc/exports $( ((ex==0)) && echo "$(owner_of "$(rf /etc/exports)") $(mode_of "$(rf /etc/exports)")" || echo 없음)"; fi
}
check_U41() { svc_item U-41 automount 'autofs' 'autofs\.service' "$NOPORT"; }
check_U42() { svc_item U-42 RPC 'rpcbind|portmap' '(rpcbind|portmap)\.(service|socket)' "$(extport 111)"; }
check_U43() { svc_item U-43 NIS 'nis|ypserv|ypbind' '(ypserv|ypbind|yppasswdd|ypxfrd)\.service' "$NOPORT"; }
check_U44() { svc_item U-44 'tftp·talk' 'tftpd-hpa|tftpd|atftpd|talkd|inetutils-talkd|ntalk' '(tftpd-hpa|tftp|talk|ntalk)\.(service|socket)' "$(extport '69|517|518')"; }
MTA_PKG='postfix|sendmail|sendmail-bin|exim4|exim4-daemon-light|exim4-daemon-heavy|opensmtpd'
MTA_UNIT='(postfix|sendmail|exim4|opensmtpd)\.service'
check_U45() { svc_item U-45 '메일 서비스(MTA)' "$MTA_PKG" "$MTA_UNIT" "$(extport 25)"; }
check_U46() { svc_item U-46 '메일 서비스(MTA)' "$MTA_PKG" "$MTA_UNIT" "$(extport 25)"; }
check_U47() { svc_item U-47 '메일 서비스(MTA)' "$MTA_PKG" "$MTA_UNIT" "$(extport 25)"; }

# DNS 서버 항목(U-49·50): 리슨만으로 취약을 단정할 수 없어(버전·Zone Transfer 설정 판단) 흔적이 있으면 수동확인.
dns_item() {
  svc_present 'bind9|named|unbound|nsd|pdns-server' '(bind9|named|unbound|nsd|pdns)\.service' "$(extport 53)"; local rc=$?
  case $rc in
    1) emit "$1" 해당없음 "DNS 서버 없음 — $SVC_EV (127.0.0.53 resolved 스텁·bind9-dnsutils 클라이언트는 서버 아님)" ;;
    2) emit "$1" 점검불가 "$SVC_EV" ;;
    0) emit "$1" 수동확인 "DNS 서버 흔적 — $SVC_EV. $2 확인 필요" ;;
  esac
}
check_U49() { dns_item U-49 '버전·패치 상태'; }
check_U50() { dns_item U-50 'allow-transfer 설정'; }

# SNMP 항목(U-59·61): 흔적이 있으면 버전·접근 제어 설정을 사람이 확인
snmp_item() {
  svc_present 'snmpd' 'snmpd\.service' "$(extport 161)"; local rc=$?
  case $rc in
    1) emit "$1" 해당없음 "SNMP 없음 — $SVC_EV" ;;
    2) emit "$1" 점검불가 "$SVC_EV" ;;
    0) emit "$1" 수동확인 "SNMP 흔적 — $SVC_EV. $2 확인 필요" ;;
  esac
}
check_U59() { snmp_item U-59 'v3 사용 여부(snmpd.conf)'; }
check_U61() { snmp_item U-61 '접근 제어(com2sec·rocommunity 출발지)'; }

# ---- 4. 패치 관리 ----

# U-64 주기적 보안 패치 (원문 p160): "정책 수립"은 문서 확인이라 사람이 판정 → 근거만 모아 수동확인.
# apt update는 하지 않는다(캐시만 사용). 근거를 하나도 못 모으면 점검불가.
check_U64() {
  local ev=() n=0 f
  f="$(rf /etc/apt/apt.conf.d/20auto-upgrades)"
  if fstate "$f"; then ev+=("자동 보안 업데이트: $(sed -E 's:/\*.*\*/::g; s:(//|#).*::; /\/\*/,/\*\//d' "$f" | grep -oE 'Unattended-Upgrade "[0-9]+"' | tail -1 | grep . || echo 설정 없음)"); n=$((n+1)); fi
  f="$(rf /var/log/dpkg.log)"
  if fstate "$f"; then ev+=("마지막 패키지 업그레이드: $(grep -E ' upgrade ' "$f" | tail -1 | cut -c1-19)"); n=$((n+1)); fi
  local up
  if [[ -n "$AUDIT_ROOT" ]]; then up=$(cat "$AUDIT_ROOT/_apt_upgradable.txt" 2>/dev/null); else up=$(apt -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= list --upgradable 2>/dev/null); fi
  if [[ -n "$up" ]]; then
    ev+=("대기 업데이트 $(grep -c 'upgradable from' <<<"$up")개(보안 $(grep -c -- '-security' <<<"$up")개, 캐시 기준)"); n=$((n+1))
  fi
  (( n > 0 )) || { emit U-64 점검불가 "패치 근거(20auto-upgrades·dpkg.log·apt 캐시)를 하나도 못 읽음"; return; }
  emit U-64 수동확인 "${ev[*]} — 패치 정책 문서 유무는 사람이 확인"
}

if [[ -z "${AUDIT_NO_MAIN:-}" ]]; then main "$@"; fi

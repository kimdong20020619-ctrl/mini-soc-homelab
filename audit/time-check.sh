#!/usr/bin/env bash
# 시각 오차 점검(Linux 서버, 읽기 전용, 약 7초). 방화벽 NTP와의 차이와 실제로 쓰는 시간원을 본다.
# 실행(노트북): audit\run-audit.ps1 -NoSudo -ScriptPath audit\time-check.sh -Label time-target-web
#   wazuh-server는 -Target soc@192.168.56.10 -Label time-wazuh 를 붙인다.
# 시험용으로 TIME_SERVER, TIME_LIMIT(초)를 바꿀 수 있다.
export LC_ALL=C
L=${TIME_LIMIT:-1}
a=$(ip -br -4 addr 2>/dev/null)
case "$a" in *10.10.10.20/*) H=target-web; E=10.10.10.1;; *192.168.56.10/*) H=wazuh-server; E=192.168.56.2;; *) echo "SUMMARY | FAIL 알 수 없는 서버"; exit 1;; esac
S=${TIME_SERVER:-$E}
src=$(timedatectl show-timesync -p ServerAddress --value 2>/dev/null)
pk=$(timedatectl timesync-status 2>/dev/null | sed -n 's/^ *Packet count: *\([0-9]*\).*/\1/p')
# 마지막으로 시각을 받은 때. 한 번 받은 뒤 끊겨도 개수는 남으므로 따로 본다(가장 긴 간격 2048초의 두 배까지 허용)
f=/run/systemd/timesync/synchronized; age=$([ -e $f ] && echo $(( $(date +%s) - $(stat -c %Y $f) )) || echo 없음)
# 지정한 시간원이 방화벽 하나인지 본다. 이 값이 있으면 기본 예비 서버는 쓰이지 않는다(timesyncd.conf 설명서)
sv=$(timedatectl show-timesync -p SystemNTPServers --value 2>/dev/null)
echo "== $H $(date -u +%FT%TZ)"
[ "$src" = "$E" ] && s1=OK || s1=FAIL
[ "${pk:-0}" -ge 1 ] && s2=OK || s2=FAIL
[ "$age" != 없음 ] && [ "$age" -ge -5 ] && [ "$age" -le 4096 ] && s3=OK || s3=FAIL
[ "$sv" = "$E" ] && s4=OK || s4=FAIL
echo "$s1 시간원이 방화벽($E)"; echo "$s2 받은 응답 ${pk:-0}개"; echo "$s3 마지막으로 받은 지 ${age}초"; echo "$s4 지정한 시간원 ${sv:-없음}"
python3 - "$S" "$L" <<'PY'
import socket, struct, sys, time
h, lim = sys.argv[1], float(sys.argv[2]); ok = []; bad = []
f = lambda d, o: (lambda x: x[0] - 2208988800 + x[1] / 2**32)(struct.unpack("!II", d[o:o+8]))
for i in range(3):
    if i: time.sleep(3)          # ntpd는 연달아 물으면 거절(stratum 0)을 보낸다
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try:
        a = time.time(); s.sendto(b"\x23" + 47 * b"\0", (h, 123)); d = s.recv(99); b = time.time()
        if d[1] == 0: bad.append("거절"); continue
        ok.append((b - a, ((a - f(d, 32)) + (b - f(d, 40))) / 2, d[1], d[0] >> 6))
    except OSError: bad.append("응답 없음")
if not ok: print("FAIL 방화벽 시각을 받지 못함:", ", ".join(bad)); sys.exit(1)
r = min(ok)                      # 왕복이 가장 짧은 값이 가장 정확하다
g = r[3] != 3 and r[2] < 16      # leap 3이나 stratum 16은 방화벽 자신이 아직 맞지 않은 상태
print(("OK" if g else "FAIL"), f"방화벽 상태 stratum {r[2]} leap {r[3]}")
w = abs(r[1]) <= lim
print(("OK" if w else "FAIL"), f"차이(이 서버 - 방화벽) {r[1]:+.4f}초, 기준 {lim:g}초, 왕복 {r[0]*1000:.1f}ms")
sys.exit(0 if g and w else 1)
PY
[ $? = 0 ] && [ $s1 = OK ] && [ $s2 = OK ] && [ $s3 = OK ] && [ $s4 = OK ] && { echo "SUMMARY | OK $H"; exit 0; }
echo "SUMMARY | FAIL $H"; exit 1
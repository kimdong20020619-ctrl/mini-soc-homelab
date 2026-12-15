# KISA 2026년판 Unix '상' 40개 — target-web 적용성 분류

- 기준: KISA 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2025-12-24 등록) Unix 서버 편. 판단 기준은 원문 요약이며 쪽은 원문 PDF 쪽 번호.
- 대상: target-web — Ubuntu 22.04.5 LTS(커널 5.15.0-204), nginx 1.18.0, openssh-server 8.9p1, Wazuh 에이전트 4.14.11
- 수집 시각: 2026-12-14 07:3x UTC, 일반 계정(dongwoo) 읽기 명령만 사용
- 분류: **자동**(스크립트가 판정) / **수동**(스크립트는 근거만 모으고 최종 판정은 사람 — 원문 기준에 "인지 여부"·"주요 파일" 같은 판단이 들어감) / **해당없음 후보**(서비스·파일이 없음 — 스크립트가 다시 확인해 `해당없음` 판정)

## 서비스 현황 (분류 근거)

| 확인 | 결과 |
|---|---|
| 리슨 포트(`ss -tuln`) | tcp 22, tcp 80, tcp/udp 127.0.0.53:53(systemd-resolved 로컬 스텁) |
| 서비스 관련 패키지(`dpkg-query -W`) | openssh-server, nginx, cron, ufw, iptables, nftables, libwrap0 / 클라이언트만: telnet, bind9-dnsutils·bind9-host |
| 없음 | inetd·xinetd, finger, rsh·rlogin·rexec, NFS·rpcbind, autofs, NIS, tftp·talk, sendmail·postfix·exim, bind9(서버), SNMP, FTP, Samba |
| 없는 파일 | `/etc/inetd.conf` `/etc/xinetd.conf` `/etc/xinetd.d` `/etc/hosts.lpd` `/etc/hosts.equiv` `/etc/exports` `/etc/auto.master`, 홈의 `.rhosts` |

## 분류표

| 항목 | 이름 | 쪽 | 판단 기준(요약) | 분류 | 스크립트 근거 |
|---|---|---|---|---|---|
| U-01 | root 원격 접속 제한 | 12 | 원격 터미널 미사용 또는 root 직접 접속 차단이면 양호 | 자동 | `sshd -T` permitrootlogin(no / prohibit-password 판단은 원문 조치 예시 기준) + telnet 서버 없음 |
| U-02 | 비밀번호 관리정책 | 15 | 정책(복잡성·길이·변경 주기) 설정 시 양호. 조치 기준: 영·숫·특 포함 8자 이상, 최소 1일, 최대 90일, 기억 4회 이상 | 자동 | `pwquality.conf`(+`.d`), `login.defs` PASS_MAX/MIN_DAYS, `pam.d/common-password` pwhistory remember |
| U-03 | 계정 잠금 임계값 | 21 | 10회 이하로 설정 시 양호 | 자동 | `pam.d/common-auth`의 faillock/tally + `security/faillock.conf` deny |
| U-04 | 비밀번호 파일 보호 | 25 | 쉐도우 비밀번호 사용 또는 암호화 저장 시 양호 | 자동 | `/etc/passwd` 2번째 필드가 `x`, `/etc/shadow` 존재 |
| U-05 | root 외 UID 0 금지 | 27 | root와 같은 UID 계정 없으면 양호 | 자동 | `/etc/passwd` UID 0 계정 목록 |
| U-06 | su 사용 제한 | 29 | 특정 그룹만 su 가능하면 양호(일반 계정 없이 root만 쓰면 불필요) | 자동 | `pam.d/su`의 pam_wheel(주석 아님) 또는 `/bin/su` 그룹·권한 |
| U-14 | root 홈·PATH | 39 | PATH 맨 앞·중간에 `.` 없으면 양호 | 자동 | root 로그인 셸 PATH + `/root/.profile`·`.bashrc`·`/etc/environment` |
| U-15 | 소유자 없는 파일 | 40 | 소유자 없는 파일·디렉터리 없으면 양호 | 자동 | `find / -xdev \( -nouser -o -nogroup \)` |
| U-16 | /etc/passwd 소유자·권한 | 41 | root, 644 이하 | 자동 | `stat` |
| U-17 | 시작 스크립트 권한 | 42 | 소유자 root, 일반 사용자 쓰기 권한 없음 | 자동 | `/etc/init.d/*`, `/etc/systemd/system`·`/lib/systemd/system` 유닛 파일 |
| U-18 | /etc/shadow 소유자·권한 | 44 | root, 400 이하 | 자동 | `stat` (Ubuntu 기본은 root:shadow 640 → 취약 예상) |
| U-19 | /etc/hosts 소유자·권한 | 45 | root, 644 이하 | 자동 | `stat` |
| U-20 | (x)inetd.conf 소유자·권한 | 46 | root, 600 이하 | 해당없음 후보 | 파일 없음 확인 |
| U-21 | (r)syslog.conf 소유자·권한 | 48 | root(bin·sys), 640 이하 | 자동 | `stat /etc/rsyslog.conf` (+`rsyslog.d`) |
| U-22 | /etc/services 소유자·권한 | 49 | root(bin·sys), 644 이하 | 자동 | `stat` |
| U-23 | SUID·SGID 파일 | 50 | 주요 실행 파일에 SUID·SGID 없으면 양호 | **수동** | `find / -xdev -perm /6000 -type f` 목록 → 패키지 소유 여부(`dpkg -S`)를 근거로 사람이 판정 |
| U-24 | 환경변수 파일 소유자·권한 | 51 | 소유자 root 또는 해당 계정, 그 외 쓰기 권한 없음 | 자동 | 각 계정 홈의 `.profile`·`.bashrc`·`.bash_profile`·`.bash_logout` 등 |
| U-25 | world writable 파일 | 52 | 없거나, 있으면 설정 이유를 인지 | **수동** | `find / -xdev -type f -perm -0002` 목록(0개면 스크립트가 양호) |
| U-26 | /dev 비정상 파일 | 53 | 존재하지 않는 device 파일 점검·제거 | **수동** | `find /dev -type f` 목록(0개면 스크립트가 양호) |
| U-27 | .rhosts·hosts.equiv | 54 | r 서비스 미사용 또는 소유자·600 이하·`+` 없음 | 해당없음 후보 | r 서비스 없음 + 파일 없음 확인 |
| U-28 | 접속 IP·포트 제한 | 56 | 허용 호스트 IP·포트 제한 설정 시 양호 | 자동 | `ufw status`(모듈 로드 확인 후), `hosts.allow`·`hosts.deny` |
| U-34 | Finger 비활성화 | 68 | finger 비활성 | 해당없음 후보 | 서비스 존재 3근거(패키지·유닛·포트) |
| U-35 | 공유 서비스 익명 접근 | 70 | (FTP·Samba 등) 익명 접근 제한 | 해당없음 후보 | 同 |
| U-36 | r 계열 서비스 | 77 | r 계열 비활성 | 해당없음 후보 | 同 |
| U-37 | crontab·at 권한 | 80 | 실행 파일 root·750 이하(특수 비트 불가), cron·at 관련 파일(/etc/crontab, cron.allow·deny, at.allow·deny, cron.d, 작업 목록) root·640 이하, cron.hourly·daily·weekly·monthly 포함(원문 p82 표) — 2026-12-15 원문 대조로 범위 확정 | 자동 | `stat` — 디렉터리는 root·750 이하로 해석 |
| U-38 | DoS 취약 서비스 | 83 | echo·discard·daytime·chargen·ntp·dns·snmp 등 비활성 | 자동 | inetd 소형 서비스 없음 + 외부에 열린 ntp/dns/snmp 포트 없음(127.0.0.53 resolved 스텁은 로컬 전용 — 판단을 근거에 명시, Task 6에서 사용자 확인) |
| U-39 | 불필요한 NFS | 86 | NFS 데몬 비활성 | 해당없음 후보 | 3근거 |
| U-40 | NFS 접근 통제 | 89 | 접근 통제 + 설정 파일 644 이하 | 해당없음 후보 | 3근거 + `/etc/exports` 없음 |
| U-41 | automountd | 93 | automount 비활성 | 해당없음 후보 | 3근거 |
| U-42 | 불필요한 RPC | 96 | RPC 서비스(rpc.statd 등) 비활성 | 해당없음 후보 | 3근거 + rpcbind 없음 |
| U-43 | NIS·NIS+ | 99 | NIS 비활성(불가피 시 NIS+) | 해당없음 후보 | 3근거 |
| U-44 | tftp·talk | 102 | tftp·talk·ntalk 비활성 | 해당없음 후보 | 3근거 |
| U-45 | 메일 서비스 버전 | 105 | 최신 버전이면 양호 | 해당없음 후보 | MTA 3근거 |
| U-46 | 일반 사용자 메일 실행 방지 | 111 | 방지 설정 | 해당없음 후보 | 同 |
| U-47 | 스팸 릴레이 제한 | 113 | 릴레이 제한 | 해당없음 후보 | 同 |
| U-49 | DNS 보안 버전 패치 | 118 | DNS 서버 주기적 패치 | 해당없음 후보 | bind9 서버 없음(클라이언트 도구만) |
| U-50 | DNS Zone Transfer | 121 | 허가된 대상만 | 해당없음 후보 | 同 |
| U-59 | 안전한 SNMP 버전 | 143 | v3 이상 | 해당없음 후보 | SNMP 3근거 |
| U-61 | SNMP 접근 제어 | 148 | 접근 제어 설정 | 해당없음 후보 | 同 |
| U-64 | 주기적 보안 패치 | 160 | 패치 정책 수립 + 주기적 적용·확인 | **수동** | `unattended-upgrades` 활성·설정, 대기 중 보안 업데이트 수(캐시만), 마지막 적용 시각 — "정책 수립"은 문서 확인이라 사람이 판정 |

## 합계와 게이트

- 자동 18(U-01~06·14~19·21·22·24·28·37·38) / 수동 4(U-23·25·26·64)
- 적용(자동+수동) **22개**, 해당없음 후보 **18개** → 게이트 기준(10개 이상) 통과, '중' 추가 없음
- 해당없음 후보도 스크립트가 매번 패키지·유닛·포트 3근거로 다시 확인한다. 하나라도 있으면 `해당없음`을 쓰지 않는다

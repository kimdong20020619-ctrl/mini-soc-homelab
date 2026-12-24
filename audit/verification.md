# 점검 결과 검증 기록

대상: target-web(Ubuntu 22.04.5) · 기준: KISA 2026년판 Unix '상' 40개 · 시각은 UTC

검증은 3단으로 한다(설계 문서 5절).
1. **독립 대조** — 스크립트와 *다른 방법*으로 실제 상태를 확인해 판정이 맞는지 본다(같은 명령을 다시 돌리는 대조는 인정하지 않음)
2. **역변조 시험** — 일부러 취약하게 바꿔 판정이 뒤집히는지, 되돌리면 돌아오는지 본다
3. **SCA(CIS) 대조** — Wazuh SCA 결과 중 같은 주제 항목과 비교한다

## 1단 독립 대조 (2026-12-15)

> 이 절의 대조는 2차 검토로 스크립트를 고치기 **전** 판(05:30 before)과 한 것이다. 최종 판은 아래 "최종 상태 독립 대조"에서 다시 대조했다.

- 스크립트 결과: `results/before-20261215T053042Z.txt` (05:30:42, sudo 실행)
- 독립 확인: `results/verify-20261215T053845Z.txt` (05:38:45, `verify-commands.sh` — 명령은 그 파일에 절별로 있음)
- **결과: 40개 중 불일치 0**

| 항목 | 스크립트 판정·근거 | 독립 확인 방법 → 결과 | 일치 |
|---|---|---|:-:|
| U-01 | 취약 — `sshd -T` permitrootlogin without-password | 설정 파일 직접 열람 → PermitRootLogin 설정 없음 = OpenSSH 기본값 prohibit-password(without-password는 같은 값의 옛 이름) | ✅ |
| U-02 | 취약 — pwquality·pwhistory 미적용, MAX 99999, MIN 0 | `chage -l dongwoo` 최대 99999·최소 0, libpam-pwquality 미설치, common-password에 해당 모듈 없음 | ✅ |
| U-03 | 취약 — common-auth에 잠금 모듈 없음 | `/etc/pam.d/` 전체 검색 → faillock·tally 어디에도 없음 | ✅ |
| U-04 | 양호 — 모든 계정 x | `getent passwd` 두 번째 필드 분포 → 35개 모두 x | ✅ |
| U-05 | 양호 — UID 0은 root뿐 | `getent passwd` UID 0 → root | ✅ |
| U-06 | 취약 — pam_wheel 미적용, su 4755, 일반 사용자 dongwoo | `ls -l /usr/bin/su` -rwsr-xr-x, `/etc/pam.d/su` pam_wheel 3줄 모두 주석 | ✅ |
| U-14 | 양호 — PATH 앞·중간 `.` 없음(파일 12개) | root 로그인 셸 실제 PATH(`su - root -c`) → `.`·빈 항목 없음 | ✅ |
| U-15 | 양호 — 없음 | `find -printf`로 소유 UID 표시 → 0건 | ✅ |
| U-16 | 양호 — root 644 | `ls -l` -rw-r--r-- root | ✅ |
| U-17 | 양호 — 위반 없음 | `find -perm /022 -o ! -user root` → 0건 | ✅ |
| U-18 | 취약 — root 640(기준 400) | `ls -l` -rw-r----- root:shadow (Ubuntu 기본값, KISA 기준 400 초과) | ✅ |
| U-19 | 양호 — root 644 | `ls -l` -rw-r--r-- root | ✅ |
| U-20 | 해당없음 | `ls` → inetd.conf·xinetd.conf·xinetd.d 모두 없음 | ✅ |
| U-21 | 취약 — rsyslog.conf root 644(기준 640) | `ls -l` -rw-r--r-- root | ✅ |
| U-22 | 양호 — root 644 | `ls -l` -rw-r--r-- root | ✅ |
| U-23 | 수동확인 — 21개 | 권한·소유 패키지 목록 → 아래 "수동확인 판정" | ✅(개수 21 일치) |
| U-24 | 양호 — 5개 정상 | `ls -l` → 소유자 = 계정, 644 | ✅ |
| U-25 | 양호 — 없음 | `-perm -o+w` 표현으로 다시 셈 → 0 | ✅ |
| U-26 | 양호 — 없음 | `/dev` 일반 파일 수 → 0 | ✅ |
| U-27 | 해당없음 | hosts.equiv·.rhosts 없음, 구동 중 서비스에 r 계열 없음 | ✅ |
| U-28 | 취약 — ufw ENABLED=no, TCP Wrapper 규칙 없음 | `systemctl is-active ufw` = **active**인데 `ENABLED=no` → ufw 유닛은 부팅 때 1회 실행되는 oneshot이라 active여도 방화벽은 꺼져 있음. hosts.allow·deny는 기본 주석만 | ✅ |
| U-34~36, U-39~47, U-49, U-50, U-59, U-61 (해당없음 16) | 해당없음 — 3근거 없음 | 실제 **구동 중인** 서비스·소켓 목록과 `ss -tulpn`(프로세스명) → finger·FTP·Samba·r·NFS·RPC·NIS·tftp·talk·MTA·DNS 서버·SNMP 없음. 53/udp·tcp는 systemd-resolved 로컬 스텁(127.0.0.53) | ✅ |
| U-37 | 취약 — crontab 2755, /etc/crontab 644, cron.d/e2scrub_all 644 | `ls -l` 같은 권한, 사용자 crontab 없음 | ✅ |
| U-38 | 양호 — 외부 리슨 없음 | `ss -tulpn` → 외부 리슨은 sshd 22·nginx 80뿐 | ✅ |
| U-64 | 수동확인 — 자동 업데이트 1, 대기 66(캐시) | `20auto-upgrades` 두 값 1, apt history 마지막 12-01 | ✅ |

### 수동확인 판정 (운영자가 확정)

| 항목 | 근거 | 검토 의견(AI 초안) | 운영자 판정 |
|---|---|---|---|
| U-23 | 조치 전 SUID·SGID 21개 모두 Ubuntu 표준 바이너리. 처음 `dpkg -S`가 비었던 6개는 usrmerge로 패키지 DB에 `/bin`·`/sbin` 경로로 등록돼 있었음을 확인(2026-12-15: mount → mount·umount, util-linux → su, fuse3 → fusermount3, libpam-modules-bin → pam_extrausers_chkpwd·unix_chkpwd) | 표준 구성. 쓰지 않는 SUID(pkexec — 2021 PwnKit CVE-2021-4034 이력)는 제거 검토 | 조치 전은 판정하지 않음. **조치 후 양호** — pkexec SUID 제거(운영자 결정), 이후 U-37 원문 조치로 crontab SGID도 빠져 최종 19개 |
| U-64 | 자동 보안 업데이트 켜짐, 마지막 패키지 작업 2026-12-01(스냅샷 복원 영향), 대기 66개(캐시 기준이라 실제보다 적을 수 있음), 패치 정책 문서 없음 | 취약 — 원문은 "패치 정책 수립 + 주기 적용"을 함께 요구하는데 정책 문서가 없음 | 조치 전 **취약** → 정책 문서(`patch-policy.md`) 작성·업데이트 적용 후 **양호**(운영자 결정) |

## 최종 상태 독립 대조 (2026-12-16)

- 최종 점검 `results/final-20261215T081712Z.txt`(2차 수정 스크립트, 보정2 이후)와, 같은 상태에서 다른 방법으로 확인한 `results/verify-final-20261216T051423Z.txt`(05:14, 골든 스냅샷 이후 재부팅 05:12 상태)를 대조
- **결과: 40개 중 불일치 0**
- 이후 3차 수정 스크립트로 다시 돌린 `results/final2-20261216T052149Z.txt`(05:21)도 40개 판정이 `final`과 같아(U-03 근거 표기만 다름) 같은 대조가 그대로 적용된다

| 항목 | 최종 판정 | 독립 확인 → 결과 |
|---|---|---|
| U-01 | 양호 | 설정 파일 직접 열람 → `sshd_config.d/10-kisa.conf: PermitRootLogin no` |
| U-02 | 양호 | `chage -l dongwoo` 최소 1·최대 90(만료 2027-03-01), libpam-pwquality 설치, common-password에 pwquality·pwhistory(remember=4)가 pam_unix 위, root는 `passwd -S` = L(잠김) |
| U-03 | 양호 | PAM 전체 검색 → common-auth preauth·authfail·authsucc, common-account faillock |
| U-04·05 | 양호 | passwd 둘째 필드 35개 모두 x, UID 0은 root뿐 |
| U-06 | 양호 | `/etc/pam.d/su` 15행 `auth required pam_wheel.so group=sudo` |
| U-14·15·17 | 양호 | root 실제 PATH에 `.`·빈 항목 없음, 소유자 없는 파일 0, 시작 스크립트 위반 0 |
| U-16·18·19·21·22 | 양호 | `ls -l` passwd 644, shadow **400**, hosts 644, rsyslog.conf **640**, services 644 (모두 root) |
| U-23 | 수동확인 → 운영자 양호 | SUID·SGID 19개(pkexec·crontab 빠짐), 모두 표준 패키지 |
| U-24·25·26 | 양호 | 환경변수 파일 5개 소유자 일치·644, world writable 0, /dev 일반 파일 0 |
| U-28 | 양호 | ufw `ENABLED=yes`, `DEFAULT_INPUT_POLICY="DROP"`(OUTPUT ACCEPT — 의도적 예외) |
| U-37 | 양호 | crontab `-rwxr-x---` root(750), /etc/crontab·cron.d/e2scrub_all 640, cron.hourly·daily·weekly·monthly·cron.d `drwx------`(700), 사용자 crontab 없음 |
| U-38·해당없음 18개 | 양호·해당없음 | `ss -tulpn` 외부 리슨은 sshd 22·nginx 80뿐, 구동 중 서비스에 해당 서비스 없음, inetd·xinetd·rhosts 파일 없음 |
| U-64 | 수동확인 → 운영자 양호 | 자동 업데이트 1·1, apt 이력 12-15 06:00·06:05·06:12 |
| (U-18 위험 근거) | — | 데스크톱·화면 잠금 패키지 없음(`dpkg-query`) |

- SCA: 이 부팅에서 새 스캔이 05:13:23에 시작됨(에이전트 로그). 결과 대조(28627~28631·28666 변화)는 Wazuh 서버를 켜서 조회해야 해 하지 않았다(후속)

## 3단 SCA 대조 (2026-12-15)

- SCA: target-web(agent 002) 정책 `cis_ubuntu22-04`, 스캔 2026-12-15 06:17:57 UTC(조치·보정 후 재부팅 직후) — pass 103 / fail 93 / invalid 11 / 전체 207, 점수 52 = 103 ÷ 196(invalid 제외)
- 조회: wazuh-server에서 `tests/sca-query.sh`(읽기 전용, `results/sca-20261215T071751Z.txt`). 비교 대상은 같은 시점의 점검 `results/after2-20261215T061515Z.txt`
- 판정 근거 확인: Wazuh v4.14.11 공식 정책 파일 `ruleset/sca/ubuntu/cis_ubuntu22-04.yml`의 해당 점검 rules
- **결과**: 주제가 겹치는 점검 중 KISA 양호·CIS 실패는 12건 — 기준 차이 5건, 당시 기존 계정 미적용 1건(28666), cron 디렉터리 4건(28627~28630)은 KISA 원문(p80~82) 대조 결과 **점검 스크립트의 범위 오류**여서 스크립트·조치를 고침, `/etc/cron.d` 디렉터리 1건(28631)은 KISA 대상 아님(CIS 맞춤 700), 28576 ufw 루프백 1건은 KISA 범위 밖. 나머지 실패(전체 93건 중 이 12건과 아래 '참고'의 대안 점검 외)는 KISA '상' 40개와 주제가 겹치지 않아 비교하지 않았다
- 시점 주의: 이 스캔(06:17:57)은 보정2(08:16 — U-37 원문 조치, dongwoo 사용 기간 적용) **전**이다. 이후 cron 디렉터리는 700, dongwoo는 90/1이 돼 28627~28631·28666 결과가 달라질 수 있다(미확인 — SCA 12시간 주기)

| KISA | KISA 판정(after2) | CIS 점검 | CIS 결과 | 비교 |
|---|---|---|---|---|
| U-01 | 양호 | 28638 PermitRootLogin disabled | passed | 일치 |
| U-02 | 양호 | 28661 libpam-pwquality 설치 · 28720 pam_pwquality · 28721 pam_pwhistory · 28726 최소 길이 · 28734 root 이력 적용 · 28735 use_authtok | passed | 일치 |
| U-02 | 양호 | 28733 password history remember | failed | **기준 차이** — CIS는 `remember ≥ 24`, KISA 조치 기준은 4회 이상 |
| U-02 | 양호 | 28731 password quality enforced | failed | **기준 차이** — CIS는 `enforcing` 값을 명시하라고 요구(미설정 시 pwquality 기본값은 적용 상태) |
| U-02 | 양호(after2 시점: 기존 계정 미적용) | 28666 password expiration | failed | **당시 상태 기준 실패** — CIS는 login.defs ≤365에 더해 기존 계정 최대 사용 기간도 365 이하를 요구. 스캔(06:17) 당시 dongwoo·root는 99999였음. 이후 보정2(08:16)로 dongwoo에 90/1 적용, root는 비밀번호 잠김(`L`)이라 남음 — 다음 스캔에서 통과 여부 미확인(root 99999 줄 때문에 계속 실패할 수 있음) |
| U-03 | 양호 | 28662 lockout · 28722 pam_faillock · 28724 root 포함 | passed | 일치 |
| U-04 | 양호 | 28678 shadowed passwords · 28679 빈 비밀번호 없음 | passed | 일치 |
| U-06 | 양호 | 28660 su restricted | failed | **기준 차이** — CIS 규칙은 pam_wheel 줄에 `use_uid`와 `group=`을 함께 요구. 우리 설정은 `group=sudo`만 있어 KISA(특정 그룹만 su)는 충족, CIS는 미충족 |
| U-16 | 양호 | 28670 /etc/passwd 권한 | passed | 일치 |
| U-18 | 양호(400) | 28674 /etc/shadow 권한 | passed | 일치 |
| U-28 | 양호 | 28573 ufw 설치 · 28575 ufw 서비스 활성 | passed | 일치 |
| U-28 | 양호 | 28577 ufw default deny | failed | **기준 차이** — CIS는 incoming·**outgoing**·routed 모두 기본 거부. 우리는 에이전트 통신과 방화벽 차단 탐지 시험(100110)을 위해 outgoing을 열어 둠(설계 결정) |
| U-28 | 양호 | 28576 ufw loopback | failed | KISA 범위 밖(루프백 규칙) |
| U-37 | 양호(640) | 28626 /etc/crontab 권한 | failed | **기준 차이** — CIS는 `600`, KISA는 640 이하 |
| U-37 | 양호(범위 오류로 인한 오판, after2) | 28627~28630 cron.hourly·daily·weekly·monthly 권한 | failed | **스크립트 범위 오류** — KISA 원문 p82 표에 cron.hourly 등이 '관련 파일'로 포함돼 있는데 스크립트가 빼고 있었음. 스크립트를 고치고(디렉터리 root·750 이하) 조치로 700 적용 |
| U-37 | — | 28631 /etc/cron.d 디렉터리 권한 | failed | KISA 대상 아님(원문은 cron.d 안의 파일을 봄). CIS에 맞춰 조치로만 700 적용 |

- 참고: 28585·28586·28588·28715(다른 방화벽 도구용 대안 점검)은 ufw를 쓰면 실패가 정상. 28503~28521 nosuid(파티션 마운트 옵션)는 KISA U-23과 주제가 달라 비교하지 않음
- 배운 점: SCA 점수(52)만 보면 서버가 취약해 보이지만, KISA와 주제가 겹치는 실패 12건 중 5건은 기준 차이, 2건은 KISA 범위 밖, 1건은 당시 미적용, 4건은 우리 스크립트 오류였다. 점검 결과는 **어느 기준으로 본 것인지**와 함께 읽어야 한다

## 2단 역변조 시험 (2026-12-15)

> 역변조 시험도 스크립트를 고치기 **전** 판으로 했고 다시 하지 않았다. 고친 뒤의 동작은 픽스처 테스트 152개(재현 테스트 2차 32개·3차 11개 포함)로 확인했다.

- 스냅샷 `before-tamper`(VM 끈 상태) 위에서 `tests/tamper.sh`를 점검 스크립트 뒤에 붙여 root로 1회 실행. 모든 변경은 `trap`으로 되돌리고, 끝난 뒤 스냅샷 복원
- 결과: `results/tamper-20261215T054332Z.txt` (05:43:23~05:43:31) — **OK 18 / NG 0**

| 유형 | 바꾼 것 | 판정 변화(기대 = 실제) |
|---|---|---|
| 파일 권한 | `/etc/passwd` 644 → 666 → 644 | U-16 양호 → 취약 → 양호 |
| 설정 값 | sshd drop-in `00-tamper.conf`에 `PermitRootLogin no` 추가 → 삭제 | U-01 취약 → 양호 → 취약 (`sshd -T`가 drop-in을 반영함을 실측) |
| 서비스(포트만) | 79/tcp 임시 리스너(`nc -l`) → 종료 | U-34 해당없음 → 취약 → 해당없음 (패키지·유닛 없이 포트만 있어도 존재로 판정) |
| 서비스 설정 파일 | `/etc/xinetd.d/tamper` 644 → 600 → 삭제 | U-20 해당없음 → 취약 → 양호 → 해당없음 |
| 계정 | UID 0 계정 `toor` 추가 → 삭제 | U-05 양호 → 취약 → 양호 |
| fail-closed | `/etc/login.defs` 잠시 이동 → 복구 | U-02 취약 → **점검불가** → 취약 (필수 파일이 사라져도 양호로 떨어지지 않음) |

- 복원 확인: `before-tamper` 복원 후 잔여물(xinetd.d·00-tamper.conf·toor) 없음, `/etc/passwd` 644. 전체 재점검 `results/after-restore-20261215T055519Z.txt`(05:55:19)가 `before`와 **근거 문구까지 동일(diff 0줄)** — 시험이 흔적을 남기지 않음

## 외부 교차 검토 2차 반영 (agy 1.5.30, 2026-12-15)

agy에게 코드·보고서·토의 안건 8개를 읽기 전용으로 검토받았다. 지적마다 재현 테스트나 원문·결과 파일로 확인한 뒤 처리했다.

### 코드 지적 15건

| # | 지적 | 확인 | 처리 |
|---|---|---|---|
| 1 | harden.sh가 SSH 출발지를 확인하지 않고 ufw를 켜 원격 세션이 끊길 수 있음 | 타당 | `mgmt_ssh_ok`(연결 출발지가 모두 192.168.56.0/24일 때만 활성화) + 테스트·변이 확인 |
| 2 | 서비스 목록 일부 수집 실패 시 이후 항목이 해당없음으로 떨어짐 | **재현됨** | 세 목록 모두 성공해야 사용(SVC_INV_OK), 실패 시 비우고 매번 재시도 |
| 3 | `faillock.conf`를 못 읽으면 기본값 3으로 양호 | **재현됨** | 못 읽으면 점검불가 |
| 4 | 못 읽는 디렉터리의 glob이 비어 양호·해당없음(U-37·U-20·U-14·U-02) | **재현됨** | `dir_glob`이 못 읽음을 구분 → 점검불가 |
| 5 | `/usr/sbin/sshd` 존재 확인·`.rhosts`·Include 파일을 못 읽음 | **재현됨** | 모두 `fstate` 3분기로 점검불가 |
| 6 | `/etc/passwd`를 못 읽거나 비었을 때 양호(U-04·05·06·24) | **재현됨** | `need_passwd` 공통 확인, U-24는 확인 파일 0개면 점검불가 |
| 7 | harden.sh 재실행 결함(주석 줄 오판, set_kv 중복, drop-in 롤백 없음, cron.d 하위 디렉터리 x 비트 제거, pwquality 없이 pwhistory 삽입) | 타당 | 모두 수정, 테스트 16개 + 변이 4종으로 결함 검출 확인 |
| 8 | U-28이 기본 인바운드 정책·hosts.allow ALL을 안 봄 | **재현됨** | DEFAULT_INPUT_POLICY DROP·REJECT 확인, ALL:ALL 허용 제외, TCP Wrapper 단독은 수동확인 |
| 9 | U-02 pwhistory 순서·MAX_DAYS 0·정수 아님·credit -2 | **재현됨** | 순서 확인, 1~90, 정수 검증, credit ≤ -1 허용(해석) |
| 10 | U-14 `PATH="."`·끝의 `::` 놓침 | **재현됨** | 빈 항목을 보존하는 분리, 단일 항목 처리 |
| 11 | `host +`, crontab 소유자·기타 쓰기, 따옴표 값, 다중 deny, Include 다중 패턴·`Key=value` | **재현됨** | 모두 수정. 이 과정에서 Include glob이 실제 파일시스템에 먼저 풀리는 결함도 추가 발견·수정 |
| 12 | `--only` 값 누락 시 무한 루프, 공백 포함 판정값 | **재현됨** | 인자 개수 확인, 판정값 정확 일치 |
| 13 | 실행기 `-Only` 명령 주입 | **재현됨**(`'U-01; id'`가 원격 실행) | ValidatePattern, Label 검증 |
| 14 | 실행기: BOM·상대 경로·종료코드·CSV 혼입 | 부분 | BOM은 이미 적용, 상대 경로 Resolve-Path, 원격 종료코드 반환. CSV 파일에 SUMMARY 줄이 섞이는 점은 남김(텍스트 형식이 기본) |
| 15 | `apt list`가 root로 캐시 파일을 쓸 수 있음 | 추정 | 캐시 파일을 쓰지 않게 `Dir::Cache::pkgcache=` 등 지정 |

- 점검 스크립트 지적 11건 중 10건 재현(1건 추정), 재현 테스트 32개는 모두 고치기 전 실패(RED) → 고친 뒤 통과

### 토의 결과 반영

| 안건 | agy 의견 | 처리 |
|---|---|---|
| U-01 prohibit-password 취약 판정 | 찬성 | 유지, 보고서에 추적성 위험 설명 추가 |
| U-02 기존 계정 예외 | 반대 | 운영자 결정으로 agy 안 적용 — dongwoo `chage -M 90 -m 1`, root는 비밀번호 잠김(`L`) 증빙으로 예외 |
| U-28 아웃바운드 허용 | 조건부 | 유지, 보상 통제(외곽 OPNsense 이그레스·100110 탐지)와 잔여 위험을 보고서에 명시 |
| U-37 범위 제외 표기 | 반대(수동확인으로) | 원문 대조로 해결 — 판정이 바뀜(위 3단 표) |
| 조치 상태 유지 | 조건부(골든 스냅샷) | 최종 상태로 스냅샷 `after-hardening` 생성(2026-12-16 04:53:34 UTC, VM 끈 상태) |
| 계정명·사설 대역 가명 처리 | 반대(불필요) | 유지, 보고서에 격리된 홈랩 사설 대역임을 명시 |
| 후속 과제 우선순위 | 커밋 전 a·b·d | 백업 폴더 정리(이미 없음 확인)·U-23 패키지 확인·U-37 원문 대조 완료. 잠김 실시험·Wazuh 서버 부팅은 후속 |
| 전송 방식 약점 | 조건부 | 보고서 위험 표에 `ps`·cmdline 노출, 해시 부재, 운영 환경 대안(scp+해시) 기록 |

## 외부 교차 검토 3차 반영 (agy, 2026-12-16)

### 문서 확인(지적 8건 — 모두 반영)

SCA 28666의 시점(보정2 전) 표기, 실행 순서와 재부팅 시각(06:16 커널 재부팅·08:03 최종 부팅) 구분, 재현 건수(점검 스크립트 11건 중 10건), after2와 final의 차이(스크립트 수정·보정2 개입), `/etc/cron.d` 디렉터리는 KISA 대상이 아님(28631은 CIS 맞춤), 위험 표 일원화와 53번 포트 포함, 1·2단 검증이 수정 전 판임을 명시, 스냅샷 시각 기록.

### 코드 재확인 (1회차는 15분 제한 초과로 결과 없음 → 30분으로 재실행)

- 2차 지적 15건: 13건 해소, 2건 부분(#9·#11 — 아래 새 결함 1·2·4와 같은 내용)
- 고치면서 생긴 결함 5건 → 재현 테스트 13개(점검 11, 조치 2)를 먼저 작성해 모두 실패(RED) 확인 → 수정 후 통과

| # | 결함 | 처리 |
|---|---|---|
| 1 | U-03 `deny=abc`·`deny=5abc`가 무시되거나 숫자만 잘려 양호, 일부 줄에만 deny를 적으면 나머지 줄의 faillock.conf 값(예: 20)을 안 봄 | 모듈 줄마다 실제 적용값(줄 옵션 → faillock.conf → 기본 3)을 모두 평가, 토큰 전체를 정수 검증 |
| 2 | `0120`·`012` 같은 앞자리 0이 8진수로 해석돼 양호, U-02 모듈 줄의 `minlen=8abc`·`remember=-4`가 잘리거나 설정 파일로 폴백 | `dec`로 10진수 정규화 후 비교, `optval`로 토큰 전체 추출 |
| 3 | U-14 `PATH=''`·`export PATH=`(빈 PATH)를 건너뜀 | 빈 값도 평가(빈 PATH = 현재 디렉터리 검색) |
| 4 | U-01 `Include=경로`·`INCLUDE`·따옴표 경로를 못 읽어 drop-in 누락 | 대소문자 무시·`=` 문법·따옴표 제거 |
| 5 | harden.sh `u02_existing`·`u37_cron`이 실패해도 OK로 기록, 디렉터리 SGID·sticky가 `chmod 700`으로 안 지워짐 | 실패를 반환값으로 전파, 디렉터리는 `chmod 00700` |

- 스크립트가 바뀌었으므로 최종 재점검 `final2`(2026-12-16 05:21)를 실행 — 판정 40개가 이전 `final`과 같음. 테스트 152/18(`results/tests-20261216T052257Z.txt`)

## 전체 재검증 반영 (2026-12-23)

레포 전체를 다시 검증하면서 점검 스크립트가 취약한 설정을 양호로 판정하는 경우를 더 찾았다. 가짜 루트에 취약한 설정을 만들어 재현하고, 실패하는 시험을 먼저 추가한 뒤 고쳤다.

| 항목 | 양호로 잘못 판정하던 설정 | 처리 |
|---|---|---|
| U-02 | `pam_pwquality`가 `optional` | `pam_pwquality`·`pam_pwhistory`는 `required`·`requisite`와 실패를 모두 거부하는 대괄호 제어(`default=die` 등)만 인정 |
| U-03 | `authfail` 줄이 없거나 `preauth`가 `optional`이거나 순서가 뒤바뀜, `authfail` 앞의 `requisite`(예: `pam_deny`) 줄에서 인증이 끝나 실패가 기록되지 않음, `pam_tally2`가 `pam_unix` 아래 | 잠금이 동작하는 구성인지 확인 |
| U-06 | `pam_wheel`이 `optional`·`sufficient`이거나 특정 그룹만 막는 `deny` 옵션 | 실패를 거부하는 제어이면서 `deny`가 없는 줄만 인정 |
| U-14 | 같은 줄의 주석이나 뒤쪽 대입에 있는 `PATH=`를 읽음, 이스케이프한 따옴표나 일부만 따옴표로 감싼 값을 잘라 읽음 | 주석을 지우고 한 줄의 대입을 모두 평가 |
| U-28 | 모든 출발지에 전체 포트나 22번을 여는 규칙, 아웃바운드·포워딩 규칙만 있는 경우, IPv6 규칙 | 인바운드 규칙의 출발지·포트를 확인(`user6.rules` 포함) |
| U-64 | 주석 처리된 자동 업데이트 설정을 근거로 표시(판정은 원래 수동확인) | 주석 제외 |

- **기존 결과에 미치는 영향**: U-02·U-03·U-06은 저장된 최종 설정 원문(`results/verify-final-20261216T051423Z.txt`)이 새 기준도 만족한다(원문의 해당 줄을 가짜 루트에 옮겨 고친 스크립트로 실행한 결과도 양호. `common-auth`의 `pam_unix` 줄은 원문에 없어 빈 줄 번호 18에 기본값을 넣음). U-14는 root 로그인 셸의 실제 PATH에 `.`이 없다. U-28은 ufw 규칙 원문이 저장돼 있지 않아 조치 스크립트가 넣는 규칙(22번은 관리망만, 80번 공개)과 규칙 수로만 확인했다.
- **시험**: 41개를 추가해 193개가 됐다. 노트북(Windows Git Bash)에서 돌려 새 시험은 모두 통과했다. 기존 시험 중 18개는 수정 전후에 똑같이 실패했다(Windows에서 리눅스 파일 권한이 재현되지 않는 탓으로 추정).
- **남은 일(당시)**: target-web에서 193개 시험과 40개 점검을 다시 실행한다. → 2026-12-24에 마침(아래).

### 고친 스크립트로 재점검 (2026-12-24)

- **시험**: target-web에서 점검 스크립트 193개, 조치 스크립트 18개 모두 통과(`results/tests-20261224T065905Z.txt`). 노트북에서 실패하던 18개도 여기서는 통과했다.
- **점검**: 40개 판정이 `final2`(12-16)와 모두 같다. 양호 20, 취약 0, 수동확인 2, 해당없음 18, 양호율 90%(`results/recheck-20261224T070218Z.txt`).
- **달라진 근거 1건**: U-28의 규칙 수가 2개에서 3개가 됐다. ufw 규칙 파일의 수정 시각이 2026-12-15 06:05 그대로여서 서버가 바뀐 것이 아니다. 고친 스크립트가 IPv6 규칙 파일(`user6.rules`)도 세기 때문이다.
- **U-28 확인 보완**: 12-23에는 ufw 규칙 원문이 없어 규칙 수로만 확인했다. 이번에는 새 기준(출발지·포트 검사)을 실제 규칙 파일에 적용해 양호가 나왔다.
- **하지 않은 것**: 독립 대조와 역변조 시험은 고친 스크립트로 다시 하지 않았다. 수동확인 2건(U-23·U-64)의 운영자 판정도 새로 하지 않았다.
- U-28의 한계: ufw가 실제로 동작 중인지는 파일로 알 수 없어 독립 대조(`systemctl is-active ufw`)로 확인한다. 출발지가 넓은 대역이거나 22번이 아닌 관리 포트를 연 경우는 잡지 못한다.

# 패치 관리 정책 — target-web (KISA U-64 조치)

- 적용 대상: target-web(Ubuntu 22.04 LTS, 업무망 웹 서버) · 작성 2026-12-15 · 담당: 홈랩 운영자(본인)
- 근거: KISA 2026년판 U-64 "패치 적용 정책을 수립하여 주기적으로 패치 관리를 하고, 패치 관련 내용을 확인하고 적용"

## 1. 주기

| 구분 | 방법 | 주기 |
|---|---|---|
| 보안 업데이트 | `unattended-upgrades` 자동 적용(`20auto-upgrades`: Update-Package-Lists 1, Unattended-Upgrade 1) | 매일 |
| 일반 업데이트 | 수동 `apt-get update && apt-get upgrade`(설정 파일 유지) | 월 1회 홈랩 점검일 |
| 재부팅 | `/var/run/reboot-required`가 있으면 점검일에 재부팅 | 월 1회 또는 커널·libc 보안 업데이트 직후 |

## 2. 적용 전후 확인

1. 적용 전: 스냅샷(VM 끈 상태)을 찍는다
2. 적용 후: `systemctl is-active wazuh-agent ssh nginx`, 웹 응답(HTTP 200), Wazuh 대시보드에서 에이전트 Active 확인
3. PAM 관련 패키지(`libpam-*`)가 바뀌었으면: `sudo bash kisa-u-audit.sh --only U-02,U-03`으로 비밀번호·계정 잠금 설정이 덮이지 않았는지 재확인(2026-12-23 추가)
4. 기록: 적용 일시·패키지 수·재부팅 여부를 이 레포 변경 기록에 남긴다(`/var/log/apt/history.log`가 원본)

## 3. 정보 확인

- Ubuntu Security Notices(USN)에서 nginx·openssh·커널 관련 공지를 월 1회 확인한다
- 긴급(원격 코드 실행 등 공개 익스플로잇이 있는 취약점)은 주기를 기다리지 않고 적용한다

## 4. 예외

- 업데이트가 서비스(nginx)나 탐지(Wazuh 에이전트)를 깨뜨리면 스냅샷으로 되돌리고, 원인과 재적용 계획을 기록한다(위험 수용 기간은 30일 이내)

## 5. 이번 적용 기록

- 2026-12-15 06:00~06:05 UTC `apt-get upgrade`(66개 대기 → 적용), 재부팅 필요 표시 → 06:1x UTC 재부팅, 서비스·에이전트·웹 정상 확인 (`results/harden-20261215T060514Z.txt`)
- 2026-12-28 04:59 UTC 확인: 자동 업데이트 타이머는 켜져 있으나 마지막 실행이 12-15이고, 패키지 목록도 그날 것이다. VM을 필요할 때만 켜는 데다, 켜져 있어도 건너뛸 수 있다(아래). 그래서 "대기 0개"라는 조회 결과는 최신 상태라는 근거가 되지 않는다. 점검일에는 목록부터 새로 받는다
- 2026-12-28 06:23 UTC 다시 확인: 새 목록을 임시 폴더에 받아 조회하니 **대기 38개, 그중 보안 저장소 30개**였다(커널·glibc·curl·krb5·expat 등)
- 자동 업데이트를 건너뛴 이유: 같은 날 05:57과 06:05 UTC에 예약 작업이 시작됐지만 조건 미충족으로 건너뛰었다. Ubuntu 기본 설정이 전원 연결 상태에서만 실행하게 되어 있고(`ConditionACPower=true`), 노트북이 배터리로 돌면 VM도 배터리 사용 중으로 인식한다(`/sys/class/power_supply/AC`의 `online`이 0). 충전기를 연결한 뒤에는 이 값이 1로 바뀐 것을 확인했다. 예약 작업이 실제로 실행되는 것까지는 보지 못했다. `unattended-upgrades` 자체의 실행 기록은 12-01이 마지막이다
- 2026-12-28 06:36~06:40 UTC [`tw-upgrade.sh`](tw-upgrade.sh)로 38개 적용(PAM 패키지 없음), 남은 업데이트 0개(`results/tw-upgrade-20261228T064033Z.txt`). 적용 전 스냅샷 `before-update-20261228`(VM 끈 상태). 06:41 재부팅, 커널 5.15.0-208 → 217. 재부팅 뒤 서비스 3개와 웹 응답(200)이 정상이고 에이전트가 Wazuh 서버의 1514 포트에 연결됐다(대시보드의 Active 표시는 보지 않음)

## 6. 나머지 시스템의 적용 후 확인 항목 (M-19, 2026-12-28)

| 대상 | 적용 전 | 적용 후 확인 |
|---|---|---|
| 방화벽(OPNsense) | VM을 끄고 스냅샷, `firewall/check.sh` 실행 | 버전, `check.sh` 13건이 전과 같음, 관리 화면 응답, Wazuh에 방화벽 로그가 들어오는지 |
| wazuh-server | VM을 끄고 스냅샷, 에이전트 상태 기록 | 버전, manager·indexer·dashboard·filebeat 서비스, 에이전트 연결, 룰 파일 해시, 룰 시험 1건 |
| 노트북 | 복원 지점 | 빌드 번호, 자동 업데이트가 정지되지 않았는지, VirtualBox에서 VM이 켜지는지 |

적용 순서:

1. 노트북에 충전기를 연결하고 절전에 들어가지 않게 한다. 배터리로 돌면 VM의 자동 업데이트도 건너뛴다
2. 표의 "적용 전" 항목을 한다
3. 업데이트한다. wazuh-server는 [`wz-upgrade.sh`](wz-upgrade.sh)를 쓴다. 새 버전이면 공식 절차를 먼저 읽고 스크립트의 버전 값과 순서를 맞춘다
4. 표의 "적용 후" 항목을 확인한다. wazuh-server는 [`wz-verify.sh`](wz-verify.sh), 방화벽은 `firewall/check.sh`를 쓴다. 커널이 바뀌었으면 재부팅한 뒤 다시 확인한다
5. 3절과 같은 방법으로 쓰는 제품의 공지를 확인하고 7·8절에 한 줄씩 남긴다

앞자리가 바뀌는 업그레이드(OPNsense 27.x, Wazuh 5.x)는 정기 업데이트에 넣지 않고 따로 계획한다.

## 7. 나머지 시스템의 적용 기록

| 일자(UTC) | 대상 | 내용 | 확인 |
|---|---|---|---|
| 2026-12-28 | 방화벽 | OPNsense 26.7 → 26.7.11 | [CHG-005](../firewall/change-log.md#chg-005-opnsense-업데이트-267--26711) |
| 2026-12-28 05:25 시작, 05:54 끝난 것 확인 | wazuh-server | Wazuh 4.14.11 → 4.14.12([공식 절차](https://documentation.wazuh.com/4.14/upgrade-guide/upgrading-central-components.html)), Ubuntu 패키지, 커널 5.15.0-208 → 217. 06:13 재부팅. 적용 전 스냅샷 `before-update-20261228`(VM 끈 상태) | 서비스 4개, 인덱서 green, 에이전트 001·002 연결(003은 VM을 켜지 않음), 룰 파일 해시 그대로, 룰 시험 1건 통과, 남은 업데이트 0개(`results/wz-verify-20261228T062214Z.txt`) |
| 2026-12-28 | 노트북 | 새로 적용한 것 없음. 빌드 26300.10251, 12-11 보안 업데이트 2건(KB5135565·KB5143579) 설치됨 | 자동 업데이트가 정지되거나 정책으로 막혀 있지 않음, 재부팅 대기 없음, VM 켜짐. 드라이버·펌웨어류 16건이 대기 중 |

wazuh-server 적용 중에 있었던 일:

- **노트북이 05:38~05:42 UTC에 절전에 들어가 VM이 약 4분 멈췄다.** 깨어난 뒤 업데이트는 이어서 끝났다. 이때 디스크 읽기 오류가 1건 남았는데, 같은 위치를 다시 읽으니 정상이었고 재부팅 뒤에는 0건이다.
- 설치된 파일의 체크섬을 대조했다(`dpkg -V`). 패키지가 설정 파일로 표시한 것과 설치 뒤 정리되는 경로(`packages_files`·`sca`·`tmp`)를 빼면, Wazuh 설정·키·시간대 파일 5개와 파이썬 캐시(`.pyc`) 903개만 달랐다. 마지막 결과 파일의 "실패 1건"은 이 5개를 센 것이다. 이후 스크립트에서 제외했고, 고친 스크립트는 서버에서 다시 돌리지 않았다.
- 재부팅하려고 종료할 때 전원이 꺼지는 마지막 단계에서 멈췄다. 파일 시스템 분리 단계까지 끝난 화면을 확인하고 VM 전원을 껐다. 원인은 확인하지 않았다(M-11에서 부팅 멈춤과 함께 본다).
- 업데이트를 실행한 화면 출력은 저장되지 않았다. 원본 기록은 서버의 `/var/log/wz-upgrade-20261228T052502Z.log`에 있다.

## 8. 보안 공지 확인 기록

| 확인일 | 출처 | 결과 |
|---|---|---|
| 2026-12-28 | [Ubuntu 보안 공지](https://ubuntu.com/security/notices?release=jammy) 최근 20건과 nginx·OpenSSH 최근 5건 | 커널 [USN-9907-1](https://ubuntu.com/security/notices/USN-9907-1), glibc [USN-9923-1](https://ubuntu.com/security/notices/USN-9923-1), curl [USN-9886-1](https://ubuntu.com/security/notices/USN-9886-1), krb5 [USN-9887-1](https://ubuntu.com/security/notices/USN-9887-1), expat [USN-9925-1](https://ubuntu.com/security/notices/USN-9925-1)이 해당. wazuh-server와 target-web에 같은 날 적용. nginx는 12-14, OpenSSH는 10-14가 마지막 공지이고 두 패키지는 조회 당시 대기 목록에 없었음 |
| 2026-12-28 | [Wazuh 보안 권고](https://github.com/wazuh/wazuh/security/advisories) 최근 15건 | 4.x에 해당하는 것은 모두 4.14.10에서 수정됨. 나머지는 5.0 시험판만 해당 |
| 2026-12-28 | [OPNsense 릴리스 목록](https://docs.opnsense.org/releases/CE_26.7.html) | 26.7.11(12-08)이 최신 |
| 2026-12-28 | Microsoft [KB5143579](https://support.microsoft.com/help/5143579)(12-10), [KB5143899](https://support.microsoft.com/help/5143899)(12-11) | 노트북 빌드 26300.10251은 KB5143579에 해당한다. 더 새로운 26300.10253(KB5143899)은 12월 보안 업데이트 뒤의 블루투스 통화 문제 등을 고친 비보안 업데이트라 다음 정기 업데이트 때 받는다. win11-target은 VM을 켜지 않아 확인하지 않음 |

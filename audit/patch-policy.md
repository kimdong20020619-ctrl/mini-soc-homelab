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
- 2026-12-28 04:59 UTC 확인: 자동 업데이트 타이머는 켜져 있으나 마지막 실행이 12-15이고, 패키지 목록도 그날 것이다. VM을 필요할 때만 켜서 매일 실행되지 않는다. 그래서 "대기 0개"라는 조회 결과는 최신 상태라는 근거가 되지 않는다. 점검일에는 목록부터 새로 받는다(아직 하지 않음)

## 6. 나머지 시스템의 적용 후 확인 항목 (M-19, 2026-12-28)

| 대상 | 적용 전 | 적용 후 확인 |
|---|---|---|
| 방화벽(OPNsense) | VM을 끄고 스냅샷, `firewall/check.sh` 실행 | 버전, `check.sh` 13건이 전과 같음, 관리 화면 응답, Wazuh에 방화벽 로그가 들어오는지 |
| wazuh-server | VM을 끄고 스냅샷, 에이전트 상태 기록 | 버전, manager·indexer·dashboard 서비스, 에이전트 연결, 룰 파일 해시, 룰 시험 1건 |
| 노트북 | 복원 지점 | 빌드 번호, 자동 업데이트가 정지되지 않았는지, VirtualBox에서 VM이 켜지는지 |

앞자리가 바뀌는 업그레이드(OPNsense 27.x, Wazuh 5.x)는 정기 업데이트에 넣지 않고 따로 계획한다.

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

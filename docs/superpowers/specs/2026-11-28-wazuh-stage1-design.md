# Wazuh 미니 SOC 홈랩 1단계 설계 (2026-11-28)

## 왜
- 2026-07에 이 레포로 설계·문서만 만들고, 구 노트북 RAM 8GB 한계로 멈춘 홈랩을 새 노트북(32GB)에서 실제로 구동한다.
- 진로설정행동세미나 기말보고서(12-07) 성찰 근거, 방문 확인(12-08~11) 화면 시연, 보안 포트폴리오.
- 7월 계획(`docs/01-setup.md`)을 그대로 실행했다는 기록을 커밋 이력으로 남긴다.

## 목표 / 비목표 / 실패 조건
- 목표: README 체크리스트 1~3 — Host-Only 네트워크, Wazuh 서버(All-in-One), 에이전트 등록. 노트북(Windows 11) 에이전트가 **Active**이고 대시보드에 이벤트가 들어오는 것까지. 과정은 날짜·스크린샷·명령 로그로 남긴다.
- 비목표 (2단계): Sysmon 연동, Atomic Red Team, Ubuntu·Windows 10 타깃 VM, 탐지 시나리오 5개, AWS 연동.
- 실패 조건: 기본·초기 비밀번호가 공개 레포에 올라가는 것. 서버가 집·학교 공유기 망에 노출되는 것. 노트북 일상 사용에 지장.

## 제약
- Windows 11 Home (Hyper-V 관리자 없음, 하이퍼바이저는 이미 켜져 있음 → VirtualBox 성능 저하 가능).
- RAM 31.6GB, C: 여유 850GB.
- 새 설치: VirtualBox, Wazuh Windows 에이전트 — 사용자 승인(2026-11-28).
- 커밋·푸시는 사용자가 직접 한다. AI는 스테이징까지.

## 접근 방법
| 방법 | 장단점 | 결정 |
|---|---|---|
| A. VirtualBox + Wazuh 공식 OVA 4.14.11 (Amazon Linux 2023) | 가장 빠름. 레포 문서와 OS·절차가 달라 문서 수정 필요 | 탈락 |
| **A'. VirtualBox + Ubuntu 22.04 Server + `wazuh-install.sh -a`** | 레포 `docs/01-setup.md` 그대로 실행. Ubuntu 설치로 30~60분 추가 | **채택** (사용자 선택 2026-11-28) |
| B. WSL2 + Docker | 단계 많음, 격리 약함 | 탈락 |
| C. Hyper-V | Windows Home이라 관리 도구 없음 | 탈락 |

## 정해진 것
- VirtualBox 7.2.22 (SHA256SUMS 검증).
- Ubuntu 22.04.5 Live Server amd64 ISO (SHA256 `9bc6028870aef3f74f4e16b900008179e78b130e6b0b9a140635434a46aa98b0`).
- Wazuh 4.14 설치 스크립트 `https://packages.wazuh.com/4.14/wazuh-install.sh -a` (2026-11-28 응답 200 확인).
- Wazuh Windows 에이전트 4.14.11-1 MSI.
- 네트워크: Host-Only `192.168.56.1/24`, 서버 `192.168.56.10` 고정. 패키지 설치 중에만 NAT 사용 (레포 문서 그대로).
- 감시 대상: 이 노트북(Windows 11) 1대. 문서의 Windows 10 타깃 VM은 2단계.

## 내가 정한 것
- 서버 VM 자원: 2vCPU → **4vCPU / 8GB RAM / 50GB** (문서 4~6GB보다 여유. 호스트 32GB라 가능). 문서 표를 실제 값으로 갱신.
- 설치 직후 `admin` 비밀번호 변경. 비밀번호는 레포에 기록하지 않음(`wazuh-install-files.tar`도 커밋 금지 → `.gitignore` 추가).
- 증거: `screenshots/`에 PNG, 진행 기록은 `docs/02-stage1-log.md`(날짜·명령·결과·트러블슈팅). 스크린샷은 사용자명·호스트명·비밀번호가 보이면 가린 뒤 추가.
- README 체크리스트는 실제로 끝난 항목만 체크.

## 성공 판정 (증거)
1. VirtualBox에서 서버 VM 실행 화면, `systemctl status wazuh-manager wazuh-indexer wazuh-dashboard` 모두 active
2. 노트북 브라우저 `https://192.168.56.10` 대시보드 로그인
3. Agents 목록에 노트북 Active
4. 노트북에서 일으킨 이벤트(예: 일부러 틀린 비밀번호로 로그인 실패) 알림이 대시보드에 표시

## 빌더에게 남긴 것
- 하이퍼바이저 공존으로 VM이 안 뜨거나 매우 느리면 원인 진단 후 사용자에게 보고(Windows 기능 끄기는 사용자 결정).
- VirtualBox GUI 조작(Ubuntu 설치 화면)은 사용자가 직접 할 수 있도록 단계 안내를 준비.

# 1단계 구축 기록 (2026-11)

> 설계: `docs/superpowers/specs/2026-11-28-wazuh-stage1-design.md` · 계획: `docs/superpowers/plans/2026-11-28-wazuh-stage1.md`
> 2026-07에 이 레포로 설계만 하고 구 노트북(RAM 8GB)에서 Wazuh를 띄우지 못해 멈췄다. 새 노트북(RAM 32GB)에서 재개.

## 환경
| 항목 | 값 |
|---|---|
| 호스트 | Windows 11 Home, RAM 31.6GB, SSD 1TB, 하이퍼바이저 활성 |
| 가상화 | VirtualBox 7.2.22 |
| 서버 VM | Ubuntu 22.04.5 Server, 4 vCPU / 8GB / 50GB, Host-Only 192.168.56.10 + NAT |
| SIEM | Wazuh 4.14 All-in-One |

## 진행

### 2026-11-28
- [x] 레포 clone, 설계·계획 작성
- [x] `.gitignore`에 `*.iso`, `*.msi`, `wazuh-install-files.tar` 추가 (설치 산출물에 비밀번호 포함)
- [x] VirtualBox 7.2.22 설치 파일·Ubuntu 22.04.5 ISO SHA256 공식 값과 일치 확인
- [x] VirtualBox 설치 (`--silent`), `VBoxManage --version` → `7.2.22r175245`
- [x] Host-Only 어댑터: 설치 시 자동 생성된 `VirtualBox Host-Only Ethernet Adapter`가 이미 `192.168.56.1/24` → 새로 만들지 않음
- [x] VM `wazuh-server` 생성: 4 vCPU / 8192MB / 50GB VDI / VMSVGA / RTC UTC / NIC1 Host-Only, NIC2 NAT
- [x] VM 부팅 성공. VBox.log: `HM: HMR3Init: Attempting fall back to NEM: VT-x is not available`
  - 트러블슈팅 메모: Windows 하이퍼바이저가 이미 VT-x를 쓰고 있어 VirtualBox가 Windows Hypervisor Platform(NEM) 위에서 동작. 부팅은 되나 네이티브 VT-x보다 느릴 수 있음.
- [x] Ubuntu 22.04.5 Server 설치 (설치 화면은 `VBoxManage controlvm ... keyboardputscancode/keyboardputstring` + `screenshotpng`으로 조작)
  - 네트워크: enp0s3(Host-Only, MAC 08:00:27:69:37:1d) Manual `192.168.56.10/24`, 게이트웨이·DNS 없음 / enp0s8(NAT) DHCP `10.0.3.15`
  - 저장소: 설치기 기본값(LVM)은 루트에 디스크 절반만 할당 → LVM 해제, `/` ext4 49.997G 전체 사용 (Wazuh 인덱서 용량 확보)
  - OpenSSH server 설치, 사용자 `soc`, 호스트명 `wazuh-server`
  - 설치 후 ISO 분리, 디스크 부팅 확인
- [x] 호스트에서 `Test-NetConnection 192.168.56.10 -Port 22` → `TcpTestSucceeded : True`
- [x] 호스트 전용 SSH 키(ed25519)로 접속 확인: `enp0s3 192.168.56.10/24`, `/` 49G(16% 사용), RAM 7GB, CPU 4
  - 트러블슈팅 메모: PowerShell 파이프로 `sudo -S`에 비밀번호를 넘기면 줄 끝에 CR이 붙어 인증 실패 → bash `printf '%s\n'`로 전달
- [x] Wazuh 4.14.11 All-in-One 설치 (`sudo bash wazuh-install.sh -a`, 05:36 → 05:55 UTC, 약 19분)
  - `systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat` → active ×4
  - 리슨 포트: 443(대시보드), 1514(에이전트), 1515(등록), 55000(API) 전체 / 9200(인덱서)은 127.0.0.1만
  - 호스트에서 `https://192.168.56.10/app/login` → HTTP 200
  - 설치 로그(`~/install.log`)의 비밀번호 줄 삭제. 초기 비밀번호는 root 전용 `wazuh-install-files.tar`(권한 600)에만 남음
- [x] 노트북 에이전트 설치: `wazuh-agent-4.14.11-1.msi` (Authenticode 서명 `Wazuh, Inc` Valid 확인)
  - `msiexec /i wazuh-agent-4.14.11-1.msi /q WAZUH_MANAGER="192.168.56.10" WAZUH_AGENT_NAME="laptop-win11"` → `WazuhSvc` Running
  - 서버 `agent_control -l`: `ID: 001, Name: laptop-win11 ... Pending` → 약 1분 뒤 `Active`
- [x] 탐지 확인: 노트북에서 존재하지 않는 계정 `nonexistuser`로 프로세스 실행 3회 시도(로그온 실패 유도)
  - `alerts.json`: rule **60122** (level 5) "Logon Failure - Unknown user or bad password", Windows eventID **4625**, MITRE **T1531** — 05:57:39~40 UTC 3건
  - 같은 시각대 05:57:54에 사용자명 없는 4625 1건 추가 기록(원인 미확인 — 시험 3건과 별개)

- [x] 대시보드 admin 비밀번호 변경 (`wazuh-passwords-tool.sh -u admin`) → `filebeat test output`: `talk to server... OK`, 서비스 4개 active
  - 도구가 "다른 노드도 갱신하라"는 WARNING을 내지만 All-in-One이라 해당 없음(Filebeat 키스토어는 도구가 갱신)
- [x] VM 사용자 `soc` 비밀번호 변경 — 일반 `passwd`는 현재 비밀번호 입력 불일치로 `Authentication token manipulation error`(auth.log: `pam_unix(passwd:chauthtok): authentication failure`) → `sudo passwd soc`로 변경. 임시 비밀번호로 sudo 거부 확인
- [x] 스크린샷

| 화면 | 파일 |
|---|---|
| Endpoints: `laptop-win11` active, Windows 11, v4.14.11 | ![agents](../screenshots/01-agents-active.png) |
| Threat Hunting: `rule.id:60122` 4 hits (laptop-win11, Logon Failure) | ![alert](../screenshots/02-alert-60122.png) |

## 2단계 진행

### 2026-11-29
- [x] Sysmon 15.22 설치 (Microsoft 공식 `Sysmon.zip`, Authenticode `Microsoft Windows Publisher` Valid) + SwiftOnSecurity `sysmonconfig-export.xml`(schema 4.50)
- [x] 에이전트 `ossec.conf`에 `Microsoft-Windows-Sysmon/Operational` eventchannel 추가(수정 전 백업) → `WazuhSvc` 재시작
- [x] 수집 확인: `data.win.system.channel:"Microsoft-Windows-Sysmon/Operational"` → 257 hits(1시간), 기본 룰 92201·92029·92213 알림 발생 ![sysmon](../screenshots/03-sysmon-ingest.png)
  - 92213(level 15) "Executable file dropped in folder commonly used by malware" — 설치 작업 중 발생, 오탐 추정이나 원인 미확인
- [x] 탐지 시나리오 4개 → `detections/T1059.001-powershell.md`, `detections/T1053.005-scheduled-task.md`, `detections/T1110-ssh-bruteforce.md`, `detections/T1105-ingress-tool.md`
  - T1105는 룰을 3차까지 튜닝(미탐 2회·오탐 1회 → 2/2 탐지). Sysmon 원본 이벤트를 관리자 권한으로 내보내 명령줄 형식을 확인
- 트러블슈팅
  - 서버 VM이 부팅 중 `Loading essential drivers`에서 약 10분 멈춤 → `VBoxManage controlvm wazuh-server reset`으로 재시작해 해결(원인 미확인)
  - 커스텀 룰 저장 후 탐지가 안 됨 → 매니저가 재시작되지 않았음(`wazuh-analysisd` 시작 시각이 부팅 시각 그대로) → 대시보드에서 재시작 후 반영
  - VM 사용자 비밀번호 분실로 `sudo` 불가 → 룰 편집·재시작은 대시보드로 수행. 비밀번호 복구(GRUB 복구 모드)는 보류

### 2026-11-30
- [x] T1070.004 → `detections/T1070.004-file-deletion.md`: 에이전트 FIM에 시험 폴더 실시간 감시 추가(ossec.conf 백업 후 수정), 가짜 기록 파일 생성(554)·삭제(553 level 7) 탐지 확인 — 탐지 시나리오 5/5
  - 발견: 기본 FIM 설정이 `.log`·`.evtx`를 제외 → 로그 파일 삭제는 이 설정으로 못 잡음(한계로 기록)

## 다음 (2단계)
- 남은 것: Windows 10 타깃 VM + Atomic Red Team 재검증, Ubuntu 타깃 VM(auditd). Sysmon 연동·탐지 시나리오는 위에서 완료(현재 6개 — `README.md` 체크리스트)
- 운영 메모: 노트북 재시작 시 VM도 꺼짐 → `VBoxManage startvm wazuh-server --type headless`

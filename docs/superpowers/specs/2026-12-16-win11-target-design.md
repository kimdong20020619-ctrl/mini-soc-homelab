# 설계 — Windows 11 타깃 VM + Sysmon + Wazuh 에이전트 (2026-12-16)

## 1. 목적

- Windows 탐지 실습을 개인 노트북(`laptop-win11`)에서 **격리된 VM으로 옮긴다.** 지금까지 Windows 탐지 4건(T1059.001·T1053.005·T1105·T1070.004 Windows판)은 호스트에서 직접 돌렸다(`detections/T1059.001-powershell.md` 9행).
- 로드맵 근거: `study-roadmap/docs/security-skill-roadmap.md` 3절 3~6월 2번 "Windows 11 타깃 + Sysmon + Wazuh 에이전트. 완료 조건: 정상 이벤트가 Sysmon·Wazuh에 각각 남는지 → 기존 탐지 1건의 수집·경보 여부 구분 기록". 사용자 결정으로 2026-12-16 앞당김.

## 2. 목표 / 비목표 / 실패 조건

| 구분 | 내용 |
|---|---|
| 목표 | 업무망(CORP 10.10.10.0/24)에 Windows 11 Enterprise 평가판 VM `win11-target`(10.10.10.30) 구축, Sysmon + Wazuh 에이전트 4.14.11 등록 |
| 목표 | 정상 이벤트(로그온·프로세스 생성)가 VM의 Sysmon 로그와 Wazuh 서버 경보·아카이브에 각각 남는지 확인 |
| 목표 | T1059.001(인코딩된 PowerShell)을 Atomic 표준 테스트로 VM에서 재현 → **수집(Sysmon EID 1이 Wazuh에 도착) / 경보(룰 92057)** 를 구분해 기록 |
| 목표 | 방화벽 변경 CHG-003: 1514 허용 대상에 VM 추가, 1515는 등록 때만 임시 개방 후 회수(기존 CHG-002 절차) |
| 비목표 | 나머지 Windows 탐지 3건 재현, Windows 하드닝·점검 |
| 비목표 | 도메인(AD) 구성 |
| 실패 조건 | 개인 노트북에서 공격 시뮬레이션을 다시 실행하는 것 / 1515를 연 채로 두는 것 / 수집과 경보를 구분하지 않고 "탐지됨"으로 적는 것 / 평가판 ISO 해시 미확인 |

## 3. 확인된 사실 (2026-12-16)

| 사실 | 근거 |
|---|---|
| 평가판: Microsoft 평가 센터 Windows 11 Enterprise, 90일 무료·제품 키 불필요·비업무용, ISO SHA-256을 공개 목록과 대조하라고 안내. 90일 뒤 제한 모드 | microsoft.com/evalcenter |
| CORP → WAZUH 1514는 `TARGET_WEB`만 허용(C2), 1515는 CHG-002에서 열었다 회수함, CORP → 관리망 나머지는 차단(C3) | `firewall/policy.md` 46~54행 |
| VirtualBox 7.2.22 — TPM 2.0·EFI 보안 부팅 지원(Windows 11 요구 사항) | `VBoxManage --version` |
| 호스트 RAM 31.6GB 중 여유 19.3GB(VM 모두 꺼진 상태). 과거 VM 3대 실행 중 블루스크린 이력 | 실측, `docs/superpowers/plans/2026-11-30-firewall-policy.md` |
| Wazuh 서버 부팅이 간헐적으로 initramfs에서 멈춤(원인 미확인) | 서버 점검 작업 기록 |
| 노트북 Sysmon 15.22 + SwiftOnSecurity 설정, 에이전트 msi 4.14.11은 `D:\homelab`(외장, 분리될 수 있음) | `D:\homelab` 목록 |

## 4. 방식

| 안 | 내용 | 판단 |
|---|---|---|
| **A. 업무망(CORP)에 직원 PC로 배치 (선택)** | OPNsense 뒤 10.10.10.30. 실제 직원 PC 위치와 같고 방화벽 정책·이그레스 탐지(100110)와 연결됨 | 사용자 승인 |
| B. 호스트 전용 관리망에 배치 | 방화벽 변경 불필요 | 관리망에 공격 실습 대상을 두는 셈이라 망 분리 취지에 어긋남 → 제외 |

## 5. 결정 사항

- VM: `win11-target`, Windows 11 Enterprise 평가판(최신 25H2/26H2 x64 — 받을 때 공식 페이지 표기로 확정), RAM 4GB·2 vCPU·디스크 64GB·EFI·TPM 2.0·보안 부팅, NIC 1개(CORP 내부 네트워크), 고정 IP 10.10.10.30/24·게이트웨이·DNS 10.10.10.1
- 실행 VM: 작업 중에는 fw-opnsense + wazuh-server + win11-target만(target-web 끔). VM은 하나씩 기동
- 스냅샷(모두 VM 끈 상태): `clean-install`(설치 직후) → `before-agent`(Sysmon·에이전트 전) → `before-atomic`(Atomic 전)
- Sysmon: 노트북과 같은 15.22 + SwiftOnSecurity 설정(같은 파일·해시)
- Wazuh: 에이전트 4.14.11, 이름 `win11-target`, 그룹은 기본(default). 등록은 CHG-003의 1515 임시 개방 동안 `agent-auth`(또는 msi 등록 옵션)
- CHG-003: 별칭 `TARGET_WEB`을 쓰는 C2와 별도로 `WIN11_TARGET` → WAZUH 1514 허용 규칙 추가, 1515 임시 허용 → 등록 확인 → 1515 규칙 삭제. 변경 전후 화면·규칙 표를 `firewall/change-log.md`에 기록
- Atomic: VM 안에서 Invoke-AtomicRedTeam(PowerShell 5.1), T1059.001 중 인코딩 명령 테스트(GUID는 실행 때 `-ShowDetails`로 확정). 실행 전 예측 기록, 실행 후 `-Cleanup`
- 판정 기록: Sysmon EID 1(VM 이벤트 뷰어) → Wazuh 아카이브/경보 도착 여부 → 92057 발생 여부를 각각 칸으로
- 산출물: `docs/05-win11-target-setup.md`, `firewall/change-log.md` CHG-003, `detections/T1059.001-powershell.md`에 VM 재현 절, README 체크리스트
- 다운로드는 사용자가 브라우저로(파일명·출처·크기·SHA-256 확인 후), 레포에 ISO·설치 파일을 넣지 않음. 커밋·푸시는 사용자

## 6. 빌더에게 맡기는 것

- Windows 설치 화면 조작 방법(VM 콘솔은 사용자가 VirtualBox 창으로 직접, 또는 무인 설치) — 사용자 PC 화면 캡처 금지 규칙에 따라 VM 콘솔 스크린샷만 사용
- 이벤트 도착 확인 쿼리의 구체적 형태

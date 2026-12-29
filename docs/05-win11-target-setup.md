# 05. 업무망 Windows 타깃 구축 기록 (win11-target)

> 기간: 2026-12-16 ~ 2026-12-18 · 설계: [`superpowers/specs/2026-12-16-win11-target-design.md`](superpowers/specs/2026-12-16-win11-target-design.md) · 방화벽 변경: [`firewall/change-log.md`](../firewall/change-log.md) CHG-003
> 목표: 업무망에 Windows 타깃 VM을 두고 Sysmon + Wazuh 에이전트를 올려, ① 정상 이벤트가 **Sysmon에 남는지**와 **Wazuh에 도착하는지**를 따로 확인하고 ② 기존 탐지 1건(T1059.001)을 VM에서 Atomic으로 다시 돌려 **실행 · 수집 · 경보**를 구분해 기록한다.

## 1. 구성

```
[업무망 10.10.10.0/24]                                 [관리망 192.168.56.0/24]
 win11-target 10.10.10.30                                wazuh-server 192.168.56.10
  ├ Sysmon 15.22 (Microsoft-Windows-Sysmon/Operational)
  ├ Security / System / Application 로그     ── 에이전트 003 ── TCP 1514 ──▶ [OPNsense P10] ──▶ 매니저
  └ Atomic Red Team (C:\AtomicRedTeam)               (등록 1515는 CHG-003 동안만 열고 회수)
```

| 항목 | 값 |
|---|---|
| 설치 매체 | Windows 11 Enterprise 평가판 26H2 (`26300.9457 …CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso`, 8,225,329,152 B) |
| 매체 검증 | SHA-256 `BC3F2408…0E38` — Microsoft KB5130867 게시 값과 일치 |
| VM | VirtualBox 7.2.22, 4096 MB · vCPU 2 · 64 GB VDI · EFI · TPM 2.0 · Secure Boot, NIC 1개 = 내부 네트워크 `corp` |
| 게스트 | 이름 `WIN11-TARGET`, 로컬 계정 `analyst`, 10.10.10.30/24, 게이트웨이·DNS 10.10.10.1(방화벽), 온라인 정품 인증(평가판) |
| Sysmon | 15.22 (`Sysmon64.exe` SHA-256 `83d31f24…`, Microsoft 서명 확인) + SwiftOnSecurity 설정(schema 4.50, `055febc6…`) — 노트북(11-29)과 같은 판 |
| 에이전트 | Wazuh 4.14.11 (`wazuh-agent-4.14.11-1.msi`, `6927d657…`, Wazuh 서명 확인), `003 win11-target` |
| 추가 수집 | 에이전트 `ossec.conf`에 `Microsoft-Windows-Sysmon/Operational` eventchannel 추가(원본은 `ossec.conf.bak-before-sysmon`로 백업) |
| 방화벽 | P10 `WIN11_TARGET → WAZUH_SRV:1514` 상시, 1515 임시(회수 완료) |

### 스냅샷

| VM | 이름 | 시각(UTC) | 상태 |
|---|---|---|---|
| win11-target | `clean-install` | 2026-12-16 07:00:05 | 설치·네트워크·인증 직후 |
| win11-target | `before-agent` | 2026-12-16 07:18:03 | Sysmon·에이전트 설치 전 |
| fw-opnsense | `before-CHG-003` | 2026-12-18 06:10:11 | 방화벽 변경 전 |
| win11-target | `before-atomic` | 2026-12-18 07:17:19 | 에이전트 등록 후, Atomic 설치 전 |

모두 VM을 끈 상태에서 찍었다(켜진 상태 스냅샷은 멈춘 적이 있음).

## 2. 순서

1. **VM 생성·설치** — 네트워크 없이 설치(로컬 계정 확보) → 게스트 확장 설치(시계 동기화) → IP 고정 → 온라인 인증 → `clean-install`
2. **Sysmon** — 공유 폴더(읽기 전용)로 실행 파일·설정 전달, 해시 대조 후 설치
3. **방화벽 변경(CHG-003)** — 별칭 `WIN11_TARGET`, P10(1514) + 임시 1515. 요청·검토·적용·확인·회수는 change-log
4. **에이전트** — msi 설치(매니저·등록 서버 = 192.168.56.10, 이름 `win11-target`) → Sysmon 채널 추가 → 등록 확인 → 1515 회수
5. **정상 이벤트 확인** — VM 쪽(Sysmon·Security 로그)과 서버 쪽(아카이브·경보)을 따로 조회
6. **T1059.001 재현** — `before-atomic` → Atomic 설치 → 예측 먼저 기록 → 실행·정리 → 서버 조회

VM 안 명령은 전부 공유 폴더의 `.ps1`(UTF-8 BOM)을 관리자 PowerShell에서 한 줄로 실행했다. 여러 줄을 콘솔에 붙여넣으면 순서가 섞이고 뒷부분이 실행되지 않았기 때문이다.

## 3. 정상 이벤트 — Sysmon과 Wazuh를 따로 본다

서버의 `logall_json`을 시험하는 동안만 켰다(06:43:42 ~ 07:27:53 UTC, 설정 백업 후). 경보 룰에 안 걸린 이벤트도 아카이브(`archives.json`)에 남기 때문에, **도착(수집)**과 **경보**를 나눠 볼 수 있다. 조회 스크립트는 [`win11/wz-query.sh`](../win11/wz-query.sh), 켜고 끄기는 [`win11/wz-logall.sh`](../win11/wz-logall.sh).

| 이벤트 | VM에 남음 | 서버에 도착 | 경보 |
|---|---|---|---|
| Sysmon EID 1 — notepad 실행 | ✅ 06:01:33 | (아카이브 꺼진 시각이라 판정 못 함) | 없음 |
| Security 4624 로그온 | ✅ 06:01:12 | ✅ 06:44 이후 5건 | 2건만 (60118) |
| Sysmon EID 1 — 정상 프로세스(widgets·taskhostw·mousocoreworker 등) | ✅ | ✅ 06:44 이후 19건 | **0건** |
| Sysmon EID 11·12·13 (파일·레지스트리) | ✅ | ✅ | 대부분 없음 |

근거: `audit/results/win11-collect-20261218T063830Z.txt`, `win11-collect2-20261218T064714Z.txt`.

→ **"경보가 없다 ≠ 수집이 안 됐다."** 4624는 5건 도착해 2건만 경보가 났고, 정상 프로세스 EID 1은 19건 도착했지만 경보는 0건이었다. 경보 화면만 보면 수집 실패로 오해할 수 있다.

### 발견 — 구축 중 L15 경보는 오탐

에이전트를 붙이자마자 가장 높은 등급 경보 **92213 L15**("Executable file dropped in folder commonly used by malware")가 났다. 원인은 PowerShell이 실행 정책을 확인할 때 `%TEMP%`에 만드는 `__PSScriptPolicyTest_*.ps1`이다. 이 구축에서 `-ExecutionPolicy Bypass`로 스크립트를 돌릴 때마다 났다(조회 구간에서만 9건). 92205 L9도 같은 원인이다. 이때는 기록만 했고, 92213은 2026-12-29에 [하위 룰로 조정](../detections/T1059.001-powershell.md#92213-오탐-조정-2026-12-29)했다. 92205는 그대로 남아 있다.

그 밖에 92031·92066(`net user`·`secedit`·`auditpol`)은 공격이 아니라 **에이전트의 SCA(보안 설정 점검)** 가 돈 흔적이고, 19005~19009가 그 결과다.

## 4. T1059.001 재현 (Atomic)

상세는 [`detections/T1059.001-powershell.md`](../detections/T1059.001-powershell.md) "VM 재현" 절.

| 프로세스 | 실행 (VM Sysmon) | 수집 (아카이브) | 경보 |
|---|---|---|---|
| `cmd.exe /c powershell.exe -e …` (부모 powershell) | ✅ | ✅ | **92057** L12 |
| `powershell.exe -e …` (부모 cmd) | ✅ | ✅ | **100101** L10 (커스텀, 처음 발동) |

실행 전 예측 "부모가 cmd라 92057은 안 날 수 있다"는 틀렸다. 92057은 이미지를 보지 않고 *부모 powershell + 명령줄에 `powershell.exe … -e`* 만 보므로 **cmd.exe 이벤트**에서 났다. 대신 노트북에서는 한 번도 안 났던 커스텀 룰 100101이 최종 powershell.exe를 잡았다.

## 5. 문제와 해결

| 증상 | 원인 | 해결 |
|---|---|---|
| 설치 화면에서 마우스 클릭이 안 먹음(키보드는 됨) | VM 생성 때 USB를 꺼서 포인터가 PS/2 마우스 | 설치 전이라 끄고 USB 3.0 + 태블릿 포인터로 바꿈 |
| "Windows License is expired", 시계가 26시간 어긋남 | 게스트 시계 미동기화 | 게스트 확장 설치 → 시계 정상 → 온라인 인증 성공 |
| IP·이름 변경 `PermissionDenied` | 터미널이 관리자 권한이 아님 | 시작 메뉴 PowerShell → 관리자로 실행. (Windows Terminal 관리자 실행은 `0xd000003a`로 실패, 원인 미확인) |
| 재부팅 후 붙여넣기가 안 됨 | 클립보드 공유를 실행 중 설정으로만 켬 | VM을 끈 상태에서 영구 설정 |
| wazuh-server 부팅이 `Loading essential drivers`에서 멈춤 | 미확인(12-14에 이어 2회째, 12-24에도 1회) | 전원 끄고 다시 켜면 정상 |
| **1515 회수 후에도 연결됨** | 규칙을 목록에서 지우고 **Apply를 안 누름** | Apply 후 재시험 → 1515 False. 목록 화면은 적용 상태가 아니다 |
| VM 창을 띄운 뒤 노트북에서 타자를 치면 화면이 계속 잠김(12-26) | 확정 못 함. VM 창이 키보드를 가로채 Windows 키가 눌린 상태로 남고 `L`이 `Win+L`로 처리된 것으로 추정 | VirtualBox의 키보드 자동 캡처를 끔(`GUI/Input/AutoCapture=false`). 이후 VM 창을 연 시험 동안에는 재발 보고 없음 |
| 경보 조회가 `binary file matches`와 함께 0건(12-26) | 경보 파일에 NUL 바이트 1,017개. 호스트 재부팅으로 wazuh-server가 비정상 종료된 탓으로 추정 | `grep -a`로 읽고 NUL을 지움([`wz-rule-hits.sh`](../win11/wz-rule-hits.sh)). `wz-query.sh`·`audit/tests/alert-query.sh`는 같은 문제가 남아 있음 |

## 6. 남은 것

- wazuh-server 부팅 멈춤 원인(vCPU 1개 시험 등)
- 다른 Windows 기법(T1053.005 등)을 VM에서 Atomic으로 재검증

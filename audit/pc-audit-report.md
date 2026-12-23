# PC 취약점 점검·조치 보고서 — win11-target

| 구분 | 내용 |
|---|---|
| 대상 | win11-target — Windows 11 Enterprise Evaluation 26H2(점검 시작 빌드 26300.9457 → 업데이트 후 26300.10251), 로컬 계정 `analyst` 1개, 도메인 미가입. Sysmon 15.22 + Wazuh 에이전트 4.14.11(`003`). 격리된 로컬 홈랩 업무망(10.10.10.0/24, 고정 IP 10.10.10.30) |
| 기준 | KISA 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」 2025-12-24 배포본 **PC 편 PC-01~18 전 항목**. PDF SHA-256 `44fe393981b244147be6af7423d99dc15633c089fad0bcb296cbe2371dde812d`, 해당 쪽(PDF 553~592)을 이미지로 열어 직접 읽음 |
| 기간 | 2026-12-18(사전 확인·적용성 분류·스크립트 작성) ~ 2026-12-20(회귀 시험·스냅샷) — 시각은 UTC. "VM 현지 시각"이라고 쓴 것만 KST |
| 방법 | 읽기 전용 점검 스크립트(`pc/kisa-pc-audit.ps1`) → 외부 교차 검토(agy) 7회 → 조치 전 점검 → 3단 검증(독립 대조·역변조·CIS 대조) → 담당자 수동 판정 → 스냅샷 후 조치 → 재점검·독립 대조 → 업데이트 후 재점검 → 기존 탐지 회귀 시험 → 스냅샷 `pc-hardened` |
| 수행 | 홈랩 운영자 1인. 스크립트는 AI가 작성하고, 판정은 독립 대조·역변조·CIS 대조와 원문 대조로 검증했다. 수동 판정과 조치 범위는 운영자가 정했다 |

## 0. 진단 개요

### 자산 명세

| 항목 | 값 | 출처 |
|---|---|---|
| OS | Windows 11 Enterprise Evaluation, DisplayVersion 26H2 | `pc/results/pc-before-20261219T053338Z.txt` |
| 빌드 | 26300.9457(조치 전) → 26300.10251(12-19 KB5121794 설치 후) | `pc-before-…`, `pc-after-20261219T080759Z.txt` |
| 평가판 만료 | 2027-03-16 15:54(VM 현지 시각) | `pc/results/precheck-20261218T080359Z.txt`(`slmgr /xpr`) |
| 계정 | `analyst` 1개(점검은 이 계정으로 연 관리자 PowerShell에서 실행), 그 밖의 활성 계정 없음 | 점검 스크립트 PC-01·02 근거 |
| 보안 제품 | Microsoft Defender(실시간 보호·변조 보호 켜짐) | PC-13·14 근거 |
| 수집 | Sysmon 15.22(SwiftOnSecurity 설정), Wazuh 에이전트 `003` → wazuh-server 1514/tcp | `docs/05-win11-target-setup.md` |

### 범위와 환경 한계

- 18개 항목 전부가 범위다. 해당없음은 0개다. Windows 11에 IE가 없는 PC-09도 같은 정책 키를 설정할 수 있어서 원문대로 점검했다(`pc/applicability.md` 결정 (가)).
- 실습 VM 1대이고 사용자는 운영자 1명이다. "관리 절차를 수립하여 이행"을 요구하는 PC-10·11·17은 절차 문서(`pc/pc-management-procedure.md`)를 12-19에 수립했다. 수립 후 이행 기록은 PC-10 1건(12-19 KB5121794 설치), PC-11 2건(12-19 빌드 26300.10251로 변경, 12-20 업데이트 화면 확인), **PC-17 0건**(이동식 매체를 쓴 일이 없음)이다. 12-18 KB5137299 설치는 절차 수립 전 기록이다. 그래서 세 항목의 최종 양호는 "기술 조건 충족 + 절차 수립"에 근거한 **조건부** 판정이다.
- 수동 판정(PC-04·05·06·10·11·17)은 운영자 본인의 판단이다. 제3자 검증이 아니어서 자동 판정과 따로 적는다.
- 판정 등급은 양호·취약·수동·해당없음·점검불가 5가지다. 수집 명령이 실패하면 값이 없는 것과 구분해 점검불가로 판정한다(fail-closed).

### 기준 원문의 오기 2건

원문을 그대로 따르면 판정이나 조치가 틀어져서, 아래처럼 처리했다.

| 항목 | 원문 쪽 | 오기 | 처리 |
|---|---|---|---|
| PC-04 | p562 | 조치 표의 값 이름이 `SecurityLevel`, 경로가 `…\Service\…`다. 같은 쪽 그림은 `AutoShareWks`와 `…\Services\…`다 | 그림을 따랐다(`HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` AutoShareWks=0). 실제 레지스트리 경로도 `Services`다 |
| PC-09 | p575 | 조치 방법 칸에 PC-08 문구("하나의 OS만 설치하여 운영함")가 들어가 있다 | 판단 기준(IE "브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기")에 맞는 정책 키로 조치했다 |

## 1. 결과 요약

| 판정 | 조치 전 | 조치 후(최종) |
|---|---:|---:|
| 양호 | 7 | 13 |
| 취약 | **6** | **0** |
| 수동 | 5 | 5 (PC-05·06·10·11·17) |
| 해당없음 | 0 | 0 |
| 점검불가 | 0 | 0 |
| 양호율(자동 점검) | 38% (7/18) | 72% (13/18) |
| 담당자 수동 판정 반영 | 양호 10 · 취약 8 (55%) | 양호 18 · 취약 0 (100%) — 그중 PC-10·11은 이행 기록이 짧고 PC-17은 이행 기록이 없는 조건부 |

- **양호율 계산**: 양호 ÷ (18 − 해당없음 0). 분모에 수동 항목도 들어가고 소수점 이하는 버린다(7/18 = 38.9% → 38%, 13/18 = 72.2% → 72%, 10/18 = 55.6% → 55%). 서버 점검 보고서와 같은 식이다.
- **조치 전 취약 6개(자동)**: PC-01 계정 암호 만료 없음, PC-02 암호 정책 없음·암호 필요 없음, PC-09 임시 파일 비우기 설정 없음, PC-16 화면보호기 없음, PC-17 자동 실행 차단 없음, PC-18 원격 지원 요청 허용.
- **조치 전 수동 판정**: PC-04 취약(기본 관리 공유 C$·ADMIN$가 있고 재생성 방지 설정이 없음), PC-05 취약(필요 없는 서비스 5개가 사용 안 함 아님. 당시 스크립트는 Windows 11에 없는 Browser까지 6개로 보고했다 — 3절), PC-06 양호, PC-10 양호, PC-11 조건부 양호. 그래서 조치 대상은 8개다.
- **조치 후 수동 5개**는 모두 담당자 판정으로 양호다(4절). 단 PC-10·11·17은 관리 절차의 이행 기록이 짧거나 없어(PC-10 1건, PC-11 2건, PC-17 0건) 조건부다. 스크립트가 수동을 내는 이유는 원문 기준에 사람의 판단("불필요한", "비인가", "관리 절차")이 들어가기 때문이다.
- 최종 결과는 `pc/results/pc-after-20261219T080759Z.txt`다. 조치 직후(06:56)와 업데이트·재부팅 후(08:07)의 18개 판정이 모두 같다.
- 조치 후에도 Wazuh 수집과 T1059.001 탐지(92057·100101)가 그대로 동작함을 공격 재현으로 확인했다(6절).

## 2. 항목별 결과

판단 기준과 수집 방법은 [`pc/applicability.md`](pc/applicability.md)에 있다. "쪽"은 PDF 물리 쪽이다. **해석**은 원문에 없거나 원문보다 엄격하게 정한 판정 규칙이다.

| 항목 | 이름 | 쪽 | 조치 전(자동) | 조치 후(자동) | 최종 | 조치 후 근거(요약) |
|---|---|--:|---|---|---|---|
| PC-01 | 비밀번호 주기적 변경 | 555 | **취약** | 양호 | 양호 | 최대 사용 기간 90일, analyst 암호 만료 있음 |
| PC-02 | 비밀번호 관리정책 | 557 | **취약** | 양호 | 양호 | 복잡성 1·길이 8·기억 4·최소 1일, 암호 필요 없음 계정 0 |
| PC-03 | 복구 콘솔 자동 로그온 금지 | 559 | 양호 | 양호 | 양호 | RecoveryConsole SecurityLevel=0 |
| PC-04 | 공유 폴더 제거 | 561~565 | 수동 | 양호 | 양호 | 공유는 IPC$뿐, AutoShareWks=0 |
| PC-05 | 불필요 서비스 제거 | 566~569 | 수동 | 수동 | 양호(담당자 판정) | 사용 안 함 아님은 wuauserv·CryptSvc·Dhcp·Dnscache(필요 서비스) |
| PC-06 | 비인가 상용 메신저 금지 | 570 | 수동 | 수동 | 양호(담당자 판정) | 설치 목록 없음, Appx는 기본 앱 MSTeams뿐, 실행 중인 메신저 없음 |
| PC-07 | NTFS | 571 | 양호 | 양호 | 양호 | NTFS 2개, EFI(FAT32)·MSR 제외(해석) |
| PC-08 | 멀티 부팅 금지 | 573 | 양호 | 양호 | 양호 | `{bootmgr}` displayorder 1개 |
| PC-09 | 브라우저 임시 파일 삭제 | 575 | **취약** | 양호 | 양호 | 컴퓨터 정책 Persistent=0 |
| PC-10 | 주기적 보안 패치 | 577 | 수동 | 수동 | 양호(담당자 판정, 조건부) | KB5121794(12-19) 설치, 업데이트 정책·일시중지 없음 + 관리 절차 |
| PC-11 | 지원 중인 OS 빌드 | 579 | 수동 | 수동 | 양호(담당자 판정, 조건부·비고) | 26300.10251, 업데이트 화면 "You're up to date" + 관리 절차. 선택 업데이트 KB5143899 미설치 |
| PC-12 | 자동 로그인 | 580 | 양호 | 양호 | 양호 | AutoAdminLogon 0 또는 값 없음 |
| PC-13 | 백신 설치·업데이트 | 582 | 양호 | 양호 | 양호 | Defender 실행, 서명 경과 0~1일(최신 = 1일 이하, 해석) |
| PC-14 | 실시간 감시 | 584 | 양호 | 양호 | 양호 | 실시간 보호·변조 보호 켜짐, 예외 0 |
| PC-15 | 방화벽 | 585 | 양호 | 양호 | 양호 | 3개 프로필 사용·기본 인바운드 차단(해석) |
| PC-16 | 화면보호기 | 587 | **취약** | 양호 | 양호 | scrnsave.scr, 600초, 암호 보호 |
| PC-17 | 이동식 미디어 | 589~590 | **취약** | 수동 | 양호(담당자 판정, 조건부) | 컴퓨터 정책 NoDriveTypeAutoRun=255 + 관리 절차 |
| PC-18 | 원격 지원 금지 | 591~592 | **취약** | 양호 | 양호 | 제공·요청 정책 0, 시스템 속성 요청 허용 0 |

### 항목별 현황·위험·조치

원문 판단 기준에 맞춰 각 항목에 대해 무엇을 봤는지(현황), 왜 문제인지(위험), 무엇을 했는지(조치), 어떻게 확인했는지(이행 확인)를 적는다. 설정을 바꾼 8개를 먼저, 설정을 바꾸지 않은 10개를 뒤에 둔다(그중 PC-10·11은 관리 절차만 수립했다).

| 항목 | 현황(조치 전) | 위험 | 조치 | 이행 확인(조치 후) |
|---|---|---|---|---|
| PC-01 | 정책 최대 42일로 기준 안이지만 analyst가 "암호 사용 기간 제한 없음" | 정책만 보면 양호로 보이지만 실제 계정 암호는 영원히 바뀌지 않는다 | 최대 90일, analyst의 "암호 사용 기간 제한 없음"을 해제해 만료를 적용(`Set-LocalUser -PasswordNeverExpires $false`) | 만료일 2027-03-17 08:31(VM 현지 시각) |
| PC-02 | 복잡성 0·길이 0·기억 0·최소 0일, analyst "암호 필요 없음" | 빈 암호나 짧은 암호를 허용한다. 암호 필요 없음 플래그는 정책을 우회한다 | `secedit /configure`로 1·8·4·1, `net user analyst /passwordreq:yes` | 재점검 값 1·8·4·1, 암호 필요 없음 계정 0 |
| PC-04 | C$·ADMIN$·IPC$, AutoShareWks 값 없음 | 관리자 자격 증명이 유출되면 C$·ADMIN$로 원격 파일 접근·실행이 가능하다(횡적 이동 경로) | AutoShareWks=0, `net share C$ /delete`·`ADMIN$` 삭제 | 공유 IPC$뿐(IPC$는 원문상 제외), 재부팅 후에도 유지(08:07 결과) |
| PC-05 | Spooler·upnphost·TrkWks·WerSvc·hidserv 등이 사용 안 함 아님 | 쓰지 않는 서비스는 공격 표면이다(Spooler는 PrintNightmare 계열 취약점 이력) | 5개 서비스 사용 안 함·중지(Browser는 Windows 11에 없음 — 3절) | 6개(RemoteRegistry 포함) Stopped/Disabled |
| PC-09 | 정책 없음, 사용자 설정 Persistent=1 | 브라우저 임시 파일에 세션 정보가 남는다. 원문 기준은 IE 설정이다 | 컴퓨터 정책 Persistent=0(모든 사용자에 적용) | 정책 HKLM Persistent=0 |
| PC-16 | 화면보호기 프로그램·대기 시간·암호 없음 | 자리를 비운 사이 잠기지 않은 화면을 다른 사람이 쓸 수 있다 | analyst 사용자 키에 scrnsave.scr·600초·암호 보호 | 4개 값 확인, 독립 대조 일치 |
| PC-17 | NoDriveTypeAutoRun 없음, DisableAutoplay=0 | USB 등 이동식 매체를 꽂으면 내용이 자동 실행될 수 있다(악성코드 유입 경로) | 컴퓨터 정책 NoDriveTypeAutoRun=255(원문 조치 1, 모든 드라이브), 관리 절차 수립(12-19) | HKLM 255, 이행 기록 0건이라 조건부 양호 |
| PC-18 | 정책 없음, 시스템 속성 원격 지원 요청 허용 1 | 원격 지원 초대로 외부인이 화면을 보고 조작할 수 있다(사회공학에 악용) | 정책 fAllowUnsolicited=0·fAllowToGetHelp=0, 시스템 속성 fAllowToGetHelp=0 | 3개 값 0 |
| PC-03 | SecurityLevel=0 | 복구 콘솔에서 암호 없이 관리자 로그온이 되면 물리 접근자가 시스템을 바꿀 수 있다 | (조치 없음) | 양호 유지 |
| PC-06 | 설치 목록 없음, Appx는 MSTeams(기본 앱)뿐 | 비인가 메신저는 정보 유출·악성 파일 유입 경로다 | (조치 없음) | 양호 유지(담당자 판정) |
| PC-07 | NTFS 2개, EFI(FAT32)·MSR | FAT 계열은 파일 권한(ACL)이 없다 | (조치 없음 — EFI는 규격상 FAT32) | 양호 유지 |
| PC-08 | 부트 메뉴 1개 | 다른 OS로 부팅하면 이 OS의 보안 설정을 우회해 디스크에 접근할 수 있다 | (조치 없음) | 양호 유지 |
| PC-10 | KB5137299(12-18), 업데이트 정책·일시중지 없음 | 패치하지 않으면 알려진 취약점이 남는다 | 관리 절차 수립(12-19) | KB5121794(12-19) 설치, 조건부 양호 |
| PC-11 | 26300.9457 | 지원이 끝난 빌드는 보안 업데이트를 받지 못한다 | 관리 절차 수립(12-19) | 26300.10251, 화면 "You're up to date", 조건부 양호 |
| PC-12 | AutoAdminLogon=0 | 자동 로그인이면 전원만 켜면 누구나 로그인되고, 레지스트리에 평문 암호가 남을 수 있다 | (조치 없음) | 양호 유지 |
| PC-13 | Defender 실행, 서명 경과 1일 | 서명이 낡으면 새 악성코드를 놓친다 | (조치 없음) | 양호 유지 |
| PC-14 | 실시간 보호·변조 보호 켜짐, 예외 0 | 실시간 감시가 꺼지면 실행 순간의 악성코드를 막지 못한다 | (조치 없음) | 양호 유지 |
| PC-15 | 3개 프로필 사용·기본 인바운드 차단 | 방화벽이 꺼지면 열린 포트가 모두 노출된다 | (조치 없음) | 양호 유지 |

### 공부용 기록 — 직접 확인하는 방법

스크립트 출력만 보면 왜 그렇게 판정했는지 알기 어렵다. 2027-03에 VM을 직접 보며 공부할 때 손으로 칠 확인 명령과 기대값(조치 후 기준)을 적는다. 모두 관리자 PowerShell에서 `analyst`로 실행한다.

| 항목 | 쪽 | 판단 기준 한 줄 | 직접 칠 명령 | 기대값 |
|---|--:|---|---|---|
| PC-01 | 555 | 최대 암호 사용 기간 90일 이하, 계정에 만료 있음 | `net accounts` / `Get-LocalUser \| ? Enabled \| ft Name,PasswordExpires` | 최대 암호 사용 기간 90 / 활성 계정의 PasswordExpires에 날짜가 있음 |
| PC-02 | 557 | 복잡성 사용·8자 이상·4개 기억·최소 1일 | `secedit /export /cfg $env:TEMP\s.inf /areas SECURITYPOLICY` 후 `Select-String 'PasswordComplexity\|MinimumPasswordLength\|PasswordHistorySize\|MinimumPasswordAge' $env:TEMP\s.inf` / `Get-LocalUser \| ? Enabled \| ft Name,PasswordRequired` | PasswordComplexity = 1, MinimumPasswordLength = 8, PasswordHistorySize = 4, MinimumPasswordAge = 1(출력 순서는 파일 순서) / 활성 계정의 PasswordRequired True(비활성 Guest 등은 False여도 대상 아님) |
| PC-03 | 559 | 복구 콘솔 자동 관리 로그온 사용 안 함 | `reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole" /v SecurityLevel` | 0x0(값이 없어도 양호 — 기본값 Disabled) |
| PC-04 | 561~565 | 불필요한 공유 없음, 기본 공유 재생성 방지 | `net share` / `reg query HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters /v AutoShareWks` | IPC$만 있음 / 0x0 |
| PC-05 | 566~569 | 목록의 불필요 서비스 중지·사용 안 함 | `Get-Service Spooler,upnphost,TrkWks,WerSvc,hidserv,RemoteRegistry \| ft Name,Status,StartType` | 모두 Stopped / Disabled |
| PC-06 | 570 | 비인가 상용 메신저 미설치 | `Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*, HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* \| select DisplayName` / `Get-AppxPackage -AllUsers \| select Name` / `dir $env:LOCALAPPDATA, $env:LOCALAPPDATA\Programs, $env:APPDATA` / `Get-Process \| select Name -Unique` | 메신저 이름 없음(MSTeams는 기본 앱으로 인가) |
| PC-07 | 571 | 모든 디스크 볼륨 NTFS | `Get-Volume \| ft DriveLetter,FileSystemLabel,FileSystem,Size` | EFI 시스템 파티션(FAT32, 약 200 MB, 드라이브 문자 없음) 외에는 NTFS |
| PC-08 | 573 | OS 하나만 설치 | `bcdedit /enum '{bootmgr}'`(PowerShell에서는 중괄호를 따옴표로 감싼다) | displayorder 줄에 `{current}` 1개 |
| PC-09 | 575 | 브라우저를 닫을 때 임시 인터넷 파일 비우기 | `reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache" /v Persistent` | 0x0 |
| PC-10 | 577 | 최신 HOT FIX·자동 업데이트, 관리 절차 | `Get-HotFix \| sort InstalledOn -Descending \| select -First 3` / `Get-Service wuauserv \| ft Status,StartType` / `reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` / `reg query HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings` | 최근 설치가 점검일 기준 최신 / 사용 안 함이 아님 / NoAutoUpdate가 1이 아니고 AUOptions는 없거나 4 / Pause…로 시작하는 값이 없음(있으면 만료 시각이 지났는지 확인) + 절차 문서의 이행 기록 |
| PC-11 | 579 | 최신 빌드, 관리 절차 | `Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' \| select DisplayVersion,CurrentBuild,UBR` + 설정 → Windows 업데이트 화면 | 26H2 / 26300 / 10251 이상, 화면에 "최신 상태입니다(You're up to date)" |
| PC-12 | 580 | 자동 로그인 사용 안 함 | `reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon` | "0" 또는 값 없음(원문: 키가 없으면 양호) |
| PC-13 | 582 | 백신 설치·최신 업데이트 | `Get-MpComputerStatus \| fl AMServiceEnabled,AntivirusEnabled,AntivirusSignatureAge` | True, True, 1 이하 |
| PC-14 | 584 | 실시간 감시 사용 | `Get-MpComputerStatus \| fl AMRunningMode,RealTimeProtectionEnabled,IsTamperProtected` | Normal, True, True |
| PC-15 | 585 | Windows 방화벽 사용 | `Get-NetFirewallProfile -PolicyStore ActiveStore \| ft Name,Enabled,DefaultInboundAction` | 3개 모두 True, Block |
| PC-16 | 587 | 화면보호기 사용·10분 이하·암호 | `reg query "HKCU\Control Panel\Desktop" /v SCRNSAVE.EXE`(같은 방법으로 ScreenSaveActive·ScreenSaveTimeOut·ScreenSaverIsSecure) | scrnsave.scr 경로, 1, 600 이하, 1 |
| PC-17 | 589~590 | 이동식 미디어 자동 실행 안 됨, 관리 절차 | `reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer /v NoDriveTypeAutoRun` | 0xff + 절차 문서 3절 |
| PC-18 | 591~592 | 원격 지원 사용 안 함 | `reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"` / `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance" /v fAllowToGetHelp` | fAllowUnsolicited 0x0·fAllowToGetHelp 0x0 / 0x0 |

### 항목별 해석 메모

- **PC-01**: 원문 판단 기준은 정책 값(90일 이하)만 적지만, p555 조치 사례가 계정별 "암호 사용 기간 제한 없음" 해제를 보여 준다. 그래서 계정 속성까지 봤다(**해석**). 실제로 이 VM은 정책 42일로 기준 안이었는데도 analyst 계정 하나 때문에 취약이었다. 정책만 봤다면 놓쳤다.
- **PC-04**: 원문 p561~562는 기본 관리 공유도 점검 대상으로 본다. `net share`는 C$·ADMIN$를 "Everyone, FULL"로 표시하지만 `Get-SmbShareAccess`로 본 실제 공유 권한은 Administrators·Backup Operators·INTERACTIVE였다. net.exe가 왜 그렇게 표시하는지는 문서로 확인하지 못해 판정에 쓰지 않았다(`pc/verification.md` 3절).
- **PC-07**: EFI 시스템 파티션은 UEFI 규격상 FAT32여야 하므로 바꿀 수 없다. 그래서 판정에서 뺐다(**해석**).
- **PC-12**: 조치하지 않았는데 결과 파일마다 AutoAdminLogon이 "0"(05:33·08:07)과 "값 없음"(06:06·06:56)으로 바뀌어 나온다. 원문상 둘 다 양호라 판정은 같다. 무엇이 값을 바꿨는지는 확인하지 못했다.
- **PC-13**: "최신 업데이트"를 서명 경과 1일 이하로 정했다(**해석**). 원문에 기준 일수가 없다.
- **PC-15**: 원문은 방화벽 "사용"만 요구한다. 3개 프로필이 모두 켜져 있고 기본 인바운드가 허용인 프로필이 없을 때만 양호로 봤다(**해석**).
- **PC-18**: 원문 "'사용 안 함'으로 설정된 경우"를 문자 그대로 읽어, 정책 값이 없으면(미구성) 충족하지 않은 것으로 봤다. 같은 VM에서 CIS(Wazuh SCA 26287)는 값이 없어도 통과로 본다. 이 차이는 `pc/verification.md` 5절에 적었다.

## 3. 조치 내역

상세(조치 전·후 값과 되돌리는 방법)는 [`pc/hardening-log.md`](pc/hardening-log.md)에 있다. 조치 스크립트는 `pc/harden-pc.ps1`이다. 실행 전에 VM을 끄고 스냅샷 `before-pc-hardening`을 찍었다. 스크립트는 조치 전 설정을 VM의 `C:\lab\backup-20261219T064008Z`와 호스트 공유 폴더에 백업했다. 백업 내용은 보안 정책 inf, 레지스트리 6개, 서비스·공유·계정 CSV다. 백업은 레포에 넣지 않았다.

| 항목 | 조치 |
|---|---|
| PC-01·02 | `secedit /configure`로 복잡성 1·길이 8·기억 4·최소 1일·최대 90일, analyst "암호 사용 기간 제한 없음" 해제, `net user analyst /passwordreq:yes` |
| PC-04 | `LanmanServer\Parameters` AutoShareWks=0, `net share C$ /delete`, `net share ADMIN$ /delete` |
| PC-05 | Spooler·upnphost·TrkWks·WerSvc·hidserv 사용 안 함·중지 |
| PC-09 | `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache` Persistent=0 |
| PC-16 | `HKCU\Control Panel\Desktop` SCRNSAVE.EXE=scrnsave.scr·ScreenSaveActive=1·ScreenSaveTimeOut=600·ScreenSaverIsSecure=1(REG_SZ) |
| PC-17 | `HKLM\…\Policies\Explorer` NoDriveTypeAutoRun=255 |
| PC-18 | 정책 `Terminal Services` fAllowUnsolicited=0·fAllowToGetHelp=0, 시스템 속성 `Remote Assistance` fAllowToGetHelp=0 |
| PC-10·11·17 | 관리 절차 [`pc/pc-management-procedure.md`](pc/pc-management-procedure.md) 수립(12-19). 이행 기록은 PC-10 1건(12-19 KB5121794 설치), PC-11 2건(12-19 빌드 변경, 12-20 화면 확인), PC-17 0건 |

**조치 중 생긴 문제**: PC-05 단계가 "실패"로 끝났다. 목록의 Computer Browser는 Windows 11에 없는데, `Get-Service Browser`가 커널 드라이버 `bowser`를 돌려줬다(VM 오류 메시지 `Service 'Browser (bowser)'`). bowser의 표시 이름이 "Browser"라서 표시 이름으로 찾은 것으로 보지만, 이 동작을 문서로 확인하지는 못했다(**추정**). 앞의 5개 서비스는 이미 조치된 뒤였다. 같은 원인으로 점검 스크립트도 조치 전·후 모두 없는 Browser를 "Running/Manual"로 보고하고 있었다. 판정이 수동이라 결과는 바뀌지 않았지만 근거가 틀렸던 것이다. 두 스크립트 모두 찾은 서비스의 실제 이름이 요청한 이름과 같을 때만 "있음"으로 보게 고쳤다(`pc/verification.md` 6절).

## 4. 조치 후 수동 항목 판정

| 항목 | 근거 | 판정 |
|---|---|---|
| PC-05 | 사용 안 함이 아닌 서비스는 wuauserv(PC-10에 필요)·CryptSvc(업데이트 서명 확인)·Dhcp·Dnscache(네트워크)뿐이다 | 양호(담당자 판정) |
| PC-06 | 조치 전과 같다. 비인가 프로그램 없음 | 양호(담당자 판정) |
| PC-10 | 12-19 KB5121794 설치, 업데이트 정책·일시중지 없음, 관리 절차 수립, 수립 후 이행 기록 1건 | 양호(담당자 판정, 조건부 — 이행 기록이 짧음) |
| PC-11 | 빌드 26300.10251. 12-20 15:44(VM 현지 시각) VM 화면 캡처에서 "You're up to date"(마지막 확인 15:42)를 확인했다 | 양호(담당자 판정, 조건부 — 수립 후 이행 기록 2건). **비고**: 같은 화면에 선택 설치 업데이트 KB5143899(26300.10253)가 떠 있었다. 보안 업데이트인지는 확인하지 못했다. 회귀 시험을 한 빌드를 유지하려고 설치하지 않았다 |
| PC-17 | 컴퓨터 정책 255(모든 사용자·모든 드라이브), 이동식 매체 절차는 관리 절차 문서 3절. 이동식 매체를 쓴 일이 없어 이행 기록은 0건 | 양호(담당자 판정, 조건부 — 기술 조건과 절차 수립만 충족) |

## 5. 잔여 위험·한계

| 항목 | 내용 | 사유 / 보완 통제 · 후속 |
|---|---|---|
| PC-05 | 원문 목록 중 wuauserv·CryptSvc·Dhcp·Dnscache 4개를 조치하지 않고 유지했다. 그중 Dhcp·Dnscache는 Windows 11에서 사용 안 함으로 바꿔도 멈추지 않는다(역변조 실측). 원문 기준 "목록 전부 중지"는 이 환경에서 만들 수 없다 | 사유: wuauserv는 PC-10 자동 업데이트에, CryptSvc는 업데이트·서명 확인에, Dhcp·Dnscache는 네트워크에 필요하다. 보완 통제: 인바운드 연결은 Windows 방화벽(PC-15, 3개 프로필 기본 인바운드 차단)이 걸러 낸다. 네 서비스가 실제로 받는 포트(예: DHCP 클라이언트의 UDP 68)와 방화벽 허용 규칙은 실측하지 않았다. 잔여 위험: 이 서비스들의 취약점은 업데이트(PC-10)로만 줄일 수 있다 |
| PC-10·11·17 | 관리 절차는 12-19 수립이다. 수립 후 이행 기록은 PC-10 1건, PC-11 2건, PC-17 0건이다 | 절차대로 매월 업데이트 확인·기록을 이어 가고, 이동식 매체를 쓰면 절차 3절대로 기록한다. 이행 기록이 쌓이기 전까지 세 항목은 조건부 양호다 |
| PC-11 | 선택 업데이트 KB5143899(26300.10253) 미설치 | 사유: 회귀 시험을 한 빌드(26300.10251)를 기준 상태로 유지하려고 했다. 보완 통제: 업데이트 화면은 "You're up to date"였고, 자동 업데이트는 켜져 있다(PC-10). 잔여 위험: 이 업데이트가 보안 수정을 포함하는지 확인하지 못했다. 후속: 다음 점검 때 내용을 확인하고 설치 여부를 정한다(절차 문서 이행 기록) |
| PC-16 | 화면보호기는 사용자 키라 analyst에만 적용된다 | 지금은 활성 계정이 1개다. 계정이 늘면 스크립트가 수동을 낸다. 운영 환경이라면 사용자 구성 GPO로 적용한다 |
| PC-04 | 기본 관리 공유를 지워서 원격 관리 도구(C$·ADMIN$를 쓰는 배포·원격 실행)가 동작하지 않는다 | 이 VM은 원격 관리를 쓰지 않는다. 되돌리려면 AutoShareWks 값을 지우고 재부팅한다 |
| PC-01 | analyst 암호가 2027-03-17에 만료된다. 평가판 만료(2027-03-16)와 하루 차이다 | 8절 "3월 대비" |
| 자동 점검 범위 | PC-13·14는 Defender 변조 보호 때문에 역변조 시험을 못 했다. PC-06·11은 사람 판정 전용(적용성 분류는 PC-06 수동, PC-11 혼합 — 최신 빌드 여부를 사람이 판단)이라 독립 대조·역변조 대상이 아니다 | PC-13·14는 외부 검토와 독립 대조(보안 센터 productState)로만 확인했다 |
| 근거 정확성 | 독립 대조는 판정만 비교해서 Browser 근거 오류(3절)를 놓쳤다 | 판정이 같아도 근거 목록이 다를 수 있다는 한계로 남긴다 |

## 6. 탐지 영향 — 조치 후 회귀 시험

조치와 업데이트 이후 Wazuh 수집과 기존 탐지가 그대로인지 같은 공격을 재현해 확인했다(12-20 06:31 UTC). 근거는 `pc/results/regression-20261220T063153Z.txt`, 상세는 [`detections/T1059.001-powershell.md`](../detections/T1059.001-powershell.md) "조치 후 재시험" 절이다.

| 확인 | 12-18(조치 전) | 12-20(조치 후) |
|---|---|---|
| 에이전트 → 서버 1514/tcp | True | True |
| 에이전트 `003` | Active | Active |
| Atomic T1059.001 #17 실행 | Exit code 0, Defender 탐지 0 | 같음 |
| Sysmon EID 1 생성·서버 도착(powershell.exe가 cmd.exe를, cmd.exe가 powershell.exe를 실행) | 2건·2건 | 2건·2건 |
| 경보 | 92057 L12(cmd.exe), 100101 L10(powershell.exe), 92052 L4 | 같음 |
| 오탐 92213 L15(`__PSScriptPolicyTest_*`) | 2건 | 2건 |

- 서버 아카이브(`logall_json`)는 시험 동안만 켰다가 껐다. 켜진 상태는 조회 결과에 남아 있고, 끈 결과는 운영자가 터미널에서 확인했다(레포에 기록 없음).
- 조치 항목 중 PowerShell 실행을 제한하는 것은 없다. 그래서 공격 시험이 막히지 않은 것은 예상한 결과다. 앞으로 PowerShell 제한 같은 조치를 하면 공격 시험은 `before-pc-hardening`에서 분기한 VM으로 한다.
- 회귀 시험 중 VM에서 `\\VBoxSvr\…` UNC 경로가 열리지 않아 `net use`로 드라이브 문자를 연결해 진행했다. 원인은 확인하지 못했다.

## 7. 검증 방법 — 스크립트 판정을 믿을 근거

AI가 쓴 스크립트의 판정을 그대로 옮기지 않고 아래 방법으로 확인했다. 상세는 [`pc/verification.md`](pc/verification.md)에 있다.

1. **정적·형식 검사** — 파싱 오류·한글이 붙은 변수(`"$days일"`이 변수 `days일`로 읽힘)·기본 별칭과 겹치는 함수 이름(판정 함수 `R`이 별칭 `r`에 가려 18개 판정이 모두 사라진 사고)·금지 명령·18개 항목 누락을 `pc/tests/static-check.ps1`로, 결과 파일 형식을 `pc/tests/output-check.ps1`로 검사한다. bcdedit 파서는 실제 VM 출력과 합성 출력 픽스처로 `pc/tests/bcd-parse-test.ps1`에서 시험한다.
2. **외부 교차 검토(agy) 7회** — 지적 44건(1~6차, 12·10·8·6·5·3건). 수용 40건(부분 수용 4건 포함), 거부 2건(둘 다 사실이 아닌 PC-17 경로 오타 주장), 해당 없음 1건, 재현 안 됨 1건. 7차는 지적 없음으로 수렴했다. 거부하지 않은 지적은 재현하거나 원문으로 확인한 뒤 고쳤다. 4차 검토에서는 3차 지적을 반영하며 고친 부분이 새로 만든 결함 2건이 나왔다.
3. **독립 대조(16/16 일치)** — 같은 사실을 다른 계층으로 다시 읽어 따로 판정했다. 예: 암호 정책은 secedit 대신 ADSI(SAM)(복잡성만 같은 출처인 secedit), 레지스트리는 PowerShell 대신 reg.exe, 서비스는 Get-Service 대신 Win32_Service, 업데이트는 Get-HotFix 대신 Windows Update 설치 기록. 조치 전·후 모두 16/16 일치했다(사람 판정 전용 PC-06·11 제외). 대조 중 발견한 결함 4건은 모두 독립 대조 스크립트 쪽이었다.
4. **역변조(45경우, 44 PASS + 1 시험 불가)** — 스냅샷 위에서 설정을 일부러 취약·양호로 바꿔 판정이 원문대로 뒤집히는지 봤다. 조건이 여러 개인 항목은 조건마다 따로 바꿨고(PC-02 6경우, PC-16 6경우), 형식이 틀린 값이 점검불가로 나오는지도 봤다. 시험할 수 없었던 1건은 PC-05 양호 방향(Dhcp·Dnscache가 멈추지 않음)이다. 1차 FAIL 3건은 시험 기대값 오류 1건과 시험 준비 실패 2건이었고, 점검 스크립트의 오판은 0건이었다. 시험 뒤 스냅샷으로 되돌렸다.
5. **CIS 대조** — 같은 VM의 Wazuh SCA(CIS Windows 11 Enterprise v3.0.0, 통과 123·실패 350·해당 없음 9)와 비교했다. 짝이 있는 12개 항목 중 7개는 결과가 같았다. PC-01은 기준이 달라 갈렸고(CIS 365일, KISA 90일 + 계정 속성), PC-04·10·16은 주제나 방법이 달라 직접 비교가 안 됐다. PC-18은 최종 결과는 같지만 하위 조건 해석이 달랐다. 짝이 없는 6개 중 PC-03·07·08·09는 2~4(외부 검토·독립 대조·역변조)로 검증했다. 사람 판정 전용인 PC-06·11은 독립 대조·역변조 대상이 아니어서 외부 검토와 담당자 판정 근거로만 확인했다.

## 8. 2027-03 대비

2027-03에 이 VM으로 직접 공부할 때 두 기한이 겹친다.

| 기한 | 날짜 | 영향 | 대응 |
|---|---|---|---|
| 평가판 만료 | 2027-03-16 15:54(VM 현지 시각) | 만료 후 동작 제한(제한 내용은 확인하지 않음) | 공부 시작 전에 만료일을 다시 확인한다(`slmgr /xpr`). 연장 방법은 확인하지 않았다. 새 평가판으로 VM을 다시 구성하면 이 보고서 2절의 확인 명령과 `pc/harden-pc.ps1`로 같은 상태를 재현한다 |
| analyst 암호 만료 | 2027-03-17 08:31(VM 현지 시각) | 로그인할 때 암호 변경을 요구한다 | 그때 바꾼다. 바꾼 암호는 레포·메모에 남기지 않는다 |

스냅샷(win11-target, 위에서 아래 순으로 이어짐):

| 스냅샷 | 상태 | 쓰임 |
|---|---|---|
| `clean-install` | 설치 직후 | 처음부터 다시 구성 |
| `before-agent` | Sysmon·에이전트 설치 전 | 수집 구성 연습 |
| `before-atomic` | 에이전트 `003` 설치 후, Atomic 설치 전 | 공격 도구 설치 연습 |
| `before-pc-tamper` | PC 조치 전 점검 직후 | 역변조 시험 |
| `before-pc-hardening` | PC 조치 전(취약 6·수동 5 상태) | **점검 연습** — 취약 상태를 직접 찾아보고, 조치를 손으로 해 보기. 공격 시험이 막히는 조치를 할 때의 분기점 |
| `pc-hardened` | PC 조치 후, 빌드 26300.10251, 회귀 시험 통과(12-20) | **현재 기준 상태** |

## 9. 배운 점

1. **정책만 보면 놓친다.** PC-01은 정책(42일)이 기준 안이었는데 계정 속성("암호 사용 기간 제한 없음") 하나 때문에 취약이었다. PC-02도 정책 값과 별개로 "암호 필요 없음" 계정 속성이 있었다. 원문 조치 사례 화면까지 읽어야 판단 기준이 완성된다.
2. **같은 정보도 도구마다 다르게 보인다.** 관리 공유 권한은 `net share`와 `Get-SmbShareAccess`가 다르게 표시했다. `Get-Service Browser`는 없는 서비스 대신 드라이버 `bowser`를 돌려줬다(표시 이름으로 찾은 것으로 추정). 결과를 판정에 쓰기 전에 다른 계층으로 확인해야 한다.
3. **원문이 이 OS에서 만들 수 없는 상태를 요구하기도 한다.** Windows 11의 DHCP·DNS Client는 사용 안 함으로 바꿔도 계속 돈다. 이런 항목은 억지로 양호를 만들지 말고 한계로 적고 사람이 판정한다.
4. **판정이 같다고 근거까지 맞는 것은 아니다.** 독립 대조 16/16이었지만 Browser 근거 오류는 조치 스크립트가 실패해서야 드러났다.
5. **PowerShell 5.1의 조용한 실패가 가짜 양호를 만든다.** `[int]""`이 0이 되고, `$null -le 1`이 참이고, 한글이 붙은 변수는 빈 값이 된다. 형식 확인과 정적 검사 규칙으로 막았다.
6. **조치와 업데이트 뒤에는 다시 확인해야 한다.** 조치 직후와 업데이트·재부팅 후 점검을 따로 했고, 기존 탐지가 유지되는지도 공격 재현으로 확인했다.

## 부록 — 파일

모두 `audit/pc/` 아래다.

| 파일 | 내용 |
|---|---|
| `kisa-pc-audit.ps1` | 점검 스크립트(읽기 전용, PC-01~18) |
| `verify-pc.ps1` | 독립 대조 스크립트(다른 계층으로 같은 사실을 읽음) |
| `tamper-pc.ps1` | 역변조 시험 스크립트(스냅샷 위에서만 실행) |
| `harden-pc.ps1` | 조치 스크립트(백업 후 항목별 조치, 실패해도 다음 항목 진행) |
| `applicability.md` | 18개 적용성 분류·판단 기준·해석 |
| `verification.md` | 정적 검사·외부 검토 7회·독립 대조·역변조·CIS 대조·결함·회귀 |
| `hardening-log.md` · `pc-management-procedure.md` | 조치 기록과 수동 판정, PC-10·11·17 관리 절차 |
| `tests/` | 정적 검사, 결과 형식 검사, 독립 대조 비교, bcdedit 파서 시험(픽스처 포함) |
| `results/` | 실행 결과 원본(사전 확인, 조치 전·후 점검, 독립 대조, 역변조, 조치, 회귀) |

# KISA 2026 PC-01~18 — win11-target 적용성 분류

- 기준: KISA 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」 2025-12-24 배포본 PC 편. PDF SHA-256 `44fe393981b244147be6af7423d99dc15633c089fad0bcb296cbe2371dde812d`. 쪽은 PDF 물리 쪽이고, 2026-12-18에 해당 쪽을 이미지로 열어 직접 읽었다
- 대상: win11-target — Windows 11 Enterprise Evaluation 26H2, 빌드 26300.9457, 로컬 계정 `analyst`, 도메인 미가입
- 사전 확인: `results/precheck-20261218T080359Z.txt`(VM, 읽기 전용) · `../results/win11-sca-20261218T080459Z.txt`(Wazuh SCA, CIS Windows 11 Enterprise v3.0.0 — passed 123 / failed 350 / not applicable 9)
- 분류: **자동**(스크립트가 판정) / **혼합**(기술 부분은 스크립트, 필요성·절차는 사람) / **수동**(스크립트는 근거만)
- **해석**: 원문에 없거나 원문보다 엄격한 판정 규칙. 보고서에 그대로 밝힌다
- 공통 규칙: DWORD여야 하는 레지스트리 값은 형식부터 확인하고 형식이 다르면 점검불가(PS 5.1에서 `[int]""`이 0이 되는 가짜 양호를 막음). 수집 명령이 실패하면 그 항목은 **점검불가**다(값이 없음과 읽기 실패를 구분). HKCU를 읽는 항목(PC-09·16·17)은 실행 계정이 로그인 사용자와 다르면 점검불가 — 점검은 `analyst`로 로그인해 그 계정으로 관리자 PowerShell을 연다

## 사전 확인에서 나온 사실 (분류에 영향)

| 확인 | 결과 | 영향 |
|---|---|---|
| 평가판 만료 (`slmgr /xpr`) | **2027-03-16 15:54(VM 현지 시각)**, 남은 88일 | 2027-03 공부 시작과 겹친다 → 보고서 "3월 대비"에 대응 방법을 적는다 |
| 계정 `analyst` | `PasswordRequired` **False**, `PasswordExpires` 비어 있음(만료 없음) | PC-01·02를 정책만 보면 놓치는 계정 속성이다(설계 8절 지적 2가 실제로 해당) |
| 최대 암호 사용 기간 | CIS 26001("365일 이하, 0 아님") **passed** | CIS와 KISA는 기준값이 다를 뿐 반대가 아니다(KISA 90일 이하) — agy 지적 7의 "정반대"는 틀림 |
| 인터넷 | Defender 서명 갱신 2026-12-18, KB5137299 설치 2026-12-18 | 업무망 `WEB_OUT`(53·80·443) 허용으로 업데이트가 된다. 설계 6절의 "인터넷 제한" 전제를 고친다 — 패치 최신성은 VM의 Windows Update 조회 + 호스트의 Microsoft 릴리스 정보로 대조 |
| 볼륨 | C: NTFS, 복구 파티션 NTFS, **FAT32 205 MB(드라이브 문자 없음)** | FAT32는 EFI 시스템 파티션이다. UEFI 규격상 FAT32여야 해서 바꿀 수 없다 → PC-07 해석 필요 |
| Defender | 실시간 보호·Tamper Protection 켜짐, 서명 경과 0일 | PC-13·14 판정 근거 |

## 분류표

| 항목 | 이름 | 쪽 | 원문 판단 기준(요약) | 분류 | 수집(스크립트) | CIS 짝 (SCA ID: 결과) |
|---|---|---|---|---|---|---|
| PC-01 | 비밀번호 주기적 변경 | 555 | 최대 암호 사용 기간 90일 이하 | 자동 | `secedit /export` MaximumPasswordAge + 활성 로컬 계정별 `Win32_UserAccount.PasswordExpires`("암호 사용 기간 제한 없음" 플래그. 만료 없음 계정이 있으면 취약 — **해석**: 원문 조치 사례 p555의 계정별 "암호 사용 기간 제한 없음" 해제에 근거) | 26001 passed(기준 365일) |
| PC-02 | 비밀번호 관리정책 | 557 | 복잡성을 만족하는 정책 | 자동 | `secedit` PasswordComplexity·MinimumPasswordLength·PasswordHistorySize·MinimumPasswordAge + 활성 계정 `Win32_UserAccount.PasswordRequired`. 네 값 중 하나라도 못 읽으면 점검불가. **해석**: 원문 조치 화면 값(복잡성 사용·8자 이상·4개 기억·최소 1일)을 기준값으로 씀. 기존 비밀번호 자체의 복잡도는 판정 못 함(한계) | 26000·26002·26003 failed, 26264 failed(LAPS용) |
| PC-03 | 복구 콘솔 자동 로그온 금지 | 559 | "복구 콘솔: 자동 관리 로그온 허용" 사용 안 함 | 자동 | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole` SecurityLevel. 값이 없으면 양호 — 근거: Microsoft Learn "Recovery console: Allow automatic administrative logon" 기본값 표의 Client Computer Effective Default Settings = **Disabled**(2026-04-27 갱신, https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/recovery-console-allow-automatic-administrative-logon) | 없음 |
| PC-04 | 공유 폴더 제거 | 561~565 | 불필요 공유 없음, 있으면 권한·비밀번호 | **혼합** | `Get-SmbShare`(기본 관리 공유 C$·ADMIN$·print$ 포함, IPC$만 제외), 공유별 `Get-SmbShareAccess`(Everyone), `LanmanServer\Parameters` AutoShareWks. 조회가 실패하면 점검불가. 양호는 공유가 없고 AutoShareWks=0이 명시된 경우만(아니면 재부팅 때 기본 공유가 다시 생김). 필요성은 사람 판정. **원문 오기**: p562 표의 값 이름 `SecurityLevel`·경로 `Service` → 그림의 `AutoShareWks`·`Services`를 따름 | 26040 failed, 26046·26048 passed |
| PC-05 | 불필요 서비스 제거 | 566~569 | 목록(20행, 서비스 21개 — Distributed Link Tracking이 Client·Server 2개)의 서비스 중지 | **혼합** | 목록의 서비스 21개 각각: 존재 여부, `Status`, `StartType`. 존재하지 않으면 "Win11 없음". 시작 유형이 "사용 안 함"이고 실행 중이 아닌 것만 조치 완료(원문 p566 조치 "중지 / 시작 유형 → 사용 안 함". 수동 시작은 트리거로 다시 뜰 수 있음). 나머지는 이 VM에서의 필요성을 사람이 판정(원문 p569: "필수 서비스 정의는 매우 복잡… 신중하게 평가") | 26088 failed(Spooler), 26095 passed(RemoteRegistry), 26098 passed(simptcp), 26101·26102 failed(SSDP·UPnP), 26078 passed(irmon), 26074 N/A(Browser) |
| PC-06 | 비인가 상용 메신저 금지 | 570 | Windows Messenger 중지 또는 상용 메신저 미설치 | **수동** | HKLM·HKCU Uninstall, `Get-AppxPackage -AllUsers`(안 되면 현재 사용자, 범위를 근거에 적음), 사용자 프로필 `AppData\Local·Local\Programs·Roaming` 폴더 이름(접근 실패 수 표시), 실행 프로세스, Messenger 정책 키 | 없음(26256은 Messenger CEIP라 다른 주제) |
| PC-07 | NTFS | 571 | 모든 디스크 볼륨 NTFS | 자동 | `Get-Partition` 전체 → 파티션별 `Get-Volume`. 파일 시스템을 못 읽은 파티션이 있으면 점검불가(관리자 아니면 EFI를 못 읽음). **해석**: EFI 시스템 파티션(FAT32 필수)과 MSR(파일 시스템 없음)은 제외하고 근거에 적는다 | 없음 |
| PC-08 | 멀티 부팅 금지 | 573 | OS 하나만 설치 | 자동 | 판정 = `{bootmgr}`의 displayorder 항목 수(원문 p573 점검 방법 "시작 및 복구 > 기본 운영체제" 목록과 같은 목록. bootsector·ntldr 항목도 포함, 0이면 점검불가, 관리자 필요). bcdedit 출력은 항목(블록) 단위로 읽는다(`Get-BcdEntries`, 영문·한글 필드명). 근거로 osloader 수(복구 환경 `winpe Yes` 제외)와 펌웨어 항목(설명·EFI 경로, `{fwbootmgr}` 제외)을 적는다. 메뉴가 1개여도 펌웨어 조회 실패, 다른 OS로 보이는 이름(linux·grub·shim 등), `\EFI\Microsoft\` 밖의 EFI 경로가 있으면 수동 | 없음 |
| PC-09 | 브라우저 임시 파일 삭제 | 575 | IE "브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기" 사용 | 자동 | 정책 키 `HKLM·HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache` Persistent, 사용자 키 `HKCU\...\Internet Settings\Cache` Persistent. 값이 없으면 취약(아래 결정 (가)). 컴퓨터 정책 없이 사용자 설정으로만 충족하고 활성 계정이 2개 이상이면 수동. Windows 11에 IE가 없다는 사실은 근거에 적는다 | 없음 |
| PC-10 | 주기적 보안 패치 | 577 | HOT FIX 설치·자동 업데이트 **그리고** 관리 절차 | **혼합** | `Get-HotFix`(설치일 없는 항목도 개수에 포함), wuauserv 시작 유형, 정책 NoAutoUpdate·AUOptions(정책이 있으면 4만 자동 설치 강제), 일시중지 만료(`UX\Settings` Pause*Updates* 3개 키, 해석 실패는 점검불가). 하나라도 해당하면 취약(일시중지 = **해석**). 관리 절차는 사람 판정 | 26479 failed, 26480 N/A |
| PC-11 | 지원 중인 OS 빌드 | 579 | 최신 빌드 **그리고** 관리 절차 | **혼합** | 빌드·UBR(26300.9457), 에디션. 최신 여부는 Microsoft 릴리스 정보(호스트에서 점검일에 확인)와 대조 | 없음 |
| PC-12 | 자동 로그인 | 580 | 자동 로그인 비활성 | 자동 | `Winlogon` AutoAdminLogon(DefaultPassword 존재 여부도 근거). 읽기 오류는 점검불가. 원문 p580: "설정하지 않았다면 키가 존재하지 않음 … 양호함" — 원문 근거 있음 | 26178 passed |
| PC-13 | 백신 설치·업데이트 | 582 | 백신 설치 **그리고** 최신 업데이트 | 자동 | `Get-MpComputerStatus` AntivirusEnabled·AMServiceEnabled·AntivirusSignatureAge(값이 없으면 점검불가 — PS 5.1에서 `$null -le 1`이 참이라 따로 막음). Defender가 Passive Mode이거나 꺼져 있으면: 보안 센터(`root/SecurityCenter2`)에 타사 백신이 있으면 수동(사람 확인), 없으면 취약, 목록을 못 읽으면 점검불가. 타사 판별은 Microsoft 제품명 정확 일치로 뺌(Bitdefender 오분류 방지). **해석**: 서명 경과 1일 이하를 "최신"으로 봄 | 26403 passed |
| PC-14 | 실시간 감시 | 584 | 실시간 감시 활성 | 자동 | `Get-MpComputerStatus` AMRunningMode·RealTimeProtectionEnabled·IsTamperProtected, `Get-MpPreference` 예외 목록(근거로만). 타사 백신 규칙은 PC-13과 같음 | 26395 passed |
| PC-15 | 방화벽 | 585 | Windows 방화벽 사용 | 자동 | `Get-NetFirewallProfile` Domain·Private·Public의 Enabled·DefaultInboundAction. **해석**: 3개 프로필 모두 사용이고 기본 인바운드가 허용(Allow)인 프로필이 없을 때 양호(원문은 "사용"만 요구하고 프로필 구분 없음) | 26116·26123·26130 passed, 26117·26124·26131 passed |
| PC-16 | 화면보호기 | 587 | 대기 10분 이하 **그리고** 암호 보호 | 자동 | 사용자 `HKCU\Control Panel\Desktop` SCRNSAVE.EXE·ScreenSaveActive·ScreenSaveTimeOut·ScreenSaverIsSecure, 사용자 정책 `HKCU\Software\Policies\…\Control Panel\Desktop`(정책이 우선. 화면보호기 GPO는 사용자 구성이라 HKLM에는 없음). 화면보호기 프로그램이 지정되지 않으면 사용 안 함, 시간 값이 없으면 취약(기본값 짐작 안 함). **해석**: 화면보호기 대신 쓰는 "컴퓨터 비활성 한도"(InactivityTimeoutSecs)는 근거로만 적음. 값 형식이 REG_SZ가 아니면 점검불가. 로그인 사용자는 충족해도 활성 계정이 2개 이상이면 수동 | 26025 failed(비활성 한도), 26187 passed |
| PC-17 | 이동식 미디어 | 589~590 | 자동 실행 안 됨 **그리고** 관리 절차 | **혼합** | 조치 1: `NoDriveTypeAutoRun`=255(컴퓨터 정책 HKLM이 있으면 그 값, 없으면 사용자 정책 HKCU). 조치 2(원문 p590 제어판): `DisableAutoplay`=1(HKCU). 둘 중 하나면 차단(사용자 정책·조치 2는 로그인 사용자 1명 범위라 근거에 밝힘). 단 컴퓨터 정책이 255가 아닌 값으로 명시돼 있으면 조치 2로 덮지 않음(**해석**). `NoAutorun`은 근거로만. 관리 절차는 사람 판정 | 26301·26302·26303 failed |
| PC-18 | 원격 지원 금지 | 591~592 | 원격 지원 사용 안 함 | 자동 | 정책 "원격 지원 제공 구성" `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` fAllowUnsolicited, 시스템 속성 원격 지원 요청 `HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance` fAllowToGetHelp. 원문 "'사용 안 함'으로 **설정된** 경우"를 문자 그대로 따라 제공 정책 `fAllowUnsolicited`가 **명시적으로 0**이어야 한다(미구성은 취약 — PC-09 결정과 같은 방식. 미구성 시 동작을 밝힌 Microsoft 문서를 찾지 못함). **해석**: 요청 허용(정책 우선, 없으면 시스템 속성)도 0이어야 양호. 요청 허용 값이 아예 없으면 점검불가 | 26287 passed(제공), 26288 failed(요청) |

분류 합계: 자동 12 · 혼합 5(PC-04·05·10·11·17) · 수동 1(PC-06).

## 결정 (2026-12-18)

- **PC-09 판정 규칙: (가)** — 사용자 결정. 정책 키(`Internet Settings\Cache` Persistent=0)나 사용자 설정이 없으면 **취약**으로 판정한다. Windows 11에도 이 정책을 설정할 수 있어 원문대로 점검하고 조치할 수 있다. 해석을 가장 적게 넣는 선택이다.

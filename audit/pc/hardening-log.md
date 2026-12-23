# win11-target 조치 기록 (KISA 2026 PC)

## 1. 수동 항목 판정 (계획 Task 4 Step 1, 2026-12-19)

`results/pc-before-20261219T053338Z.txt`에서 수동으로 나온 5개 항목이다. 근거와 추천을 정리해 드렸고, 판정은 담당자(본인)가 했다("추천대로").

| 항목 | 근거 (VM 실측) | 판정 | 사유 |
|---|---|---|---|
| PC-04 공유 | C$·ADMIN$·IPC$만 있음, Everyone 권한 없음, AutoShareWks 값 없음 | **취약** | 원문 p561~562는 기본 공유도 점검 대상이고, 조치는 AutoShareWks=0이다. 시험용 단말에 원격 관리 공유는 필요 없다 |
| PC-05 서비스 | 사용 안 함 아님: wuauserv, Browser, CryptSvc, Dhcp, TrkWks, Dnscache, WerSvc, hidserv, Spooler, upnphost | **취약** | 프린터(Spooler)·UPnP(upnphost)·링크 추적(TrkWks)·오류 보고(WerSvc)·HID(hidserv)·Browser는 이 VM 용도에 필요 없다. wuauserv(PC-10)·CryptSvc·Dhcp·Dnscache는 필요 서비스로 유지한다. Dhcp·Dnscache는 Windows 11에서 멈출 수 없다(역변조 실측) |
| PC-06 비인가 프로그램 | 설치 목록 없음, Appx는 MSTeams뿐, 실행 중인 메신저 없음 | **양호** | Teams는 Windows 기본 앱이고 비인가 프로그램이 없다 |
| PC-10 HOT FIX | KB5137299(12-18) 설치, wuauserv 정상, 업데이트 정책·일시중지 없음 | **양호** | 설치일이 점검 하루 전이다. 관리 절차는 `pc-management-procedure.md`(수립 12-19)에 있다 |
| PC-11 최신 빌드 | 26300.9457(26H2), EnterpriseEval | **양호(조건부)** | 조치 때 VM에서 설정 → Windows 업데이트의 "최신 상태입니다"를 확인하면 확정한다. 확인 결과는 아래 3절에 적는다 |

## 2. 조치 대상과 방법 (계획 Task 4 Step 3)

- 스크립트는 `harden-pc.ps1`이다. 실행 전에 스냅샷 `before-pc-hardening`을 VM을 끈 상태에서 찍는다.
- 스크립트는 조치 전에 보안 정책(`secedit /export`), 레지스트리 키 6개, 서비스 시작 유형, 공유 목록, 계정 속성을 `C:\lab\backup-<UTC>`와 `\\VBoxSvr\out`에 백업한다.

| 항목 | 조치 전 (before 실측) | 조치 | 원문 근거 |
|---|---|---|---|
| PC-01 | 최대 42일, analyst 암호 만료 없음 | 최대 90일, analyst "암호 사용 기간 제한 없음" 해제 | p555 조치 사례 |
| PC-02 | 복잡성 0, 길이 0, 기억 0, 최소 0일, analyst 암호 필요 없음 | 복잡성 1, 길이 8, 기억 4, 최소 1일, analyst 암호 필요 | p557 조치 예시 |
| PC-04 | C$·ADMIN$, AutoShareWks 없음 | AutoShareWks=0, 기본 공유 삭제 | p562 그림(표의 값 이름은 원문 오기) |
| PC-05 | 위 6개 서비스가 사용 안 함 아님 | 6개 사용 안 함·중지 | p566 조치 |
| PC-09 | 정책 없음, 사용자 Persistent=1 | 컴퓨터 정책 Persistent=0(모든 사용자) | p575(IE 메뉴 대응 정책) |
| PC-16 | 화면보호기 프로그램·대기 시간·암호 없음 | scrnsave.scr, 600초, 암호 보호(analyst) | p587 |
| PC-17 | NoDriveTypeAutoRun 없음, DisableAutoplay=0 | 컴퓨터 정책 NoDriveTypeAutoRun=255 | p589 조치 1 |
| PC-18 | 제공·요청 정책 없음, 시스템 속성 요청 허용 1 | 정책 fAllowUnsolicited=0·fAllowToGetHelp=0, 시스템 속성 fAllowToGetHelp=0 | p591~592 |

조치하면 생기는 영향:
- PC-16: 10분 동안 입력이 없으면 VM 화면이 잠긴다. 다시 쓰려면 analyst 암호를 입력해야 한다.
- PC-01: analyst 암호가 만료일(마지막 변경일+90일)에 바뀌어야 한다. 평가판 만료일(2027-03-16)과 가까워서, 3월 공부를 시작하기 전에 스냅샷 복원이나 새 VM 구성 계획(보고서 끝)에 반영한다.

## 3. 조치 결과 (2026-12-19 06:40 UTC)

`results/pc-harden-20261219T064008Z.txt` 기록이다. 백업은 VM의 `C:\lab\backup-20261219T064008Z`와 호스트 `win11-out\backup-20261219T064008Z`(레포에는 넣지 않음)에 있다. 백업 내용은 보안 정책 inf, 레지스트리 6개, 서비스·공유·계정 CSV다.

| 항목 | 조치 전 → 조치 후 (실행 기록) | 재점검 | 되돌리는 방법 |
|---|---|---|---|
| PC-01·02 | 정책 복잡성 0·길이 0·기억 0·최소 0·최대 42 → 1·8·4·1·90. analyst PasswordExpires 없음 → 2027-03-17, PasswordRequired False → True | 양호·양호 | `secedit /configure /db x.sdb /cfg secpol-before.inf /areas SECURITYPOLICY`, `Set-LocalUser analyst -PasswordNeverExpires $true`, `net user analyst /passwordreq:no` |
| PC-04 | AutoShareWks 없음 → 0, C$·ADMIN$ 삭제(IPC$만 남음) | 양호 | AutoShareWks 값 삭제 후 재부팅(기본 공유 다시 생성) |
| PC-05 | Spooler·upnphost·TrkWks·WerSvc·hidserv → 사용 안 함·중지. Browser는 Win11에 없음(아래 참고) | 수동 → 담당자 판정 양호(4절) | `services-before.csv`의 시작 유형으로 `Set-Service -StartupType` |
| PC-09 | 컴퓨터 정책 Persistent 없음 → 0 | 양호 | 정책 값 `Persistent` 삭제 |
| PC-16 | 화면보호기 프로그램·대기·암호 없음 → scrnsave.scr·600초·암호(analyst) | 양호 | `SCRNSAVE.EXE`·`ScreenSaveTimeOut`·`ScreenSaverIsSecure` 값 삭제(`ScreenSaveActive`는 조치 전에도 1이라 그대로 둔다) |
| PC-17 | 컴퓨터 정책 NoDriveTypeAutoRun 없음 → 255 | 수동 → 담당자 판정 양호(4절) | `NoDriveTypeAutoRun` 값 삭제 |
| PC-18 | 정책 fAllowUnsolicited·fAllowToGetHelp 없음 → 0·0, 시스템 속성 fAllowToGetHelp 1 → 0 | 양호 | 정책 값 `fAllowUnsolicited`·`fAllowToGetHelp` 삭제 + `ra.reg` 가져오기(시스템 속성 1로 복원) |

- 되돌리는 방법은 2026-12-23에 정정했다. `.reg` 가져오기는 백업에 있던 값만 되돌리고 조치로 **새로 생긴 값은 지우지 않는다.** 그래서 조치 전에 없던 값은 직접 삭제해야 한다. 실제로 되돌려 보지는 않았다.
- 조치 스크립트의 PC-05 단계는 "실패"로 끝났다. 원인은 `Get-Service Browser`가 표시 이름이 "Browser"인 커널 드라이버 `bowser`를 찾아온 것이다(VM 오류 메시지 `Service 'Browser (bowser)' … does not exist`). 앞의 5개 서비스는 이미 조치됐다. 같은 원인으로 점검 스크립트도 before·after 두 번 모두 Windows 11에 없는 Computer Browser를 "Running/Manual"로 보고했다. 독립 대조(Win32_Service)에는 Browser가 없었지만 판정이 둘 다 수동이라 비교에서 걸러지지 않았다. 두 스크립트 모두 찾은 서비스의 실제 이름이 요청한 이름과 같을 때만 "있음"으로 보게 고쳤다. 재점검(`results/pc-after-20261219T065603Z.txt`)에서 "Browser(표시 이름만 일치: bowser)"가 "Win11 없음"으로 옮겨진 것을 확인했다. 노트북에는 bowser 드라이버가 없어서 재현하지 못했다.
- 재점검 결과는 양호 13 / 취약 0 / 수동 5다. 독립 대조(`results/pc-after-verify-20261219T065405Z.txt`)와 16/16 일치했다.

## 4. 조치 후 수동 항목 판정

| 항목 | 근거 | 판정 |
|---|---|---|
| PC-05 | 사용 안 함이 아닌 것은 wuauserv·CryptSvc·Dhcp·Dnscache뿐이다. 1절에서 필요 서비스로 정한 것들이다 | 양호(담당자 판정, 1절 기준) |
| PC-06 | before와 같다(비인가 프로그램 없음) | 양호 |
| PC-10 | 06:56 재점검 때는 Windows Update가 진행 중이었다. 설치와 재부팅을 마친 뒤 08:07에 다시 점검했다(`results/pc-after-20261219T080759Z.txt`). KB5121794가 12-19에 설치됐고, 업데이트 정책·일시중지는 없다. 판정은 06:56 결과와 18개 항목 모두 같다 | 양호(담당자 판정, 조건부 — 이행 기록이 짧음) |
| PC-11 | 빌드가 26300.9457에서 26300.10251로 올라갔다(같은 08:07 결과). 12-20 15:44(KST)에 VM 설정 → Windows 업데이트 화면에서 "You're up to date"(마지막 확인 15:42)를 VBoxManage 화면 캡처로 확인했다. 같은 화면에 선택 설치 업데이트 "2026-12 Update (KB5143899) (26300.10253)"이 "Download & install"로 떠 있었다. 보안 업데이트인지는 확인하지 못했다. 회귀 시험은 26300.10251에서 했으므로 설치하지 않았다 | 양호(담당자 판정, 조건부 — 이행 기록이 짧음) — 비고: 선택 업데이트 KB5143899 미설치 |
| PC-17 | 컴퓨터 정책 255(조치 1, 모든 사용자)이고, 이동식 매체 절차는 `pc-management-procedure.md` 3절에 있다 | 양호(담당자 판정, 조건부 — 이행 기록이 짧음) |

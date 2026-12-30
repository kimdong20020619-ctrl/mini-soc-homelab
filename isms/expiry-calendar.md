# 만료일 일정표 (M-01)

> 작성 2026-12-30 · 작성: 운영자 · 근거 대책: [보호대책 명세](02b-protection-measures.md#3-보호대책-구현-계획) M-01 · 기준: [정보보호 정책 4.5절](policies/00-information-security-policy.md#45-정기-활동)
> 만료일은 이 표를 기준으로 본다. 다른 문서의 날짜는 당시 기록이다. 비밀번호를 바꾸거나 인증서를 새로 만들면 그날 이 표를 고친다.

## 1. 만료일

알림일은 만료 2주 전이다. OPNsense만 예외다. 새 버전이 나와야 올릴 수 있으므로, 중간 점검일(1/16)과 월 점검일(1/30)에 출시됐는지 본다.

| 만료일 | 알림일 | 대상 | 넘기면 | 할 일 | 근거(확인한 날) |
|---|---|---|---|---|---|
| 2027-01 예정(날짜 미정) | 2027-01-16, 2027-01-30 | OPNsense 27.1 출시 | 이전 계열은 새 버전이 나온 날 지원이 끝났다(26.1 → 26.7). 26.7도 그럴 수 있다 | [패치 기준](../audit/patch-policy.md)에 따라 올린다 | [공식 로드맵](https://opnsense.org/roadmap/), [endoflife.date](https://endoflife.date/opnsense) (12-30) |
| 2027-03-01 | 2027-02-15 | target-web 관리자 비밀번호 | 로그인할 때 변경을 요구한다 | 바꾼다 | [서버 확인](../audit/results/expiry-target-web-20261230T060120Z.txt) (12-30) |
| 2027-03-16 15:54 | 2027-03-02 | win11-target Windows 평가판 | 동작이 제한된다(내용은 확인하지 않음) | 새 평가판 VM으로 다시 구성한다([3월 대비](../audit/pc-audit-report.md#8-2027-03-대비)) | [`slmgr /xpr`](../audit/pc/results/precheck-20261218T080359Z.txt) (12-18) |
| 2027-03-17 08:31 | 2027-03-03 | win11-target 로컬 계정 암호 | 로그인할 때 변경을 요구한다 | 바꾼다. VM을 다시 만들면 새로 정한다 | [조치 결과](../audit/pc/results/pc-harden-20261219T064008Z.txt) (12-19) |
| **2027-05**(날짜 미정) | 2027-04-17 | **Ubuntu 22.04 기본 보안 업데이트**(wazuh-server, target-web) | 기본 보안 업데이트가 끊긴다 | 24.04로 올리거나 Ubuntu Pro로 연장한다. 준비가 필요하므로 **2027-03-28 점검일까지 방법을 정한다** | [공식 지원 기간](https://ubuntu.com/about/release-cycle) (12-30) |
| 2027-08-17 | 2027-08-03 | Wazuh 원격 업그레이드 확인용 인증서(`wpk_root.pem`, target-web) | 에이전트 원격 업그레이드가 안 될 수 있다(추정) | 에이전트를 업데이트한 뒤 날짜가 바뀌었는지 본다. 지금은 원격 업그레이드를 쓰지 않는다 | [서버 확인](../audit/results/expiry-target-web-20261230T060120Z.txt) (12-30) |
| 2027-11-28 | 2027-11-14 | Wazuh 에이전트 등록 인증서(`sslmanager.cert`, wazuh-server) | 새 에이전트 등록에 영향이 있을 수 있다(확인하지 않음) | 새로 만든다 | [서버 확인](../audit/results/expiry-wazuh-server-20261230T060041Z.txt) (12-30) |
| 2027-12-24 | 2027-12-10 | [위험 수용 4건](04-corrective-action-plan.md#3-시정조치-표)의 재검토, [평문 통신 예외 2건](policies/03-cryptography.md#2-전송-구간-보호-271-2105)의 끝나는 날 | 승인 없는 예외가 된다 | 다시 검토하고 승인한다 | 승인일 2026-12-24부터 1년 |
| 2028-01-01 | 2027-12-18 | OPNsense 관리 화면 인증서(자체 서명) | 브라우저 경고가 늘어난다. 지문 확인은 M-12에서 정한다 | 새로 만들고 지문을 다시 기록한다 | 노트북에서 443 포트로 읽음, 결과 파일 없음 (12-30) |
| 2028-10-10 | 2028-09-26 | 운영 노트북 Windows 11 Home 26H2 지원 | 보안 업데이트가 끊긴다 | 다음 기능 업데이트를 설치한다 | [endoflife.date](https://endoflife.date/windows) (12-30) |
| 2036-11-25 | 2036-11-11 | Wazuh 구성 요소 인증서 7개(wazuh-server) | 구성 요소 사이의 통신이 끊긴다(추정) | 새로 만든다 | [서버 확인](../audit/results/expiry-wazuh-server-20261230T060041Z.txt) (12-30) |

- win11-target의 두 날짜는 VM 현지 시각이고, 이번에 VM을 켜서 다시 읽지 않았다.
- "날짜 미정"은 공식 페이지에 달까지만 나온 것이다. 월 1회 점검일에 다시 본다. Ubuntu의 알림일은 5월 1일을 기준으로 앞당겨 잡았다.

## 2. 만료일이 없거나 모르는 것

| 대상 | 상태 | 다룰 곳 |
|---|---|---|
| wazuh-server 로그인 계정 비밀번호 | 만료 없음(최대 99999일). 90일 기준을 적용하지 않았다 | M-12 |
| 방화벽과 Wazuh 관리 화면 비밀번호 | 만료 설정을 확인하지 않음 | M-12 |
| GitHub 토큰과 연결된 앱 | 유효 기간을 확인하지 않음 | M-24에서 확인해 1절에 넣는다 |
| 두 서버의 root | 비밀번호가 잠겨 있어 만료 대상이 아님 | - |

## 3. 다시 확인하는 방법

- 서버: `powershell -ExecutionPolicy Bypass -File audit\run-audit.ps1 -ScriptPath audit\expiry-check.sh -Label expiry-<이름>`(wazuh-server는 `-Target` 추가). [스크립트](../audit/expiry-check.sh)는 읽기만 하고, 정한 폴더의 인증서만 본다.
- win11-target: `slmgr /xpr`, `Get-LocalUser | Select-Object Name, PasswordExpires`

## 4. 알림

2주 전 캘린더 알림 등록과 시험 알림은 아직 하지 않았다(M-01 ②).

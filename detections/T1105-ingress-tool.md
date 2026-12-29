# 도구 반입 (T1105)

## 개요
- Tactic: Command and Control
- Technique: T1105 (Ingress Tool Transfer)
- 대상: 호스트 노트북 `laptop-win11` (Windows 11, Sysmon 15.22 + Wazuh 에이전트 4.14.11)
- 실행일: 2026-11-29

> 실제 도구 대신 공개 예시 페이지(`https://www.example.com`, 577바이트)를 받아 즉시 삭제하는 방식으로 재현했다.

## 실행
```powershell
curl.exe -s -o $env:TEMP\homelab-t1105-curl.html https://www.example.com
powershell.exe -NoProfile -Command "Invoke-WebRequest -Uri https://www.example.com -OutFile $env:TEMP\homelab-t1105-iwr.html -UseBasicParsing"
# 정리: 받은 파일 삭제
```

## 관찰된 로그 / 이벤트 (Sysmon EventID 1 원본)
```
Image=C:\Windows\System32\curl.exe
CommandLine="C:\windows\system32\curl.exe" -s -o C:\Users\...\homelab-t1105-curl.html https://www.example.com
```
- 실행 파일 경로가 **큰따옴표로 감싸져** 기록되고, Wazuh 필드에는 따옴표·역슬래시가 이스케이프되어 들어간다.

## Wazuh 탐지 — 튜닝 과정
| 차수 | 정규식(요지) | 결과 | 원인 |
|---|---|---|---|
| 적용 전 | 기본 룰만 | curl **0건**, Invoke-WebRequest는 92027(level 4, "PowerShell이 PowerShell 실행")만 | 기본 룰에 다운로드 탐지 없음 ![before](../screenshots/T1105-before.png) |
| 1차 | `curl\s+http` | curl **미탐** | 옵션(`-s -o 파일`)이 URL 앞에 오는 일반 사용을 못 잡음 |
| 2차 | `curl(\.exe)?"?\s.*https?://` + `Invoke-WebRequest` | curl **미탐**, 그리고 **오탐 4건** | 이스케이프된 `\"`를 허용 못 함 / 룰 파일을 편집하던 Git Bash·grep 명령줄에 `Invoke-WebRequest` 글자가 있어 탐지 ![fp](../screenshots/T1105-v2-fp.png) |
| **3차** | `curl(\.exe)?\S*\s.*https?://` + `powershell(\.exe)?\S*\s.*(Invoke-WebRequest\|iwr\s)` | **curl 18:02:10, Invoke-WebRequest 18:02:50 각 1건 — 2/2 탐지** | 실행 파일 뒤 문자를 `\S*`로 허용, Invoke-WebRequest는 PowerShell 실행일 때만 |

- 최종 룰: **100103** (level 12) "T1105 - Suspicious download command (ingress tool transfer)" — `rules/local_rules.xml`
- 스크린샷: ![T1105](../screenshots/T1105.png)
- 2차 원인은 대시보드 결과만으로 추정하지 않고, 관리자 권한으로 **Sysmon 원본 이벤트를 직접 내보내** 명령줄을 확인해 판정했다.

## 한계
- 3차 이후 오탐이 사라졌는지는 짧은 관찰(약 10분)만 했다. 장기 오탐률은 미측정.
- PowerShell 별칭 `wget`·`curl`(Invoke-WebRequest의 별칭), `Start-BitsTransfer`, `bitsadmin`, 인코딩된 명령 안의 다운로드는 못 잡는다
  → 보완 후보: Sysmon EventID 3(네트워크 연결)·11(파일 생성) 상관 분석, PowerShell 스크립트 블록 로깅(4104)

## 룰 보완 (2026-12-29)

| 문제 | 고친 것 |
|---|---|
| 다른 프로그램의 인자에 든 `curl https://` 글자를 잡음 | 100103에 실행 파일 조건(`certutil`·`curl`·`wget`·`powershell`·`pwsh`)을 더함 |
| `certutil /urlcache`, `pwsh`, `Invoke-RestMethod`(`irm`)를 놓침 | 100103의 정규식에 더함 |
| PowerShell로 `.ps1` 같은 스크립트를 받으면 기본 룰 92028이 먼저 걸려 100103까지 오지 못함 | 92028의 하위 룰 **100106**(L12)을 더함 |

[룰 시험](../audit/results/ruletest-20261229T044357Z.txt)을 통과한 뒤 서버에 반영하고 win11-target에서 [재현](../audit/results/m10-alerts-20261229T050637Z.txt)했다. `Invoke-WebRequest`로 `.ps1`을 받는 명령은 100106, `curl.exe`는 100103이 잡았고, `findstr`의 인자에 든 `curl https://` 글자에는 울리지 않았다. 내려받기는 VM 자신의 닫힌 포트로 시도해 실제로 받은 파일은 없다. `certutil`·`pwsh`·`irm`은 룰 시험으로만 확인했다. 실행 파일 이름을 바꾸거나 .NET `WebClient`로 받으면 여전히 놓친다.

## 완화책
- 이그레스(외부 통신) 필터링·프록시, 애플리케이션 허용목록, LOLBin(certutil 등) 사용 감시

## 배운 점
- 룰은 **실제 로그 형식**을 보고 써야 한다. 사람이 입력한 명령과 Sysmon이 기록한 명령줄은 다르다(따옴표·전체 경로·이스케이프).
- 문자열만 보는 룰은 **오탐**을 낸다. "누가 실행했는가(프로세스)"를 조건에 넣어야 한다.
- 미탐(놓침)과 오탐(잘못 잡음)을 둘 다 시험해야 룰을 믿을 수 있다.

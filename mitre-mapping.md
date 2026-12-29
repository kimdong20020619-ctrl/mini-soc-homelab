# MITRE ATT&CK 매핑

> 홈랩에서 재현·탐지한 기법 요약. `탐지` 열은 실제 Wazuh 알림 확인 후 ✅ 표기.
> T1110·T1070.004·T1053.003·T1105(Linux)는 2026-12-14 Atomic Red Team 표준 테스트로 재검증(→ `detections/atomic-revalidation-2026-12.md`). T1059.001은 2026-12-18 win11-target에서 재검증(→ `detections/T1059.001-powershell.md`).

| 시나리오 | Tactic | Technique | 탐지 | 완화 |
|---------|--------|:---:|:---:|------|
| SSH 브루트포스 | Credential Access | T1110 | ✅ 기본 룰 5710·5712 | fail2ban·키 인증 |
| PowerShell 실행 | Execution | T1059.001 | ✅ 기본 룰 92057(부모가 powershell) · 커스텀 룰 100101(부모가 cmd 등) | PS 로깅·AMSI |
| 스케줄 작업 | Persistence | T1053.005 | ✅ 커스텀 룰 100102 | 작업 감사 |
| cron 지속성 | Persistence | T1053.003 | ✅ 기본 룰 2833 (crontab 교체) · ⚠️ `/etc/cron.d` 추가는 FIM 554로 잡히나 정기 검사라 최대 12h 지연 | `/etc/cron.d` realtime FIM |
| 파일 삭제 | Defense Evasion | T1070.004 | ✅ FIM 기본 룰 553 | 원격 로그·FIM |
| 도구 반입 | Command and Control | T1105 | ✅ Windows: 커스텀 룰 100103(3차 튜닝, 2026-12-29 보완)·100106(PowerShell로 스크립트 받기) · ⚠️ Linux: 443 다운로드는 미탐, 차단 포트(8080)는 방화벽 룰 100110 | 이그레스 필터 |
| 웹 공격 요청 | Initial Access | T1190 | ✅ 커스텀 룰 100120 + 기본 31104·31106 | 입력 검증·WAF·출발지 제한(P4) |
| 웹셸 설치 | Persistence | T1505.003 | ✅ 커스텀 룰 100130 (FIM 554 하위) | 웹 루트 쓰기 권한 최소화·업로드 경로 실행 금지 |
| 웹 페이지 변조 | Impact | T1491.001 | ✅ FIM 기본 룰 550 (기본 매핑은 T1565.001) | 웹 루트 FIM·배포 기록 대조 |

## pcap 분석에서 관찰한 기법 (탐지 미구현)

> 위 표와 달리 홈랩에서 재현·탐지한 것이 아니라, 공개 pcap에서 관찰만 한 기법. 근거: `pcap-analysis/2026-02-28-easy-as-123.md` 7절

| 출처 | Tactic | Technique | pcap 근거 | 탐지 |
|---|---|:---:|---|---|
| MTA 2026-02-28 | Command and Control | T1219 (추정) | User-Agent `NetSupport Manager/1.3` | 미구현 — 네트워크 IDS 필요 |
| MTA 2026-02-28 | Command and Control | T1071.001 | C2 HTTP POST 264건, 60초 주기 | 미구현 |
| MTA 2026-02-28 | Command and Control | T1571 | 443 포트에 평문 HTTP | 미구현 |

## 참고
- [MITRE ATT&CK](https://attack.mitre.org/)
- 각 기법 상세: `detections/` 폴더

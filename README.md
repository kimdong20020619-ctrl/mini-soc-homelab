# Mini Security Homelab — 정보보안 담당자 실무 재현

격리된 가상 홈랩(업무망·관리망·방화벽)을 직접 구축하고, 정보보안 담당자 업무인
**취약점 점검과 조치 이행 관리 · 보안 솔루션 운영 · 로그 분석과 탐지 · 관리체계 점검 · 사고 분석**을 실제로 수행해 기록한 프로젝트.

> ⚠️ **격리 홈랩 전용.** 외부·타인 시스템 대상 실행 금지. 공격 재현은 탐지 검증용으로만 하고 표준 테스트(Atomic Red Team)를 쓴다. 표준 테스트가 없는 룰(방화벽 차단·웹 공격·웹셸)만 `detections/`에 적힌 무해한 명령을 쓴다.

## 이 레포가 보여 주는 것

| 담당자 업무 | 산출물 | 핵심 결과 |
|---|---|---|
| **취약점 점검·조치 이행** (주요정보통신기반시설 기준) | [`audit/server-audit-report.md`](audit/server-audit-report.md) — Unix 서버 | KISA 2026 Unix '상' 40개: 취약 8 → 0, 양호율 54% → 90% |
| | [`audit/pc-audit-report.md`](audit/pc-audit-report.md) — Windows 11 PC | KISA 2026 PC-01~18: 취약 6 → 0, 양호율 38% → 72%(담당자 판정 반영 100%, 3개 항목 조건부) |
| **보안 솔루션 운영·변경 관리** | [`firewall/`](firewall/) — OPNsense | 최소 권한 정책 10개, 시험 30건, 변경 절차 CHG-001~004, 암호화 백업과 복원 시험, 차단 로그 → SIEM |
| **로그 분석·탐지 정책** | [`detections/`](detections/) · [`mitre-mapping.md`](mitre-mapping.md) — Wazuh·Sysmon | 탐지 시나리오 7개, 커스텀 룰, ATT&CK 매핑. Atomic Red Team 표준 테스트로 재검증(Linux 5기법, Windows 1기법. T1053.005와 Windows T1105는 아직) |
| **관리체계 운영** (정책·지침, 위험평가, 인증 대응) | [`isms/`](isms/README.md) — ISMS 인증기준 80개 | 위험 36건 평가, 정책 1개·지침 6개, 자가점검(이행 4·부분 이행 57·미이행 15·해당 없음 4), 결함 72건 시정조치 계획 |
| **사고 분석** | [`pcap-analysis/`](pcap-analysis/) | 악성 트래픽(NetSupport RAT) 감염 호스트·C2·타임라인·IOC |

취약점 점검 보고서는 실제 진단 보고서 형식(현황 → 판정 → 위험 → 조치 → 이행 확인)이다. 조치한 뒤에는 기존 탐지가 유지되는지 공격을 재현해 확인했다.

**AI 활용과 검증 방식**: 점검·조치 스크립트는 AI가 작성했다. 판정은 그대로 믿지 않고 독립 대조(다른 방법으로 같은 사실 확인), 역변조(설정을 일부러 바꿔 판정이 뒤집히는지 확인), CIS 벤치마크 대조, 가이드 원문 대조, 외부 AI 교차 검토로 검증했다. 수동 판정과 조치 범위는 운영자가 정했다.

## 구성

```
[업무망 10.10.10.0/24]                          [관리망 192.168.56.0/24]
 target-web   Ubuntu 22.04 · nginx    .20 ─┐
 win11-target Windows 11 · Sysmon     .30 ─┼─ [OPNsense] ─┬─ Wazuh Server .10 (Manager+Indexer+Dashboard)
                                           │  .1 / .2     └─ 운영 노트북
                                       인터넷(업무망은 80·443만 허용)

 · 에이전트 → Wazuh 1514/tcp (방화벽 규칙 P9·P10만 허용)   · 방화벽 차단 로그 → Wazuh(syslog, 룰 100110)
```

## 기술 스택
VirtualBox · Ubuntu 22.04 · Windows 11 Enterprise(평가판) · **Wazuh 4.14** · Sysmon · **OPNsense 26.7** · Atomic Red Team · PowerShell·Bash(점검 스크립트)

## 진행 기록

- [x] 네트워크 구성 → `docs/01-setup.md` (2026-11-28)
- [x] Wazuh 서버 설치 — 4.14.11 All-in-One (2026-11-28)
- [x] Windows 에이전트 등록 — 호스트 노트북(Windows 11) Active, 로그온 실패(4625) 알림 확인 (2026-11-28)
- [x] 에이전트(Ubuntu 타깃·Windows 타깃 VM) 등록 — target-web(2026-12-02), win11-target(2026-12-18)
- [x] 업무망 Windows 타깃 win11-target → `docs/05-win11-target-setup.md` (Win11 Enterprise 평가판 26H2 + Sysmon 15.22 + 에이전트 `003`, 방화벽 CHG-003. 정상 이벤트는 Sysmon·서버 아카이브에 각각 도착하지만 경보는 일부만(4624 5건 중 2건, 정상 프로세스 19건 중 0건). Atomic T1059.001 재현: 실행·수집·경보 모두 확인 — cmd 이벤트는 92057, powershell 이벤트는 커스텀 100101(첫 발동) — 2026-12-18)
- [x] 업무망 웹 서버 target-web 에이전트 등록 — 그룹 `web-servers` (2026-12-02)
- [x] Sysmon 연동 — Sysmon 15.22 + SwiftOnSecurity 설정, 노트북 에이전트 수집 확인 (2026-11-29)
- [x] Atomic Red Team 설치 — target-web에 PowerShell 7.7.1 + Invoke-AtomicRedTeam 2.1.0, atomics master `a0e3f9bc` (2026-12-14)
- [x] Atomic Red Team 재검증 — Linux 기법 5개·테스트 7개를 9회 실행 → `detections/atomic-revalidation-2026-12.md` (즉시 탐지 6·지연 탐지 1·미탐 2, `/etc/cron.d` 지속성은 정기 FIM이라 최대 12h 지연 — 2026-12-14)
- [x] 서버 취약점 점검·조치 → `audit/server-audit-report.md` (KISA 2026년판 Unix '상' 40개, 읽기 전용 점검 스크립트 + 3단 검증(독립 대조 40/40·역변조 18/18·SCA 대조) + agy 교차 검토 3회(가짜 양호 등 스크립트 결함 수정, U-37 원문 대조, 테스트 152+18), 취약 8 → 0·양호율 54% → 90%, 조치 후 기존 탐지 4개 유지 확인 — 2026-12-15)
- [x] PC 취약점 점검·조치 → `audit/pc-audit-report.md` (KISA 2026년판 PC-01~18 전 항목, win11-target. 읽기 전용 점검 스크립트 + agy 교차 검토 7회(지적 44건) + 3단 검증(독립 대조 16/16·역변조 45경우 44 PASS·CIS 대조), 취약 6 → 0·양호율 38% → 72%(담당자 수동 판정 반영 100%, PC-10·11·17은 관리 절차 이행 기록이 짧아 조건부), 조치 후 T1059.001 탐지(92057·100101) 유지 확인, 보고서 agy 검토 3회 수렴 — 2026-12-20)
- [x] 탐지 시나리오 7개 → `detections/` (T1059.001 기본 룰 92057, T1053.005 커스텀 룰 100102, T1110 기본 룰 5712, T1105 커스텀 룰 100103 — 2026-11-29 / T1070.004 FIM 기본 룰 553 — 2026-11-30 / T1190 커스텀 룰 100120 — 2026-12-02 / T1505.003·T1491.001 FIM 커스텀 룰 100130·기본 550 — 2026-12-11. 처음엔 무해한 명령으로 재현했다. Atomic Red Team 표준 테스트 재검증은 T1110·T1070.004·T1105(Linux, 2026-12-14)와 T1059.001(Windows, 2026-12-18)만 했다. T1190·T1505.003·T1491.001은 쓸 수 있는 Linux 표준 테스트가 없고, T1053.005와 T1105의 Windows 룰 100103은 아직 하지 않았다)
- [x] MITRE 매핑 → `mitre-mapping.md` (9/9 — T1053.003 cron 지속성 추가 2026-12-14)
- [x] pcap 분석 보고서 → `pcap-analysis/2026-02-28-easy-as-123.md` (Malware Traffic Analysis 2026-02-28, NetSupport RAT — 감염 호스트 5문항 공식 답안과 일치, C2·타임라인·IOC·ATT&CK — 2026-12-12)
- [x] 방화벽 정책 운영(OPNsense) → `firewall/` (정책 10개·시험 30건·변경 절차 CHG-001·CHG-002·CHG-003(Windows 타깃 P10 추가, 12-18)·CHG-004(문서와 달랐던 허용 포트 정정, 12-24)·CHG-005(26.7.11 업데이트, 12-28), 설정 백업·복원 시험(12-24), 차단 로그 Wazuh 연동 룰 100110 — 2026-12-02, 구축 기록 `docs/03-firewall-setup.md`)
- [x] ISMS 관리체계 수립·자가점검 → `isms/README.md` (가상 조직 기준. 인증기준 80개: 이행 4·부분 이행 57·미이행 15·해당 없음 4, 결함 72건은 조치 68·위험 수용 4로 계획. 조치는 2027-01~03 예정 — 2026-12-24)

> 처음 구축할 때의 절차는 `docs/01-setup.md`, 현재 구성은 `docs/03`~`05`.

## 탐지 시나리오

| # | 기법 | ATT&CK | 파일 |
|:--:|------|:---:|------|
| 1 | SSH 브루트포스 | T1110 | `detections/T1110-ssh-bruteforce.md` |
| 2 | PowerShell 실행 | T1059.001 | `detections/T1059.001-powershell.md` |
| 3 | 스케줄 작업 지속성 | T1053.005 | `detections/T1053.005-scheduled-task.md` |
| 4 | 파일 삭제(흔적 제거) | T1070.004 | `detections/T1070.004-file-deletion.md` |
| 5 | 도구 반입 | T1105 | `detections/T1105-ingress-tool.md` |
| 6 | 웹 공격 요청 | T1190 | `detections/T1190-web-attack.md` |
| 7 | 웹셸 설치·웹 페이지 변조 | T1505.003 · T1491.001 | `detections/T1505.003-webshell-fim.md` |

## 설계 노트

- **왜 Wazuh**: 무료 오픈소스 SIEM으로 인덱서·대시보드·룰 엔진을 한 번에 실습할 수 있어, 담당자의 보안 이벤트 모니터링·탐지 정책 관리 업무와 가깝다.
- **왜 Atomic Red Team**: 익스플로잇을 직접 짜지 않고 MITRE ATT&CK에 매핑된 **표준 테스트**로 탐지를 검증한다(방어 중심).
- **왜 망을 나눴나**: 공격 재현 대상(업무망)과 관리·모니터링 구간(관리망, Host-Only)을 방화벽으로 분리한다. 업무망은 인터넷과 완전히 끊긴 것이 아니라 80·443만 나갈 수 있고, 나머지 외부 통신과 관리망으로의 이동은 차단·기록한다(에이전트 통신 1514 제외). Wazuh 서버와 운영 노트북은 방화벽을 거치지 않는 자체 인터넷 경로가 있다.
- **한계**: Wazuh 올인원은 RAM 요구가 커 저사양 호스트에서는 구동이 어렵다. 2026-07 RAM 8GB 노트북에서 막혔고, 2026-11 RAM 32GB 노트북에서 서버 VM 8GB로 구동했다.

## 구조
```
docs/          설치·설정 절차
firewall/      방화벽 정책·시험·변경 이력
detections/    기법별 탐지 리포트(실행 후 작성)
audit/         서버·PC 취약점 점검 보고서, 점검·조치 스크립트, 결과 원자료
pcap-analysis/ 악성 트래픽 분석 보고서
isms/          정보보호 관리체계(범위·위험평가·정책·지침·자가점검·시정조치 계획)
win11/         Windows 타깃 구축·이벤트 조회 스크립트
rules/         Wazuh 커스텀 룰 (local_rules.xml 스타터 포함 — 홈랩에서 튜닝)
wazuh/         에이전트 그룹 설정 (agent-groups/web-servers/agent.conf)
screenshots/   대시보드 캡처
mitre-mapping.md
```

> `rules/local_rules.xml` 은 커스텀 룰 모음이다(100101~100105 기법별 출발점, 100110 방화벽 차단 로그, 100120 웹 공격 요청, 100130 웹셸 설치. 100104·100105는 주석 처리한 미적용 초안). 서버 `/var/ossec/etc/rules/`에 반영 후
> `systemctl restart wazuh-manager`. 실제 로그 필드를 보며 튜닝한다.

## 배운 점 / 트러블슈팅
1단계(서버·에이전트) 기록과 트러블슈팅은 [`docs/02-stage1-log.md`](docs/02-stage1-log.md).

## 참고
[Wazuh 문서](https://documentation.wazuh.com/current/) · [Atomic Red Team](https://www.atomicredteam.io/) · [MITRE ATT&CK](https://attack.mitre.org/)

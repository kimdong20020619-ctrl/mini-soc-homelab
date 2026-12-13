# 설계 — Atomic Red Team으로 Linux 탐지 재검증 (2026-12-13)

## 1. 목적

- 지금 탐지 문서들은 "무해한 명령으로 재현"했다. 이를 **공개 표준 테스트(Atomic Red Team)** 결과로 바꿔, 탐지 주장을 다른 사람이 같은 테스트로 확인할 수 있게 한다.
- 사용자가 이 과정으로 공부한다. 그래서 테스트마다 **실행 전에 예측을 적고**, 실행 후 실제 결과와 비교한다(사후 끼워 맞추기 방지).
- 로드맵 근거: `study-roadmap/docs/security-skill-roadmap.md` 3절 12~2월 "Atomic Red Team으로 기존 Ubuntu 시나리오 재검증, 새 VM은 늘리지 않는다".

## 2. 목표 / 비목표 / 실패 조건

| 구분 | 내용 |
|---|---|
| 목표 | target-web(Ubuntu 22.04.5)에서 Atomic 테스트 7건 실행 → Wazuh 경보 여부를 규칙 ID·시각으로 기록 → 탐지 문서 갱신 |
| 목표 | 경보가 안 난 테스트는 **미탐으로 그대로 기록**하고 원인(수집 안 함 / 룰 없음 / 주기 검사)을 구분 |
| 비목표 | Windows 시나리오 4개(T1059.001·T1053.005·T1105·T1070.004 Windows판) — 로드맵상 Windows 타깃 VM은 3~6월 |
| 비목표 | 미탐을 메우는 새 룰 작성 — 결과를 보고 다음 작업으로 따로 정한다 |
| 실패 조건 | 실행 기록 없이 "탐지됨"이라고 쓰는 것, 예측을 실행 뒤에 쓰는 것, 정리(cleanup)를 안 해 흔적이 남는 것 |

## 3. 확인된 사실 (2026-12-13)

| 사실 | 근거 |
|---|---|
| T1190 Atomic 테스트 없음 | `atomics/T1190/T1190.yaml` HTTP 404 |
| T1505.003 Linux 테스트 없음 | Atomic Linux 인덱스에 "CONTRIBUTE A TEST" |
| target-web은 인터넷 53·80·443만 나감 | `firewall/policy.md` C5(허용)·C6(나머지 차단, 로그) |
| target-web 그룹 설정은 nginx 로그 + `/var/www/html` 실시간 FIM | `wazuh/agent-groups/web-servers/agent.conf` |
| 기본 테스트 경로는 대부분 `/tmp` — 지금 FIM 감시 밖 | 각 YAML의 input_arguments 기본값 |

미확인(1단계에서 VM에서 확인): 에이전트 기본 `ossec.conf`가 `/var/log/auth.log`·syslog를 수집하는지, `/etc` FIM 주기, OPNsense 차단 로그 → Wazuh 룰 100110이 지금 동작하는지.

## 4. 방법 (검토한 안)

| 안 | 내용 | 판단 |
|---|---|---|
| **A. Invoke-AtomicRedTeam (채택)** | target-web에 pwsh + 공식 실행 모듈 설치, `-ShowDetails`→`-CheckPrereqs`→실행→`-Cleanup` | 입력값·사전 조건·정리를 공식 절차대로 처리하고, **실행 기록 CSV(시각 포함)**가 남아 증거가 된다. "Atomic으로 재검증했다"는 주장과 정확히 맞는다 |
| B. YAML 명령을 직접 복사 실행 | 설치 없음 | 복사 실수 가능, 실행 시각 기록을 따로 만들어야 함. 정확도 우선이라 탈락 |
| C. 노트북(Windows)에서 실행 | — | 호스트 오염 위험, 로드맵 범위 밖. 탈락 |

공부 효과는 A에서도 유지한다: 실행 전에 `-ShowDetails` 출력(실제로 돌 명령)을 문서에 옮겨 적고 읽은 뒤 실행한다.

## 5. 테스트 목록

| # | 기법 | Atomic 테스트 (GUID 앞 8자리) | 실행 방식 | 기대하는 탐지 수단 |
|:-:|---|---|---|---|
| 1 | T1110.004 | SSH Credential Stuffing From Linux (4f08197a) | 기본값 — target-web 자기 sshd(`localhost`) | auth.log 수집 시 sshd 인증 실패 룰 |
| 2 | T1110.001 | SUDO Brute Force - Debian (ba1bf0b6) | 기본값. sudo 그룹 사용자 `art`를 만들므로 정리 후 `id art` 실패까지 확인 | sudo 인증 실패 룰 |
| 3 | T1070.004 | Delete a single file (562d737f) | ① 기본값(`/tmp`) ② 경로를 `/var/www/html/atomic-t1070/`로 바꿔 한 번 더 | ① 미탐 예상 ② FIM 삭제(553) |
| 4 | T1070.004 | Overwrite and delete with shred (039b4b10) | 경로를 `/var/www/html/atomic-shred.txt`로 | FIM 변경·삭제 |
| 5 | T1053.003 | Add script to /etc/cron.d (078e69eb) | 기본값 | `/etc` FIM(주기 검사 — 즉시 안 날 수 있음), cron 로그 |
| 6 | T1053.003 | Replace crontab with referenced file (435057fb) | 기본값 | syslog의 crontab 변경 로그 |
| 7 | T1105 | Linux Download File and Run (bdc373c5) | ① 기본 URL(GitHub, 443 허용) ② URL을 허용 안 된 포트(8080)로 | ① 미탐 예상(auditd 없음) ② OPNsense 차단 로그 → 룰 100110 |

- "예상"은 전부 예측이다. 실제 결과로 덮어쓰지 않고 나란히 적는다.
- 3①·7①처럼 **미탐이 예상되는 기본값 실행도 일부러 한다.** 기본 설정으로 무엇을 못 보는지가 이번 결과물의 핵심이다.

## 6. 안전·재현 조건

- 시작 전 target-web 스냅샷 `before-atomic` → 모든 테스트와 정리 후 **기록을 노트북으로 옮긴 다음** 복원(pwsh·Atomic 폴더·남은 흔적 제거).
- 테스트는 한 번에 하나. 각 테스트 뒤 1~2분 두고 Wazuh 검색(`agent.name:target-web`, 실행 시각 ±2분)으로 확인.
- Atomic 버전 기록: 내려받은 atomics의 날짜와 GitHub `master` 커밋 해시. 테스트는 GUID로 식별.
- 2번은 약한 비밀번호의 sudo 사용자를 잠깐 만든다. target-web은 관리PC에서만 SSH가 열려 있어(L3) 노출은 없지만, 정리 직후 `id art`로 삭제를 확인한다.
- 공개 레포에는 실행 기록 CSV·명령·경보 요약만 올린다. 내려받은 스크립트 원본은 올리지 않는다(출처 URL만).

## 7. 결과물

| 파일 | 내용 |
|---|---|
| `detections/atomic-revalidation-2026-12.md` (신규) | 테스트 7건 표: 예측 / 실행 시각 / 실제 경보(룰 ID) / 판정(탐지·미탐·부분) / 미탐 원인 |
| `detections/T1110-ssh-bruteforce.md` | "Atomic 재검증" 절 추가 (대상이 서버 → target-web 에이전트로 바뀐 점 명시) |
| `detections/T1190-web-attack.md`, `T1505.003-webshell-fim.md` | "Atomic Linux 테스트 없음(2026-12-13 확인)" 한 줄 |
| `README.md` | 체크리스트 "Atomic Red Team 설치" 갱신 |
| `mitre-mapping.md` | T1070.004·T1053.003·T1105 Linux 결과 반영(새 행 여부는 결과 보고 결정) |

## 8. 빌더에게 맡기는 것

- pwsh 설치 방법(Microsoft 저장소 vs snap) — Ubuntu 22.04 공식 문서 기준으로 고른다.
- 테스트 사이 대기 시간, Wazuh 검색 쿼리 세부.
- 1단계 확인 결과 auth.log를 수집하지 않으면 1·2번은 "수집 안 함 → 미탐"으로 기록하고 그대로 진행(설정 변경은 하지 않음 — 비목표).

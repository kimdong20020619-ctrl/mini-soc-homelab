# target-web 서버 취약점 점검·조치 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** KISA 2026년판 Unix '상' 40개 항목으로 target-web을 점검하는 읽기 전용 bash 스크립트를 만들고, 판정을 독립 방법으로 검증한 뒤 조치·재점검·탐지 재시험까지 마쳐 점검·조치 보고서를 쓴다.

**Architecture:** 노트북의 `audit/run-audit.ps1`이 `audit/kisa-u-audit.sh`를 base64로 실어 `ssh -t`로 보내고, target-web에서는 `sudo bash -s`로 표준입력의 스크립트를 실행한다(sudo 비밀번호는 사용자가 tty에 입력). 결과는 표준출력으로만 돌아와 노트북의 `audit/results/`에 저장된다. 스크립트는 항목마다 `check_UNN` 함수 1개, 모든 판정은 `emit` 하나로 출력한다.

**Tech Stack:** bash 5(Ubuntu 22.04 기본), coreutils·findutils·iproute2(`ss`)·systemd·openssh(`sshd -T`), PowerShell 5.1(노트북), VirtualBox(오프라인 스냅샷). 새 패키지 설치 없음.

**Spec:** `docs/superpowers/specs/2026-12-14-server-audit-design.md`

## Global Constraints

- 범위: KISA 2026년판 Unix '상' 40개 — U-01~06, U-14~28, U-34~47, U-49, U-50, U-59, U-61, U-64
- 판정 값은 정확히 5개: `양호` `취약` `수동확인` `해당없음` `점검불가`
- 명령 실패·빈 출력은 `점검불가`(fail-closed). 어떤 경로로도 기본값이 `양호`가 되면 안 된다
- 읽기 전용 금지 목록: 파일 쓰기·임시 파일 생성, 서비스 시작·재시작, 패키지 설치, `apt update`, 능동 네트워크 프로빙(`nc`·`curl`·`ssh`로 자기 포트), `/proc/modules` 확인 없는 방화벽 조회
- 스크립트 결과는 표준출력으로만. target-web에 결과 파일을 만들지 않는다
- 스냅샷은 VM을 끈 상태에서만(라이브 스냅샷은 target-web에서 41분 멈춤 이력)
- 임시 NOPASSWD 쓰지 않음 — sudo는 사용자가 tty에서 입력
- 가이드 문장 장문 인용 금지. 항목명·판단 기준 요약 + 원문 쪽 번호. PDF(`D:\homelab\KISA\`)는 레포에 넣지 않음
- 조치 완료 조건: T1110(5710·5712)·웹 공격(100120)·웹셸 FIM(100130)·방화벽 차단(100110) 4개를 실제 재현해 경보 확인
- 양호율 계산에서 `해당없음`은 분모 제외. `수동확인`의 최종 판정은 사용자
- 위험 수용은 ① 웹 서비스 운영 필요 ② 기존 탐지 유지 필요 — 두 경우만, 사유·대체 통제 기록
- 커밋·푸시는 사용자. 각 Task 끝에 GitHub Desktop Summary 한 줄 제공
- 파일 인코딩 UTF-8(BOM 없음), `.sh`는 LF 줄끝

## Review Focus

1. **fail-open 회귀**: 점검 대상 파일이 없거나 권한 거부일 때 `양호`로 떨어지는 항목 → Task 2 `t_missing_file_is_unknown`, Task 3~5 각 항목의 `*_missing` 케이스로 고정
2. **설정 파일 vs 유효값 괴리**: `sshd_config.d/` drop-in, `pam.d/common-*` include를 놓쳐 가짜 양호 → Task 3 U-01은 `sshd -T` 결과를 1차 근거로, Task 6 독립 대조에서 파일 직접 열람으로 반대 방향 확인
3. **base64 실행 경로의 줄끝·인코딩**: CRLF가 섞이면 bash가 `$'\r'` 오류 → Task 2 `t_runner_crlf` (CRLF 섞인 스크립트를 runner가 거부 또는 정규화)
4. **'해당없음' 오판**: 패키지는 없는데 소켓 활성화(`*.socket`)·inetd로 떠 있는 서비스 → Task 5 서비스 판정은 `dpkg -l` + `systemctl list-unit-files` + `ss -tulpn` 세 근거 중 하나라도 있으면 `해당없음` 금지
5. **조치가 탐지를 조용히 깨뜨림**: 조치 후 경보 대신 무경보 → Task 9에서 4개 시나리오 전부 재현, 경보 ID·시각 기록 없이는 Task 완료 불가

---

## 파일 구조

| 파일 | 책임 |
|---|---|
| `audit/kisa-u-audit.sh` | 점검 본체. `emit`·`probe` 헬퍼 + `check_UNN` 40개 + 인자 처리(`--only`, `--format text\|csv`) |
| `audit/run-audit.ps1` | 노트북 실행기. 스크립트 LF 확인 → base64 → `ssh -t` → 결과를 `audit/results/<label>-<UTC>.txt` 저장 |
| `audit/tests/run-tests.sh` | 픽스처 테스트. `AUDIT_ROOT`를 임시 디렉터리로 바꿔 파일·설정 항목을 검증(target-web `/tmp` 아래 `mktemp -d`에서 실행 후 삭제 — 점검 실행과 분리된 시험 단계) |
| `audit/applicability.md` | '상' 40개 적용성 분류표(원문 쪽 번호·판단 기준 요약·분류·근거 명령) |
| `audit/verification.md` | 1단 독립 대조표, 2단 역변조 시험 기록, 3단 SCA 대조 |
| `audit/results/*.txt` | 조치 전·후 점검 결과(원본 그대로) |
| `audit/server-audit-report.md` | 최종 보고서 |

### 스크립트 인터페이스 (모든 Task 공통)

- `AUDIT_ROOT` (환경변수, 기본 빈 문자열): 모든 파일 경로 앞에 붙는다. 테스트만 이 값을 바꾼다
- `emit <ID> <판정> <근거>` → 출력 한 줄. text: `U-01 | 양호 | PermitRootLogin no (sshd -T)` / csv: `"U-01","양호","…"`. 판정이 5개 값 밖이면 `점검불가`로 바꾸고 근거에 `invalid-verdict` 덧붙임
- `probe <명령…>` → 명령 실행, 종료코드≠0 또는 출력이 비면 비0 반환(호출한 check가 `점검불가` emit)
- `check_UNN` → 인자 없음, 정확히 한 번 `emit` 호출
- 마지막 줄: `SUMMARY | 양호=N 취약=N 수동확인=N 해당없음=N 점검불가=N | 양호율=N%`(분모 = 전체 − 해당없음)

---

### Task 1: 환경 확인과 적용성 분류 게이트

**Files:**
- Create: `audit/applicability.md`

**Interfaces:**
- Produces: 40개 항목별 분류(`자동`/`수동`/`해당없음 후보`), 원문 쪽 번호, 판단 기준 요약 — Task 3~5가 이 표를 기준으로 판정 로직을 짠다

- [ ] VM을 하나씩 기동(fw-opnsense → wazuh-server → target-web). 확인: `ssh … dongwoo@10.10.10.20 hostname` = `target-web`, 에이전트 `active`
- [ ] Wazuh SCA 동작 확인: target-web `/var/ossec/etc/ossec.conf`의 `<sca>` `enabled` 값(사용자 sudo), 대시보드 또는 서버 API에서 agent 002의 SCA 정책명·마지막 스캔 시각. 결과를 `verification.md` 3단 머리에 기록(미동작이면 "3단 대조 불가"로 적고 넘어감)
- [ ] 원문 각 항목 쪽(아래)에서 판단 기준(양호/취약 조건)을 1~2줄로 요약해 표 작성 — 쪽: U-01 p12 · U-02 p15 · U-03 p21 · U-04 p25 · U-05 p27 · U-06 p29 · U-14 p39 · U-15 p40 · U-16 p41 · U-17 p42 · U-18 p44 · U-19 p45 · U-20 p46 · U-21 p48 · U-22 p49 · U-23 p50 · U-24 p51 · U-25 p52 · U-26 p53 · U-27 p54 · U-28 p56 · U-34 p68 · U-35 p70 · U-36 p77 · U-37 p80 · U-38 p83 · U-39 p86 · U-40 p89 · U-41 p93 · U-42 p96 · U-43 p99 · U-44 p102 · U-45 p105 · U-46 p111 · U-47 p113 · U-49 p118 · U-50 p121 · U-59 p143 · U-61 p148 · U-64 p160
- [ ] target-web 읽기 명령(`dpkg -l`, `systemctl list-unit-files --state=enabled`, `ss -tulpn`, `ls /etc/xinetd.d /etc/inetd.conf`)으로 서비스 존재 여부 수집 → 각 항목 분류
- [ ] 게이트 판정: `자동`+`수동` 합이 10 미만이면 **멈추고 사용자에게** '중' 항목 추가 여부를 묻는다. 10 이상이면 계속
- 확인: 표 40행, 모든 행에 쪽 번호·분류·근거 명령 존재
- Summary: `KISA 2026 Unix '상' 40개 적용성 분류표 작성(target-web)`

### Task 2: 스크립트 뼈대·실행기·테스트 하네스

**Files:**
- Create: `audit/kisa-u-audit.sh`, `audit/run-audit.ps1`, `audit/tests/run-tests.sh`, `.gitattributes`(없으면 생성, `*.sh text eol=lf`)

**Interfaces:**
- Produces: `emit`, `probe`, `AUDIT_ROOT`, `--only`, `--format`, SUMMARY 줄 — 위 "스크립트 인터페이스" 그대로

- [ ] **실패 테스트 작성** (`audit/tests/run-tests.sh`, 각 테스트는 `t_*` 함수, 마지막에 `PASS n / FAIL n`, 실패 1개라도 있으면 종료코드 1):
  - `t_emit_format`: `emit U-01 양호 x` → `U-01 | 양호 | x`
  - `t_emit_rejects_bad_verdict`: `emit U-01 좋음 x` → 판정 `점검불가`, 근거에 `invalid-verdict`
  - `t_missing_file_is_unknown`: `AUDIT_ROOT`에 파일이 없는 상태에서 파일 기반 더미 check → `점검불가`
  - `t_only_filter`: `--only U-01` → 출력 줄이 U-01 1줄 + SUMMARY
  - `t_summary_excludes_na`: 양호1·취약1·해당없음2 → `양호율=50%`
  - `t_csv_format`: `--format csv` → `"U-01","양호","x"`
- [ ] 실행: target-web에서 `mktemp -d` 안으로 복사해 `bash run-tests.sh` (노트북에서 `ssh … 'd=$(mktemp -d); cat > $d/t.sh; …; rm -rf $d'` 형태로 표준입력 전달). Expected: FAIL(함수 없음)
- [ ] `kisa-u-audit.sh`에 헬퍼·인자 처리 구현, check 함수 0개 상태. `set -u`, `set -o pipefail`(`-e`는 쓰지 않음 — 한 항목 실패가 전체를 멈추면 안 됨)
- [ ] 다시 실행 → `PASS 6 / FAIL 0`
- [ ] `run-audit.ps1 -Label <이름> [-Only U-01,...] [-Format text|csv]`: 스크립트에 CR(`\r`)이 있으면 중단(메시지 출력), base64 → `ssh -t -i $HOME\.ssh\homelab_ed25519 dongwoo@10.10.10.20 "echo <b64> | base64 -d | sudo bash -s -- <args>"` → 출력의 CR 제거 후 `audit/results/<Label>-<yyyyMMddTHHmmssZ>.txt`(UTF-8 BOM 없음) 저장
- [ ] `t_runner_crlf`(수동 시험): CRLF로 바꾼 사본으로 runner 실행 → 중단 메시지 확인 후 사본 삭제
- [ ] 실제 경로 시험: `run-audit.ps1 -Label smoke` → SUMMARY 한 줄만 있는 파일 생성. 명령 길이가 Windows 한도(32,767자)를 넘는지 확인 — 최종 스크립트 크기 기준 base64 길이 기록. 넘으면 **멈추고** 대안(홈 디렉터리 임시 배치 후 삭제)을 사용자와 정함
- Summary: `서버 점검 스크립트 뼈대(fail-closed 판정·실행기·테스트 6개)`

### Task 3: 계정 관리 U-01~U-06

**Files:** Modify `audit/kisa-u-audit.sh`, `audit/tests/run-tests.sh`

**Interfaces:**
- Consumes: `emit`, `probe`, `AUDIT_ROOT`
- Produces: `check_U01` … `check_U06`

- [ ] 항목마다 픽스처 테스트 3개(양호·취약·파일없음→점검불가)를 먼저 작성. 판단 기준은 `applicability.md` 요약을 그대로 따른다. 특이 사항:
  - U-01: 1차 근거 `sshd -T`의 `permitrootlogin`. 픽스처 테스트용으로 `AUDIT_ROOT` 설정 시에는 `sshd_config` + `sshd_config.d/*.conf`를 읽는 경로 사용(뒤에 나온 값이 아니라 **처음 나온 값이 이김** — sshd 규칙) — `t_U01_dropin_first_wins`
  - U-02·U-03: `/etc/security/pwquality.conf`·`/etc/pam.d/common-password`·`common-auth`(faillock) — include 따라가기, 값이 여러 곳이면 근거에 모두 표기
  - U-05: `/etc/passwd` UID 0이 root만
  - U-06: `su` 제한(`pam_wheel` 또는 `/bin/su` 권한·그룹) — 원문 기준 요약대로
- [ ] 실패 확인 → 구현 → `PASS` 전부
- [ ] target-web 실측: `run-audit.ps1 -Label t3 -Only U-01,U-02,U-03,U-04,U-05,U-06` → 6줄 모두 `점검불가` 아님(점검불가면 원인 기록)
- Summary: `점검 스크립트 계정 관리 U-01~06`

### Task 4: 파일·디렉터리 권한 U-14~U-27

**Files:** Modify `audit/kisa-u-audit.sh`, `audit/tests/run-tests.sh`

**Interfaces:** Produces `check_U14` … `check_U27`

- [ ] 픽스처 테스트 먼저(항목당 양호·취약·없음). 단일 파일 소유자·권한 항목(U-16·18·19·20·21·22)은 공통 헬퍼 `file_mode_check <ID> <경로> <소유자> <최대권한8진수>` 하나로 — `t_file_mode_*` 4개(정확히 같음=양호, 더 넓음=취약, 소유자 다름=취약, 없음=항목별로 원문 기준(`/etc/(x)inetd.conf` 없음은 `해당없음`, `/etc/passwd` 없음은 `점검불가`))
- [ ] 전수 검색 항목(U-15 소유자 없는 파일, U-23 SUID/SGID, U-25 world-writable, U-26 /dev 일반 파일): `find`에 `-xdev`, `/proc`·`/sys`·`/run` 제외. 결과가 많으면 근거에 개수 + 앞 5개. 기준 목록과 비교가 필요한 항목(예: U-23 SUID·SGID — 정상 바이너리 판단)은 Task 1 요약에서 자동 판정이 불가하다고 분류됐으면 `수동확인` + 목록
- [ ] 실패 확인 → 구현 → PASS → target-web 실측(14줄, 점검불가 0 또는 원인 기록). 전수 검색 실행 시간 기록(1분 넘으면 근거에 표기)
- Summary: `점검 스크립트 파일·디렉터리 권한 U-14~27`

### Task 5: 서비스·패치 U-28, U-34~47, U-49, U-50, U-59, U-61, U-64

**Files:** Modify `audit/kisa-u-audit.sh`, `audit/tests/run-tests.sh`

**Interfaces:** Produces 나머지 `check_UNN` 20개, 헬퍼 `svc_present <이름…>`(근거 문자열 출력, 셋 중 하나라도 있으면 0 반환)

- [ ] `svc_present`: `dpkg-query -W` + `systemctl list-unit-files`(서비스·소켓) + `ss -tulpn` 포트 — 테스트 `t_svc_socket_only_is_present`(소켓만 있어도 존재로 판정, 픽스처는 함수 주입으로)
- [ ] 서비스 없음 → `해당없음` + 세 근거를 근거 칸에 모두 기록. 있으면 원문 기준으로 판정
- [ ] U-28: tcp_wrappers 파일 + `ufw status`(`/proc/modules`에 nf 모듈 로드 확인 후) → 원문 기준
- [ ] U-64: `apt list --upgradable 2>/dev/null`(캐시만, `apt update` 금지) + 마지막 업데이트 시각(`/var/lib/apt/periodic/update-success-stamp` 또는 `dpkg.log`) → 원문 기준(보안 업데이트 대기 개수 근거)
- [ ] 실패 확인 → 구현 → PASS → 40개 전체 실측: `run-audit.ps1 -Label before` → `audit/results/before-*.txt`, 40줄 + SUMMARY
- Summary: `점검 스크립트 서비스·패치 항목 완료, 조치 전 점검 결과`

### Task 6: 1단 독립 대조 + 3단 SCA 대조

**Files:** Create `audit/verification.md`

- [ ] 40개 각각, 스크립트와 **다른 방법**으로 확인한 명령과 출력 요약, 일치 여부를 표로. 대조 수단 예: U-01 `grep -ri permitrootlogin /etc/ssh/` 직접 열람 / 권한 항목 `ls -l`·`getfacl` / 서비스 `systemctl status`·`ls /lib/systemd/system | grep` / U-64 `grep " upgrade " /var/log/dpkg.log | tail`
- [ ] 사용자 몫: 이 표의 확인 명령을 **사용자가 직접 실행**해 결과 칸을 채운다(정보보안기사 공부 겸). `수동확인` 항목의 최종 판정도 여기서 사용자가 확정
- [ ] 불일치가 있으면 스크립트 수정 → 해당 테스트 추가 → 재실측. 완료 조건: 불일치 0
- [ ] 3단: SCA가 동작하면 같은 주제(SSH root 로그인, 비밀번호 정책, 파일 권한 등) 항목만 대조표. 다르면 "기준 차이/스크립트 오류" 구분
- Summary: `점검 결과 독립 대조(불일치 0)와 SCA 비교`

### Task 7: 2단 역변조 시험

**Files:** Modify `audit/verification.md`

- [ ] target-web 종료 → 오프라인 스냅샷 `before-tamper` → 기동
- [ ] 유형별 1개씩(사용자 sudo로 변경): 파일 권한(`/etc/passwd` 666) · 설정값(sshd drop-in `00-tamper.conf`에 `PermitRootLogin yes` — 처음 나온 값이 이기므로 이름이 가장 앞서야 함 — + `systemctl reload ssh`) · 서비스(취약 서비스 소켓 1개 enable — 원문 해당 항목 중 패키지 없이 가능한 것, 없으면 `/etc/xinetd.d` 더미 파일로 U-20) · 계정(UID 0 계정 추가)
- [ ] 각 변경 후 해당 항목만 `-Only` 실행 → `양호→취약` 확인, 되돌린 뒤 → `취약→양호` 확인
- [ ] fail-closed 실측: 점검 대상 1개를 읽을 수 없게(예: 해당 파일 임시 이동) → `점검불가` 확인
- [ ] target-web 종료 → `before-tamper` 복원 → 기동 → `run-audit.ps1 -Label after-restore` 결과가 `before`와 같음 확인(diff)
- Summary: `점검 스크립트 역변조 시험(유형 4종 + fail-closed)`

### Task 8: 조치와 재점검

**Files:** Create `audit/hardening-log.md`(조치 명령·시각·대상 항목), 결과 `audit/results/after-*.txt`

- [ ] target-web 종료 → 오프라인 스냅샷 `before-hardening` → 기동
- [ ] 취약 항목별 조치. 각 조치 직전 UTC 시각 기록(FIM 550 노이즈 구분용). 미리 알려진 충돌(설계 5절) 확인:
  - SSH 조치는 키 접속 유지 확인 후 진행(별도 세션 하나를 열어 둔 채로 reload)
  - U-28 호스트 방화벽: 인바운드만, `192.168.56.10:1514/tcp`(에이전트→서버, 아웃바운드)는 건드리지 않음. 조치 후 `wazuh-agent` 연결 상태 확인
  - nginx 로그 권한 변경 시 에이전트가 계속 읽는지(조치 후 웹 요청 1건 → `alerts.json`/아카이브 수신) 확인
- [ ] 위험 수용 항목은 사유(①/②)와 대체 통제를 `hardening-log.md`에
- [ ] `run-audit.ps1 -Label after` → 조치 전후 비교표
- Summary: `target-web 취약 항목 조치·재점검`

### Task 9: 기존 탐지 4개 재시험

**Files:** Modify `audit/hardening-log.md`(탐지 영향 절)

- [ ] T1110: 노트북 → target-web 없는 계정 SSH 실패 10회 → 5710·5712 경보(시각·ID)
- [ ] 웹 공격: 기존 `detections/T1190-web-attack.md` 재현 요청 → 100120
- [ ] 웹셸 FIM: `detections/T1505.003-webshell-fim.md` 재현 → 100130, 정리
- [ ] 방화벽: `curl -m 5 http://example.com:8080` → 100110
- [ ] 경보 조회는 서버 `alerts.json`(사용자 sudo) 또는 대시보드. 4개 중 하나라도 안 나오면 원인 확인 → 조치 되돌리기 또는 위험 수용 결정을 **사용자와** 정함
- Summary: `조치 후 기존 탐지 4개 재시험`

### Task 10: 보고서·README·정리

**Files:** Create `audit/server-audit-report.md`; Modify `README.md`

- [ ] 보고서 구성: 점검 개요(대상·기준·범위·일정·방법) → 결과 요약(조치 전후 판정 수·양호율) → 항목별 결과표(ID·항목·판정 전/후·근거·원문 쪽) → 조치 내역 → 위험 수용·잔여 위험 → 탐지 영향(Task 9) → 검증 방법(3단) → 배운 점
- [ ] 공개 전 점검: 비밀번호·키·외부 IP 디팽, 가이드 장문 인용 없음
- [ ] README 체크리스트 1줄
- [ ] VM 종료. target-web은 조치 상태 유지(복원하지 않음 — 이후 Windows 11 작업과 무관). `before-hardening` 스냅샷은 남겨 둠
- [ ] 사용자에게 커밋 대상 목록 + GitHub Desktop Summary
- Summary: `target-web 서버 취약점 점검·조치 보고서(KISA 2026 Unix 상 40개)`

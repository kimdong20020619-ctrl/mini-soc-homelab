# 업무망 웹 서버 에이전트·웹 감시 (CHG-002) 실행 계획

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** target-web에 Wazuh 에이전트(그룹 `web-servers`)를 등록하고, 방화벽 변경 CHG-002를 운영 절차로 처리한 뒤, 웹 공격 요청(A)과 웹 폴더 변조(B)를 탐지해 문서로 남긴다.

**Architecture:** 업무망 → Wazuh 1514는 상시 규칙 P9, 1515는 등록 동안만 임시 규칙. 에이전트 설정은 서버 그룹 `agent.conf`로 내려보낸다(nginx 로그 2개 + `/var/www/html` 실시간 FIM). 탐지는 Wazuh 기본 룰을 우선 쓰고, 안 잡히는 것만 최소 커스텀 룰.

**Tech Stack:** OPNsense 26.7 API(Playwright 세션) · Wazuh 4.14.11 서버 API(대시보드 `/api/request` 경유) · wazuh-agent 4.14.11 (Ubuntu 22.04) · nginx · curl · VBoxManage

**Spec:** `docs/superpowers/specs/2026-12-02-web-agent-monitoring-design.md`

## Global Constraints
- 에이전트 버전 **4.14.11** 고정(서버와 동일). 패키지는 받기 직전 파일명·출처·크기를 알리고 허락받는다.
- 업무망 → 관리망 허용은 `TARGET_WEB(10.10.10.20) → WAZUH_SRV(192.168.56.10)` TCP **1514**(상시, 로그 끔)와 **1515**(임시, 로그 켬)뿐. 둘 다 P8(sequence 811)보다 앞.
- 방화벽·target 변경 전 VM 스냅샷.
- target의 sudo 명령은 사용자가 입력한다(비밀번호 불필요 설정이면 예외). 비밀번호를 대화·레포에 남기지 않는다.
- B는 실행 코드 없는 파일만 쓰고, 시험 후 `index.html`을 원본과 같은 해시로 되돌린다.
- 그룹명 `web-servers`, 별칭 `WAZUH_SRV`, 에이전트 이름 `target-web`, 정책 번호 P9.
- 커밋·푸시는 사용자. AI는 스테이징 + GitHub Desktop Summary 한 줄.
- VM 3개 동시 기동 중 호스트가 꺼지면 작업을 멈추고 `C:\Windows\MEMORY.DMP` 분석부터 한다.

## Review Focus
1. 1515 회수 뒤에도 에이전트가 Active를 유지해야 한다(이벤트는 1514만 씀) → Task 4 Step 3.
2. FIM이 실시간이 아니면(기본은 12시간 주기) B 알림이 안 온다 → Task 6 Step 3에서 1분 안 알림으로 판정.
3. curl이 `../`를 정규화하면 경로 조작 요청이 로그에 안 남는다 → Task 5 Step 2 `--path-as-is`, access.log에 `../` 문자열 확인.
4. 그룹 설정이 에이전트에 실제로 병합됐는지(서버 파일만 있고 적용 안 됨) → Task 3 Step 4 에이전트 설정 API로 확인.
5. B 시험 뒤 웹 페이지가 원래대로 돌아와야 한다 → Task 6 Step 5 sha256 비교.

---

### Task 1: 사전 점검·스냅샷
**Files:** 없음 (결과는 Task 7 문서에 반영)
- [ ] fw-opnsense·target-web 기동(wazuh-server는 실행 중). 노트북에서 `Test-NetConnection 192.168.56.2 -Port 443`, `ssh dongwoo@10.10.10.20 hostname` 성공.
- [ ] Wazuh 서버 `ss -ltn`에 `:1514`·`:1515` LISTEN 확인(soc, sudo 불필요).
- [ ] target `sudo -n true` 결과로 sudo 비밀번호 필요 여부 확정 → Task 4·6 실행 주체 결정.
- [ ] 스냅샷: `VBoxManage snapshot fw-opnsense take before-CHG-002`, `... target-web take before-wazuh-agent`. `snapshot list`에 각 1줄.

### Task 2: CHG-002 적용 (P9 + 임시 1515)
**Files:** Modify `firewall/change-log.md`(CHG-002 요청·검토·적용 절)
- [ ] change-log에 요청(사유: 업무망 서버 로그를 SIEM으로 수집)·검토(범위 축소: 출발 1대·목적 1대·포트 2개, 1515는 등록 후 회수)를 먼저 쓴다.
- [ ] OPNsense 별칭 `WAZUH_SRV`(host, 192.168.56.10) 추가.
- [ ] 규칙 추가 후 적용: P9 `opt1` pass TCP `TARGET_WEB → WAZUH_SRV:1514` sequence 750 log 0, 설명 `P9 업무망 웹→Wazuh 에이전트 1514`; 임시 `opt1` pass TCP `TARGET_WEB → WAZUH_SRV:1515` sequence 760 log 1, 설명 `CHG-002 임시 1515 등록용(등록 후 회수)`.
- [ ] 확인(target에서): `timeout 5 bash -c "</dev/tcp/192.168.56.10/1514"` 연결, 1515 연결, `.../192.168.56.10/22` 5초 시간 초과. 각 시각 기록, 규칙 화면 스크린샷 `screenshots/fw-chg002-applied.png`.

### Task 3: 그룹 `web-servers`와 `agent.conf`
**Files:** Create `wazuh/agent-groups/web-servers/agent.conf`(레포 사본)
- [ ] `/logtest`로 판정 기준 확보: nginx 접근 로그 형식 줄(예: `10.0.0.1 - - [02/Dec/2026:10:00:00 +0000] "GET /?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 615 "-" "curl/8.0"`)을 `location: /var/log/nginx/access.log`로 넣어 31100번대 룰 ID 확인. 안 잡히면 log_format을 바꿔 재시험하고 결과를 기록.
- [ ] API `POST /groups` `{"group_id":"web-servers"}`.
- [ ] `PUT /groups/web-servers/files/agent.conf` — `<agent_config>` 안에 `localfile` 2개(`/var/log/nginx/access.log`, `/var/log/nginx/error.log`, log_format은 Step 1 결과), `syscheck`의 `<directories realtime="yes" check_all="yes" report_changes="yes">/var/www/html</directories>`. `GET`으로 되읽어 레포 사본과 같은지 확인.
- [ ] (Task 4 후) `GET /agents/{id}/config/logcollector/localfile`에 nginx 경로 2개, `GET /agents/{id}/config/syscheck/syscheck`에 `/var/www/html` realtime.

### Task 4: 에이전트 설치·등록, 1515 회수
**Files:** Modify `firewall/change-log.md`(확인·회수·재확인 절)
- [ ] 패키지 확인: `https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.11-1_amd64.deb` HEAD로 크기 확인 → 사용자에게 파일명·출처·크기 고지 후 허락. target에서 `curl -O`(P6 443 허용) 후 `sha512sum` 기록.
- [ ] 설치(사용자 sudo): `sudo WAZUH_MANAGER=192.168.56.10 WAZUH_AGENT_NAME=target-web WAZUH_AGENT_GROUP=web-servers dpkg -i wazuh-agent_4.14.11-1_amd64.deb && sudo systemctl enable --now wazuh-agent`. 확인: API `GET /agents?name=target-web` → status `active`, group `web-servers`, version `Wazuh v4.14.11`.
- [ ] 회수: 임시 1515 규칙 삭제·적용. 재확인(target): 1515 5초 시간 초과 + Wazuh 룰 100110 `10.10.10.20 -> 192.168.56.10:1515` 알림, 1514 연결 유지, **3분 뒤에도 에이전트 active**. 스크린샷 `screenshots/fw-chg002-revoked.png`, `screenshots/agent-target-web-active.png`.

### Task 5: 시나리오 A — 웹 공격 요청 (T1190)
**Files:** Create `detections/T1190-web-attack.md`
- [ ] 노트북에서 순서대로(각 시각 기록): SQLi `curl -s "http://10.10.10.20/?id=1'%20OR%20'1'='1"`, 경로 조작 `curl -s --path-as-is "http://10.10.10.20/../../etc/passwd"`, XSS `curl -s "http://10.10.10.20/?q=<script>alert(1)</script>"`(인코딩), 스캔 흉내 없는 경로 20개 연속(`/admin`, `/.env`, `/wp-login.php` …).
- [ ] target `tail access.log`(adm 그룹 아니면 사용자 sudo)로 요청이 원형대로 남았는지 확인 — 특히 `../`.
- [ ] 알림 조회: `agent.name:target-web AND rule.groups:web`, 요청 유형별 룰 ID·레벨·MITRE. 200 응답으로 높은 레벨이 뜨면 "실제 취약점 없음 — 오탐 판단" 기록. 안 잡힌 유형만 최소 커스텀 룰(100120~) → `rules/local_rules.xml`, logtest로 확인.
- [ ] 문서: 기존 `detections/T1105-ingress-tool.md` 형식(재현·로그·탐지 룰·판단·대응). 스크린샷 `screenshots/T1190-web-alerts.png`.

### Task 6: 시나리오 B — 웹 폴더 변조 (T1505.003 / T1491.001)
**Files:** Create `detections/T1505.003-webshell-fim.md`
- [ ] 사전: `sha256sum /var/www/html/index.nginx-debian.html`(실제 기본 파일명은 `ls`로 확인) 기록, 원본을 `/root`가 아닌 target 홈에 백업.
- [ ] 변조(사용자 sudo): `shell.php`에 `<?php /* FIM test - no executable code */ ?>` 한 줄 생성 → 기본 페이지에 `<!-- defaced test -->` 한 줄 추가.
- [ ] 1분 안에 알림: 554(추가, `shell.php`), 550(변경, report_changes diff 포함). 시각·룰·경로 기록.
- [ ] 복구: `shell.php` 삭제 → 553, 기본 페이지를 백업으로 복원 → 550.
- [ ] 복구 확인: sha256이 사전 값과 같음, `curl http://10.10.10.20` HTTP 200. 문서·스크린샷 `screenshots/T1505.003-fim-alerts.png`.

### Task 7: 문서·스테이징
**Files:** Modify `firewall/policy.md`, `firewall/tests.md`, `firewall/change-log.md`, `mitre-mapping.md`, `README.md`; Create `docs/04-web-agent-setup.md`
- [ ] policy.md: 별칭 `WAZUH_SRV`, CORP 규칙 표에 P9(C-순번 포함), 근거 한 줄.
- [ ] tests.md: P9 허용·1515 회수 후 차단 행 추가.
- [ ] change-log.md: 요약 표에 CHG-002 행(상태 "상시 1건 적용·임시 1건 회수").
- [ ] mitre-mapping.md 7/7, README 체크리스트 "에이전트(Ubuntu 타깃) 등록" [x]·탐지 표 2행·아키텍처 그림에 에이전트 화살표.
- [ ] docs/04: 환경, 순서, 트러블슈팅, 제거 방법(에이전트 삭제 `apt purge wazuh-agent`·그룹 삭제·P9 삭제).
- [ ] 계획 진행 메모 → `git add` → `git diff --cached | grep -ciE 'password|passwd|secret'` 0(점검 문장 제외) → Summary 한 줄 제공.

---

## 진행 메모 (2026-12-11 완료)

| Task | 결과 |
|---|---|
| 1 사전 점검·스냅샷 | 완료 (12-02) |
| 2 CHG-002 적용 | 완료 — 응답 경로 문제로 Wazuh 서버 netplan 경로 추가 |
| 3 그룹·agent.conf | 완료 — 업로드는 `PUT /groups/web-servers/configuration`, origin `xmleditor` |
| 4 에이전트 설치·1515 회수 | 완료 (12-02) |
| 5 시나리오 A (T1190) | 완료 — 커스텀 룰 100120 추가 |
| 6 시나리오 B (FIM) | 완료 (12-11) — 커스텀 룰 100130 추가(계획 외, 사용자 승인) |
| 7 문서 | 완료 — change-log 3~7절, tests P9, mitre 8/8, README, `docs/04-web-agent-setup.md` |

실행 중 정한 것:
- 진행 기록은 별도 장부 대신 이 메모로 남긴다.
- 브랜치 없이 main에서 진행(1인 레포).
- 응답 경로는 SNAT 대신 Wazuh 서버 정적 경로(에이전트 IP 보존).

# 04. 업무망 웹 서버 감시 구축 기록 (Wazuh 에이전트)

> 기간: 2026-12-02 ~ 2026-12-11 · 설계: [`superpowers/specs/2026-12-02-web-agent-monitoring-design.md`](superpowers/specs/2026-12-02-web-agent-monitoring-design.md) · 방화벽 변경: [`firewall/change-log.md`](../firewall/change-log.md) CHG-002
> 목표: 업무망 웹 서버 target-web에 Wazuh 에이전트를 올려 **nginx 로그**와 **웹 폴더 변조(FIM)**를 관리망 Wazuh에서 감시하고, 웹 공격·웹셸 시나리오로 탐지를 검증한다.

## 1. 구성

```
[업무망 10.10.10.0/24]                         [관리망 192.168.56.0/24]
 target-web 10.10.10.20                          wazuh-server 192.168.56.10
  ├ nginx access.log / error.log ─┐               (Manager · Indexer · Dashboard)
  └ /var/www/html (FIM 실시간)  ──┴─ 에이전트 ── TCP 1514 ──▶ [OPNsense P9] ──▶ 매니저
                                       (등록 1515는 CHG-002 동안만 열고 회수)
```

| 항목 | 값 |
|---|---|
| 에이전트 | `002 target-web`, Wazuh 4.14.11, Ubuntu 22.04.5 |
| 그룹 | `web-servers` — 설정 원본 [`wazuh/agent-groups/web-servers/agent.conf`](../wazuh/agent-groups/web-servers/agent.conf) |
| 방화벽 | P9 `TARGET_WEB → WAZUH_SRV:1514` 상시, 1515 임시(회수 완료) |

## 2. 순서

1. **스냅샷** — `fw-opnsense`: `before-CHG-002`, `target-web`: `before-wazuh-agent`
2. **방화벽 변경(CHG-002)** — 별칭 `WAZUH_SRV` 추가, P9(1514) + 임시 1515 규칙. 요청·검토·적용·확인·회수 기록은 change-log.
3. **Wazuh 서버에 돌아가는 경로 추가** — 아래 트러블슈팅 1.
4. **그룹 설정** — API `POST /groups` (`web-servers`) → `PUT /groups/web-servers/configuration`으로 agent.conf 업로드 → GET으로 다시 받아 내용 확인.
5. **에이전트 설치** — 패키지는 Wazuh apt 저장소 색인(Packages.gz)의 SHA256과 대조한 뒤 설치.
   ```bash
   sudo WAZUH_MANAGER=192.168.56.10 WAZUH_AGENT_NAME=target-web WAZUH_AGENT_GROUP=web-servers \
     dpkg -i ~/wazuh-agent_4.14.11-1_amd64.deb
   sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
   ```
   확인: API `GET /agents?name=target-web` → active, group `web-servers`, 설정 동기화됨.
6. **1515 회수 → 재확인** — 회수 3분 뒤에도 에이전트 Active.
7. **시나리오** — [T1190 웹 공격 요청](../detections/T1190-web-attack.md)(12-02), [T1505.003·T1491.001 웹셸·변조 FIM](../detections/T1505.003-webshell-fim.md)(12-11).

## 3. 그룹 설정 요점

- nginx 로그는 `log_format syslog`로 읽는다. `/logtest`에 실제 접근 로그 줄을 넣어 기본 디코더 `web-accesslog` → 31100번대 룰로 해석되는 것을 먼저 확인했다.
- FIM은 `/var/www/html`을 `realtime="yes" check_all="yes" report_changes="yes"`로 감시한다. `report_changes` 덕분에 변조 알림에 바뀐 줄(diff)이 그대로 남는다.

## 4. 커스텀 룰

| 룰 | 부모 | 이유 | 문서 |
|---|---|---|---|
| 100120 (L7, T1190) | 31100 | 기본 SQLi 룰 31103이 단어 목록만 봐서 `' or 1=1`·`;drop`·`sleep(` 형태를 놓침(2026-12-29 `%3D`·`%3B`와 공백 없는 형태 보완) | T1190 |
| 100130 (L10, T1505.003) | 554 | 웹 루트에 PHP 파일이 생겨도 기본은 L5·MITRE 없음 | T1505.003 |

적용은 모두 Wazuh API(대시보드 세션 경유): `GET /rules/files/local_rules.xml?raw=true`(백업) → `PUT ...?overwrite=true` → `GET /manager/configuration/validation` → `PUT /manager/restart`. 레포 원본은 [`rules/local_rules.xml`](../rules/local_rules.xml)(한국어 주석), 서버본은 영어 주석이다.

## 5. 트러블슈팅

### 1) 방화벽은 열었는데 1514 연결이 시간 초과
- **원인:** Wazuh 서버에 업무망(10.10.10.0/24)으로 가는 경로가 없었다. 요청은 방화벽을 지나 도착했지만, 응답이 기본 경로(VirtualBox NAT NIC, 10.0.3.2)로 나가 사라졌다.
- **해결:** Wazuh 서버에 netplan 파일을 따로 만들어 경로 1줄을 추가했다(기존 설정 파일은 그대로).
  ```yaml
  # /etc/netplan/60-corp-route.yaml (chmod 600)
  network:
    version: 2
    ethernets:
      enp0s3:
        routes:
          - to: 10.10.10.0/24
            via: 192.168.56.2
  ```
  `sudo netplan apply` 뒤 `ip route get 10.10.10.20` → `via 192.168.56.2`. 적용 중 잠깐 나온 `RTNETLINK answers: Network is unreachable`, Open vSwitch 경고는 재적용 과정의 일시 메시지였고 이후 연결은 정상이었다.
- **안 쓴 방법:** 방화벽에서 SNAT로 출발지를 바꾸면 경로 없이도 되지만, Wazuh가 에이전트 IP를 10.10.10.20으로 보지 못해 쓰지 않았다.

### 2) 그룹 설정 업로드 오류
| 시도 | 결과 |
|---|---|
| `PUT /groups/web-servers/files/agent.conf` | 405 |
| `PUT /groups/web-servers/configuration`, origin 없음 | "origin key missing" |
| 같은 경로, `origin: raw` | 잘못된 Content-Type 오류 |
| 같은 경로, `origin: xmleditor` | 성공 → GET으로 내용 확인 |

### 3) API 401 (토큰 만료)
룰 업로드 중 401이 나왔고 아무것도 쓰이지 않았다. 대시보드 페이지를 새로 고쳐 토큰을 갱신한 뒤, **GET이 200이고 기존 룰(100110)이 들어 있을 때만 PUT**하도록 확인 조건을 넣었다. 빈 파일로 덮어쓰는 사고를 막기 위해서다.

### 4) FIM 룰은 `/logtest`로 시험할 수 없다
FIM 알림은 로그 줄이 아니라 에이전트의 FIM 메시지에서 나온다. 100130은 실제로 `.php`와 `.html` 파일을 만들어 비교 확인했다(L10 / L5).

## 6. 남은 것
- 변조 판단 보강: 기존 PHP 파일에 코드가 들어오는 경우(550)를 변경 내용으로 거르는 룰, `whodata`(누가 바꿨는지) — 미적용
- Atomic Red Team으로 시나리오 재검증

# 방화벽 정책 시험 결과

> 정책: [`policy.md`](policy.md) · 시험일: 2026-12-02 (1차 UTC 00:35, LAN 규칙 정정 후 2차 UTC 00:42 — 아래 표는 2차)
> 판정 방법: 허용은 응답(연결·HTTP 코드)으로, 차단은 **방화벽 차단 로그가 Wazuh 알림으로 들어왔는지**로 판정한다. 외부 서버가 응답하지 않아 생기는 시간 초과와 방화벽 차단을 구분하기 위해서다.

## 시험 표

| 정책 | 시각(UTC) | 출발 | 명령 | 기대 | 결과 | Wazuh 알림 (룰 100110) |
|:-:|:-:|---|---|:-:|---|---|
| P1 | 00:42:19 | 노트북(.1) | TCP 192.168.56.2:443 | 허용 | ✅ 연결됨 | – |
| P2 | 00:42:19 | Wazuh(.10) | `curl -k https://192.168.56.2` | 차단 | ✅ 시간 초과(HTTP 000) | ✅ `192.168.56.10 -> 192.168.56.2:443` 3건 |
| P3 | 00:42:26 | 노트북 | `ssh dongwoo@10.10.10.20 hostname` | 허용 | ✅ `target-web` | – |
| P4 | 00:42:28 | 노트북 | `curl http://10.10.10.20` | 허용 | ✅ HTTP 200 | – |
| P5 | 00:42:28 | 노트북 | TCP 10.10.10.20:3306 | 차단 | ✅ 시간 초과(드롭) | ✅ `192.168.56.1 -> 10.10.10.20:3306` 3건 |
| P6 | 00:42:33 | target-web | `curl https://www.example.com` | 허용 | ✅ HTTP 200 | – |
| P7 | 00:42:34 | target-web | TCP github.com:22 | 차단 | ✅ 시간 초과 | ✅ `10.10.10.20 -> 20.200.245.247:22` 3건 |
| P7 | 00:42:39 | target-web | `curl http://www.example.com:8080` | 차단 | ✅ 시간 초과 | ✅ `-> 172.66.147.243:8080`·`104.20.23.154:8080` 각 2건 |
| P8 | 00:42:44 | target-web | TCP 192.168.56.10:22 | 차단 | ✅ 시간 초과 | ✅ `10.10.10.20 -> 192.168.56.10:22` 3건 |
| P8 | 00:42:49 | target-web | `curl -k https://10.10.10.1` | 차단 | ✅ 시간 초과 | ✅ `10.10.10.20 -> 10.10.10.1:443` 3건 |

- 1차(00:35) 결과도 판정이 모두 같았다(P5 알림 6건 등). 차단 1건에 알림이 2~3건인 것은 TCP SYN 재전송 때문이다(재전송마다 방화벽이 한 번씩 차단·기록).
- 같은 시간대에 `10.10.10.20 -> 185.125.190.56:123 udp` 같은 NTP 차단도 잡혔다. `policy.md` "알려진 영향"에 적은 것과 같다(업무망 NTP는 열지 않음).
- 시험 스크립트는 노트북 Git Bash에서 SSH로 각 출발지에 접속해 실행했다. 화면 증거: `screenshots/fw-wazuh-alerts-100110.png`(1차 UTC 00:35 화면, 25건 중 상위 10건만 보임), `fw-rules-lan.png`, `fw-rules-corp.png`.

## 시험 중 발견한 설정 차이와 정정 (2026-12-02)

1차 시험 뒤 방화벽 API(`/api/firewall/filter/search_rule`·`get_rule`)로 실제 규칙을 `policy.md`와 대조했다.

| 항목 | 정책 문서 | 실제(정정 전) | 영향 |
|---|---|---|---|
| P1~P5 인터페이스 | LAN | 비어 있음(인터페이스 미지정 규칙으로 LAN 규칙보다 앞에서 평가) | 시험 흐름은 같았지만, 의도와 다른 위치에서 평가됨 |
| Default allow LAN to any (IPv4·IPv6) | 끔 | **켜짐** | P5 뒤에서 관리망→방화벽 경유 인터넷 등이 전부 허용되는 구멍 |

정정: 기본 허용 2개 끔 → 관리 화면(443) 접속 확인 → P1~P5 인터페이스를 LAN으로 지정 → 적용 → 다시 접속 확인 → 위 2차 시험. 현재 노트북·Wazuh 서버의 기본 게이트웨이는 방화벽이 아니라서 이 구멍을 실제로 지나간 흐름은 없었다. 그래도 "명시적으로 허용한 것만 통과" 원칙이 규칙 표에서 바로 보이도록 고쳤다.

## Wazuh 연동

| 구성 요소 | 설정 |
|---|---|
| OPNsense → 원격 로깅 | System → Settings → Logging → Remote: UDP(4) `192.168.56.10:514`, 프로그램 `filterlog`만, RFC5424 끔 |
| Wazuh 수신 | `ossec.conf` `<remote><connection>syslog</connection><port>514</port><protocol>udp</protocol><allowed-ips>192.168.56.2</allowed-ips></remote>` |
| 해석 | 기본 디코더 `pf`(0455-pfsense_decoders.xml)가 OPNsense filterlog를 그대로 해석 |
| 알림 | 커스텀 룰 **100110**(87701의 하위 룰) — [`rules/local_rules.xml`](../rules/local_rules.xml) |

### 왜 커스텀 룰이 필요했나

1. 처음 조회 때 방화벽 차단으로 생긴 Wazuh 알림은 **0건**이었다.
2. 로그가 안 오는 것인지 가렸다. Wazuh 서버의 UDP 수신량(`/proc/net/snmp` InDatagrams)이 차단 시험 동안 43개 늘었고, 514 포트 드롭은 0개였다 → **로그는 도착한다.**
3. 방화벽의 실제 로그 줄(규칙 ID가 26.7 새 규칙 화면의 UUID 형식)을 Wazuh 로그 시험기(`PUT /logtest`)에 넣었다 → `pf` 디코더 → 룰 **87701 "pfSense firewall drop event"**로 정상 해석됐다.
4. 그런데 87701 정의에 **`<options>no_log</options>`**가 있었다(`GET /rules/files/0540-pfsense_rules.xml`). 개별 차단은 알림으로 저장되지 않는다. 같은 출발지에서 45초 안에 18번 막혀야 87702(레벨 10)가 한 번 뜬다. 첫 조회에서 보인 1건이 이것이었다.
5. 정책 시험은 차단 1건마다 증거가 필요하므로, 87701의 하위 룰 100110(레벨 5)을 추가해 개별 차단을 알림으로 남겼다. 87701·87702 기본 동작은 바꾸지 않았다.

### 적용 방법 (서버 sudo 없이)

Wazuh 서버 계정의 sudo 비밀번호를 분실한 상태라, 파일 수정과 재시작을 모두 **Wazuh API**(대시보드 세션 경유)로 했다.

| 단계 | API |
|---|---|
| 현재 룰 파일 받기(백업) | `GET /rules/files/local_rules.xml?raw=true` |
| 하위 룰을 끝에 덧붙여 올리기 | `PUT /rules/files/local_rules.xml?overwrite=true` |
| 설정 검증 | `GET /manager/configuration/validation` → OK |
| 매니저 재시작 | `PUT /manager/restart` (systemd를 거치지 않아 45초 시작 제한에 안 걸림) |
| 확인 | `PUT /logtest` → 룰 100110, "OPNsense firewall block: 10.10.10.20 -> 192.168.56.10:22 tcp" |

덮어쓰기 전 원본은 레포 밖(`Downloads\homelab\wazuh-backup\`)에 보관했다.

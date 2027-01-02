# 방화벽 정책 (OPNsense 26.7)

> 설계 근거: [`docs/superpowers/specs/2026-11-30-firewall-policy-design.md`](../docs/superpowers/specs/2026-11-30-firewall-policy-design.md) §6
> 원칙: **기본 차단(default deny) + 최소 권한.** 필요한 통신만 열고, 차단 규칙은 모두 로그를 남긴다.

## 구성

| 인터페이스 | 장치 | 주소 | 연결 |
|---|---|---|---|
| WAN | em0 | DHCP(10.0.2.15) | VirtualBox NAT → 인터넷 |
| LAN = 관리망(MGMT) | em1 | 192.168.56.2/24 | Host-Only — 노트북 .1, Wazuh .10 |
| OPT1 = 업무망(CORP) | em2 | 10.10.10.1/24 | 내부망 `corp` — target-web .20, win11-target .30 |

노트북 → 업무망은 정적 경로 `10.10.10.0/24 → 192.168.56.2`로만 지난다(기본 경로는 그대로).

## 별칭(Alias)

| 이름 | 종류 | 값 | 용도 |
|---|---|---|---|
| `MGMT_PC` | Host | 192.168.56.1 | 지정 관리PC(노트북) |
| `TARGET_WEB` | Host | 10.10.10.20 | 업무망 웹 서버 |
| `WIN11_TARGET` | Host | 10.10.10.30 | 업무망 Windows PC(CHG-003) |
| `WAZUH_SRV` | Host | 192.168.56.10 | Wazuh 서버(에이전트 통신, CHG-002) |
| `WEB_OUT` | Port | 80, 443 | 업무망의 인터넷 허용 포트. DNS(53)는 방화벽을 거친다(C1) — [CHG-004](change-log.md#chg-004-web_out-별칭-정정) |

## 규칙

OPNsense는 **패킷이 들어오는 인터페이스**의 규칙을 위에서부터 보고, 처음 맞는 규칙을 적용한다. 그래서 차단 예외(허용)를 위에, 넓은 차단을 아래에 둔다.

### LAN(관리망) 인바운드

| 순서 | 정책# | 동작 | 프로토콜 | 출발 | 목적지 | 포트 | 로그 | 근거 |
|:-:|:-:|:-:|---|---|---|---|:-:|---|
| L1 | 1 | 허용 | TCP | `MGMT_PC` | This Firewall | 443 | – | 관리 GUI 접근은 지정 관리PC만 |
| L1b | 12 | 허용 | UDP | `WAZUH_SRV` | This Firewall | 123 | – | wazuh-server의 시간원은 방화벽([CHG-006](change-log.md#chg-006-방화벽을-시간-서버로-사용)) |
| L2 | 2 | **차단** | any | LAN net | This Firewall | any | ✅ | 관리 인터페이스 노출 최소화 |
| L3 | 3 | 허용 | TCP | `MGMT_PC` | `TARGET_WEB` | 22 | – | 서버 관리는 관리PC에서만 |
| L4 | 4 | 허용 | TCP | LAN net | `TARGET_WEB` | 80 | – | 사내 웹 서비스 이용 |
| L5 | 5 | **차단** | any | LAN net | CORP net | any | ✅ | 필요한 서비스만 연다 |

- 기본 규칙 **"Default allow LAN to any"(IPv4·IPv6)는 끈다.** 관리망 장비는 인터넷을 방화벽으로 나가지 않는다(노트북은 Wi-Fi, Wazuh는 자체 NAT NIC).
- **Anti-lockout 규칙**은 L1으로 GUI 접속이 되는 것을 확인한 뒤에 끈다(Firewall → Settings → Advanced — 26.7에서 위치가 바뀜, `docs/03-firewall-setup.md` 트러블슈팅 4). 잠기면 VM 콘솔 메뉴로 복구한다.

### CORP(업무망) 인바운드

| 순서 | 정책# | 동작 | 프로토콜 | 출발 | 목적지 | 포트 | 로그 | 근거 |
|:-:|:-:|:-:|---|---|---|---|:-:|---|
| C1 | 6 | 허용 | TCP/UDP | CORP net | This Firewall | 53 | – | target-web의 DNS 서버는 방화벽(Unbound) |
| C1b | 11 | 허용 | UDP | CORP net | This Firewall | 123 | – | 업무망의 시간원은 방화벽([CHG-006](change-log.md#chg-006-방화벽을-시간-서버로-사용)) |
| C2 | 9 | 허용 | TCP | `TARGET_WEB` | `WAZUH_SRV` | 1514 | – | Wazuh 에이전트 이벤트 전송([CHG-002](change-log.md)) |
| C2b | 10 | 허용 | TCP | `WIN11_TARGET` | `WAZUH_SRV` | 1514 | – | Windows 타깃 Wazuh 에이전트 이벤트 전송([CHG-003](change-log.md)) |
| C3 | 8 | **차단** | any | CORP net | LAN net | any | ✅ | 서버가 뚫려도 관리망으로 못 넘어오게(측면 이동 차단) |
| C4 | 8 | **차단** | any | CORP net | This Firewall, LAN net | any | ✅ | 업무망에서 방화벽 관리 화면(10.10.10.1:443) 접근 차단 |
| C5 | 6 | 허용 | TCP/UDP | CORP net | any | `WEB_OUT` | – | 업데이트 등 필수 통신 |
| C6 | 7 | **차단** | any | CORP net | any | any | ✅ | 이그레스 필터링 — [T1105](../detections/T1105-ingress-tool.md) 완화책 |

- 순서·목적지는 실제 방화벽 규칙 화면 기준이다. C1~C4는 `screenshots/fw-chg002-revoked.png`, C2b는 `screenshots/fw-chg003-revoked.png`, C4 목적지와 C5·C6은 CHG-002 이전 화면 `screenshots/fw-rules-corp.png`.
- C2(P9)는 C3보다 위에 둔다. 목적지 Wazuh 서버가 관리망 안에 있어 C3에 먼저 걸리기 때문이다. P9는 로그를 끈다(에이전트 통신이 계속 흘러 차단 로그 판독을 방해). 등록용 1515는 CHG-002에서 임시로 열었다가 지웠다(화면 `fw-chg002-applied.png` → `fw-chg002-revoked.png`, 변경 기록 [CHG-002](change-log.md) 3~7절). C2b(P10)는 win11-target용으로 같은 방식(CHG-003)이며 P9 바로 다음(sequence 755)에 둔다.
- C3·C4를 C5보다 위에 둔다. C5의 목적지 `any`에는 관리망·방화벽 자신도 포함되기 때문이다.
- 설치 때 넣은 임시 규칙 `TEMP 설치용`은 업무망 기본 규칙(P6~P8)을 넣은 뒤 지운다.

## 알려진 영향

- 업무망 장비는 인터넷 시간 서버(UDP 123)에 직접 묻지 못한다(C6). 2027-01-02 전에는 이 때문에 target-web의 시간 동기화가 되지 않았고, 지금은 방화벽에 맞춘다(C1b, CHG-006).
- 업무망 장비는 외부 DNS 서버(53)에 직접 묻지 못한다. DNS는 방화벽(10.10.10.1)으로만 쓴다(CHG-004).
- 관리망 → 업무망 ping(ICMP)도 L5에 걸린다. 연결 확인은 포트(22·80)로 한다.

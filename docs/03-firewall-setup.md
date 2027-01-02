# 03. 방화벽 정책 운영 홈랩 구축 기록 (OPNsense)

> 기간: 2026-11-30 ~ 2026-12-02 · 정책: [`firewall/policy.md`](../firewall/policy.md) · 시험: [`firewall/tests.md`](../firewall/tests.md) · 변경 이력: [`firewall/change-log.md`](../firewall/change-log.md)
> 목표: 관리망·업무망·인터넷 사이에 방화벽 VM을 두고 **최소 권한 정책 8개**(CHG-002 후 9개)를 적용·시험·변경 관리한다. 차단 로그는 Wazuh로 보낸다.

## 1. 구성

```
                 인터넷
                   │ (VirtualBox NAT)
            ┌──────┴───────┐
            │  fw-opnsense │  WAN em0  10.0.2.15 (DHCP)
            │  OPNsense 26.7│
            └──┬────────┬──┘
   LAN em1     │        │     OPT1(CORP) em2
 192.168.56.2  │        │     10.10.10.1
   관리망 (Host-Only)     업무망 (내부 네트워크 "corp")
 192.168.56.0/24          10.10.10.0/24
   ├ 노트북 192.168.56.1 (MGMT_PC)      └ target-web 10.10.10.20 (nginx)
   └ wazuh-server 192.168.56.10  ◀── syslog UDP 514 (filterlog)
```

| VM | OS | vCPU / RAM | NIC | 주소 |
|---|---|:-:|---|---|
| fw-opnsense | OPNsense 26.7 (FreeBSD) | 2 / 2GB | NAT · Host-Only · 내부 `corp` | WAN DHCP · 192.168.56.2 · 10.10.10.1 |
| target-web | Ubuntu 22.04.5 Server + nginx | **1** / 2GB | 내부 `corp` | 10.10.10.20 (게이트웨이·DNS 10.10.10.1) |
| wazuh-server | Ubuntu 22.04 + Wazuh 4.14.11 | 2 / 8GB (12-02에 4→2) | Host-Only · NAT | 192.168.56.10 |

- 호스트: VirtualBox 7.2.22, Windows 11. Host-Only DHCP 범위가 .101~.254라서 고정 주소는 그 밖(.2, .10)만 쓴다.
- 노트북에서 업무망으로 가는 경로 1줄만 추가했다. 기본 게이트웨이·Wi-Fi 경로는 그대로 둔다.
  ```powershell
  route -p add 10.10.10.0 mask 255.255.255.0 192.168.56.2
  ```

## 2. 구축 순서 요약

1. OPNsense 이미지 받기 → SHA256을 공식 체크섬과 대조(미러 2곳 동일).
2. VM 생성(NIC 3개) → 설치(ZFS). UFS 빠른 설치는 "minimum size 4GB" 오류가 났다. 설치기는 RAM 3GB가 필요해서 설치 후 2GB로 내렸다.
3. 콘솔 메뉴 1: 인터페이스 재할당(MAC으로 대조). 메뉴 2: LAN 192.168.56.2/24, DHCP 끔.
4. 웹 GUI: root 비밀번호 변경(사용자 직접), OPT1 활성화 → 10.10.10.1/24.
5. target-web 설치 → 관리자 계정 생성, SSH 키 접속, nginx.
6. 별칭 3개(`MGMT_PC`, `TARGET_WEB`, `WEB_OUT`)와 규칙 10개 적용. 기본 허용 규칙과 anti-lockout 해제.
7. 원격 로깅 → Wazuh syslog 수신 → 커스텀 룰 100110 → 시험 → 변경 절차 시연.

## 3. 트러블슈팅

| # | 증상 | 원인 | 조치 |
|:-:|---|---|---|
| 1 | 인터페이스 할당 직후 노트북에서 .2로 ARP Incomplete | em1에 WAN 시절 DHCP 주소 192.168.56.102가 남아 있었음(`ifconfig em1`) | OPNsense 재부팅 → .2로 올라옴 |
| 2 | 설치 화면이 심하게 느림 | VBox.log `HM: VT-x is not available → fall back to NEM`. Windows 메모리 무결성(VBS)·Hyper-V가 VT-x를 점유함 | Hyper-V 끄기는 WSL·Docker에 영향이 있어 보류. NEM 상태를 감수함 |
| 3 | target-web을 2 vCPU로 올리자 initramfs `Loading essential drivers`에서 멈춤 | NEM 모드의 다중 vCPU 부팅 문제로 추정(VBox.log가 그 시점 이후 기록 없음) | 1 vCPU·2GB로 확정 → 정상 부팅 |
| 4 | Disable anti-lockout 메뉴를 못 찾음 | 26.7에서 위치가 바뀜 | **Firewall → Settings → Advanced**. P1(관리 PC → GUI 443)이 동작하는지 먼저 확인한 뒤 끔 |
| 5 | CORP 차단 규칙이 전혀 안 먹음 | 설치 때 넣은 **설명 없는 Pass any 임시 규칙**이 맨 위에 남아 있었음. 규칙 화면 👁 보기에서 그 규칙만 평가 19회 | 삭제 → 해결. pf 재시작은 효과 없었음(가설 기각) |
| 6 | 정책 문서와 실제 LAN 규칙이 다름 | P1~P5 인터페이스 미지정, Default allow LAN(IPv4·IPv6) 켜짐 | API로 대조해 발견 → 기본 허용 끔, P1~P5를 LAN으로 지정 → 재시험 통과 (`tests.md`) |
| 7 | 노트북 절전(18:34)·예기치 않은 재부팅(21:40) 뒤 VM이 aborted | 호스트 절전·재부팅 | VM을 하나씩 다시 켬. 동시 기동은 부하로 실패하기 쉬움 |
| 8 | wazuh-manager가 부팅 때 `Failed with result 'timeout'` | systemd `TimeoutStartUSec=45s`인데, NEM 모드에서는 시작이 45초를 넘김 | 12-02 GRUB 복구 모드 root 셸에서 `wazuh-manager.service.d/override.conf`에 `TimeoutStartSec=300` 추가(sudo 비밀번호도 이때 재설정). 재부팅 후 첫 기동에 active |
| 9 | 방화벽 차단 로그는 오는데 개별 차단 Wazuh 알림이 0건(묶음 87702만 1건) | 기본 룰 87701에 `no_log`. 개별 차단은 저장되지 않고, 45초 18회 이상일 때만 87702가 뜸 | 하위 룰 100110 추가 (`rules/local_rules.xml`, 근거는 `tests.md`) |
| 10 | Playwright가 GUI 접속 실패 `ERR_CERT_AUTHORITY_INVALID` | 자체 서명 인증서 | `ignoreHTTPSErrors` 새 컨텍스트에 사용자가 로그인. 비밀번호는 AI가 입력하지 않음 |
| 11 | 호스트 Windows가 블루스크린으로 재부팅(11-28 `0x133 DPC_WATCHDOG_VIOLATION`, 12-01 절전 중, 12-02 VM 3개 실행 중) | 확정 못 함(12-02는 덤프 생성 실패). 12-01·12-02 두 건 모두 VM 실행 중 — NEM 모드 부하로 추정 | 필요한 VM만 켜기, wazuh-server 2 vCPU, 절전 끄기. 다음 크래시 원인 확인용으로 자동 메모리 덤프 설정 권장 |

## 4. 한계

- 저장점 롤백 없음: 26.7의 `/api/firewall/filter/savepoint`가 404라서 규칙은 자동 롤백 없이 적용된다. 잠기면 VM 콘솔 메뉴로 복구한다.
- 업무망은 80/443만 나간다(P6, 2026-12-24 [CHG-004](../firewall/change-log.md#chg-004-web_out-별칭-정정)에서 정정). 인터넷 시간 서버도 막히므로 시간은 방화벽에 맞춘다(2027-01-02 [CHG-006](../firewall/change-log.md#chg-006-방화벽을-시간-서버로-사용)).
- 호스트 블루스크린 원인은 확정하지 못했다(#11).
- IDS/IPS(Suricata), VPN, VLAN 태깅은 범위 밖이다.

## 5. 제거 방법

```powershell
route delete 10.10.10.0
```

그다음 VirtualBox에서 `fw-opnsense`·`target-web` VM을 삭제한다. Wazuh 쪽은 `ossec.conf`의 `<remote>` syslog 블록과 `local_rules.xml`의 100110 그룹을 지우고 매니저를 재시작한다.
OPNsense 설정 백업 XML과 설치 ISO는 레포에 넣지 않는다(`.gitignore`).

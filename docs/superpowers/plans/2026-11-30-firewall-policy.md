# 방화벽 정책 운영 홈랩 Implementation Plan

> **For agentic workers:** 이 계획은 메인 세션이 직접 실행한다(superpowers:executing-plans). 사용자 CLAUDE.md §7: 판단이 필요한 작업은 서브에이전트에 위임하지 않는다. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** OPNsense 방화벽 VM을 관리망·업무망·인터넷 사이에 두고, 최소 권한 정책 8개를 운영·시험·변경 관리하며 차단 로그를 Wazuh로 수집한다.

**Architecture:** VirtualBox VM 2대 추가 — `fw-opnsense`(NIC1 NAT=WAN, NIC2 Host-Only=LAN/MGMT 192.168.56.2, NIC3 내부망 `corp`=OPT1/CORP 10.10.10.1), `target-web`(내부망 `corp`만, 10.10.10.20, nginx·ssh). 노트북에 정적 경로 `10.10.10.0/24 → 192.168.56.2`. OPNsense 원격 syslog → Wazuh 서버 UDP 514.

**Tech Stack:** VirtualBox 7.2.22 · OPNsense 26.7 (dvd-amd64) · Ubuntu 22.04.5 server · Wazuh 4.14.11

**Spec:** `docs/superpowers/specs/2026-11-30-firewall-policy-design.md`

## Global Constraints
- 커밋·푸시는 사용자. AI는 스테이징까지.
- 방화벽·VM 비밀번호는 사용자가 직접 입력한다. 레포·대화에 비밀번호를 남기지 않는다.
- OPNsense 설정 백업 XML·ISO는 레포에 넣지 않는다(`.gitignore`에 `*.bz2`, `*.xml.bak`, `config-*.xml` 추가).
- 노트북의 기본 게이트웨이·Wi-Fi·기존 경로는 바꾸지 않는다. 추가하는 것은 정적 경로 1줄뿐.
- Host-Only DHCP 범위 .101~.254 — 고정 주소는 그 밖(.2, .10)만 쓴다.
- 다운로드는 실행 직전 파일명·출처·크기를 알리고 허락받는다.

## Review Focus
1. **관리 GUI 잠김** — anti-lockout을 끄기 전에 정책 1(관리PC→443 허용)이 실제로 맞는지 접속으로 확인. 잠기면 VM 콘솔 메뉴로 복구.
2. **OPNsense LAN DHCP 서버** — 기본값으로 켜져 Host-Only에 주소를 뿌리면 Wazuh·노트북과 충돌 → 콘솔 설정 단계에서 끄고 확인.
3. **노트북 정적 경로가 VM이 꺼진 뒤에도 남음** — 10.10.10.0/24 트래픽만 영향(인터넷 영향 없음). `route print`로 이 1줄만 있는지 확인, 제거 명령을 문서에 남김.
4. **WAN이 VirtualBox NAT(사설 대역)** — OPNsense WAN "Block private networks" 기본값이 업무망의 인터넷 통신을 막는지 시험 6에서 확인.
5. **syslog가 Wazuh에 들어와도 디코딩 안 됨** — 알림이 안 생기면 Discover/archives가 아니라 알림만 보이는 구조이므로 최소 커스텀 룰 필요 여부를 Task 7에서 판정.

---

### Task 1: OPNsense 이미지 받기·검증
**Files:** `.gitignore`(수정)
- [x] 허락 후 `OPNsense-26.7-dvd-amd64.iso.bz2`(494,298,945 bytes) + `OPNsense-26.7-checksums-amd64.sha256`을 `Downloads\homelab\opnsense\`에 받는다(미러 ams1.nl.leaseweb.net). 체크섬 파일은 **다른 미러**에서 한 번 더 받아 일치 확인.
- [x] 압축 해제 후 `sha256sum` → 체크섬 파일의 ISO 값과 일치. Expected: 일치 1건.
- [x] `.gitignore`에 위 패턴 추가.

### Task 2: VM 2대 생성
- [x] `fw-opnsense`: FreeBSD_64, 2 vCPU, 2048MB, 20GB VDI, NIC1 nat, NIC2 hostonly(`VirtualBox Host-Only Ethernet Adapter`), NIC3 intnet `corp`, 모든 NIC 무차별 모드 deny, ISO 연결.
- [x] `target-web`: Ubuntu_64, 1 vCPU, 1024MB, 10GB VDI, NIC1 intnet `corp`, Ubuntu 22.04.5 ISO 연결.
- [x] 확인: `VBoxManage showvminfo <vm> --machinereadable | grep -E 'nic[1-3]|memory|cpus'` 값이 위와 같음.

### Task 3: OPNsense 설치·인터페이스
- [x] 콘솔(`keyboardputscancode`/`screenshotpng`)로 설치. root 비밀번호 화면에서 **멈추고 사용자가 입력**.
- [x] 콘솔 메뉴 1 인터페이스 할당: WAN=vtnet0/em0(NIC1), LAN=NIC2, OPT1=NIC3. 메뉴 2: LAN 192.168.56.2/24, 게이트웨이 없음, **LAN DHCP 서버 끔**, GUI HTTPS. OPT1은 GUI에서 활성화·10.10.10.1/24.
- [x] 확인: 노트북 `Test-NetConnection 192.168.56.2 -Port 443` → True, 브라우저 로그인 화면 표시. 확인: VirtualBox DHCP 임대 목록에 새 충돌 없음.

### Task 4: target-web 설치
- [x] Ubuntu 설치(주소 10.10.10.20/24, 게이트웨이 10.10.10.1, DNS 10.10.10.1, OpenSSH 설치). 사용자 비밀번호는 **사용자 입력**. 노트북 공개키(`~\.ssh\homelab_ed25519.pub`)를 authorized_keys에 등록.
- [x] 이 시점 OPT1 규칙 임시 허용(설치 중 패키지 받기) → Task 6에서 정책으로 교체.
- [x] `nginx` 설치. 확인: target에서 `curl -s localhost | grep -c nginx` ≥ 1.

### Task 5: 노트북 정적 경로
- [x] 관리자 권한(UAC): `route -p add 10.10.10.0 mask 255.255.255.0 192.168.56.2`.
- [x] 확인: `route print 10.10.10.*`에 1줄, 기본 경로(0.0.0.0) 변화 없음(전·후 비교). `ping 10.10.10.1` 응답.
- [x] 제거 명령 `route delete 10.10.10.0`을 `docs/03-firewall-setup.md`에 기록.

### Task 6: 정책 8개 적용
**Files:** Create `firewall/policy.md`
- [x] spec §6 표를 규칙 번호·인터페이스·출발·목적지·포트·동작·로그·근거 열로 `firewall/policy.md`에 확정(별칭: `MGMT_PC`=192.168.56.1, `TARGET_WEB`=10.10.10.20, `WEB_OUT`=53,80,443).
- [x] GUI에 적용(사용자가 로그인 → AI가 Playwright로 조작, 또는 단계 안내). 차단 규칙 전부 "Log" 켬. 정책 1 확인 후 anti-lockout 끔.
- [x] 확인: Firewall → Rules 화면 스크린샷, 규칙 수 = 문서 규칙 수.

### Task 7: 시험 + Wazuh 연동
**Files:** Create `firewall/tests.md`
- [x] Wazuh 대시보드 서버 설정 편집으로 `<remote><connection>syslog</connection><port>514</port><protocol>udp</protocol><allowed-ips>192.168.56.2</allowed-ips></remote>` 추가 후 재시작. 대시보드 편집 불가 → 중단하고 사용자에게 비밀번호 복구 여부를 묻는다.
- [x] OPNsense System → Settings → Logging → Remote: 192.168.56.10 UDP 514, Firewall 로그.
- [x] 시험 표(각 행: 정책#, 출발, 명령, 기대, 결과, FW Live Log, Wazuh):
  - 허용: 노트북 `ssh 10.10.10.20`, `curl http://10.10.10.20`, `https://192.168.56.2`; target `curl -sI https://www.example.com`
  - 차단: Wazuh 서버(.10)에서 `curl -k https://192.168.56.2`(정책 2); 노트북 `Test-NetConnection 10.10.10.20 -Port 3306`(5); target `curl --max-time 5 http://www.example.com:8080`(7, 외부 응답 없어도 FW 로그로 판정); target `nc -zv -w 3 192.168.56.10 22`(8)
- [x] 확인: 차단 행마다 FW Live Log에 block 1건 이상, Wazuh에서 `location:192.168.56.2` 또는 해당 룰로 1건 이상. 디코딩 안 되면 Review Focus 5 → 최소 커스텀 룰(100110~) 추가하고 `rules/local_rules.xml`에 기록.

### Task 8: 변경 절차 시연
**Files:** Create `firewall/change-log.md`
- [x] 변경 요청서(CHG-001: 일시·요청자·사유·대상 MGMT_PC→TARGET_WEB:3306·기간 2시간·롤백 방법) → 검토 의견(범위 축소 근거) → 적용 → 허용 확인(`Test-NetConnection ... 3306`이 규칙상 통과, 서비스 없음이면 거부 응답으로 판정) → 회수 → 차단 재확인. 각 단계 시각·스크린샷.

### Task 9: 문서·스테이징
**Files:** Create `docs/03-firewall-setup.md`; Modify `README.md`(체크리스트 1줄·아키텍처 그림), `firewall/` 3개 파일
- [x] 구축 기록(환경 표·트러블슈팅·제거 방법), README 체크리스트 `- [x] 방화벽 정책 운영(OPNsense) → firewall/`.
- [x] `git status`에 ISO·XML·비밀번호 없음 확인(`git diff --cached | grep -iE 'password|passwd|secret'` 0건) → `git add` → 커밋 Summary 제공.

## 진행 메모 (2026-11-30 중단 시점)
- Task 1·2 완료. 이미지: bz2 SHA256 `95cafedd…6bfb` 공식 체크섬(미러 2곳 동일)과 일치.
- Task 3 일부: ZFS로 설치 완료(UFS 빠른 설치는 "minimum size 4GB" 오류, 설치기는 RAM 3GB 필요 → 설치 후 2GB로 복귀). ISO 분리·디스크 부팅.
- **root 비밀번호는 기본값 상태** — 콘솔 키 입력(keyboardputstring)으로 보낸 값이 확인 단계에서 두 번 불일치 → 웹 GUI에서 사용자가 직접 변경하기로 함.
- 다음: 콘솔 메뉴 1 인터페이스 재할당(WAN=em0, LAN=em1, OPT1=em2) → 메뉴 2 LAN 192.168.56.2/24·DHCP 끔 → GUI 접속·비밀번호 변경.

## 진행 메모 (2026-12-01)
- 메뉴 1 재할당 완료 — MAC 대조로 em0=NIC1(NAT)·em1=NIC2(Host-Only)·em2=NIC3(corp) 확인. 기존에는 LAN=em0·WAN=em1로 뒤바뀌어 있었음.
- 메뉴 2: LAN 192.168.56.2/24, 게이트웨이·IPv6 없음, LAN DHCP 서버 끔, GUI HTTPS 유지.
- 트러블슈팅: 적용 직후 노트북→.2 ARP Incomplete. 원인은 em1에 WAN 시절 DHCP 주소 192.168.56.102가 남아 있던 것(`ifconfig em1`). 재부팅 후 .2로 올라옴.
- 확인: `Test-NetConnection 192.168.56.2 -Port 443` → True, ARP Reachable. Host-Only DHCP는 VirtualBox(.100, 범위 .101~.254) 하나뿐.
- 남은 Task 3: 웹 GUI 로그인 후 root 비밀번호 변경(사용자), OPT1 활성화 10.10.10.1/24. → 둘 다 사용자 완료. CORP 임시 Pass 규칙 추가(사용자). target-web 설치기 미러 시험 통과(kr.archive.ubuntu.com) = OPT1·임시 규칙 동작 확인.
- 트러블슈팅: target-web 설치 화면 렉. VBox.log `HM: VT-x is not available → fall back to NEM` — Windows VBS(메모리 무결성)·Hyper-V가 VT-x 점유. Hyper-V 끄기는 WSL·Docker(캡스톤) 영향으로 보류. Ruling: 설치 동안 target-web 1 vCPU·1GB → 2 vCPU·2GB(사용자 선택), 설치 재시작. 설치 후 1GB 복귀 여부는 사용감 보고 결정.
- 2 vCPU로 바꾸자 initramfs `Loading essential drivers`에서 정지(VBox.log 1:09 이후 무기록). 1 vCPU·2GB로 되돌리자 정상 부팅 → NEM 모드에서는 vCPU 1개 유지. Ruling: target-web 최종 1 vCPU·2GB.
- Task 4 확인: 사용자 `dongwoo`, 키 접속(BatchMode) 성공, nginx active, `curl localhost | grep -c nginx` = 6, 노트북→http://10.10.10.20 응답.
- Task 5 확인: `route -p add` 후 `route print`에 10.10.10.0/24 1줄 추가, 기본 경로 0.0.0.0 → 172.121.0.1 변화 없음. ping 10.10.10.1·.20 응답.
- Task 6: 정책 `firewall/policy.md`. GUI 적용은 사용자(Playwright는 자체서명 인증서로 접속 거부, Chrome 확장 미연결). anti-lockout 위치는 26.7에서 Firewall → Settings → Advanced.
  - 트러블슈팅: CORP 차단 규칙이 전혀 안 먹음 → Rules 눈(👁) 보기에서 맨 위 **설명 없는 Pass any 규칙**(설치용 임시 규칙 잔존)만 19회 평가된 것 확인 → 삭제 후 해결. Sessions의 Rule 칸이 비었던 것도 이 규칙(설명 없음) 때문. pf 재시작은 효과 없었음(가설 기각).
  - 최종 시험(12-01): target→DNS·외부 80/443 허용, 외부 22·FW 10.10.10.1:443·Wazuh .10:22·노트북 .1:445 모두 5초 시간초과(드롭). 노트북→FW 443·target 22/80 허용, target 3306·8080 드롭.

## 진행 메모 (2026-12-02)
- 12-01 18:34 노트북 절전, 21:40 예기치 않은 재부팅(이벤트 6008) → fw·wazuh aborted. 재기동은 VM 하나씩(동시 기동 시 부하로 실패).
- Wazuh 매니저: systemd `TimeoutStartUSec=45s`, NEM 모드에서 부팅 때 45초 초과 → `Failed with result 'timeout'`(2회), 3번째 부팅에 active. 근본 해결(override로 제한 늘리기)은 sudo 비밀번호 복구가 필요 — 사용자 결정 대기.
- wazuh-server(4 vCPU)도 1회 initramfs `Loading essential drivers`에서 정지 → 강제 종료 후 재부팅으로 통과.
- Task 7: OPNsense 원격 로깅·Wazuh `<remote>` syslog 설정은 사용자가 입력해 둔 상태였음(API로 값 확인). 알림 0건 → 원인 `0540-pfsense_rules.xml` 87701 `no_log`. Ruling: 하위 룰 100110 추가(계획 Review Focus 5 범위) — Wazuh API로 업로드·검증·재시작(sudo 불필요). 비용: 차단마다 레벨 5 알림이 쌓임(NTP 차단 포함).
- 시험 결과·근거: `firewall/tests.md`. 스크린샷 `screenshots/fw-*.png` 3장. 원본 룰 백업은 레포 밖 `Downloads\homelab\wazuh-backup\`.
- GUI 조작: Playwright 새 컨텍스트(`ignoreHTTPSErrors`)에 사용자가 로그인 → AI가 조작. 비밀번호는 AI가 입력하지 않음.
- 규칙 대조(API `search_rule`)에서 정책과 다른 점 2개 발견: P1~P5 인터페이스 미지정, Default allow LAN(IPv4·IPv6) 켜짐. Ruling(사용자 선택 "API로 바로잡기"): 기본 허용 끔 → GUI 접속 확인 → P1~P5 interface=lan → 적용 → 재확인. 00:42 2차 시험 10행 모두 기대대로, 차단 행은 100110 알림 19건. `screenshots/fw-rules-lan.png` 다시 찍음.
- 참고: 26.7 `/api/firewall/filter/savepoint`는 404 → 이 버전은 저장점(60초 자동 롤백) 없이 적용됨. 잠김 대비는 VM 콘솔 메뉴.
- Task 8: CHG-001 09:43:51 적용 → 09:44:16 3306 RST(통과)·8080 드롭 → 09:44:30 회수 → 09:44:41 3306 드롭·100110 알림 3건. `firewall/change-log.md`, 스크린샷 2장.
- 12-02 10:01경 호스트 블루스크린(덤프 생성 실패, volmgr 161) — VM 3개 실행 중. 대응: wazuh-server 4→2 vCPU, 필요한 VM만 기동. 스냅샷 `before-sudo-recovery-20261202`.
- 12-02 GRUB 복구 모드 root 셸: soc 비밀번호 재설정(사용자 입력), `wazuh-manager.service.d/override.conf` TimeoutStartSec=300 → 재부팅 후 첫 기동 active(01:34 UTC).

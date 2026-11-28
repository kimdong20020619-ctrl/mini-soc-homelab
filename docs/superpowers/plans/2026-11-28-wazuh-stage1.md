# Wazuh 홈랩 1단계 실행 계획

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 노트북(Windows 11)의 VirtualBox에 Ubuntu 22.04 Wazuh 서버를 띄우고, 노트북 에이전트가 Active로 이벤트를 보내는 것까지 구축하고 증거를 레포에 남긴다.

**Architecture:** VirtualBox VM 1대(`wazuh-server`, NIC1 Host-Only 192.168.56.10 / NIC2 NAT 설치용) + 호스트 노트북 Wazuh 에이전트. 서버는 `wazuh-install.sh -a` All-in-One.

**Tech Stack:** VirtualBox 7.2.22 · Ubuntu 22.04.5 Live Server · Wazuh 4.14 · Wazuh agent 4.14.11-1 (Windows MSI)

**Spec:** `docs/superpowers/specs/2026-11-28-wazuh-stage1-design.md`

## Global Constraints
- 다운로드 파일은 레포 밖 `%USERPROFILE%\Downloads\homelab\`에 두고 공식 체크섬과 일치해야만 사용한다.
- VM: 4 vCPU / 8192 MB / 50 GB, 그래픽 VMSVGA, RTC UTC 켬.
- Host-Only 호스트 IP `192.168.56.1/24`, 서버 `192.168.56.10` 고정.
- 비밀번호·`wazuh-install-files.tar`·`*.ova`·`*.iso`·`*.vdi`는 레포에 들어가지 않는다.
- 커밋·푸시는 사용자. AI는 `git add`까지.
- 스크린샷은 사용자명·호스트명·비밀번호가 보이면 가린 뒤 추가.

## Review Focus
1. VirtualBox가 Windows 하이퍼바이저와 공존 시 VM 부팅 실패·극심한 저속 → Task 2 Step 4에서 부팅 확인, 실패 시 중단하고 보고.
2. Host-Only 어댑터 IP가 192.168.56.1이 아닌 값으로 생성됨 → Task 2 Step 2에서 `ipconfig`로 확인 후 맞춤.
3. Ubuntu 설치 중 NIC 순서 혼동(NAT에 고정 IP 지정) → Task 3 Step 2에서 MAC 대조.
4. 설치 스크립트가 출력한 admin 비밀번호가 로그·스크린샷에 남음 → Task 4 Step 4 변경 후, Task 6 Step 3에서 `git diff --cached`로 검사.
5. Windows 방화벽·백신이 1514/1515 아웃바운드를 막아 에이전트가 Never connected → Task 5 Step 3에서 `Test-NetConnection` 확인.

---

### Task 1: 다운로드·검증·.gitignore

**Files:** Modify `.gitignore` (추가: `*.iso`, `wazuh-install-files.tar`, `*.msi`)

- [ ] Step 1: `VirtualBox-7.2.22-175245-Win.exe`, `SHA256SUMS`(virtualbox), `ubuntu-22.04.5-live-server-amd64.iso` 다운로드
- [ ] Step 2: `Get-FileHash -Algorithm SHA256` 결과가 SHA256SUMS 값과 일치 (Ubuntu: `9bc6028870aef3f74f4e16b900008179e78b130e6b0b9a140635434a46aa98b0`). 불일치 시 중단
- [ ] Step 3: `.gitignore` 3줄 추가, `git check-ignore -v wazuh-install-files.tar` 가 매치 출력

### Task 2: VirtualBox 설치·네트워크·VM 생성

- [ ] Step 1: 설치 파일 실행 (UAC 승인은 사용자). 확인: `VBoxManage --version` → `7.2.22r175245`
- [ ] Step 2: `VBoxManage hostonlyif create` → `ipconfig "...#..." --ip 192.168.56.1 --netmask 255.255.255.0`. 확인: `ipconfig`에 192.168.56.1
- [ ] Step 3: `createvm --name wazuh-server --ostype Ubuntu22_LTS_64 --register`, `modifyvm --cpus 4 --memory 8192 --graphicscontroller vmsvga --rtcuseutc on --nic1 hostonly --hostonlyadapter1 <위 어댑터> --nic2 nat`, 50GB VDI 생성·SATA 연결, ISO를 DVD로 연결. 확인: `showvminfo wazuh-server` 에 값 일치
- [ ] Step 4: VM 시작 후 Ubuntu 설치 화면이 1분 안에 뜸. 실패 시 중단·보고 (Review Focus 1)

### Task 3: Ubuntu 22.04 설치 (사용자 GUI, AI는 안내)

- [ ] Step 1: 언어 English, 최소 설치 아님(기본 Ubuntu Server), OpenSSH server 체크, 사용자 `soc`
- [ ] Step 2: 네트워크 화면에서 Host-Only NIC(MAC 대조)를 Manual `192.168.56.10/24`, 게이트웨이·DNS 비움. NAT NIC는 DHCP
- [ ] Step 3: 재부팅 후 ISO 분리. 확인(호스트): `Test-NetConnection 192.168.56.10 -Port 22` → `TcpTestSucceeded : True`
- [ ] Step 4: 호스트에서 `ssh soc@192.168.56.10` 로그인, `sudo apt update` 성공 (NAT 경유 인터넷 확인)

### Task 4: Wazuh 서버 설치

- [ ] Step 1: `curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a` (출력은 `~/install.log`로 tee)
- [ ] Step 2: 확인: `systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard` → `active` ×3, `ss -tlnp` 에 443·1514·1515·55000
- [ ] Step 3: 호스트 브라우저 `https://192.168.56.10` → admin 로그인 성공 (자체서명 인증서 경고는 정상)
- [ ] Step 4: `wazuh-passwords-tool.sh -u admin -p <새 비밀번호>` 로 변경 (비밀번호는 사용자가 입력·보관). 확인: 새 비밀번호로 재로그인. `install.log`의 비밀번호 줄 삭제

### Task 5: 노트북 에이전트 등록·이벤트 확인

- [ ] Step 1: MSI 4.14.11-1 다운로드, 관리자 권한 `msiexec.exe /i wazuh-agent-4.14.11-1.msi /q WAZUH_MANAGER="192.168.56.10" WAZUH_AGENT_NAME="laptop-win11"`, `NET START WazuhSvc`
- [ ] Step 2: 확인: 서버 `sudo /var/ossec/bin/agent_control -l` 에 `laptop-win11 ... Active`
- [ ] Step 3: 실패 시 `Test-NetConnection 192.168.56.10 -Port 1514`·`1515` 점검 (Review Focus 5)
- [ ] Step 4: 노트북에서 틀린 비밀번호로 로그온 실패 유도(예: `runas /user:nonexist cmd` 오입력) → 대시보드 Threat Hunting에 Windows 로그온 실패(이벤트 4625) 알림 표시

### Task 6: 문서·증거·스테이징

**Files:** Modify `README.md`(체크리스트 1~3, 깨진 `homelab-soc-setup` 링크), `docs/01-setup.md`(VM 표 실제 값·Ubuntu 22.04.5·4.14), Create `docs/02-stage1-log.md`, `screenshots/*.png`

- [ ] Step 1: `02-stage1-log.md` — 날짜·명령·결과·트러블슈팅(하이퍼바이저 공존 등 실제 겪은 것만)
- [ ] Step 2: 스크린샷 4장(성공 판정 1~4) 가림 처리 후 추가
- [ ] Step 3: `git add` 후 `git diff --cached | Select-String -Pattern 'password|passwd|admin:'` 결과에 실제 비밀번호 없음
- [ ] Step 4: 사용자에게 커밋 메시지 제안 → 커밋·푸시는 사용자

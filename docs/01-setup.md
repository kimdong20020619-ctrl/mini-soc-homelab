# 홈랩 구축 절차 (검증된 명령 기준, 2026-07)

> 버전 문자열은 공식 문서에서 최신으로 대체할 것. 모든 작업은 Host-Only 격리망에서.
>
> **2026-07 초안을 바탕으로 한 첫 구축 절차다.** 타깃 VM 주소와 운영체제는 이후 바뀌었다. 현재는 방화벽 뒤 업무망에 target-web(10.10.10.20)과 win11-target(Windows 11, 10.10.10.30)이 있다 → `03-firewall-setup.md`, `04-web-agent-setup.md`, `05-win11-target-setup.md`.

## 0. 네트워크
- VirtualBox → 네트워크 관리자 → Host-Only 생성(`192.168.56.1/24`).
- 각 VM 어댑터1 = Host-Only. 패키지 설치 중에만 NAT 임시 사용 후 비활성. (실제: wazuh-server는 NAT NIC 상시 유지 — `docs/03-firewall-setup.md`)

| VM | IP | 스펙 |
|----|-----|------|
| Wazuh Server (Ubuntu 22.04.5) | 192.168.56.10 | 4vCPU/8GB/50GB (2026-11 실제 구축값, 2026-12-02 2vCPU로 축소 — `docs/03-firewall-setup.md`) |
| Ubuntu 타깃 (초안) | 192.168.56.20 | 1vCPU/2GB/20GB |
| Windows 10 타깃 (초안) | 192.168.56.30 | 2vCPU/4GB/40GB |

## 1. Wazuh 서버 (All-in-One)
```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```
완료 출력의 대시보드 URL(`https://192.168.56.10`)·admin 비밀번호 기록.
포트: 에이전트 1514 / 등록 1515 / 대시보드 443.

## 2. Ubuntu 에이전트
대시보드 → Agents → Deploy new agent 안내 명령 사용(권장). 수동 요지:
```bash
sudo WAZUH_MANAGER="192.168.56.10" apt-get install wazuh-agent
sudo systemctl enable --now wazuh-agent
sudo apt-get install -y auditd
```

## 3. Windows 에이전트 (관리자 PowerShell)
```powershell
msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER="192.168.56.10" WAZUH_REGISTRATION_SERVER="192.168.56.10"
NET START WazuhSvc
```

## 4. Sysmon 연동
```powershell
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
```
`C:\Program Files (x86)\ossec-agent\ossec.conf` 에 추가 후 `Restart-Service WazuhSvc`:
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

## 5. Atomic Red Team (관리자 PowerShell)
```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics -Force
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
$PSDefaultParameterValues = @{"Invoke-AtomicTest:PathToAtomicsFolder"="C:\AtomicRedTeam\atomics"}
```
각 테스트 실행 후 반드시 `-Cleanup`. 실행 전 VM 스냅샷 저장 권장.

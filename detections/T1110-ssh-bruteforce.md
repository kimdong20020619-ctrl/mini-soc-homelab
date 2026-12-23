# SSH 브루트포스 (T1110)

## 개요
- Tactic: Credential Access
- Technique: T1110 (Brute Force)
- 대상: Wazuh 서버 자체(`wazuh-server`, 192.168.56.10)의 sshd — 매니저가 자기 `auth.log`를 수집(에이전트 000)
- 공격 측: 호스트 노트북(192.168.56.1)
- 실행일: 2026-11-29

> 설계상 대상은 Ubuntu 타깃 VM(192.168.56.20)이다. 타깃 VM을 만들기 전이라 격리망 안의 서버 sshd로 재현했다.

## 실행
존재하지 않는 계정 3개(`homelabfake0~2`)로 공개키 로그인을 12회 연속 시도(약 3초 안). 비밀번호 추측은 하지 않음.
```bash
for i in $(seq 1 12); do
  ssh -o BatchMode=yes "homelabfake$((i%3))@192.168.56.10" true
done
```

## 관찰된 로그 / 이벤트
- 서버 `/var/log/auth.log`: `sshd[...]: Invalid user homelabfake2 from 192.168.56.1 port 63010` — 12건 기록 확인

## Wazuh 탐지
- 검색: `data.srcip:192.168.56.1 and rule.groups:sshd`
- 룰 **5710** (level 5) "sshd: Attempt to login using a non-existent user" — 시도마다 1건
- 룰 **5712** (level 10) "sshd: brute force trying to get access to the system. Non existent user." — 짧은 시간 반복 실패를 묶은 **빈도 기반** 기본 룰
- 17:09:05 KST에 집중. 같은 검색의 16:53~16:58 건은 관리용 SSH 접속(키 인증) 기록으로 보이며 시험과 별개(미검증)
- 커스텀 룰 100105는 서버에 적용하지 않음 — 기본 룰 5712로 충분
- 스크린샷: ![T1110](../screenshots/T1110.png)

## Atomic 재검증 (2026-12-14)
- Atomic Red Team 표준 테스트로 다시 확인([`atomic-revalidation-2026-12.md`](atomic-revalidation-2026-12.md) #1·#2).
- **T1110.004 SSH Credential Stuffing**(`4f08197a`, target-web localhost, 482줄): **5710 ×145 + 5712 ×4** 외에 PAM 계열 **5503·5551**(L10)도 함께 발생 → 기존 판정(5710/5712) 유효. 단 `root` 대상 `Failed password`(5760/5763)는 안 나옴(어느 룰로 집계됐는지 미확인 — 5710은 없는 계정용이라 root에는 해당하지 않음).
- **T1110.001 SUDO Brute Force**(`ba1bf0b6`): 로컬 sudo 비밀번호 추측 → **5401 ×3 + 5403 + 5402**(성공), 사용자/그룹 추가는 **5901·5902**. 실패 3번이 각각 다른 `sudo` 호출이라 5404(한 호출 안에서 3회 실패)는 발생 안 함.

## 완화책
- 비밀번호 인증 끄기(키 인증만), fail2ban 또는 Wazuh Active Response로 반복 실패 IP 차단, SSH 접근 IP 제한

## 배운 점
- 단건 알림(5710)과 묶음 알림(5712)을 구분해야 한다. 관제에서는 level 10인 5712가 우선 확인 대상이다.
- 공격을 재현할 때 비밀번호를 추측할 필요 없이 **없는 계정 + 실패**만으로 탐지 로직을 검증할 수 있다.

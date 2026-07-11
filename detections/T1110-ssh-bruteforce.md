# SSH 브루트포스 (T1110)

> 실행 후 결과 채우기.

## 개요
- Tactic: Credential Access
- Technique: T1110 (Brute Force)
- 대상: Ubuntu 타깃(192.168.56.20) SSH

## 실행
```bash
# Ubuntu에서 Atomic 또는 반복 실패 로그인 유도
Invoke-AtomicTest T1110.001   # (Windows 실행 시) / 또는 hydra로 SSH 반복 시도
```

## 관찰된 로그 / 이벤트
- /var/log/auth.log 인증 실패 반복: (채우기)

## Wazuh 탐지
- 룰 ID(예: 5710/5712 계열) / 알림: (채우기)
- 스크린샷: `../screenshots/T1110.png`

## 완화책
- fail2ban, 키 기반 인증, 로그인 시도 제한, 관리 포트 접근통제

## 배운 점
- (채우기)

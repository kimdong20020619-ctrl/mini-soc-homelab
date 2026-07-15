# AWS 루트 계정 로그인 (T1078 Valid Accounts)

> 홈랩에서 실제 실행 후 결과 채우기. AWS 연계는 `docs/03-aws-integration.md` 참고.

## 개요
- Tactic: Initial Access / Privilege Escalation
- Technique: T1078 (Valid Accounts) — 루트 계정 사용은 고위험
- 소스: CloudTrail (`aws-s3` wodle)

## 발생시키기
- AWS 콘솔에 **루트 계정으로 로그인** (테스트).

## 관찰된 이벤트
- CloudTrail `eventName=ConsoleLogin`, `userIdentity.type=Root`: (채우기)

## Wazuh 탐지
- 룰/알림(`aws.*` 필드): (채우기)
- 스크린샷: `../screenshots/aws-root-login.png`

## 완화책
- 루트 사용 금지·MFA 필수, 일상 작업은 IAM 사용자, 루트 로그인 알림 상시 모니터링.

## 배운 점
- (채우기)

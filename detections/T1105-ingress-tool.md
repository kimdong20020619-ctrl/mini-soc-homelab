# 도구 반입 / Ingress Tool Transfer (T1105)

> 실행 후 결과 채우기.

## 개요
- Tactic: Command and Control
- Technique: T1105 (Ingress Tool Transfer)
- 대상: Windows / Ubuntu 타깃 (격리망 내 로컬 전송)

## 실행
```powershell
Invoke-AtomicTest T1105
Invoke-AtomicTest T1105 -Cleanup
```

## 관찰된 로그 / 이벤트
- certutil/curl 등 다운로드 프로세스: (채우기)

## Wazuh 탐지
- 룰 ID / 알림: (채우기)
- 스크린샷: `../screenshots/T1105.png`

## 완화책
- 이그레스 필터링, 애플리케이션 허용목록, 프록시 로깅

## 배운 점
- (채우기)

# [기법명] ([ATT&CK ID])

> 이 파일은 홈랩에서 **실제 실행한 결과만** 채운다. 실행 전엔 계획만, 실행 후 결과·스크린샷 추가.

## 1. 개요
- Tactic:
- Technique: [ID]
- 목적: 이 기법을 재현해 탐지가 되는지 검증

## 2. 실행 (Atomic Red Team)
```powershell
Invoke-AtomicTest <ID>
Invoke-AtomicTest <ID> -Cleanup
```

## 3. 관찰된 로그 / 이벤트
- (Sysmon EventID / auditd 로그 등 실제 관찰값)

## 4. Wazuh 탐지
- 발생한 룰 ID / 알림 내용:
- 스크린샷: `../screenshots/<파일>.png`

## 5. 완화책 (Mitigation)
- (탐지·차단·강화 방안)

## 6. 배운 점
- (실제 실습에서 얻은 인사이트)

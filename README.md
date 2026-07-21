# Mini Home Lab SOC — Detection Engineering with Wazuh

격리된 가상 홈랩에 오픈소스 SIEM(**Wazuh**)을 구축하고, 표준 시뮬레이션 도구(**Atomic Red Team**)로
공격 기법을 재현한 뒤 **탐지 룰 작성 → MITRE ATT&CK 매핑**까지 수행하는 방어(Detection Engineering) 프로젝트.

> ⚠️ **격리 홈랩 전용.** 외부·타인 시스템 대상 실행 금지. 방어(탐지) 목적의 프로젝트다.
> 🔧 **인프라 자동 구축**은 짝 레포 [`homelab-soc-setup`](https://github.com/kimdong20020619-ctrl/homelab-soc-setup)(VM 생성+Wazuh 설치 IaC). 이 레포는 **탐지 룰·시나리오 콘텐츠** 담당 — 둘은 중복이 아니라 인프라/콘텐츠 분리다.

## 목표

보안관제(SOC)·침해대응(DFIR) 신입 실무 핵심인 **SIEM 운영 · 로그 분석 · MITRE ATT&CK 매핑**을
직접 구축·실습해 증빙한다. (TryHackMe SOC Level 1 학습과 연계)

## 아키텍처

```
[Windows 타깃] --Sysmon--\
   Atomic Red Team          \  (Host-Only 192.168.56.0/24)
                             >--- [Wazuh Server] (Manager+Indexer+Dashboard)
[Ubuntu 타깃] --auditd------/         │
                              탐지 룰 → 알림 → MITRE 매핑
```

## 기술 스택
VirtualBox · Ubuntu 22.04 · Windows 10 · **Wazuh 4.x** · Sysmon · Atomic Red Team

## 진행 상태 (체크리스트)

- [ ] 네트워크 구성 → `docs/01-setup.md`
- [ ] Wazuh 서버 설치
- [ ] 에이전트(Ubuntu·Windows) 등록
- [ ] Sysmon 연동
- [ ] Atomic Red Team 설치
- [ ] 탐지 시나리오 5개 → `detections/`
- [ ] MITRE 매핑 → `mitre-mapping.md`

> 상세 구축 절차는 `docs/01-setup.md`. 각 탐지 결과·스크린샷은 홈랩 실행 후 `detections/`에 채운다.

## 탐지 시나리오

| # | 기법 | ATT&CK | 파일 |
|:--:|------|:---:|------|
| 1 | SSH 브루트포스 | T1110 | `detections/T1110-ssh-bruteforce.md` |
| 2 | PowerShell 실행 | T1059.001 | `detections/T1059.001-powershell.md` |
| 3 | 스케줄 작업 지속성 | T1053.005 | `detections/T1053.005-scheduled-task.md` |
| 4 | 파일 삭제(흔적 제거) | T1070.004 | `detections/T1070.004-file-deletion.md` |
| 5 | 도구 반입 | T1105 | `detections/T1105-ingress-tool.md` |

## ☁️ 클라우드 확장 (AWS)

AWS **CloudTrail·GuardDuty**를 Wazuh로 수집해 **클라우드+온프렘 통합 SOC**로 확장 → `docs/03-aws-integration.md`.
탐지 예: 루트 로그인(T1078)·S3 공개·IAM 변경·GuardDuty findings. (AWS Free Tier 실습)

## 설계 노트

- **왜 Wazuh**: 무료 오픈소스 SIEM으로 인덱서·대시보드·룰 엔진을 한 번에 실습할 수 있어 관제 실무와 가깝다.
- **왜 Atomic Red Team**: 익스플로잇을 직접 짜지 않고 MITRE ATT&CK에 매핑된 **표준 테스트**로 탐지를 검증한다(방어 중심).
- **왜 Host-Only 격리망**: 시뮬레이션이 외부로 나가지 않게 격리한다.
- **한계**: Wazuh 올인원은 RAM 요구가 커(4GB+) 저사양 호스트에서는 구동이 어렵다 → `homelab-soc-setup` 참조.

## 구조
```
docs/          설치·설정 절차
detections/    기법별 탐지 리포트(실행 후 작성)
rules/         Wazuh 커스텀 룰 (local_rules.xml 스타터 포함 — 홈랩에서 튜닝)
screenshots/   대시보드 캡처
mitre-mapping.md
```

> `rules/local_rules.xml` 은 5개 기법용 출발점 룰이다. 서버 `/var/ossec/etc/rules/`에 반영 후
> `systemctl restart wazuh-manager`. 실제 로그 필드를 보며 튜닝한다.

## 배운 점 / 트러블슈팅
(홈랩 진행하며 작성)

## 참고
[Wazuh 문서](https://documentation.wazuh.com/current/) · [Atomic Red Team](https://www.atomicredteam.io/) · [MITRE ATT&CK](https://attack.mitre.org/)

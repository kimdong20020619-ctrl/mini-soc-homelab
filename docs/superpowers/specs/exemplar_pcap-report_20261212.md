# 모범 사례 구조 분석 — pcap 분석 보고서 (2026-12-12)

대상 보고서: Malware Traffic Analysis 2026-02-28 "Easy As 123" (NetSupport RAT) 분석 보고서.
목적: 공개된 pcap 분석 글의 목차·분량·근거 제시 방식을 보고 보고서 뼈대를 정한다. 사례의 문장은 옮기지 않고 구조만 적는다.

## 1. 수집한 사례

| # | 사례 | 출처 | 연도 | 확인 |
|:-:|---|---|:-:|---|
| A | Unit 42 Wireshark Quiz 답안 — RedLine Stealer (Brad Duncan) | https://unit42.paloaltonetworks.com/wireshark-quiz-redline-stealer-answers/ | 2023-09-01 | 직접 열어 확인(HTTP 200) |
| B | Unit 42 Wireshark Quiz 답안 — IcedID (Brad Duncan) | https://unit42.paloaltonetworks.com/wireshark-quiz-icedid-answers/ | 2023-05-30 | 직접 열어 확인(HTTP 200) |
| C | Unit 42 Wireshark Quiz 답안 — Gozi (Brad Duncan) | https://unit42.paloaltonetworks.com/march-wireshark-gozi-answers/ | 2023-03-27 | 직접 열어 확인(HTTP 200) |

제외한 것:
- MTA 연습문제 답안 페이지(2026-01-31, 2025-01-22의 page2.html) — 파일 링크만 있는 목차 페이지라 분석할 구조가 없음. 답안은 비밀번호 걸린 PDF 안에 있고 읽지 않음.
- 2026-02-28 답안 페이지 — 스포일러 방지를 위해 열지 않음.
- SANS ISC 다이어리 — 2회 시간 초과, 아카이브에서 해당 글을 찾지 못해 제외.

**한계:** 세 사례가 모두 같은 저자·같은 매체(2023년)라 구조가 거의 같다. "업계 공통 형식"이라기보다 "MTA 운영자 본인의 정식 해설 형식"으로 봐야 한다.

## 2. 구조 분석표

| 항목 | A (RedLine) | B (IcedID) | C (Gozi) | 공통점 |
|---|---|---|---|---|
| 맨 앞 요약 | Executive Summary | Executive Summary | Executive Summary | 3/3 요약으로 시작 |
| 목차 | 요약 → 시나리오·LAN 정보 → 문항 → 답 → 분석(피해 호스트 / 악성 웹 트래픽 / 유출) → 결론 → IOC → 참고자료 | 요약 → 시나리오 → 문항 → 답 → 분석(사건 흐름 / 감염 경로 / IcedID 트래픽 / BackConnect / 피해 호스트) → 결론 → IOC → 참고자료 | 요약 → 시나리오 → 문항 → 답 → 분석(피해 호스트 / 첫 ZIP / SMB로 받은 악성코드 / 감염 후 트래픽) → 결론 → IOC → 참고자료 | 답을 먼저 주고 "Pcap Analysis: ○○" 소절로 근거를 단다 |
| 분량 비율(대략, 추정) | 분석 약 60%, 문항·답 15%, IOC 10%, 결론·참고 15% | 분석 약 60%, 문항·답 15%, IOC·참고 15%, 결론 10% | 분석 소절 4개로 비중 최대 | 분석이 절반 이상 |
| 근거 제시 | Wireshark 필터를 본문에 텍스트로(`nbns`, `kerberos.CNameString`, SYN 필터) | 필터 텍스트(`ldap.AttributeDescription == "givenName"` 등) + 쿠키 헤더 원문 | 필터 5개 텍스트 + Export Objects 경로 + `shasum -a 256` 터미널 화면 | 재현 가능하도록 **필터 문자열을 그대로** 적는다 |
| 그림 | 17개(번호·캡션) | 23개(1번은 사건 흐름도) | 13개 | 소절마다 Wireshark 화면 + 번호 캡션 |
| 타임라인 | 별도 표 없음, 본문에 UTC 시각 | 별도 표 없음, 흐름도 + 본문 UTC 시각 | 별도 표 없음 | 시각은 UTC로 통일 |
| IOC | 디팽(`hxxp`, `[.]`), 해시는 그대로, 파일 크기·이름·설명 | 디팽, `IP:포트 - 도메인 - 설명` 형식 | 디팽, SHA-256 2개 + URL 16개 | 마지막에 IOC 절 따로, 디팽 |
| MITRE ATT&CK | 없음 | 없음 | 없음 | 매핑 안 함 |
| 참고자료 | 약 13개 | 약 22개 | 7개 | 관련 해설·위협 보고서 목록 |
| 눈에 띄는 점 | 문항별 답 → 해당 분석 소절로 이어짐 | 그림 1의 흐름도로 전체 그림을 먼저 보여 줌 | 해시 계산 과정을 화면으로 남김 | — |
| 오류 사례 | — | 본문 `80.77.25[.]175`와 IOC 목록 `80.77.24[.]175`가 다름 | — | IOC는 본문과 대조 필요 |

## 3. 내 보고서에 가져올 것 / 더할 것

가져올 것(3/3 공통): 맨 앞 요약, 답 먼저 + 분석 소절로 근거, 필터 문자열 명시, 번호 붙은 그림, 디팽 IOC 절, 참고자료.

더할 것(사례에 없지만 포트폴리오 목적상 필요):
- **분석 환경·안전 조치** — 로드맵 5절 수칙을 지킨 증거(격리 VM·네트워크 차단·이름 해석 끔·스냅샷). 해시가 없는 사이트라 바이트 수 대조 + 직접 계산한 SHA256을 기록한 사실.
- **타임라인 표** — 사례 B의 흐름도 아이디어를 표로. SOC 업무 보고 형식과 맞춘다.
- **ATT&CK 매핑** — 레포의 `mitre-mapping.md`와 연결. pcap으로 확인된 것만.
- **탐지·대응 제안** — 홈랩의 Wazuh·OPNsense로 이 트래픽을 어떻게 잡을지. 다른 문서와 이어지는 지점.
- **IOC 본문 대조** — 사례 B의 불일치를 교훈으로 삼는다.

뼈대: `pcap-analysis/2026-02-28-easy-as-123.md`

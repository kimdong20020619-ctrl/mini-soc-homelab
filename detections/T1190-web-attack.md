# 웹 공격 요청 (T1190)

## 개요
- Tactic: Initial Access (정찰 단계 스캔은 Reconnaissance T1595.002)
- Technique: T1190 (Exploit Public-Facing Application) — 공격 **시도** 탐지
- 대상: 업무망 웹 서버 `target-web` (Ubuntu 22.04.5, nginx, Wazuh 에이전트 4.14.11, 그룹 `web-servers`)
- 공격 출발지: 관리 PC `192.168.56.1` → 방화벽 P4(관리망 → target 80 허용)
- 실행일: 2026-12-02 (UTC 02:46)

> 실제 취약한 앱은 없다(nginx 기본 페이지). 요청은 성공하지 않으며, **공격 모양의 요청이 로그에 남고 SIEM이 잡는지**를 본다. 도구는 curl만 썼다.

## 실행 (노트북 Git Bash)
```bash
T=http://10.10.10.20
curl -s "$T/?id=1'%20OR%20'1'='1"                  # SQLi 참/거짓 조건
curl -s "$T/?id=1'%20or%201=1--"
curl -s "$T/?id=1;DROP%20TABLE%20users"             # SQLi 쿼리 덧붙이기
curl -s "$T/?id=1%27%20AND%20SLEEP(5)--"            # SQLi 시간 지연
curl -s "$T/?id=1%27%20UNION%20SELECT%201,2,3--"    # SQLi UNION
curl -s --path-as-is "$T/../../etc/passwd"         # 경로 조작 (--path-as-is: curl이 ../를 지우지 않게)
curl -s "$T/?q=%3Cscript%3Ealert(1)%3C/script%3E"   # XSS
for p in admin .env wp-login.php phpmyadmin .git/config ...; do curl -s "$T/$p"; done   # 없는 경로 20개(스캔 흉내)
```

## 관찰된 로그 (target `/var/log/nginx/access.log`)
```
192.168.56.1 - - [02/Dec/2026:02:46:25 +0000] "GET /?id=1'%20OR%20'1'='1 HTTP/1.1" 200 612 "-" "curl/8.23.0"
192.168.56.1 - - [02/Dec/2026:02:46:25 +0000] "GET /../../etc/passwd HTTP/1.1" 400 166 "-" "-"
```
- 에이전트 그룹 설정(`wazuh/agent-groups/web-servers/agent.conf`)이 이 파일을 `log_format syslog`로 수집한다. Wazuh 기본 디코더 `web-accesslog`가 출발 IP·URL·응답 코드를 나눈다(`/logtest`로 먼저 확인).

## Wazuh 탐지
### 적용 전 — 기본 룰 시험(`/logtest`)에서 공백 발견
| 요청 | 기본 룰 결과 |
|---|---|
| UNION SELECT | 31103 → 응답 200이면 31106 (L6) |
| `../../` | 31104 (L6) |
| `<script>` | 31105 → 31106 (L6) |
| `' OR '1'='1`, `' or 1=1--`, `;DROP TABLE`, `AND SLEEP(5)` | **31100 (L0, 알림 없음)** |

원인: 31103의 패턴이 `select`·`union`·`from`·`where` 같은 **단어 목록**뿐이다(`GET /rules?rule_ids=31103`). 실무에서 흔한 참/거짓·쿼리 덧붙이기·시간 지연 형태는 이 단어가 없어도 성립한다.

### 보완 — 커스텀 룰 100120 (L7, T1190)
- 31100(접근 로그)의 하위 룰. URL에 `'` 뒤 `or/and … =`, `sleep(`·`benchmark(`, `;` 뒤 `drop/delete/insert/update/truncate`가 있으면 탐지. → `rules/local_rules.xml`
- 오탐 시험: `?q=hello world&page=2`, `?name=O'Brien` → 매칭 안 됨.

### 실제 결과 (02:46:27~02:46:29, 에이전트 `target-web`)
| 요청 | 룰 | 레벨 | ATT&CK |
|---|---|:-:|---|
| SQLi 참/거짓 ×2, 쿼리 덧붙이기, 시간 지연 | **100120** | 7 | T1190 |
| SQLi UNION | 31106 "A web attack returned code 200" | 6 | T1190 |
| 경로 조작 | 31104 "Common web attack" (응답 400) | 6 | T1083, T1190 |
| XSS | 31106 | 6 | T1190 |
| 없는 경로 20개 | 31101 (L5) ×18, `/server-status`·`/.htaccess`는 31516 (L6) | 5~6 | – |
| 같은 출발지 404 14회 이상 | **31151** "Multiple web server 400 error codes" | 10 | T1595.002 |

- 7/7 유형 탐지. 스크린샷: ![T1190](../screenshots/T1190-web-alerts.png)
  - 화면 필터는 `rule.level >= 6`이라 31101(L5)은 빠진다. 10건 중 상위 4건(31151·31516×2·31106)만 보이고, 100120 4건은 화면 아래에 있다.

## 판단 (오탐 여부)
- 31106은 "공격이 **성공 코드 200**을 받았다"는 뜻이지만, 이 서버는 정적 기본 페이지라 쿼리 문자열을 처리하지 않는다. 200은 그냥 기본 페이지를 돌려준 것이고 **실제 침해는 없음**으로 판단한다.
- 실제 운영이라면 200 응답 알림은 앱이 그 파라미터를 쓰는지 확인하는 것이 첫 조치다.

## 한계
- URL(GET)만 본다. POST 본문, 헤더(User-Agent·Cookie)의 공격은 nginx 기본 로그에 남지 않아 못 잡는다 → WAF나 앱 로그가 필요.
- `=`와 `;`를 `%3D`와 `%3B`로 바꿔 쓴 요청과 `'OR'1'='1`처럼 `or` 뒤에 공백이 없는 요청을 놓쳤고, 작은따옴표와 `or`가 든 정상 검색어 뒤에 `&page=2`가 오면 잘못 잡았다. 2026-12-29에 룰을 고쳐 [반영](../audit/results/ruletest-20261229T044357Z.txt)했고, 공격 모양 요청 6건(응답 404 1건 포함)은 모두 100120이 잡고 정상 요청 3건에는 울리지 않는 것을 확인했다. 근거는 [보낸 요청과 응답 코드](../audit/results/web-100120-20261229T044523Z.txt), [경보 조회](../audit/results/m10-alerts-20261229T050637Z.txt)다.
- 인코딩을 여러 번 겹치거나 주석(`/**/`)으로 공백을 대신하면 100120을 우회할 수 있다.
- 레벨 7 단건 알림이라 같은 출발지의 반복은 31152(SQLi 8회/120초)처럼 빈도 룰이 따로 필요하다(100120용 빈도 룰은 미작성).

## Atomic 재검증 (2026-12-14)
- T1190은 Atomic Red Team에 **Linux 테스트가 없음**(기법 YAML 404, 2026-12-13 확인) → 표준 테스트로 재검증 불가. 기존 수동 시험(위)으로 유지.

## 완화책
- 입력 검증·파라미터 바인딩(Prepared Statement), WAF, 방화벽 P4처럼 웹 서버 접근 출발지 제한.

## 배운 점
- 기본 룰이 "있다"와 "내가 걱정하는 형태를 잡는다"는 다르다. **룰 정의를 열어 보고 공격 변형으로 시험**해야 공백이 보인다.
- 경로 조작 시험은 도구가 요청을 정규화하지 않는지(`--path-as-is`)부터 확인해야 한다. 로그에 원형이 남았는지가 판정 기준이다.

# 탐지 룰 관리와 시험

- `local_rules.xml` — 커스텀 룰 원본. 서버의 `/var/ossec/etc/rules/local_rules.xml`과 같아야 한다.
- `rule-test.ps1` — 룰 시험 실행기(노트북).
- `tests/cases.json` — 시험 입력과 일부러 틀리게 만든 룰.
- `tests/ruletest.py` — 시험기. `tests/test_ruletest.py`는 시험기 자체의 시험이다.

## 룰을 바꾸는 순서

1. `local_rules.xml`을 고치고 `tests/cases.json`에 시험 입력을 더한다. 룰마다 **잡아야 하는 입력, 잡으면 안 되는 입력, 틀린 룰**이 하나 이상 없으면 시험이 실패한다.
2. 시험한다. 운영 룰과 서비스는 바뀌지 않는다.
   ```powershell
   powershell -ExecutionPolicy Bypass -File rules\rule-test.ps1
   ```
3. 통과하면 커밋하고 반영한다. 룰·시험 입력·시험기 중 하나라도 커밋하지 않았으면 반영하지 않고, 시험이 하나라도 실패하면 반영을 멈춘다.
   ```powershell
   powershell -ExecutionPolicy Bypass -File rules\rule-test.ps1 -Apply
   ```
4. 결과(`audit/results/ruletest-*.txt`)를 커밋한다. 가장 최근 시험이 통과했고 그때의 룰·시험 입력·시험기가 지금과 같은지는 `python -X utf8 -I rules\tests\ruletest.py status`로 본다.
5. 반영한 뒤에는 공격을 재현해 실제 경보를 확인한다. 이 시험은 룰의 판정만 보며 로그 수집과 경보 전달은 보지 않는다.

## 시험 방법

wazuh-server에서 룰·디코더·설정을 임시 폴더로 복사하고 `wazuh-logtest-legacy`에 입력을 넣는다. 에이전트 키 같은 비밀은 복사하지 않고, 끝나면 임시 폴더를 지운다. Windows 이벤트와 파일 감시 이벤트는 그대로 넣을 수 없어, 사본에서만 기본 룰 60000과 554가 JSON 입력을 받게 바꾼다.

## 결과 (2026-12-28, Wazuh 4.14.12)

| 회차 | 시험 입력 | 틀린 룰 | 결과 |
|---|---|---|---|
| [1차](../audit/results/ruletest-20261228T071901Z.txt) | 38건 중 1건 실패 | 돌지 않음(입력 시험이 먼저 통과해야 함) | 룰이 아니라 시험 입력이 틀림 |
| [2차](../audit/results/ruletest-20261228T072205Z.txt) | 39건 통과 | 15개 모두 잡아냄 | 서버 룰과 레포 룰의 해시 같음 |

1차에서 틀린 입력은 "PowerShell이 부모인 `-enc` 명령을 기본 룰 92057이 잡는다"였다. 92057의 정규식에는 `-e`, `-ec`, `-en`, `-enco` 등은 있지만 `-enc`가 없다([4.14.12 원문](https://github.com/wazuh/wazuh/blob/v4.14.12/ruleset/rules/0800-sysmon_id_1.xml)). 이 형태는 커스텀 룰 100101이 잡는다. 입력을 고치고 `-enc` 시험을 따로 더했다.

## 한계

- `-Apply`로 실제 서버에 반영하는 길은 가짜 환경에서만 시험했다. 처음 쓰는 것은 92213 오탐 조정(M-10) 때다.
- 2차 시험 뒤에 시험기(`ruletest.py`)를 고치고(반영 전 커밋 검사, 빠진 시험을 찾는 검사, 되돌리기와 재시작 확인) 시험 입력 8건과 틀린 룰 2개를 더했다. 서버에서는 아직 돌리지 않아 `status`가 "바뀜"으로 나온다.
- 방화벽 로그 입력은 형식에 맞춰 만든 것이고 실제로 캡처한 줄이 아니다.
- 알려진 한계로 시험에 남겨 둔 것: 100101은 `git grep -e Password` 같은 명령을 잘못 잡는다. 100103은 다른 프로그램의 명령줄에 든 `curl https://` 글자를 잘못 잡고, `certutil /urlcache`와 `pwsh`의 `Invoke-WebRequest`를 놓친다. 100120은 `=`를 `%3D`로 쓴 형태를 놓친다.
- 잡으면 안 되는 입력은 그 룰이 잡지 않았는지만 본다. 다른 룰이 대신 잡았는지는 보지 않는다.
- 입력을 한 번에 이어서 넣으므로 횟수로 판단하는 룰은 이 방법으로 시험할 수 없다. 지금은 그런 커스텀 룰이 없다.
- 주석 처리한 초안 룰(100104, 100105)은 시험하지 않는다.

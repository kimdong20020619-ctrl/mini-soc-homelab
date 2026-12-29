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

## 결과 (Wazuh 4.14.12)

| 회차 | 시험 입력 | 틀린 룰 | 결과 |
|---|---|---|---|
| [1차](../audit/results/ruletest-20261228T071901Z.txt) | 38건 중 1건 실패 | 돌지 않음(입력 시험이 먼저 통과해야 함) | 룰이 아니라 시험 입력이 틀림 |
| [2차](../audit/results/ruletest-20261228T072205Z.txt) | 39건 통과 | 15개 모두 잡아냄 | 서버 룰과 레포 룰의 해시 같음 |
| [3차](../audit/results/ruletest-20261229T041320Z.txt) (12-29, 새 룰) | 67건 중 2건 실패 | 돌지 않음 | 새 룰 100141이 PowerShell의 `.ps1` 실행을 놓침 |
| [4차](../audit/results/ruletest-20261229T041718Z.txt) (12-29, 고친 새 룰) | 73건 통과 | 31개 모두 잡아냄 | 교차 검토에서 100106·100120의 빈틈을 더 찾아 다시 고침 |
| [5차](../audit/results/ruletest-20261229T042926Z.txt) (12-29, 검토 반영) | 85건 통과 | 34개 모두 잡아냄 | 반영 전 시험 |
| [6차](../audit/results/ruletest-20261229T044357Z.txt) (12-29, `-Apply`) | 85건 통과 | 34개 모두 잡아냄 | **서버에 반영**, 해시 같음. 재현으로 실제 경보 확인: [100140~100142](../detections/T1059.001-powershell.md#92213-오탐-조정-2026-12-29), [100103·100106](../detections/T1105-ingress-tool.md#룰-보완-2026-12-29), [100120](../detections/T1190-web-attack.md) |

1차에서 틀린 입력은 "PowerShell이 부모인 `-enc` 명령을 기본 룰 92057이 잡는다"였다. 92057의 정규식에는 `-e`, `-ec`, `-en`, `-enco` 등은 있지만 `-enc`가 없다([4.14.12 원문](https://github.com/wazuh/wazuh/blob/v4.14.12/ruleset/rules/0800-sysmon_id_1.xml)). 이 형태는 커스텀 룰 100101이 잡는다. 입력을 고치고 `-enc` 시험을 따로 더했다.

3차의 원인은 기본 룰 92028(level 0)이다. PowerShell 명령줄에 `.ps1` 같은 글자가 있으면 이 룰이 먼저 걸리고, 그 뒤에는 이 룰의 하위 룰만 본다. 그래서 같은 조건을 92028 아래에 100142로 따로 두었다. 100103도 같은 이유로 PowerShell의 `.ps1` 내려받기를 놓쳐 100106을 더했다.

## 한계

- `-Apply`로 실제 서버에 반영한 것은 1회다(6차). 반영이 실패했을 때 되돌리는 길은 가짜 환경에서만 시험했다.
- 방화벽 로그 입력은 형식에 맞춰 만든 것이고 실제로 캡처한 줄이 아니다.
- 알려진 한계로 시험에 남겨 둔 것: 100101은 `git grep -e Password` 같은 명령을 잘못 잡는다. 100141·100142는 제외한 이름의 파일을 와일드카드로 실행하면 놓친다.
- 잡으면 안 되는 입력은 그 룰이 잡지 않았는지만 본다. 다른 룰이 대신 잡았는지는 보지 않는다.
- 입력을 한 번에 이어서 넣으므로 횟수로 판단하는 룰은 이 방법으로 시험할 수 없다. 지금은 그런 커스텀 룰이 없다.
- 주석 처리한 초안 룰(100104, 100105)은 시험하지 않는다.

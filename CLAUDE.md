# mini-soc-homelab

## 명령
- ISMS 문서 정합성: `python -I isms/tools/check_isms.py`
- ISMS 검사기 시험: `python -I -m unittest discover -s isms/tools` (약 1분)
- 공개 정보 검사: `python -I isms/tools/check_push.py --all`. 커밋·푸시 때는 훅이 자동으로 돌린다. 레포를 새로 받으면 `git config core.hooksPath .githooks`를 한 번 실행해야 켜진다(Linux·macOS는 `chmod +x .githooks/pre-*`도 해야 한다).
- 서버 점검 스크립트 시험: Git Bash에서 `bash audit/tests/remote-test.sh` (target-web VM이 켜져 있어야 한다. 접속 주소는 레포 밖 `~/homelab-iso/target-web.txt`에서 읽는다). `run-tests.sh`를 Windows에서 직접 돌리면 실패가 나오므로 그 결과로 판단하지 않는다.

## 안전
- 격리 홈랩 안에서만 실행한다. 공격 재현은 Atomic Red Team 표준 테스트를 쓰고, 표준 테스트가 없는 룰(방화벽 차단·웹 공격·웹셸)만 `detections/`에 적힌 무해한 명령을 쓴다. 실행 전 스냅샷, 실행 후 `-Cleanup`이나 정리를 한다.
- VM은 필요한 것만 켠다. 호스트가 크래시된 적이 있다.
- 비밀번호·설치 산출물·설정 백업은 커밋하지 않는다. 비밀번호 입력과 변경은 사용자가 한다.
- 공개 정보 검사가 막으면 `--no-verify`로 지나가지 않는다. 틀리게 잡은 것이면 이유를 적어 `.githooks/allow.txt`에 넣는다.

## 기록 규칙
- 방화벽을 바꾸면 `firewall/`의 정책·시험·변경 이력(CHG-번호)을 함께 고친다.
- 점검·조치를 한 뒤에는 기존 탐지가 유지되는지 공격을 재현해 확인하고 그 결과를 적는다.
- `audit/results/`와 `audit/pc/results/`는 실행 결과 원자료다. 고치지 않고 새 파일로 추가한다.
- README의 수치(양호율·취약 건수·시험 건수)는 원자료나 보고서와 맞을 때만 고친다.
- 하지 않은 검증은 하지 않았다고 적는다.

세부 순서의 기준은 `docs/superpowers/plans/`의 계획 문서다.

# 탐지 룰 시험 실행기 (노트북 PowerShell 5.1)
# 시험만:      powershell -ExecutionPolicy Bypass -File rules\rule-test.ps1
# 시험+반영:   powershell -ExecutionPolicy Bypass -File rules\rule-test.ps1 -Apply   (커밋된 룰만, 시험을 통과했을 때만 서버에 반영)
# 룰·시험 입력을 묶어 wazuh-server에서 임시 사본으로 시험한다. -Apply가 없으면 운영 룰과 서비스는 건드리지 않는다.
param([switch]$Apply, [string]$Target = 'soc@192.168.56.10')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) "ruletest-$PID.sh"
$packArgs = @('-X', 'utf8', '-I', (Join-Path $PSScriptRoot 'tests\ruletest.py'), 'pack', '--out', $tmp)
if ($Apply) { $packArgs += '--apply' }
try {
  & python @packArgs
  if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine('묶기 실패: 시험하지 않았습니다.'); exit 2 }
  Write-Host "대상은 wazuh-server($Target)입니다. 접속 비밀번호와 sudo 비밀번호를 차례로 입력하세요."
  & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'audit\run-audit.ps1') -Target $Target -ScriptPath $tmp -Label ruletest
  $rc = $LASTEXITCODE
} finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force } }
exit $rc

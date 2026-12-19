# 점검 결과와 독립 대조 결과의 판정을 항목별로 비교한다. 수동 전용(PC-06·11)은 비교에서 뺀다.
# 사용: powershell -NoProfile -ExecutionPolicy Bypass -File audit\pc\tests\compare-verify.ps1 -Audit <pc-before-*.txt> -Verify <pc-verify-*.txt>
param([Parameter(Mandatory)][string]$Audit, [Parameter(Mandatory)][string]$Verify)
function Read-Verdicts($p) { $h = @{}; foreach ($l in [IO.File]::ReadAllLines($p)) { if ($l -match '^(PC-\d\d) \| (\S+) \| ') { $h[$Matches[1]] = $Matches[2] } }; $h }
$a = Read-Verdicts $Audit; $v = Read-Verdicts $Verify
$diff = 0
'| 항목 | 점검 | 독립 대조 | 일치 |'; '|---|---|---|---|'
foreach ($i in 1..18) {
  $id = 'PC-{0:D2}' -f $i
  if ($id -in 'PC-06', 'PC-11') { "| $id | $($a[$id]) | $($v[$id]) | 비교 제외(수동 전용) |"; continue }
  $same = $a[$id] -and ($a[$id] -eq $v[$id]); if (-not $same) { $diff++ }
  "| $id | $($a[$id]) | $($v[$id]) | $(if ($same) { '일치' } else { '**불일치**' }) |"
}
if ($diff) { "FAIL | 불일치 $diff / 16"; exit 1 } else { "PASS | 16/16 일치(수동 전용 2 제외)"; exit 0 }

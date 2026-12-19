# kisa-pc-audit.ps1 정적 검사 — 파싱 오류 0, 시스템을 바꾸는 명령 0, PC-01~18 판정이 각각 정확히 한 번.
# 사용: powershell -NoProfile -File audit\pc\tests\static-check.ps1 [-Path <점검 스크립트>]
param([string]$Path = '')
if (-not $Path) { $Path = Join-Path (Split-Path $PSScriptRoot -Parent) 'kisa-pc-audit.ps1' }
$fail = 0
if (-not (Test-Path -LiteralPath $Path)) { "FAIL | 대상 없음: $Path"; exit 1 }

$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errs)
"파싱 오류 $($errs.Count)"; if ($errs.Count) { $errs | ForEach-Object { "  $($_.Extent.StartLineNumber): $($_.Message)" }; $fail++ }

# 한글이 변수 이름에 붙음: "$days일"은 변수 'days일'(빈 값)로 읽힌다 — 12-19 verify-pc.ps1에서 근거 값이 비어 나와 발견. "$($days)일"로 써야 한다
$hv = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.VariablePath.UserPath -match '[\uAC00-\uD7A3]' }, $true))
"한글 붙은 변수 $($hv.Count)"; if ($hv.Count) { $hv | ForEach-Object { "  $($_.Extent.StartLineNumber): $($_.Extent.Text)" }; $fail++ }

# 읽기 전용 위반: 쓰기 계열 cmdlet, 그리고 외부 명령의 쓰기 인자
$badCmd = '^(Set|New|Remove|Clear|Stop|Start|Restart|Disable|Enable|Rename|Move|Copy|Grant|Revoke|Block|Unblock|Install|Uninstall|Register|Unregister|Suspend|Resume|Update|Reset|Rename|Write)-'
$okCmd  = '^(Write-Output|Write-Host|New-Object)$'   # New-Object는 .NET 객체 생성뿐 — 시스템 변경 아님
$badAdd = '^Add-(?!Result$)'   # Add-* 는 금지, 판정 함수 Add-Result만 예외
$cmds = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
$viol = @()
foreach ($c in $cmds) {
  $name = $c.GetCommandName(); if (-not $name) { continue }
  $text = $c.Extent.Text
  if (($name -match $badCmd -and $name -notmatch $okCmd) -or $name -match $badAdd) { $viol += "$($c.Extent.StartLineNumber): $name" }
  if ($name -match '^(reg|reg\.exe)$' -and $text -match '\s(add|delete|import|restore|load|unload|copy)\s') { $viol += "$($c.Extent.StartLineNumber): $text" }
  if ($name -match '^(net|net\.exe)$' -and $text -match '\s(accounts|user|share)\s.*/' ) { $viol += "$($c.Extent.StartLineNumber): $text" }
  if ($name -match '^secedit' -and $text -notmatch '/export') { $viol += "$($c.Extent.StartLineNumber): $text" }
  if ($name -match '^bcdedit' -and $text -match '/(set|delete|create|copy|import|default)') { $viol += "$($c.Extent.StartLineNumber): $text" }
}
# 예외: 결과 파일 저장(Out-File)과 secedit 임시 파일 삭제는 [IO.File] 메서드로만 한다 → 위 목록에 걸리지 않음
# 함수 이름이 기본 별칭과 겹치면 별칭이 먼저 실행된다(12-18 'R' = Invoke-History로 18개 판정이 모두 사라진 사례)
$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object Name
$clash = @($fns | Where-Object { Get-Alias -Name $_ -ErrorAction SilentlyContinue })
"별칭 충돌 $($clash.Count)"; if ($clash.Count) { "  $($clash -join ', ')"; $fail++ }
# 항목 본문을 dot-source(. $Body)로 돌리면 본문 변수가 Invoke-Check 매개변수를 덮어쓴다(12-18 PC-07 $id 재현)
$dot = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq 'Dot' -and $n.CommandElements[0].Extent.Text -eq '$Body' }, $true))
"dot-source 본문 $($dot.Count)"; if ($dot.Count) { $fail++ }
"금지 명령 $($viol.Count)"; if ($viol.Count) { $viol | ForEach-Object { "  $_" }; $fail++ }

# 판정 호출: Add-Result 'PC-NN' 이 항목마다 1곳 이상(분기마다 있으므로). '실행 시 정확히 1줄'은 tests/output-check.ps1이 실제 출력으로 확인한다
$calls = $cmds | Where-Object { $_.GetCommandName() -eq 'Add-Result' }
$ids = foreach ($c in $calls) { $e = $c.CommandElements; if ($e.Count -ge 2) { $e[1].Extent.Text.Trim("'`"") } }
$miss = @()
foreach ($n in 1..18) { $id = 'PC-{0:D2}' -f $n; $k = @($ids | Where-Object { $_ -eq $id }).Count; if ($k -eq 0) { $miss += $id } }
"항목 $(18 - $miss.Count)/18"; if ($miss.Count) { "  누락: $($miss -join ',')"; $fail++ }

if ($fail) { "FAIL"; exit 1 } else { "PASS | 파싱 오류 0 · 한글 붙은 변수 0 · 별칭 충돌 0 · dot-source 0 · 금지 명령 0 · 항목 18/18"; exit 0 }

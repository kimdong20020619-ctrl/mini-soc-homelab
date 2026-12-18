# kisa-pc-audit.ps1 결과 파일 형식 검사 — 머리줄 1, PC-01~18 각 정확히 1줄(순서대로), 판정값 5종 중 하나, 근거 비어 있지 않음, SUMMARY 합계 = 18이고 줄 수와 일치.
# 사용: powershell -NoProfile -File audit\pc\tests\output-check.ps1 -Path <결과 파일>
param([Parameter(Mandatory = $true)][string]$Path)
$L = [IO.File]::ReadAllLines($Path, [Text.Encoding]::UTF8)
$fail = @()
if ($L[0] -notmatch '^== KISA 2026 PC 점검 Label=') { $fail += '머리줄 없음' }
$items = @($L | Where-Object { $_ -match '^PC-\d\d \| ' })
$ids = $items | ForEach-Object { ($_ -split ' \| ')[0] }
$want = 1..18 | ForEach-Object { 'PC-{0:D2}' -f $_ }
if (($ids -join ',') -ne ($want -join ',')) { $fail += "항목 순서·개수 불일치: $($ids -join ',')" }
$ok = '양호', '취약', '수동', '해당없음', '점검불가'
foreach ($i in $items) { $p = $i -split ' \| ', 3; if ($p.Count -lt 3 -or $p[1] -notin $ok -or -not $p[2].Trim()) { $fail += "형식 오류: $i" } }
$sum = $L | Where-Object { $_ -match '^SUMMARY \| ' } | Select-Object -Last 1
if (-not $sum) { $fail += 'SUMMARY 없음' } else {
  $n = [regex]::Matches($sum, '\d+') | ForEach-Object { [int]$_.Value }
  if (($n | Measure-Object -Sum).Sum -ne 18) { $fail += "SUMMARY 합계 $(($n | Measure-Object -Sum).Sum) ≠ 18" }
  for ($k = 0; $k -lt 5; $k++) { $c = @($items | Where-Object { ($_ -split ' \| ')[1] -eq $ok[$k] }).Count; if ($c -ne $n[$k]) { $fail += "SUMMARY $($ok[$k]) $($n[$k]) ≠ 실제 $c" } }
}
if ($fail.Count) { $fail | ForEach-Object { "FAIL | $_" }; exit 1 } else { "PASS | 항목 18/18 순서·형식 정상 · $sum"; exit 0 }

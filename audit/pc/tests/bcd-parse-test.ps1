# PC-08 bcdedit 파서 단위 시험 — 점검 스크립트에서 Get-BcdEntries 함수만 AST로 꺼내 예시 출력에 적용한다.
# fixtures: *-vm-real.txt = win11-target 관리자 실측(2026-12-19 05:19Z, capture-bcd.ps1). *-winre.txt·*-ubuntu.txt = 실측 형식을 본뜬 합성(다른 OS 항목은 VM에 없어서 합성으로만 시험).
param([string]$Path = '')
if (-not $Path) { $Path = Join-Path (Split-Path $PSScriptRoot -Parent) 'kisa-pc-audit.ps1' }
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
foreach ($want in 'Get-BcdEntries', 'Get-OtherOsEntries') {
  $fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $want }, $true) | Select-Object -First 1
  if (-not $fn) { "FAIL | $want 없음"; exit 1 }
  . ([scriptblock]::Create($fn.Extent.Text))
}
$fx = Join-Path $PSScriptRoot 'fixtures'
$fail = @()
$os = @(Get-BcdEntries ([IO.File]::ReadAllLines((Join-Path $fx 'bcd-osloader-winre.txt'))))
if ($os.Count -ne 2) { $fail += "osloader 항목 수 $($os.Count) ≠ 2" }
$real = @($os | Where-Object { -not $_.WinPE })
if ($real.Count -ne 1) { $fail += "WinRE 제외 후 $($real.Count) ≠ 1" }
if ($real[0].Description -ne 'Windows 11') { $fail += "설명 '$($real[0].Description)' ≠ 'Windows 11'" }
$fw = @(Get-BcdEntries ([IO.File]::ReadAllLines((Join-Path $fx 'bcd-firmware-ubuntu.txt'))))
$apps = @($fw | Where-Object { $_.Identifier -ne '{fwbootmgr}' })
if ($apps.Count -ne 2) { $fail += "펌웨어 항목(fwbootmgr 제외) $($apps.Count) ≠ 2" }
if ((@($apps | ForEach-Object Description) -join ',') -ne 'Windows Boot Manager,ubuntu') { $fail += "펌웨어 설명 '$(@($apps | ForEach-Object Description) -join ',')'" }
# 실측: osloader 2(Windows 11 + WinRE winpe Yes), 펌웨어 4블록(fwbootmgr·bootmgr·UiApp·VBOX HARDDISK)
$ro = @(Get-BcdEntries ([IO.File]::ReadAllLines((Join-Path $fx 'bcd-osloader-vm-real.txt'))))
if ($ro.Count -ne 2 -or @($ro | Where-Object { -not $_.WinPE }).Count -ne 1 -or @($ro | Where-Object { -not $_.WinPE })[0].Description -ne 'Windows 11') { $fail += "실측 osloader 해석 오류: $(@($ro | ForEach-Object { "$($_.Description)/winpe=$($_.WinPE)" }) -join '; ')" }
$rf = @(Get-BcdEntries ([IO.File]::ReadAllLines((Join-Path $fx 'bcd-firmware-vm-real.txt'))) | Where-Object { $_.Identifier -ne '{fwbootmgr}' })
if ((@($rf | ForEach-Object Description) -join ',') -ne 'Windows Boot Manager,UiApp,UEFI VBOX HARDDISK VB222d5a51-0d950535') { $fail += "실측 펌웨어 해석 오류: $(@($rf | ForEach-Object Description) -join ',')" }
# 메뉴(displayorder)와 EFI 경로: 실측 {bootmgr} 메뉴 1개, 합성은 메뉴 2개 + 설명이 일반적인 ubuntu shim
$rbm = @(Get-BcdEntries ([IO.File]::ReadAllLines((Join-Path $fx 'bcd-firmware-vm-real.txt'))) | Where-Object { $_.Identifier -eq '{bootmgr}' })
if ($rbm.Count -ne 1 -or (@($rbm[0].DisplayOrder) -join ',') -ne '{current}') { $fail += "실측 {bootmgr} displayorder '$(@($rbm[0].DisplayOrder) -join ',')' ≠ '{current}'" }
$mm = @(Get-BcdEntries ([IO.File]::ReadAllLines((Join-Path $fx 'bcd-firmware-uefios-multimenu.txt'))))
$mbm = @($mm | Where-Object { $_.Identifier -eq '{bootmgr}' })
if (@($mbm[0].DisplayOrder).Count -ne 2) { $fail += "합성 메뉴 수 $(@($mbm[0].DisplayOrder).Count) ≠ 2" }
$ue = @($mm | Where-Object { $_.Description -eq 'UEFI OS' })
if ($ue.Count -ne 1 -or $ue[0].Path -ne '\EFI\ubuntu\shimx64.efi') { $fail += "합성 UEFI OS path '$($ue[0].Path)'" }
# 다른 OS 후보: 실측은 0개, 합성 ubuntu·UEFI OS shim·두 번째 Windows(별도 ESP의 GUID 항목)는 각각 잡혀야 한다
$cand = { param($file) @(Get-OtherOsEntries @(Get-BcdEntries ([IO.File]::ReadAllLines((Join-Path $fx $file))) | Where-Object { $_.Identifier -ne '{fwbootmgr}' })) }
if ((& $cand 'bcd-firmware-vm-real.txt').Count -ne 0) { $fail += "실측 다른 OS 후보 $((& $cand 'bcd-firmware-vm-real.txt') -join ',') ≠ 0" }
foreach ($f in 'bcd-firmware-ubuntu.txt', 'bcd-firmware-uefios-multimenu.txt', 'bcd-firmware-second-windows.txt') { if ((& $cand $f).Count -ne 1) { $fail += "$f 다른 OS 후보 $((& $cand $f).Count) ≠ 1" } }
if ($fail.Count) { $fail | ForEach-Object { "FAIL | $_" }; exit 1 } else { "PASS | 합성: osloader WinRE 제외→1, 펌웨어 ubuntu 보존 · 실측(VM): osloader 2→1(Windows 11), 펌웨어 3(fwbootmgr 제외), 메뉴 {current} 1개 · 합성 메뉴 2개·UEFI OS path 추출 · 다른 OS 후보 실측 0, 합성 3종 각 1"; exit 0 }

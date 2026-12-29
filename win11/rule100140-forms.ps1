# 92213 오탐 조정(룰 100140~100142)과 100103·100106의 재현 시험. win11-target의 PowerShell에서 실행한다.
# 파일 내용은 글자 한 줄을 출력하는 명령뿐이고, 내려받기는 이 VM의 닫힌 포트로만 시도해 실제로 받는 것이 없다.
# 표준 테스트에 없는 조건(이름·폴더·만든 프로그램)을 보려고 따로 만들었다.
$t0 = (Get-Date).ToUniversalTime()
"== 시작 $($t0.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
$tmp = Join-Path $env:LOCALAPPDATA 'Temp'
$like = Join-Path $tmp '__PSScriptPolicyTest_homelab1.tst.ps1'    # PowerShell이 만드는, 이름을 흉내 낸 파일
$byCmd = Join-Path $tmp '__PSScriptPolicyTest_homelab2.tst.ps1'   # 같은 이름 형식이지만 cmd가 만드는 파일
$other = Join-Path $tmp 'homelab-92213.ps1'                       # 이름이 다른 파일
$text = "Write-Output 'homelab'"
function Step($n, $what) { '{0}  {1}  {2}' -f (Get-Date).ToUniversalTime().ToString('HH:mm:ss'), $n, $what; Start-Sleep 1 }
try {
  Step 'A1' 'PowerShell을 새로 켬 (정책 확인 파일이 저절로 생김)'
  cmd.exe /c 'powershell.exe -NoProfile -Command Get-Date' | Out-Null
  Step 'A2' 'PowerShell이 이름이 다른 .ps1을 Temp에 만듦'
  Set-Content -LiteralPath $other -Value $text
  Step 'A3' 'cmd가 같은 이름 형식의 파일을 Temp에 만듦'
  cmd.exe /c "echo $text> `"$byCmd`""
  Step 'B1' 'PowerShell이 이름을 흉내 낸 파일을 만듦 (여기서는 경보가 빠짐)'
  Set-Content -LiteralPath $like -Value $text
  Step 'B2' '그 파일을 PowerShell -File로 실행 (부모 cmd)'
  cmd.exe /c "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$like`""
  Step 'C1' 'PowerShell로 .ps1 내려받기 시도'
  cmd.exe /c 'powershell.exe -NoProfile -Command "try { Invoke-WebRequest http://127.0.0.1:9/a.ps1 -OutFile $env:TEMP\homelab-dl.ps1 -TimeoutSec 3 } catch { 1 }"' | Out-Null
  Step 'C2' 'curl.exe로 내려받기 시도'
  curl.exe -s -m 3 -o NUL http://127.0.0.1:9/a.html
  Step 'C3' '정상: 다른 프로그램의 인자에 curl https 글자'
  findstr.exe /c:"curl https://www.example.com" C:\Windows\win.ini
} finally {
  Remove-Item -LiteralPath $like, $byCmd, $other, (Join-Path $tmp 'homelab-dl.ps1') -Force -ErrorAction SilentlyContinue
}
Start-Sleep 3
'== Sysmon EID 11 (Temp에 생긴 .ps1)'
$ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,11; StartTime=$t0.ToLocalTime()} | Sort-Object TimeCreated
function Field($m, $n) { ($m -match "^${n}:")[0] -replace "^${n}:\s*", '' }
foreach ($e in $ev | Where-Object Id -eq 11) {
  $m = $e.Message -split "`r?`n"; $f = Field $m 'TargetFilename'
  if ($f -like '*.ps1') { '{0}  {1} | {2}' -f $e.TimeCreated.ToUniversalTime().ToString('HH:mm:ss'), (Split-Path (Field $m 'Image') -Leaf), $f }
}
'== Sysmon EID 1 (시험에서 띄운 프로세스)'
foreach ($e in $ev | Where-Object Id -eq 1) {
  $m = $e.Message -split "`r?`n"; $i = Split-Path (Field $m 'Image') -Leaf
  if ($i -in 'cmd.exe', 'powershell.exe', 'curl.exe', 'findstr.exe') { '{0}  {1} | {2}' -f $e.TimeCreated.ToUniversalTime().ToString('HH:mm:ss'), $i, (Field $m 'CommandLine') }
}
"== 남은 시험 파일 $(@(Get-ChildItem $tmp -Filter '*homelab*.ps1' -ErrorAction SilentlyContinue).Count)개"
"== 끝 $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"

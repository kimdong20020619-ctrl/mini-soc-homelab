# 룰 100101(인코딩된 PowerShell)의 축약 옵션 시험. win11-target의 PowerShell에서 실행한다.
# 공격 재현은 Atomic T1059.001 #17로 하고, 이 스크립트는 표준 테스트에 없는 옵션 형태만 본다.
# 인코딩한 내용은 글자 한 줄을 출력하는 명령뿐이라 정리할 것이 없다.
$t0 = (Get-Date).ToUniversalTime()
"== 시작 $($t0.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
# 앞의 6개는 탐지돼야 하고, 뒤의 2개는 탐지되면 안 된다(이전 룰은 plain-e를 잘못 탐지하는 형태)
foreach ($f in '-e', '-ec', '-en', '-enco', '-EncodedCommand', '/ec') {
  $b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'form $f'"))
  cmd.exe /c "powershell.exe -NoProfile $f $b"
  Start-Sleep 1
}
cmd.exe /c 'powershell.exe -NoProfile -Command echo plain-e -e abc'
cmd.exe /c 'powershell.exe -NoProfile -Command echo xcopy C:\a C:\b /e /i'
Start-Sleep 3
"== Sysmon EID 1 (부모가 cmd.exe인 powershell.exe)"
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$t0.ToLocalTime()} | Sort-Object TimeCreated | ForEach-Object {
  $m = $_.Message -split "`r?`n"
  if (($m -match '^Image:')[0] -like '*\powershell.exe' -and ($m -match '^ParentImage:')[0] -like '*\cmd.exe') {
    '{0}  {1}' -f $_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss'), (($m -match '^CommandLine:')[0] -replace '^CommandLine:\s*', '')
  }
}
"== 끝 $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"

# KISA 2026 PC 조치 — win11-target에서 before 점검의 취약 항목(수동 판정 포함)만 조치한다.
# !! 시스템 설정을 바꾼다. 먼저 스냅샷 before-pc-hardening(VM 끔)을 찍는다. 조치 전 설정은 C:\lab\backup-<UTC>와 \\VBoxSvr\out에 백업한다.
# 대상(2026-12-19 결정): PC-01·02 암호 정책·계정, PC-04 기본 공유, PC-05 불필요 서비스 6개, PC-09 임시 파일, PC-16 화면보호기, PC-17 자동 실행, PC-18 원격 지원
# 사용(관리자 PowerShell, analyst 로그인): powershell -NoProfile -ExecutionPolicy Bypass -File \\VBoxSvr\share\harden-pc.ps1
param([string]$OutDir = '\\VBoxSvr\out')
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '관리자 PowerShell에서 실행해야 한다' }
$start = (Get-Date).ToUniversalTime(); $stamp = $start.ToString('yyyyMMddTHHmmssZ')
$bk = "C:\lab\backup-$stamp"; New-Item -ItemType Directory -Force -Path $bk | Out-Null
$user = $env:USERNAME
$lines = New-Object System.Collections.Generic.List[string]
function Log([string]$Id, [string]$Result, [string]$Detail) { $lines.Add("$Id | $Result | $Detail"); Write-Host "$Id | $Result | $Detail" }
function SetReg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
  if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
  New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}
function GetReg([string]$Path, [string]$Name) { $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue; if ($k -and $k.GetValueNames() -contains $Name) { "$($k.GetValue($Name))" } else { '(없음)' } }

# ── 백업: 보안 정책, 조치하는 레지스트리 키, 서비스 시작 유형, 공유, 계정 속성
& secedit.exe /export /areas SECURITYPOLICY /cfg "$bk\secpol-before.inf" /quiet | Out-Null
if (-not (Test-Path "$bk\secpol-before.inf")) { throw 'secedit 백업 실패 — 조치하지 않고 멈춤' }
$keys = @{
  'lanman'   = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
  'cacheP'   = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache'
  'desktop'  = 'HKCU\Control Panel\Desktop'
  'explorer' = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
  'ts'       = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
  'ra'       = 'HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance'
}
foreach ($k in $keys.Keys) { & reg.exe export $keys[$k] "$bk\$k.reg" /y 2>$null | Out-Null; if ($LASTEXITCODE -ne 0) { "$($keys[$k]) 없음(조치 전 키 없음)" | Set-Content "$bk\$k.absent.txt" -Encoding UTF8 } }
$svc = 'Spooler', 'upnphost', 'TrkWks', 'WerSvc', 'hidserv', 'Browser'
Get-CimInstance Win32_Service | Where-Object { $_.Name -in $svc } | Select-Object Name, State, StartMode | Export-Csv "$bk\services-before.csv" -NoTypeInformation -Encoding UTF8
Get-SmbShare | Select-Object Name, Path, Description | Export-Csv "$bk\shares-before.csv" -NoTypeInformation -Encoding UTF8
Get-LocalUser -Name $user | Select-Object Name, PasswordExpires, PasswordRequired, PasswordLastSet | Export-Csv "$bk\account-before.csv" -NoTypeInformation -Encoding UTF8
Log 'BACKUP' '완료' $bk

# 항목마다 따로 실행하고, 하나가 실패해도 나머지는 계속한다
function Step([string]$Id, [scriptblock]$Do) { try { $d = & $Do; Log $Id '조치' "$d" } catch { Log $Id '실패' $_.Exception.Message } }

Step 'PC-01·02' {
  # 원문 p557 조치 예시 값: 복잡성 사용·최소 8자·최근 4개 기억·최대 90일·최소 1일
  $inf = "$bk\secpol-after.inf"; $db = "$bk\secpol.sdb"
  @('[Unicode]', 'Unicode=yes', '[System Access]', 'PasswordComplexity = 1', 'MinimumPasswordLength = 8', 'PasswordHistorySize = 4',
    'MinimumPasswordAge = 1', 'MaximumPasswordAge = 90', '[Version]', 'signature="$CHICAGO$"', 'Revision=1') | Set-Content -Path $inf -Encoding Unicode
  & secedit.exe /configure /db $db /cfg $inf /areas SECURITYPOLICY /quiet | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "secedit /configure 실패($LASTEXITCODE)" }
  # 원문 p555 조치 사례: 계정의 '암호 사용 기간 제한 없음' 해제. 암호 필요 없음 플래그도 끈다
  Set-LocalUser -Name $user -PasswordNeverExpires $false
  & net.exe user $user /passwordreq:yes | Out-Null
  $u = Get-LocalUser -Name $user
  "정책 복잡성1·길이8·기억4·최소1일·최대90일; $user PasswordExpires=$($u.PasswordExpires) PasswordRequired=$($u.PasswordRequired)"
}
Step 'PC-04' {
  $b = GetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareWks'
  SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareWks' 0
  # 기본 공유는 지금 지우고, AutoShareWks=0으로 재부팅 후에도 다시 생기지 않게 한다
  foreach ($n in @(Get-SmbShare | Where-Object { $_.Name -match '^([A-Za-z]|ADMIN)\$$' } | ForEach-Object Name)) { & net.exe share $n /delete /y | Out-Null }
  $left = @(Get-SmbShare | Where-Object { $_.Name -ne 'IPC$' } | ForEach-Object Name)
  if ($left.Count) { throw "남은 공유: $($left -join ',')" }
  "AutoShareWks $b → 0; 기본 공유 삭제, 남은 공유 IPC`$뿐"
}
Step 'PC-05' {
  $r = foreach ($s in $svc) {
    $o = Get-Service $s -ErrorAction SilentlyContinue
    if (-not $o -or $o.ServiceName -ne $s) { "$s 없음"; continue }   # 표시 이름만 같은 드라이버(bowser)를 건드리지 않는다
    $b = "$($o.Status)/$($o.StartType)"
    Set-Service -Name $s -StartupType Disabled -ErrorAction Stop
    Stop-Service -Name $s -Force -ErrorAction SilentlyContinue
    $a = Get-Service $s; "$s $b → $($a.Status)/$($a.StartType)"
  }
  $r -join ', '
}
Step 'PC-09' {
  $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache'
  $b = GetReg $p 'Persistent'; SetReg $p 'Persistent' 0
  "컴퓨터 정책 Persistent $b → 0(모든 사용자 적용)"
}
Step 'PC-16' {
  $p = 'HKCU:\Control Panel\Desktop'
  $b = "SCRNSAVE.EXE=$(GetReg $p 'SCRNSAVE.EXE'), Active=$(GetReg $p 'ScreenSaveActive'), TimeOut=$(GetReg $p 'ScreenSaveTimeOut'), IsSecure=$(GetReg $p 'ScreenSaverIsSecure')"
  if (-not (Test-Path "$env:windir\system32\scrnsave.scr")) { throw 'scrnsave.scr 없음' }
  SetReg $p 'SCRNSAVE.EXE' "$env:windir\system32\scrnsave.scr" 'String'
  SetReg $p 'ScreenSaveActive' '1' 'String'
  SetReg $p 'ScreenSaveTimeOut' '600' 'String'
  SetReg $p 'ScreenSaverIsSecure' '1' 'String'
  "$b → scrnsave.scr, Active=1, TimeOut=600, IsSecure=1($user)"
}
Step 'PC-17' {
  $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
  $b = GetReg $p 'NoDriveTypeAutoRun'; SetReg $p 'NoDriveTypeAutoRun' 255
  "컴퓨터 정책 NoDriveTypeAutoRun $b → 255(원문 조치 1, 모든 드라이브)"
}
Step 'PC-18' {
  $p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
  $b1 = GetReg $p 'fAllowUnsolicited'; $b2 = GetReg $p 'fAllowToGetHelp'
  $b3 = GetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
  SetReg $p 'fAllowUnsolicited' 0; SetReg $p 'fAllowToGetHelp' 0
  SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
  "정책 fAllowUnsolicited $b1 → 0, 정책 fAllowToGetHelp $b2 → 0, 시스템 속성 fAllowToGetHelp $b3 → 0"
}

$head = "== KISA 2026 PC 조치 시작 $($start.ToString('yyyy-MM-ddTHH:mm:ssZ')) 계정=$($me.Name) 백업=$bk"
$all = @($head) + $lines
if (Test-Path -LiteralPath $OutDir) {
  $f = Join-Path $OutDir "pc-harden-$stamp.txt"
  [IO.File]::WriteAllLines($f, [string[]]$all, (New-Object Text.UTF8Encoding $false)); "저장: $f"
  Copy-Item -Recurse $bk (Join-Path $OutDir "backup-$stamp") -Force; "백업 사본: $(Join-Path $OutDir "backup-$stamp")"
}

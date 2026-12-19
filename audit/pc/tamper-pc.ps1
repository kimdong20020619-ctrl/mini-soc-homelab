# KISA 2026 PC 역변조 시험 — 설정을 일부러 취약·양호로 바꾼 뒤 점검 스크립트를 돌려 판정이 따라 바뀌는지 본다.
# !! 시스템 설정을 바꾼다. 스냅샷 before-pc-tamper가 있는 시험용 VM(win11-target)에서만 실행하고, 끝나면 스냅샷으로 되돌린다.
# 경우마다 필요한 상태를 전부 직접 설정하므로(앞 경우에 기대지 않음) 순서를 바꿔도 결과가 같아야 한다. 단 PC-05는 양호 → 취약 순서이고, 서비스를 끄므로(wuauserv 포함 — PC-10 판정에 영향) 맨 끝에 둔다.
# 사용(관리자 PowerShell, analyst 로그인): powershell -NoProfile -ExecutionPolicy Bypass -File \\VBoxSvr\share\tamper-pc.ps1 [-Item PC-16]
param([string]$Item = '', [string]$Audit = '\\VBoxSvr\share\kisa-pc-audit.ps1', [string]$OutDir = '\\VBoxSvr\out')
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '관리자 PowerShell에서 실행해야 한다' }
$work = 'C:\tamper'; New-Item -ItemType Directory -Force -Path $work | Out-Null
$tmpOut = Join-Path $work 'audit-out'; New-Item -ItemType Directory -Force -Path $tmpOut | Out-Null
$user = $env:USERNAME

function SetReg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
  if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
  New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}
function DelReg([string]$Path, [string]$Name) { if (Test-Path $Path) { Remove-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue } }
# 암호 정책은 secedit 템플릿으로 한 번에 설정한다(복잡성은 net accounts로 못 바꿈)
function SetPwPolicy([int]$Cx, [int]$Len, [int]$Hist, [int]$MinAge, [int]$MaxAge) {
  $inf = Join-Path $work 'pw.inf'; $db = Join-Path $work 'pw.sdb'
  @('[Unicode]', 'Unicode=yes', '[System Access]', "PasswordComplexity = $Cx", "MinimumPasswordLength = $Len", "PasswordHistorySize = $Hist",
    "MinimumPasswordAge = $MinAge", "MaximumPasswordAge = $MaxAge", '[Version]', 'signature="$CHICAGO$"', 'Revision=1') | Set-Content -Path $inf -Encoding Unicode
  & secedit.exe /configure /db $db /cfg $inf /areas SECURITYPOLICY /quiet | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "secedit /configure 실패($LASTEXITCODE)" }
  Remove-Item $db, $inf -Force -ErrorAction SilentlyContinue
}
function SetAcct([bool]$NeverExpires, [bool]$PwRequired) {
  Set-LocalUser -Name $user -PasswordNeverExpires $NeverExpires
  & net.exe user $user /passwordreq:$(if ($PwRequired) { 'yes' } else { 'no' }) | Out-Null
}
$ssKey = 'HKCU:\Control Panel\Desktop'
function SetSaver($Exe, $Active, $Timeout, $Secure) {
  DelReg 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' 'SCRNSAVE.EXE'
  foreach ($p in @(@('SCRNSAVE.EXE', $Exe), @('ScreenSaveActive', $Active), @('ScreenSaveTimeOut', $Timeout), @('ScreenSaverIsSecure', $Secure))) {
    if ($null -eq $p[1]) { DelReg $ssKey $p[0] } else { SetReg $ssKey $p[0] "$($p[1])" 'String' }
  }
}
$cacheP = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache'
$cacheU = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache'
$exL = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$apH = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers'
$ts = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$vhd = Join-Path $work 'fat.vhdx'
function Diskpart([string[]]$Cmds) { $f = Join-Path $work 'dp.txt'; $Cmds | Set-Content $f -Encoding ASCII; & diskpart.exe /s $f | Out-Null; $c = $LASTEXITCODE; Remove-Item $f -Force; if ($c -ne 0) { throw "diskpart 실패($c)" } }
$script:bcdGuid = $null
$svc = 'wuauserv', 'Browser', 'CryptSvc', 'Dhcp', 'TrkWks', 'Dnscache', 'WerSvc', 'hidserv', 'Spooler', 'RemoteRegistry', 'upnphost'

# 경우: 항목, 이름, 기대 판정, 적용할 변경
$cases = @(
  @{ I = 'PC-01'; N = '최대 사용 기간 120일(계정 만료 있음)'; E = '취약'; A = { SetPwPolicy 1 8 4 1 120; SetAcct $false $true } }
  @{ I = 'PC-01'; N = '90일이지만 계정 만료 없음'; E = '취약'; A = { SetPwPolicy 1 8 4 1 90; SetAcct $true $true } }
  @{ I = 'PC-01'; N = '90일 + 계정 만료 있음'; E = '양호'; A = { SetPwPolicy 1 8 4 1 90; SetAcct $false $true } }
  @{ I = 'PC-02'; N = '복잡성만 꺼짐'; E = '취약'; A = { SetPwPolicy 0 8 4 1 90; SetAcct $false $true } }
  @{ I = 'PC-02'; N = '길이 7'; E = '취약'; A = { SetPwPolicy 1 7 4 1 90; SetAcct $false $true } }
  @{ I = 'PC-02'; N = '기억 3'; E = '취약'; A = { SetPwPolicy 1 8 3 1 90; SetAcct $false $true } }
  @{ I = 'PC-02'; N = '최소 사용 기간 0'; E = '취약'; A = { SetPwPolicy 1 8 4 0 90; SetAcct $false $true } }
  @{ I = 'PC-02'; N = '계정 암호 필요 없음'; E = '취약'; A = { SetPwPolicy 1 8 4 1 90; SetAcct $false $false } }
  @{ I = 'PC-02'; N = '모든 조건 충족'; E = '양호'; A = { SetPwPolicy 1 8 4 1 90; SetAcct $false $true } }
  @{ I = 'PC-03'; N = 'SecurityLevel=1'; E = '취약'; A = { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SecurityLevel' 1 } }
  @{ I = 'PC-03'; N = 'SecurityLevel=0'; E = '양호'; A = { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SecurityLevel' 0 } }
  @{ I = 'PC-03'; N = 'SecurityLevel 문자열 ""(형식 오류)'; E = '점검불가'; A = { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SecurityLevel' '' 'String' } }
  @{ I = 'PC-04'; N = 'Everyone 공유 추가'; E = '취약'; A = { New-Item -ItemType Directory -Force "$work\share" | Out-Null; if (-not (Get-SmbShare -Name tamper -ErrorAction SilentlyContinue)) { New-SmbShare -Name tamper -Path "$work\share" -FullAccess Everyone | Out-Null } } }
  @{ I = 'PC-04'; N = '공유 전부 제거 + AutoShareWks=0'; E = '양호'; A = { foreach ($n in @(Get-SmbShare | Where-Object { $_.Name -ne 'IPC$' } | ForEach-Object Name)) { & net.exe share $n /delete /y | Out-Null }
      $left = @(Get-SmbShare | Where-Object { $_.Name -ne 'IPC$' } | ForEach-Object Name); if ($left.Count) { throw "공유 삭제 안 됨: $($left -join ',')" }; SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareWks' 0 } }
  @{ I = 'PC-07'; N = 'FAT32 가상 디스크 연결'; E = '취약'; A = { if (-not (Test-Path $vhd)) { Diskpart @("create vdisk file=`"$vhd`" maximum=64 type=expandable", "select vdisk file=`"$vhd`"", 'attach vdisk', 'convert mbr', 'create partition primary', 'format fs=fat32 quick label=TAMPER') } else { Diskpart @("select vdisk file=`"$vhd`"", 'attach vdisk') } } }
  @{ I = 'PC-07'; N = '가상 디스크 분리'; E = '양호'; A = { Diskpart @("select vdisk file=`"$vhd`"", 'detach vdisk') } }
  @{ I = 'PC-08'; N = '부트 메뉴에 두 번째 로더 추가'; E = '취약'; A = { $o = (& bcdedit.exe /copy '{current}' /d 'tamper-second-os') -join ' '; if ($o -notmatch '(\{[0-9a-fA-F-]{36}\})') { throw "bcdedit /copy 실패: $o" }; $script:bcdGuid = $Matches[1]; & bcdedit.exe /displayorder $script:bcdGuid /addlast | Out-Null } }
  @{ I = 'PC-08'; N = '추가한 로더 삭제'; E = '양호'; A = { if ($script:bcdGuid) { & bcdedit.exe /delete $script:bcdGuid /cleanup | Out-Null } } }
  @{ I = 'PC-09'; N = '정책 없음·사용자 1'; E = '취약'; A = { DelReg $cacheP 'Persistent'; SetReg $cacheU 'Persistent' 1 } }
  @{ I = 'PC-09'; N = '사용자 설정 0(계정 1개)'; E = '양호'; A = { DelReg $cacheP 'Persistent'; SetReg $cacheU 'Persistent' 0 } }
  @{ I = 'PC-09'; N = '컴퓨터 정책 0·사용자 1'; E = '양호'; A = { SetReg $cacheP 'Persistent' 0; SetReg $cacheU 'Persistent' 1 } }
  @{ I = 'PC-10'; N = 'NoAutoUpdate=1'; E = '취약'; A = { DelReg $au 'AUOptions'; SetReg $au 'NoAutoUpdate' 1 } }
  @{ I = 'PC-10'; N = 'AUOptions=3(다운로드만)'; E = '취약'; A = { DelReg $au 'NoAutoUpdate'; SetReg $au 'AUOptions' 3 } }
  @{ I = 'PC-10'; N = '정책 제거'; E = '수동'; A = { DelReg $au 'NoAutoUpdate'; DelReg $au 'AUOptions' } }
  @{ I = 'PC-12'; N = 'AutoAdminLogon=1'; E = '취약'; A = { SetReg $wl 'AutoAdminLogon' '1' 'String'; DelReg $wl 'DefaultPassword' } }
  @{ I = 'PC-12'; N = 'DefaultPassword 값만 있음(원문 기준은 자동 로그인 여부뿐 → 양호, 근거에 경고)'; E = '양호'; A = { SetReg $wl 'AutoAdminLogon' '0' 'String'; SetReg $wl 'DefaultPassword' 'tamper-dummy' 'String' } }
  @{ I = 'PC-12'; N = '둘 다 없음'; E = '양호'; A = { SetReg $wl 'AutoAdminLogon' '0' 'String'; DelReg $wl 'DefaultPassword' } }
  @{ I = 'PC-15'; N = 'Public 방화벽 끔'; E = '취약'; A = { Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block; Set-NetFirewallProfile -Profile Public -Enabled False } }
  @{ I = 'PC-15'; N = 'Public 기본 인바운드 허용'; E = '취약'; A = { Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block; Set-NetFirewallProfile -Profile Public -DefaultInboundAction Allow } }
  @{ I = 'PC-15'; N = '전부 사용·차단'; E = '양호'; A = { Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block } }
  @{ I = 'PC-16'; N = '조건 충족(600초·암호)'; E = '양호'; A = { SetSaver 'C:\Windows\system32\scrnsave.scr' 1 600 1 } }
  @{ I = 'PC-16'; N = '대기 900초'; E = '취약'; A = { SetSaver 'C:\Windows\system32\scrnsave.scr' 1 900 1 } }
  @{ I = 'PC-16'; N = '암호 보호 끔'; E = '취약'; A = { SetSaver 'C:\Windows\system32\scrnsave.scr' 1 600 0 } }
  @{ I = 'PC-16'; N = '화면보호기 프로그램 없음'; E = '취약'; A = { SetSaver $null 1 600 1 } }
  @{ I = 'PC-16'; N = 'ScreenSaveActive=0'; E = '취약'; A = { SetSaver 'C:\Windows\system32\scrnsave.scr' 0 600 1 } }
  @{ I = 'PC-16'; N = 'ScreenSaveTimeOut DWORD(형식 오류)'; E = '점검불가'; A = { SetSaver 'C:\Windows\system32\scrnsave.scr' 1 600 1; SetReg $ssKey 'ScreenSaveTimeOut' 600 } }
  @{ I = 'PC-17'; N = '컴퓨터 정책 255'; E = '수동'; A = { SetReg $exL 'NoDriveTypeAutoRun' 255; SetReg $apH 'DisableAutoplay' 0 } }
  @{ I = 'PC-17'; N = '정책 없음·DisableAutoplay=1(조치 2)'; E = '수동'; A = { DelReg $exL 'NoDriveTypeAutoRun'; SetReg $apH 'DisableAutoplay' 1 } }
  @{ I = 'PC-17'; N = '컴퓨터 정책 145·DisableAutoplay=1(해석)'; E = '취약'; A = { SetReg $exL 'NoDriveTypeAutoRun' 145; SetReg $apH 'DisableAutoplay' 1 } }
  @{ I = 'PC-17'; N = '정책 없음·DisableAutoplay=0'; E = '취약'; A = { DelReg $exL 'NoDriveTypeAutoRun'; SetReg $apH 'DisableAutoplay' 0 } }
  @{ I = 'PC-18'; N = '제공 0·요청 0'; E = '양호'; A = { SetReg $ts 'fAllowUnsolicited' 0; SetReg $ts 'fAllowToGetHelp' 0 } }
  @{ I = 'PC-18'; N = '제공 1·요청 0'; E = '취약'; A = { SetReg $ts 'fAllowUnsolicited' 1; SetReg $ts 'fAllowToGetHelp' 0 } }
  @{ I = 'PC-18'; N = '제공 0·요청 1'; E = '취약'; A = { SetReg $ts 'fAllowUnsolicited' 0; SetReg $ts 'fAllowToGetHelp' 1 } }
  @{ I = 'PC-05'; N = '목록 서비스 전부 중지·사용 안 함'; E = '양호'; A = {
      foreach ($s in $svc) { if (Get-Service $s -ErrorAction SilentlyContinue) {
        try { Set-Service -Name $s -StartupType Disabled -ErrorAction Stop } catch { SetReg "HKLM:\SYSTEM\CurrentControlSet\Services\$s" 'Start' 4 }
        Stop-Service $s -Force -ErrorAction SilentlyContinue } }
      # 바뀌지 않은 서비스는 이름을 남긴다(점검 판정과 시험 준비 실패를 구분하려고)
      $left = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -in $svc -and ($_.StartMode -ne 'Disabled' -or $_.State -eq 'Running') } | ForEach-Object { "$($_.Name)=$($_.State)/$($_.StartMode)" })
      if ($left.Count) { throw "중지·사용 안 함으로 못 바꿈: $($left -join ', ')" } } }
  @{ I = 'PC-05'; N = 'Spooler만 자동·실행으로 되돌림'; E = '수동'; A = { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Spooler' 'Start' 2; Start-Service Spooler } }
)
if ($Item) {
  $all = $cases; $cases = @($cases | Where-Object { $_.I -eq $Item.Trim() })
  # 12-19 -Item PC-04 실행이 '경우 0개'로 조용히 끝난 일이 있어, 맞는 경우가 없으면 멈추고 쓸 수 있는 값을 보여 준다
  if (-not $cases.Count) { throw "-Item '$Item'에 맞는 경우 없음. 쓸 수 있는 값: $((@($all | ForEach-Object { $_.I } | Select-Object -Unique)) -join ', ')" }
}

$start = (Get-Date).ToUniversalTime()
$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("== KISA 2026 PC 역변조 시작 $($start.ToString('yyyy-MM-ddTHH:mm:ssZ')) 계정=$($me.Name) 경우 $($cases.Count)개")
$k = 0
foreach ($c in $cases) {
  $k++; Write-Host "[$k/$($cases.Count)] $($c.I) $($c.N)"
  $got = ''; $evd = ''
  try {
    & $c.A
    Get-ChildItem $tmpOut -Filter 'pc-tamper-*.txt' -ErrorAction SilentlyContinue | Remove-Item -Force
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Audit -Label tamper -OutDir $tmpOut | Out-Null
    $f = Get-ChildItem $tmpOut -Filter 'pc-tamper-*.txt' | Select-Object -Last 1
    $row = @([IO.File]::ReadAllLines($f.FullName) | Where-Object { $_ -match "^$($c.I) \| " })[0]
    $got = ($row -split ' \| ')[1]; $evd = ($row -split ' \| ', 3)[2]
  } catch { $got = '변경 실패'; $evd = $_.Exception.Message }
  $ok = if ($got -eq $c.E) { 'PASS' } else { 'FAIL' }
  $lines.Add("$($c.I) | $($c.N) | 기대=$($c.E) | 결과=$got | $ok | $evd")
}
$pass = @($lines | Where-Object { $_ -match ' \| PASS \| ' }).Count
$lines.Add("SUMMARY | PASS $pass / $($cases.Count)")
$lines | ForEach-Object { $_ }
$out = Join-Path $OutDir ("pc-tamper-" + $start.ToString('yyyyMMddTHHmmssZ') + '.txt')
[IO.File]::WriteAllLines($out, [string[]]$lines, (New-Object Text.UTF8Encoding $false)); "저장: $out"

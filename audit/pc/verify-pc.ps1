# KISA 2026 PC-01~18 독립 대조 — kisa-pc-audit.ps1과 다른 계층으로 같은 사실을 다시 읽어 판정을 따로 낸다(읽기 전용).
#   계정·암호 정책: secedit/CIM 대신 ADSI(WinNT, SAM) · 레지스트리: Get-Item 대신 reg.exe · 백신: Get-MpComputerStatus 대신 보안 센터 productState
#   방화벽: Get-NetFirewallProfile 대신 정책·로컬 레지스트리 · 서비스: Get-Service 대신 Win32_Service · 공유: Get-SmbShare 대신 net share
#   부트: 블록 파서 대신 bcdedit /v 줄 단위 · 파티션: Get-Partition 대신 Win32_Volume · 업데이트: Get-HotFix 대신 Windows Update COM 기록
# 판정 규칙은 applicability.md를 보고 따로 구현했다. 두 결과의 판정이 다르면 어느 한쪽 수집이나 규칙이 틀린 것이다.
# 사용(대상 PC 관리자 PowerShell): powershell -NoProfile -ExecutionPolicy Bypass -File \\VBoxSvr\share\verify-pc.ps1 -Label verify
param([string]$Label = 'verify', [string]$OutDir = '\\VBoxSvr\out')
# $ErrorActionPreference='Stop' 는 쓰지 않는다 — PS 5.1에서 네이티브 명령(reg.exe)의 2>$null 이 예외로 바뀐다. 실패해야 하는 cmdlet에만 -ErrorAction Stop
$script:Lines = New-Object System.Collections.Generic.List[string]
function Add-Result([string]$Id, [string]$Verdict, [string]$Evidence) { $script:Lines.Add(('{0} | {1} | {2}' -f $Id, $Verdict, ($Evidence -replace '\r?\n', ' '))) }
function Invoke-Check([string]$CheckId, [scriptblock]$Body) {
  $before = $script:Lines.Count
  try { & $Body }
  catch {
    while ($script:Lines.Count -gt $before) { $script:Lines.RemoveAt($script:Lines.Count - 1) }
    Add-Result $CheckId '점검불가' ("수집 오류: " + $_.Exception.Message)
  }
}
function Show($v) { if ($null -eq $v) { '(없음)' } else { "$v" } }
# reg.exe query 한 값. 키·값이 없으면 $null. DWORD는 숫자로, 나머지는 문자열로 돌려준다
function RQ([string]$Key, [string]$Name) {
  $out = @(& reg.exe query $Key /v $Name 2>$null)
  if ($LASTEXITCODE -ne 0) { return $null }
  $re = '^\s+' + [regex]::Escape($Name) + '\s+(REG_\w+)\s*(.*)$'
  foreach ($l in $out) {
    if ("$l" -match $re) {
      if ($Matches[1] -eq 'REG_DWORD') { return [long][Convert]::ToUInt32(($Matches[2].Trim() -replace '^0x', ''), 16) }
      return $Matches[2].Trim()
    }
  }
  return $null
}

$start = (Get-Date).ToUniversalTime()
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
# 계정: ADSI WinNT 공급자(SAM). UserFlags 0x2 사용 안 함, 0x20 암호 필요 없음, 0x10000 암호 만료 없음
$sam = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
# 암호 정책 값은 WinNT 컴퓨터 개체에는 없고 사용자 개체에 노출된다(12-19 노트북에서 확인: 사용자 개체 MaxPasswordAge 3628800초 = net accounts 42일)
$users = @($sam.Children | Where-Object { $_.SchemaClassName -eq 'User' } | ForEach-Object { [pscustomobject]@{ Name = "$($_.Name)"; Flags = [int]$_.UserFlags.Value } } | Where-Object { -not ($_.Flags -band 0x2) })

function Get-SamPolicy([string]$Prop) {
  if (-not $users.Count) { throw '활성 계정 없음 — 암호 정책을 읽을 사용자 개체가 없음' }
  ([ADSI]"WinNT://$env:COMPUTERNAME/$($users[0].Name),user").InvokeGet($Prop)
}
Invoke-Check 'PC-01' {
  $max = [long](Get-SamPolicy 'MaxPasswordAge')   # 초. 제한 없음이면 0 이하이거나 매우 큼
  $days = if ($max -gt 0) { [math]::Floor($max / 86400) } else { $null }
  $noExp = @($users | Where-Object { $_.Flags -band 0x10000 } | ForEach-Object Name)
  $ev = "ADSI MaxPasswordAge=$(if ($null -ne $days) { "$($days)일" } else { "제한 없음($max)" }); 활성 계정 $($users.Count)개 중 만료 없음 플래그=[$($noExp -join ',')]"
  if ($null -ne $days -and $days -le 90 -and -not $noExp.Count) { Add-Result 'PC-01' '양호' $ev } else { Add-Result 'PC-01' '취약' $ev }
}
Invoke-Check 'PC-02' {
  $len = [int](Get-SamPolicy 'MinPasswordLength'); $hist = [int](Get-SamPolicy 'PasswordHistoryLength'); $minAge = [math]::Floor([long](Get-SamPolicy 'MinPasswordAge') / 86400)
  $notReq = @($users | Where-Object { $_.Flags -band 0x20 } | ForEach-Object Name)
  # 복잡성은 ADSI에 없어 보안 정책 내보내기에서만 읽는다(같은 출처 — 독립 대조 아님으로 근거에 밝힘)
  $tmp = Join-Path $env:TEMP ("vp-" + [guid]::NewGuid().ToString('N') + '.inf')
  try { & secedit.exe /export /areas SECURITYPOLICY /cfg $tmp /quiet | Out-Null; if (-not (Test-Path $tmp)) { throw "secedit 내보내기 실패(종료 코드 $LASTEXITCODE, 관리자=$isAdmin)" }; $cx = (Get-Content $tmp -ErrorAction Stop | Where-Object { $_ -match '^PasswordComplexity\s*=' } | ForEach-Object { ($_ -split '=')[1].Trim() }) } finally { if (Test-Path $tmp) { [IO.File]::Delete($tmp) } }
  $ev = "ADSI MinPasswordLength=$len; PasswordHistoryLength=$hist; MinPasswordAge=$($minAge)일; 암호 필요 없음 플래그=[$($notReq -join ',')]; PasswordComplexity=$(Show $cx)(secedit, 같은 출처)"
  if ("$cx" -eq '1' -and $len -ge 8 -and $hist -ge 4 -and $minAge -ge 1 -and -not $notReq.Count) { Add-Result 'PC-02' '양호' $ev } else { Add-Result 'PC-02' '취약' $ev }
}
Invoke-Check 'PC-03' {
  $v = RQ 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SecurityLevel'
  if ($null -eq $v -or $v -eq 0) { Add-Result 'PC-03' '양호' "reg SecurityLevel=$(Show $v)" } else { Add-Result 'PC-03' '취약' "reg SecurityLevel=$v" }
}
Invoke-Check 'PC-04' {
  $out = @(& net.exe share 2>&1); if ($LASTEXITCODE -ne 0) { throw "net share 실패: $($out -join ' ')" }
  $i = [array]::FindIndex([string[]]$out, [Predicate[string]]{ param($l) $l -match '^-{5,}' })
  $names = @($out[($i + 1)..($out.Count - 1)] | Where-Object { $_ -match '^\S' -and $_ -notmatch '^The command|명령을 잘' } | ForEach-Object { ($_ -split '\s+')[0] })
  $nonIpc = @($names | Where-Object { $_ -ne 'IPC$' })
  # 기본 관리 공유(C$·ADMIN$ 등)는 net share가 'Everyone, FULL'로 표시하지만 Get-SmbShareAccess는 Administrators·Backup Operators·INTERACTIVE다
  # (12-19 VM 실측 results/share-acl-20261219.txt, 레지스트리 Shares\Security에도 항목 없음). net.exe 표시의 원인은 문서로 확인 못 해 판정에 쓰지 않고 근거로만 남긴다
  $adminShare = '^([A-Za-z]|ADMIN|PRINT|FAX)\$$'
  $netEvery = @($nonIpc | Where-Object { (@(& net.exe share $_ 2>&1) -join ' ') -match 'Everyone' })
  $every = @($netEvery | Where-Object { $_ -notmatch $adminShare })
  $asw = RQ 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareWks'
  $ev = "net share=[$($names -join ', ')]; Everyone 표시=[$($netEvery -join ',')](기본 관리 공유는 판정 제외); Everyone 권한(일반 공유)=[$($every -join ',')]; reg AutoShareWks=$(Show $asw)"
  if ($every.Count) { Add-Result 'PC-04' '취약' $ev } elseif (-not $nonIpc.Count -and $asw -eq 0) { Add-Result 'PC-04' '양호' $ev } else { Add-Result 'PC-04' '수동' $ev }
}
Invoke-Check 'PC-05' {
  $names = 'Alerter', 'wuauserv', 'ClipSrv', 'Browser', 'CryptSvc', 'Dhcp', 'TrkWks', 'TrkSvr', 'Dnscache', 'WerSvc', 'hidserv', 'ImapiService', 'irmon', 'Messenger', 'mnmsrvc', 'WmdmPmSN', 'Spooler', 'RemoteRegistry', 'simptcp', 'upnphost', 'WZCSVC'
  $all = @(Get-CimInstance Win32_Service -ErrorAction Stop)
  $open = @(); $done = @()
  foreach ($n in $names) { $s = $all | Where-Object Name -eq $n; if (-not $s) { continue }; if ($s.StartMode -eq 'Disabled' -and $s.State -ne 'Running') { $done += $n } else { $open += "$n=$($s.State)/$($s.StartMode)" } }
  $ev = "Win32_Service 사용 안 함 아님=[$($open -join ', ')]; 사용 안 함=[$($done -join ',')]"
  if ($open.Count) { Add-Result 'PC-05' '수동' $ev } else { Add-Result 'PC-05' '양호' $ev }
}
Invoke-Check 'PC-06' { Add-Result 'PC-06' '수동' '비인가 프로그램 판단은 사람 몫 — 독립 대조 대상 아님' }
Invoke-Check 'PC-07' {
  # 관리자가 아니면 Win32_Volume이 EFI 시스템 파티션을 조용히 빼고 보여 준다(12-19 노트북 비관리자 실행에서 가짜 양호로 확인)
  if (-not $isAdmin) { Add-Result 'PC-07' '점검불가' '관리자 아님 — 일부 볼륨이 목록에서 빠짐'; return }
  $vols = @(Get-CimInstance Win32_Volume -Filter 'DriveType=3' -ErrorAction Stop)
  $rows = @(); $bad = @(); $unk = @()
  foreach ($v in $vols) {
    $id = if ($v.DriveLetter) { $v.DriveLetter } elseif ($v.Label) { $v.Label } else { 'no-letter' }
    if (-not $v.FileSystem) { $unk += $id; $rows += "$id ?"; continue }
    # 문자 없는 FAT32 시스템 볼륨 = EFI 시스템 파티션(규격상 FAT32) — 원 스크립트와 같은 해석
    if ($v.FileSystem -eq 'FAT32' -and -not $v.DriveLetter -and $v.SystemVolume) { $rows += "$id FAT32(시스템 볼륨)"; continue }
    $rows += "$id $($v.FileSystem)"; if ($v.FileSystem -ne 'NTFS') { $bad += $id }
  }
  $ev = "Win32_Volume=[$($rows -join ', ')]"
  if ($bad.Count) { Add-Result 'PC-07' '취약' $ev } elseif ($unk.Count -or -not $vols.Count) { Add-Result 'PC-07' '점검불가' $ev } else { Add-Result 'PC-07' '양호' $ev }
}
Invoke-Check 'PC-08' {
  if (-not $isAdmin) { Add-Result 'PC-08' '점검불가' '관리자 아님'; return }
  # /v 는 식별자를 GUID로 보여 준다. displayorder 는 첫 줄 + 들여쓴 이어지는 줄
  $bm = @(& bcdedit.exe /enum '{bootmgr}' /v 2>&1); $c1 = $LASTEXITCODE
  $menu = 0; $in = $false
  foreach ($l in $bm) { if ("$l" -match '^displayorder\s+\{') { $menu++; $in = $true } elseif ($in -and "$l" -match '^\s+\{') { $menu++ } else { $in = $false } }
  $fw = @(& bcdedit.exe /enum firmware /v 2>&1); $c2 = $LASTEXITCODE
  $paths = @($fw | Where-Object { "$_" -match '^path\s+' } | ForEach-Object { ("$_" -replace '^path\s+', '').Trim() })
  $ev = "bcdedit /v {bootmgr} displayorder $($menu)개; 펌웨어 path 줄=[$($paths -join ', ')]"
  if ($c1 -ne 0 -or $c2 -ne 0 -or $menu -eq 0) { Add-Result 'PC-08' '점검불가' "$ev (종료 코드 $c1/$c2)" }
  elseif ($menu -eq 1 -and $paths.Count -eq 1 -and $paths[0] -match '(?i)^\\EFI\\Microsoft\\Boot\\bootmgfw\.efi$') { Add-Result 'PC-08' '양호' $ev }
  elseif ($menu -eq 1) { Add-Result 'PC-08' '수동' "$ev — 부트 관리자 외 EFI 경로 있음" }
  else { Add-Result 'PC-08' '취약' $ev }
}
Invoke-Check 'PC-09' {
  $p1 = RQ 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent'
  $p2 = RQ 'HKCU\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent'
  $p3 = RQ 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent'
  $eff = if ($null -ne $p1) { $p1 } elseif ($null -ne $p2) { $p2 } else { $p3 }
  $ev = "reg HKLM 정책=$(Show $p1); HKCU 정책=$(Show $p2); HKCU 사용자=$(Show $p3); ADSI 활성 계정 $($users.Count)개"
  if ($eff -ne 0 -or $null -eq $eff) { Add-Result 'PC-09' '취약' $ev } elseif ($null -eq $p1 -and $users.Count -gt 1) { Add-Result 'PC-09' '수동' $ev } else { Add-Result 'PC-09' '양호' $ev }
}
Invoke-Check 'PC-10' {
  $us = New-Object -ComObject Microsoft.Update.Session
  $se = $us.CreateUpdateSearcher(); $n = $se.GetTotalHistoryCount()
  $ok = if ($n -gt 0) { @($se.QueryHistory(0, $n) | Where-Object { $_.Operation -eq 1 -and $_.ResultCode -eq 2 }) } else { @() }
  $last = $ok | Sort-Object Date | Select-Object -Last 1
  $qc = (@(& sc.exe qc wuauserv 2>&1) -join ' ')
  $nau = RQ 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
  $auo = RQ 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'AUOptions'
  $paused = @()
  foreach ($pn in 'PauseUpdatesExpiryTime', 'PauseQualityUpdatesEndTime', 'PauseFeatureUpdatesEndTime') {
    $pv = RQ 'HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' $pn
    if ($pv) { $d = [datetime]::Parse("$pv", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal); if ($d -gt $start) { $paused += $pn } }
  }
  $bad = @()
  if (-not $ok.Count) { $bad += '성공한 설치 기록 없음' }
  if ($qc -match 'DISABLED') { $bad += 'wuauserv DISABLED' }
  if ($nau -eq 1) { $bad += 'NoAutoUpdate=1' }
  if ($null -ne $auo -and $auo -ne 4) { $bad += "AUOptions=$auo" }
  if ($paused.Count) { $bad += "일시중지[$($paused -join ',')]" }
  $ev = "WU 기록 성공 설치 $($ok.Count)건, 최근=$(if ($last) { $last.Date.ToString('yyyy-MM-dd') } else { '없음' }); sc START_TYPE=$(if ($qc -match 'START_TYPE\s*:\s*\d+\s+(\w+)') { $Matches[1] } else { '?' }); NoAutoUpdate=$(Show $nau); AUOptions=$(Show $auo)"
  if ($bad.Count) { Add-Result 'PC-10' '취약' "$ev — $($bad -join ', ')" } else { Add-Result 'PC-10' '수동' $ev }
}
Invoke-Check 'PC-11' { Add-Result 'PC-11' '수동' '최신 빌드·관리 절차 판단은 사람 몫 — 독립 대조 대상 아님' }
Invoke-Check 'PC-12' {
  $a = RQ 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'
  $dp = @(& reg.exe query 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' /v DefaultPassword 2>$null); $hasDp = ($LASTEXITCODE -eq 0)
  $ev = "reg AutoAdminLogon=$(Show $a); DefaultPassword 있음=$hasDp"
  # 원문 p580 판단 기준은 자동 로그인 활성 여부뿐 — DefaultPassword는 근거(12-19 역변조에서 독립 대조 규칙이 원문보다 엄격했던 것을 발견해 맞춤)
  if ("$a" -eq '1') { Add-Result 'PC-12' '취약' $ev } else { Add-Result 'PC-12' '양호' $ev }
}
# 보안 센터 productState: (값 >> 12) & 0xF = 1 이면 켜짐(실시간 감시), 하위 바이트 0x00 이면 정의 최신
$av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name = "$($_.displayName)"; On = ((([int]$_.productState) -shr 12) -band 0xF) -eq 1; Fresh = (([int]$_.productState) -band 0xFF) -eq 0; Hex = '0x{0:X6}' -f [int]$_.productState } })
$def = @($av | Where-Object { $_.Name -match '^(Windows|Microsoft) Defender( Antivirus)?$' })
$third = @($av | Where-Object { $_.Name -notmatch '^(Windows|Microsoft) Defender( Antivirus)?$' })
$avEv = "보안 센터=[$(@($av | ForEach-Object { "$($_.Name)($($_.Hex) 켜짐=$($_.On) 최신=$($_.Fresh))" }) -join ', ')]"
Invoke-Check 'PC-13' {
  if ($third.Count) { Add-Result 'PC-13' '수동' "$avEv — 타사 백신" }
  elseif ($def.Count -and $def[0].On -and $def[0].Fresh) { Add-Result 'PC-13' '양호' $avEv } else { Add-Result 'PC-13' '취약' $avEv }
}
Invoke-Check 'PC-14' {
  if ($third.Count) { Add-Result 'PC-14' '수동' "$avEv — 타사 백신" }
  elseif ($def.Count -and $def[0].On) { Add-Result 'PC-14' '양호' $avEv } else { Add-Result 'PC-14' '취약' $avEv }
}
Invoke-Check 'PC-15' {
  # 정책(GPO) 값이 있으면 그것이, 없으면 로컬 설정이 적용된다. DefaultInboundAction 1 = 차단(로컬 값이 없으면 기본 차단)
  $rows = @(); $bad = @()
  foreach ($p in @(@('Domain', 'DomainProfile'), @('Private', 'StandardProfile'), @('Public', 'PublicProfile'))) {
    $en = RQ "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($p[1])" 'EnableFirewall'
    if ($null -eq $en) { $en = RQ "HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($p[1])" 'EnableFirewall' }
    $in = RQ "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($p[1])" 'DefaultInboundAction'
    if ($null -eq $in) { $in = RQ "HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($p[1])" 'DefaultInboundAction' }
    $rows += "$($p[0])=EnableFirewall $(Show $en)/DefaultInboundAction $(Show $in)"
    if ($en -ne 1 -or ($null -ne $in -and $in -ne 1)) { $bad += $p[0] }
  }
  $ev = "reg $($rows -join '; ')"
  if ($bad.Count) { Add-Result 'PC-15' '취약' "$ev — [$($bad -join ',')]" } else { Add-Result 'PC-15' '양호' $ev }
}
Invoke-Check 'PC-16' {
  function E([string]$n) { $p = RQ 'HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop' $n; if ($null -ne $p) { $p } else { RQ 'HKCU\Control Panel\Desktop' $n } }
  $x = E 'SCRNSAVE.EXE'; $a = E 'ScreenSaveActive'; $t = E 'ScreenSaveTimeOut'; $s = E 'ScreenSaverIsSecure'
  $ti = 0; $okT = [int]::TryParse("$t", [ref]$ti) -and $ti -gt 0 -and $ti -le 600
  $ok = ("$a" -eq '1') -and ("$x".Trim() -ne '') -and $okT -and ("$s" -eq '1')
  $ev = "reg SCRNSAVE.EXE=$(Show $x); Active=$(Show $a); TimeOut=$(Show $t); IsSecure=$(Show $s); ADSI 활성 계정 $($users.Count)개"
  if (-not $ok) { Add-Result 'PC-16' '취약' $ev } elseif ($users.Count -gt 1) { Add-Result 'PC-16' '수동' $ev } else { Add-Result 'PC-16' '양호' $ev }
}
Invoke-Check 'PC-17' {
  $m = RQ 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
  $u = RQ 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
  $da = RQ 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' 'DisableAutoplay'
  $ev = "reg NoDriveTypeAutoRun HKLM=$(Show $m) HKCU=$(Show $u); DisableAutoplay=$(Show $da)"
  $blocked = if ($null -ne $m) { $m -eq 255 } else { ($u -eq 255) -or ($da -eq 1) }
  if ($blocked) { Add-Result 'PC-17' '수동' "$ev — 차단됨, 관리 절차는 사람 판정" } else { Add-Result 'PC-17' '취약' $ev }
}
Invoke-Check 'PC-18' {
  $un = RQ 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowUnsolicited'
  $gp = RQ 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowToGetHelp'
  $gs = RQ 'HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
  $help = if ($null -ne $gp) { $gp } else { $gs }
  $ev = "reg fAllowUnsolicited=$(Show $un); fAllowToGetHelp 정책=$(Show $gp) 시스템=$(Show $gs)"
  if ($null -eq $help) { Add-Result 'PC-18' '점검불가' $ev } elseif ($un -eq 0 -and $null -ne $un -and $help -eq 0) { Add-Result 'PC-18' '양호' $ev } else { Add-Result 'PC-18' '취약' $ev }
}

$cnt = @{}; foreach ($v in '양호', '취약', '수동', '해당없음', '점검불가') { $cnt[$v] = @($script:Lines | Where-Object { $_ -match "^PC-\d\d \| $v \|" }).Count }
$head = "== KISA 2026 PC 점검 Label=$Label(독립 대조) 시작 $($start.ToString('yyyy-MM-ddTHH:mm:ssZ')) 관리자=$isAdmin 실행 계정=$($me.Name) 컴퓨터=$env:COMPUTERNAME"
$all = @($head) + $script:Lines + @("SUMMARY | 양호 $($cnt['양호']) / 취약 $($cnt['취약']) / 수동 $($cnt['수동']) / 해당없음 $($cnt['해당없음']) / 점검불가 $($cnt['점검불가'])")
$all | ForEach-Object { $_ }
if (Test-Path -LiteralPath $OutDir) {
  $f = Join-Path $OutDir ("pc-$Label-" + $start.ToString('yyyyMMddTHHmmssZ') + '.txt')
  [IO.File]::WriteAllLines($f, [string[]]$all, (New-Object Text.UTF8Encoding $false)); "저장: $f"
}

# KISA 2026 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」 PC 편 PC-01~18 읽기 전용 점검.
# 판정 근거·해석은 audit/pc/applicability.md. 시스템 설정을 바꾸지 않는다(정적 검사: tests/static-check.ps1).
# 사용: 점검 대상 사용자(analyst)로 로그인 → 관리자 PowerShell →
#   powershell -NoProfile -ExecutionPolicy Bypass -File \\VBoxSvr\share\kisa-pc-audit.ps1 -Label before
# 원칙: 수집에 실패하면 '점검불가'. 값이 없을 때 기본값으로 짐작해 양호를 주지 않는다(원문·공식 문서가 기본값을 밝힌 경우만 예외).
param(
  [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Label,
  [string]$OutDir = '\\VBoxSvr\out'
)
$ErrorActionPreference = 'Continue'
$script:Lines = New-Object System.Collections.Generic.List[string]

# 'R'은 PowerShell 기본 별칭(Invoke-History)이라 함수 이름으로 쓰면 별칭이 이긴다
function Add-Result([string]$Id, [string]$Verdict, [string]$Evidence) { $script:Lines.Add(('{0} | {1} | {2}' -f $Id, $Verdict, ($Evidence -replace '\r?\n', ' '))) }

# 항목 하나를 실행한다. 본문에서 예외가 나면 그 항목만 '점검불가'로 남기고 다음 항목으로 간다.
# 본문은 & 로 자식 스코프에서 실행한다. dot-source(. )로 돌리면 본문의 $id 가 이 함수의 $Id 를 덮어쓴다
# (PowerShell 변수 이름은 대소문자를 가리지 않음 — 12-18 PC-07 본문의 $id 로 재현).
function Invoke-Check([string]$CheckId, [scriptblock]$Body) {
  $before = $script:Lines.Count
  try { & $Body }
  catch {
    while ($script:Lines.Count -gt $before) { $script:Lines.RemoveAt($script:Lines.Count - 1) }
    Add-Result $CheckId '점검불가' ("수집 오류: " + $_.Exception.Message)
  }
}

# 키·값이 없으면 $null. 권한 오류 등 그 밖의 실패는 예외로 올려 해당 항목을 점검불가로 만든다.
function RegVal([string]$Path, [string]$Name) {
  try { $k = Get-Item -LiteralPath $Path -ErrorAction Stop }
  catch [System.Management.Automation.ItemNotFoundException] { return $null }
  if ($k.GetValueNames() -notcontains $Name) { return $null }
  return $k.GetValue($Name)
}
# DWORD여야 하는 값. REG_SZ ""·"0" 등이 들어 있으면 PS 5.1의 [int]"" = 0 때문에 가짜 양호가 되므로 형식부터 확인한다
function RegDword([string]$Path, [string]$Name) {
  try { $k = Get-Item -LiteralPath $Path -ErrorAction Stop }
  catch [System.Management.Automation.ItemNotFoundException] { return $null }
  if ($k.GetValueNames() -notcontains $Name) { return $null }
  $kind = $k.GetValueKind($Name)
  if ($kind -ne [Microsoft.Win32.RegistryValueKind]::DWord) { throw "$Path\$Name 형식이 DWORD가 아님($kind, 값='$($k.GetValue($Name))')" }
  return [long]$k.GetValue($Name)
}
function Show($v) { if ($null -eq $v) { '(없음)' } else { "$v" } }

$start = (Get-Date).ToUniversalTime()
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
# HKCU 항목(PC-09·16·17)은 실행 계정의 하이브를 읽는다. 다른 관리자 계정으로 승격했다면 로그인 사용자 설정이 아니다.
$interactive = $null; try { $interactive = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName } catch {}
# 로그인 사용자를 못 읽으면(조회 실패·RDP 등) 같은 계정이라고 짐작하지 않는다
$hkcuOk = ($null -ne $interactive) -and ($interactive -eq $me.Name)
function Assert-Hkcu { if (-not $hkcuOk) { throw "실행 계정($($me.Name))이 로그인 사용자($interactive)와 달라 HKCU 설정을 대표하지 못함" } }

# 보안 정책: secedit /export 는 읽기 동작. 임시 파일은 [IO.File]로 지운다.
$sec = @{}
$tmp = Join-Path $env:TEMP ("pcaudit-{0}.inf" -f [guid]::NewGuid())
$null = secedit /export /cfg $tmp /areas SECURITYPOLICY /quiet
if (Test-Path -LiteralPath $tmp) {
  foreach ($l in [IO.File]::ReadAllLines($tmp)) { if ($l -match '^\s*([A-Za-z]+)\s*=\s*(.+?)\s*$') { $sec[$Matches[1]] = $Matches[2] } }
  [IO.File]::Delete($tmp)
}
# 계정 속성: Win32_UserAccount.PasswordExpires 는 "암호 사용 기간 제한 없음" 플래그 자체를 반영한다
# (Get-LocalUser.PasswordExpires 는 날짜라 '다음 로그온 시 변경' 등으로도 비어 사유를 헷갈리게 함)
$acctErr = $null; $accts = @()
try { $accts = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop | Where-Object { -not $_.Disabled }) } catch { $acctErr = $_.Exception.Message }

# ── PC-01 비밀번호 주기적 변경 (p555): 최대 사용 기간 90일 이하 + 활성 계정에 "만료 없음"이 없을 것(해석: p555 조치 사례)
Invoke-Check 'PC-01' {
  if ($acctErr) { throw "계정 조회 실패: $acctErr" }
  $max = $sec['MaximumPasswordAge']
  $noExp = @($accts | Where-Object { -not $_.PasswordExpires } | ForEach-Object Name)
  $ev = "MaximumPasswordAge=$(Show $max)일; 활성 계정 $($accts.Count)개 중 만료 없음=[$($noExp -join ',')]"
  if ($null -eq $max)                           { Add-Result 'PC-01' '점검불가' "secedit 값 없음(관리자=$isAdmin); $ev" }
  elseif ([int]$max -le 0 -or [int]$max -gt 90) { Add-Result 'PC-01' '취약' $ev }
  elseif ($noExp.Count -gt 0)                   { Add-Result 'PC-01' '취약' "$ev — 정책은 90일 이하지만 계정 속성이 만료 없음(원문 p555 조치 사례)" }
  else                                          { Add-Result 'PC-01' '양호' $ev }
}

# ── PC-02 비밀번호 관리정책 (p557): 복잡성·8자·4개 기억·최소 1일(원문 조치 화면 값 = 해석) + 활성 계정 PasswordRequired
Invoke-Check 'PC-02' {
  if ($acctErr) { throw "계정 조회 실패: $acctErr" }
  $cx = $sec['PasswordComplexity']; $len = $sec['MinimumPasswordLength']; $his = $sec['PasswordHistorySize']; $min = $sec['MinimumPasswordAge']
  $noReq = @($accts | Where-Object { -not $_.PasswordRequired } | ForEach-Object Name)
  $ev = "PasswordComplexity=$(Show $cx); MinimumPasswordLength=$(Show $len); PasswordHistorySize=$(Show $his); MinimumPasswordAge=$(Show $min); 비밀번호 필수 아님 계정=[$($noReq -join ',')]"
  if ($null -eq $cx -or $null -eq $len -or $null -eq $his -or $null -eq $min) { Add-Result 'PC-02' '점검불가' "secedit 값 없음(관리자=$isAdmin); $ev" }
  else {
    $bad = @()
    if ([int]$cx -ne 1) { $bad += '복잡성 꺼짐' }
    if ([int]$len -lt 8) { $bad += '길이<8' }
    if ([int]$his -lt 4) { $bad += '기억<4' }
    if ([int]$min -lt 1) { $bad += '최소 사용 기간<1' }
    if ($noReq.Count) { $bad += '비밀번호 필수 아님 계정' }
    if ($bad.Count) { Add-Result 'PC-02' '취약' "$ev — $($bad -join ', ')" } else { Add-Result 'PC-02' '양호' $ev }
  }
}

# ── PC-03 복구 콘솔 자동 로그온 (p559). 값이 없으면 실효 기본값 Disabled
#    (Microsoft Learn "Recovery console: Allow automatic administrative logon", Client Computer Effective Default = Disabled, 2026-04-27 갱신)
Invoke-Check 'PC-03' {
  $rc = RegDword 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SecurityLevel'
  $ev = "RecoveryConsole\SecurityLevel=$(Show $rc)"
  if ($null -eq $rc)      { Add-Result 'PC-03' '양호' "$ev — 미설정 = 실효 기본값 Disabled(Microsoft Learn)" }
  elseif ([int]$rc -eq 0) { Add-Result 'PC-03' '양호' $ev }
  else                    { Add-Result 'PC-03' '취약' $ev }
}

# ── PC-04 공유 폴더 (p561~565): 혼합 — 필요성은 사람 판정. 기본 관리 공유·print$도 점검 대상(IPC$만 제외)
Invoke-Check 'PC-04' {
  $shares = @(Get-SmbShare -ErrorAction Stop)
  $desc = foreach ($s in $shares) {
    if ($s.Name -eq 'IPC$') { 'IPC$'; continue }
    $every = @(Get-SmbShareAccess -Name $s.Name -ErrorAction Stop | Where-Object { $_.AccountName -match '^(Everyone|모든 사용자)$' -and "$($_.AccessControlType)" -eq 'Allow' })
    "{0}({1}{2})" -f $s.Name, $s.Path, $(if ($every.Count) { ',Everyone' } else { '' })
  }
  $asw = RegDword 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'AutoShareWks'
  $ev = "공유=[$($desc -join '; ')]; AutoShareWks=$(Show $asw)"
  $real = @($shares | Where-Object { $_.Name -ne 'IPC$' })
  if (@($desc | Where-Object { $_ -match ',Everyone\)' }).Count) { Add-Result 'PC-04' '취약' "$ev — Everyone 허용 공유 있음" }
  elseif ($real.Count -eq 0 -and $null -ne $asw -and [int]$asw -eq 0) { Add-Result 'PC-04' '양호' $ev }
  elseif ($real.Count -eq 0) { Add-Result 'PC-04' '수동' "$ev — 지금은 공유가 없지만 AutoShareWks가 0이 아니어서 재부팅 때 기본 공유가 다시 생김" }
  else { Add-Result 'PC-04' '수동' "$ev — 공유(기본 관리 공유 포함)의 필요성은 사람 판정. AutoShareWks가 0이 아니면 재부팅 때 기본 공유가 다시 생김" }
}

# ── PC-05 불필요 서비스 (p566~569): 원문 목록 20행·서비스 21개. 실행 중이거나 자동 시작이면 사람이 필요성 판정
Invoke-Check 'PC-05' {
  $svcList = [ordered]@{ Alerter='Alerter'; wuauserv='Automatic Updates'; ClipSrv='Clipbook'; Browser='Computer Browser'; CryptSvc='Cryptographic Services';
    Dhcp='DHCP Client'; TrkWks='Distributed Link Tracking Client'; TrkSvr='Distributed Link Tracking Server'; Dnscache='DNS Client'; WerSvc='Error reporting Service';
    hidserv='Human Interface Device Access'; ImapiService='IMAPI CD-Burning COM Service'; irmon='Infrared Monitor'; Messenger='Messenger'; mnmsrvc='NetMeeting Remote Desktop Sharing';
    WmdmPmSN='Portable Media Serial Number'; Spooler='Print Spooler'; RemoteRegistry='Remote Registry'; simptcp='Simple TCP/IP Services'; upnphost='Universal Plug and Play Device Host';
    WZCSVC='Wireless Zero Configuration' }
  $active = @(); $absent = @(); $idle = @()
  foreach ($k in $svcList.Keys) {
    $s = $null
    try { $s = Get-Service -Name $k -ErrorAction Stop }
    catch { if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') { $absent += $k; continue } else { throw } }
    # 이름이 없으면 표시 이름으로도 찾힌다 — 12-19 VM에서 Browser가 표시 이름 'Browser'인 드라이버 bowser로 잡혀 없는 서비스를 있다고 보고했다
    if ($s.ServiceName -ne $k) { $absent += "$k(표시 이름만 일치: $($s.ServiceName))"; continue }
    $st = "$k=$($s.Status)/$($s.StartType)"
    # 원문 p566 조치는 '중지 / 시작 유형 → 사용 안 함'. 수동(Manual) 시작 유형은 트리거로 다시 뜰 수 있어 조치 완료로 보지 않는다
    if ("$($s.StartType)" -eq 'Disabled' -and "$($s.Status)" -ne 'Running') { $idle += $st } else { $active += $st }
  }
  $ev = "중지·사용 안 함 아님=[$($active -join ', ')]; 사용 안 함=[$($idle -join ', ')]; Win11 없음=[$($absent -join ',')]"
  if ($active.Count -eq 0) { Add-Result 'PC-05' '양호' $ev } else { Add-Result 'PC-05' '수동' "$ev — 사용 안 함이 아닌 서비스의 필요성은 사람 판정(원문 p569)" }
}

# ── PC-06 비인가 상용 메신저 (p570): 수동 — 근거만
Invoke-Check 'PC-06' {
  $pat = '(?i)kakaotalk|카카오톡|nateon|네이트온|skype|teams|telegram|discord|\bline\b|slack|whatsapp|signal|zoom|messenger'
  # 실행 계정이 로그인 사용자와 다르면 HKCU 설치 목록은 다른 계정 것이라 읽지 않는다
  $roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
  if ($hkcuOk) { $roots += 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall' }
  $un = foreach ($root in $roots) {
    Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue | ForEach-Object { $_.GetValue('DisplayName') } | Where-Object { $_ -and $_ -match $pat } }
  # -AllUsers는 관리자만 된다. 안 되면 현재 사용자 범위로 내려가고 그 사실을 근거에 남긴다
  $apxScope = '전체 사용자'
  try { $apxAll = @(Get-AppxPackage -AllUsers -ErrorAction Stop) } catch { $apxScope = '현재 사용자만'; $apxAll = @(Get-AppxPackage -ErrorAction SilentlyContinue) }
  $apx = @($apxAll | Where-Object { $_.Name -match $pat } | ForEach-Object Name)
  # 설치 프로그램 목록에 안 남는 사용자 프로필 설치·포터블 설치
  # 폴더가 원래 없는 경우(ObjectNotFound)는 빼고 권한 거부만 센다
  $pe = @(); $dirs = foreach ($u in Get-ChildItem -LiteralPath 'C:\Users' -Directory -ErrorAction SilentlyContinue) {
    foreach ($sub in 'AppData\Local', 'AppData\Local\Programs', 'AppData\Roaming') {
      Get-ChildItem -LiteralPath (Join-Path $u.FullName $sub) -Directory -ErrorAction SilentlyContinue -ErrorVariable +pe | Where-Object { $_.Name -match $pat } | ForEach-Object { "$($u.Name)\$sub\$($_.Name)" } } }
  $denied = @($pe | Where-Object { "$($_.CategoryInfo.Category)" -eq 'PermissionDenied' }).Count
  $proc = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $pat } | ForEach-Object ProcessName | Sort-Object -Unique)
  $wm = RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Messenger\Client' 'PreventRun'
  # 문자열은 변수에서 먼저 완성한다. 명령 인수 자리에서 (...) + $(...) 로 이으면 + 뒤가 별도 인수로 넘어가 버려진다(12-19 재현)
  $ev = "설치 목록$(if ($hkcuOk) { '' } else { '(HKLM만)' })=[{0}]; Appx({1})=[{2}]; 프로필 폴더=[{3}](접근 실패 {4}곳); 실행=[{5}]; Messenger PreventRun={6} — 비인가 여부는 사람 판정" -f (@($un) -join ', '), $apxScope, ($apx -join ', '), (@($dirs) -join ', '), $denied, ($proc -join ', '), (Show $wm)
  if (-not $hkcuOk) { $ev += " (주의: 실행 계정≠로그인 사용자 — HKCU 설치 목록은 안 읽음, 현재 사용자 Appx는 로그인 사용자 것이 아님)" }
  Add-Result 'PC-06' '수동' $ev
}

# ── PC-07 NTFS (p571): 모든 파티션. EFI 시스템 파티션(규격상 FAT32)·MSR(파일 시스템 없음)은 제외(해석)
Invoke-Check 'PC-07' {
  $esp = '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'; $msr = '{e3c9e316-0b5c-4db8-817d-f92df00215ae}'
  $rows = @(); $nonNtfs = @(); $noVol = @(); $hasEsp = $false
  foreach ($p in @(Get-Partition -ErrorAction Stop)) {
    $id = "$($p.DiskNumber):$($p.PartitionNumber)"
    if ($p.GptType -eq $msr) { $rows += "$id MSR"; continue }
    $v = Get-Volume -Partition $p -ErrorAction SilentlyContinue
    if (-not $v -or -not $v.FileSystem) { $noVol += $id; $rows += "$id (볼륨 조회 안 됨)"; continue }
    if ($p.GptType -eq $esp) { $hasEsp = $true; $rows += "$id $($v.FileSystem)(EFI)"; continue }
    $rows += "$id $($v.FileSystem)"
    if ($v.FileSystem -ne 'NTFS') { $nonNtfs += $id }
  }
  $ev = "파티션=[$($rows -join ', ')]"
  if (-not $rows.Count)    { Add-Result 'PC-07' '점검불가' "파티션 없음; $ev" }
  elseif ($nonNtfs.Count)  { Add-Result 'PC-07' '취약' $ev }
  elseif ($noVol.Count)    { Add-Result 'PC-07' '점검불가' "$ev — 파일 시스템을 확인 못 한 파티션 있음(관리자=$isAdmin)" }
  else                     { Add-Result 'PC-07' '양호' $(if ($hasEsp) { "$ev — EFI 시스템 파티션은 규격상 FAT32라 제외(해석)" } else { $ev }) }
}

# ── PC-08 멀티 부팅 (p573). 원문 점검 방법 = '시작 및 복구 > 기본 운영체제' 목록 = Windows 부트 로더(복구 환경 제외)
# bcdedit 출력을 항목(블록) 단위로 나눈다. 블록 = 구분선(-----) 다음 줄부터 다음 머리줄 전까지. 필드 이름은 영문/한글 모두 받는다.
function Get-BcdEntries([string[]]$Lines) {
  $dash = @(for ($i = 0; $i -lt $Lines.Count; $i++) { if ("$($Lines[$i])" -match '^-{5,}\s*$') { $i } })
  for ($k = 0; $k -lt $dash.Count; $k++) {
    $from = $dash[$k] + 1
    $to = if ($k + 1 -lt $dash.Count) { $dash[$k + 1] - 2 } else { $Lines.Count - 1 }
    $blk = @(if ($to -ge $from) { $Lines[$from..$to] })
    $get = { param($re) $m = @($blk | Where-Object { "$_" -match $re } | Select-Object -First 1); if ($m.Count) { ("$($m[0])" -replace $re, '').Trim() } else { $null } }
    # displayorder 는 여러 줄이다: 첫 줄 뒤에 들여쓴 {..} 줄이 이어진다
    $order = @(); $inOrder = $false
    foreach ($ln in $blk) {
      if ("$ln" -match '^(displayorder|표시 순서)\s+(\{[^}]+\})') { $order += $Matches[2]; $inOrder = $true; continue }
      if ($inOrder -and "$ln" -match '^\s+(\{[^}]+\})\s*$') { $order += $Matches[1]; continue }
      $inOrder = $false
    }
    [pscustomobject]@{
      Identifier   = & $get '^(identifier|식별자)\s+'
      Description  = & $get '^(description|설명)\s+'
      Path         = & $get '^(path|경로)\s+'
      DisplayOrder = $order
      WinPE        = [bool](@($blk | Where-Object { "$_" -match '^winpe\s+(Yes|예)\s*$' }).Count)
    }
  }
}
# 다른 OS 부트로더로 보이는 펌웨어 항목(UEFI 멀티 부팅은 Windows 메뉴에 안 나온다):
#  이름이 OS 같거나, EFI 경로가 Microsoft 폴더 밖이거나, Microsoft 경로라도 {bootmgr} 자신이 아닌 항목(별도 디스크·ESP의 두 번째 Windows)
function Get-OtherOsEntries($Apps) {
  @($Apps | Where-Object { ($_.Description -match '(?i)linux|ubuntu|debian|fedora|centos|rocky|red ?hat|suse|arch|kali|grub|shim|refind|mac ?os|bsd') -or ($_.Path -and ($_.Path -notmatch '(?i)^\\EFI\\Microsoft\\' -or $_.Identifier -ne '{bootmgr}')) } |
    ForEach-Object { if ($_.Description) { "$($_.Description)[$($_.Identifier)]" } else { $_.Identifier } })
}
Invoke-Check 'PC-08' {
  $bcd = @(bcdedit /enum osloader 2>&1); $code = $LASTEXITCODE
  $real = @(Get-BcdEntries ([string[]]$bcd) | Where-Object { -not $_.WinPE })   # 근거용. 복구 환경(WinRE)도 osloader 형식이라 뺀다
  $fwOut = @(bcdedit /enum firmware 2>&1); $fwCode = $LASTEXITCODE
  $fwAll = @(Get-BcdEntries ([string[]]$fwOut))
  # 판정은 '기본 운영체제' 목록 = {bootmgr} 의 displayorder(원문 p573). bootsector·ntldr 같은 비 osloader 항목도 여기 나온다
  $bm = @($fwAll | Where-Object { $_.Identifier -eq '{bootmgr}' })
  if (-not $bm.Count) { $bmOut = @(bcdedit /enum '{bootmgr}' 2>&1); $bm = @(Get-BcdEntries ([string[]]$bmOut) | Where-Object { $_.Identifier -eq '{bootmgr}' }) }
  $menu = if ($bm.Count) { @($bm[0].DisplayOrder) } else { @() }
  $apps = @($fwAll | Where-Object { $_.Identifier -ne '{fwbootmgr}' })   # 펌웨어 부트 관리자 블록 자체는 뺀다(설명 줄이 없음)
  $fwD = @($apps | ForEach-Object { $d = if ($_.Description) { $_.Description } else { $_.Identifier }; if ($_.Path) { "$d($($_.Path))" } else { $d } })
  $otherOs = @(Get-OtherOsEntries $apps)
  $ev = "기본 운영체제 목록={bootmgr} displayorder $($menu.Count)개 [$($menu -join ', ')]; Windows 부트 로더(복구 환경 제외)=$($real.Count) [$((@($real | ForEach-Object Description)) -join ', ')]; 펌웨어 부트 항목=$(if ($fwCode -eq 0) { "$($apps.Count) [$($fwD -join ', ')]" } else { "조회 실패(종료 코드 $fwCode)" })"
  if (-not $isAdmin -or $code -ne 0 -or $menu.Count -eq 0) { Add-Result 'PC-08' '점검불가' "$ev (관리자=$isAdmin, 종료 코드=$code)" }
  elseif ($menu.Count -eq 1 -and $fwCode -eq 0 -and -not $otherOs.Count) { Add-Result 'PC-08' '양호' "$ev — 원문 p573 점검 방법(기본 운영체제 목록) 기준 하나" }
  elseif ($menu.Count -eq 1) { Add-Result 'PC-08' '수동' "$ev — 메뉴는 하나지만 $(if ($fwCode -ne 0) { '펌웨어 목록을 못 읽음' } else { "다른 OS로 보이는 펌웨어 항목 [$($otherOs -join ', ')]" }) — 사람 확인" }
  else { Add-Result 'PC-08' '취약' $ev }
}

# ── PC-09 브라우저 종료 시 임시 파일 삭제 (p575): 결정 (가) — 값이 없으면 취약
Invoke-Check 'PC-09' {
  $c1 = RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent'
  if ($null -eq $c1) { Assert-Hkcu }
  $c2 = $null; $c3 = $null
  if ($hkcuOk) {
    $c2 = RegDword 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent'
    $c3 = RegDword 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent'
  }
  $ev = "정책 HKLM Persistent=$(Show $c1); 정책 HKCU=$(if ($hkcuOk) { Show $c2 } else { '(계정 불일치로 안 읽음)' }); 사용자 설정=$(if ($hkcuOk) { Show $c3 } else { '(안 읽음)' }); Windows 11에는 IE 없음"
  $eff = if ($null -ne $c1) { $c1 } elseif ($null -ne $c2) { $c2 } else { $c3 }
  # 다중 계정 판단은 계정 목록에 기대므로, 목록을 못 읽었으면 사용자 설정만으로 양호를 내지 않는다
  if ($null -ne $eff -and $eff -eq 0 -and $null -eq $c1 -and $acctErr) { throw "로그인 사용자 설정으로만 충족, 계정 조회 실패로 다른 계정 확인 불가: $acctErr" }
  if ($null -ne $eff -and $eff -eq 0 -and $null -eq $c1 -and $accts.Count -gt 1) { Add-Result 'PC-09' '수동' "$ev — 로그인 사용자 설정으로만 충족, 활성 계정 $($accts.Count)개라 다른 계정은 사람 확인" }
  elseif ($null -ne $eff -and $eff -eq 0) { Add-Result 'PC-09' '양호' $ev } else { Add-Result 'PC-09' '취약' "$ev — 비우기 설정 없음(결정 가)" }
}

# ── PC-10 주기적 보안 패치 (p577): 혼합 — 기술(설치·자동 업데이트) + 관리 절차(사람)
Invoke-Check 'PC-10' {
  $hf = @(Get-HotFix -ErrorAction Stop)
  $dated = @($hf | Where-Object InstalledOn | Sort-Object InstalledOn)
  $last = if ($dated.Count) { $dated[-1] } else { $null }
  $wu = Get-Service -Name wuauserv -ErrorAction Stop
  $nau = RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
  $auo = RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'AUOptions'
  # 일시중지: 전체·품질(보안)·기능 업데이트 각각의 만료 시각. 값을 해석하지 못하면 짐작하지 않고 점검불가로 올린다
  $pzs = [ordered]@{}; $paused = @()
  foreach ($pn in 'PauseUpdatesExpiryTime', 'PauseQualityUpdatesEndTime', 'PauseFeatureUpdatesEndTime') {
    $pv = RegVal 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' $pn; $pzs[$pn] = $pv
    if ($pv) {
      $d = [datetime]::MinValue
      if (-not [datetime]::TryParse("$pv", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$d)) { throw "$pn 값을 시각으로 해석하지 못함: $pv" }
      if ($d -gt $start) { $paused += $pn }
    }
  }
  $pz = ($pzs.Keys | ForEach-Object { "$_=$(Show $pzs[$_])" }) -join ', '
  $ev = "HotFix $($hf.Count)개(설치일 있음 $($dated.Count)), 최근=$(if ($last) { "$($last.HotFixID) $($last.InstalledOn.ToString('yyyy-MM-dd'))" } else { '없음' }); wuauserv=$($wu.Status)/$($wu.StartType); NoAutoUpdate=$(Show $nau); AUOptions=$(Show $auo); 일시중지[$pz]"
  $bad = @()
  if (-not $hf.Count) { $bad += 'HOT FIX 없음' }
  if ($null -ne $nau -and [int]$nau -eq 1) { $bad += '자동 업데이트 정책 꺼짐' }
  # 정책이 있으면 4(자동 다운로드·예약 설치)만 자동 설치 강제다. 2·3은 알림, 5는 로컬 관리자가 고름, 7은 설치 알림
  if ($null -ne $auo -and $auo -ne 4) { $bad += "AUOptions=$auo(자동 설치 강제 아님)" }
  if ("$($wu.StartType)" -eq 'Disabled') { $bad += 'wuauserv 사용 안 함' }
  if ($paused.Count) { $bad += "업데이트 일시중지 중[$($paused -join ',')](해석: 자동 업데이트가 동작하지 않음)" }
  if ($bad.Count) { Add-Result 'PC-10' '취약' "$ev — $($bad -join ', ')" }
  else { Add-Result 'PC-10' '수동' "$ev — 기술 조건 충족, 최신성·관리 절차는 사람 판정" }
}

# ── PC-11 지원 중인 OS 빌드 (p579): 혼합 — 최신 여부는 Microsoft 릴리스 정보와 대조(사람)
Invoke-Check 'PC-11' {
  Add-Result 'PC-11' '수동' ("빌드={0}.{1}, DisplayVersion={2}, EditionID={3} — 최신 빌드 여부·관리 절차는 사람 판정" -f $cv.CurrentBuild, $cv.UBR, $cv.DisplayVersion, $cv.EditionID)
}

# ── PC-12 자동 로그인 (p580): 원문 — 키가 없으면 양호
Invoke-Check 'PC-12' {
  $aal = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'
  $dpw = $null -ne (RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultPassword')
  $ev = "AutoAdminLogon=$(Show $aal); DefaultPassword 값 존재=$dpw"
  if ($null -eq $aal)       { Add-Result 'PC-12' '양호' "$ev — 키 없음 = 양호(원문 p580)" }
  elseif ("$aal" -eq '0')   { Add-Result 'PC-12' '양호' $(if ($dpw) { "$ev — 평문 DefaultPassword 값이 남아 있음(원문 판단 기준 밖, 삭제 권고)" } else { $ev }) }
  else                      { Add-Result 'PC-12' '취약' $ev }
}

# ── PC-13·14 백신 (p582·584). 타사 백신이면 Defender 조회가 실패하므로 점검불가 → 수동 확인
$mp = $null; $mpErr = $null; try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { $mpErr = $_.Exception.Message }
# 타사 백신이 등록되면 Defender는 꺼진 상태로 정상 응답한다(조회 실패가 아님). 보안 센터에 등록된 백신 목록으로 구분한다
# productState 비트 의미는 공식 문서가 없어 판정에 쓰지 않고 16진수로 근거에만 남긴다
$avList = @(); $avErr = $null
try { $avList = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { '{0}(0x{1:X6})' -f $_.displayName, [int]$_.productState }) } catch { $avErr = "보안 센터 백신 목록 조회 실패: $($_.Exception.Message)" }
# 이름에 Defender가 들어간 타사 제품(예: Bitdefender)이 있어 정확한 이름으로 Microsoft 제품만 뺀다
$thirdAv = @($avList | Where-Object { $_ -notmatch '^(Windows|Microsoft) Defender( Antivirus)?\(' })
# 타사 백신이 주 백신이면 Defender는 Passive Mode로 돌거나 꺼진다(12-18 노트북에서 AMRunningMode=Passive Mode 확인)
# -not $null 은 $true 라서 값이 없을 때 '꺼짐'으로 오판하지 않도록 $false 와 직접 비교한다
$defenderNotPrimary = $mp -and (($mp.AntivirusEnabled -eq $false) -or ("$($mp.AMRunningMode)" -match 'Passive'))
Invoke-Check 'PC-13' {
  # 타사 백신이 있으면 Defender 서비스가 멈춰 조회 자체가 실패할 수 있다 → 그때는 타사 백신 기준으로 사람 확인
  if (-not $mp -and $thirdAv.Count) { Add-Result 'PC-13' '수동' "Get-MpComputerStatus 실패($mpErr); 보안 센터 등록 백신=[$($avList -join ', ')] — 타사 백신 사용, 설치·업데이트 상태는 사람 확인"; return }
  if (-not $mp) { throw "Get-MpComputerStatus 실패: $mpErr; $(if ($avErr) { $avErr } else { "보안 센터 등록 백신=[$($avList -join ', ')]" })" }
  $age = $mp.AntivirusSignatureAge
  $ev = "AMRunningMode=$(Show $mp.AMRunningMode); AMServiceEnabled=$(Show $mp.AMServiceEnabled); AntivirusEnabled=$(Show $mp.AntivirusEnabled); 서명=$($mp.AntivirusSignatureVersion) 경과 $(Show $age)일; 보안 센터 등록 백신=[$($avList -join ', ')]"
  if ($defenderNotPrimary -and $thirdAv.Count) { Add-Result 'PC-13' '수동' "$ev — 타사 백신 사용, 설치·업데이트 상태는 사람 확인" }
  elseif ($defenderNotPrimary -and $avErr) { Add-Result 'PC-13' '점검불가' "$ev — Defender가 주 백신이 아닌데 $avErr" }
  elseif ($defenderNotPrimary) { Add-Result 'PC-13' '취약' "$ev — Defender가 Passive이거나 꺼져 있고 다른 백신도 없음" }
  elseif ($null -eq $age -or $null -eq $mp.AMServiceEnabled -or $null -eq $mp.AntivirusEnabled) { Add-Result 'PC-13' '점검불가' "$ev — 상태 값 없음" }
  elseif ($mp.AMServiceEnabled -and $mp.AntivirusEnabled -and [long]$age -le 1) { Add-Result 'PC-13' '양호' "$ev (최신 = 1일 이하, 해석)" }
  else { Add-Result 'PC-13' '취약' $ev }
}
Invoke-Check 'PC-14' {
  if (-not $mp -and $thirdAv.Count) { Add-Result 'PC-14' '수동' "Get-MpComputerStatus 실패($mpErr); 보안 센터 등록 백신=[$($avList -join ', ')] — 타사 백신 사용, 실시간 감시는 사람 확인"; return }
  if (-not $mp) { throw "Get-MpComputerStatus 실패: $mpErr; $(if ($avErr) { $avErr } else { "보안 센터 등록 백신=[$($avList -join ', ')]" })" }
  $pref = $null; try { $pref = Get-MpPreference -ErrorAction Stop } catch {}
  $exc = if ($pref) { "예외 경로 $(@($pref.ExclusionPath | Where-Object { $_ }).Count)·프로세스 $(@($pref.ExclusionProcess | Where-Object { $_ }).Count)·확장자 $(@($pref.ExclusionExtension | Where-Object { $_ }).Count)" } else { '예외 조회 실패' }
  $ev = "AMRunningMode=$(Show $mp.AMRunningMode); RealTimeProtectionEnabled=$(Show $mp.RealTimeProtectionEnabled); IsTamperProtected=$($mp.IsTamperProtected); $exc"
  if ($defenderNotPrimary -and -not $thirdAv.Count) { Add-Result 'PC-14' $(if ($avErr) { '점검불가' } else { '취약' }) "$ev — Defender가 Passive이거나 꺼져 있고 $(if ($avErr) { $avErr } else { '다른 백신도 없음' })" }
  elseif ($defenderNotPrimary -and $thirdAv.Count) { Add-Result 'PC-14' '수동' "$ev; 보안 센터 등록 백신=[$($avList -join ', ')] — 타사 백신 사용, 실시간 감시는 사람 확인" }
  elseif ($null -eq $mp.RealTimeProtectionEnabled) { Add-Result 'PC-14' '점검불가' $ev }
  elseif ($mp.RealTimeProtectionEnabled) { Add-Result 'PC-14' '양호' $ev } else { Add-Result 'PC-14' '취약' $ev }
}

# ── PC-15 방화벽 (p585): 유효 정책(ActiveStore)에서 3개 프로필 모두 사용(해석)
Invoke-Check 'PC-15' {
  $fw = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
  $ev = ($fw | ForEach-Object { "$($_.Name)=$($_.Enabled)/in:$($_.DefaultInboundAction)" }) -join '; '
  if ($fw.Count -ne 3) { Add-Result 'PC-15' '점검불가' "프로필 $($fw.Count)개: $ev" }
  elseif (@($fw | Where-Object { "$($_.Enabled)" -ne 'True' }).Count) { Add-Result 'PC-15' '취약' $ev }
  # 켜져 있어도 기본 인바운드가 허용이면 외부 접근 통제가 안 된다(원문 점검 목적) — 해석
  elseif (@($fw | Where-Object { "$($_.DefaultInboundAction)" -eq 'Allow' }).Count) { Add-Result 'PC-15' '취약' "$ev — 기본 인바운드 허용 프로필 있음(해석)" }
  else { Add-Result 'PC-15' '양호' "$ev (3개 프로필 모두 사용·기본 인바운드 차단 = 해석)" }
}

# ── PC-16 화면보호기 (p587): 10분 이하 AND 암호 보호. 화면보호기는 사용자 설정이라 HKCU(정책 값이 사용자 값보다 우선)
Invoke-Check 'PC-16' {
  Assert-Hkcu
  # 화면보호기 값은 REG_SZ다. DWORD로 잘못 들어가면 Windows가 쓰지 않을 수 있어 형식이 다르면 점검불가로 올린다
  function RegSz([string]$Path, [string]$Name) {
    try { $k = Get-Item -LiteralPath $Path -ErrorAction Stop } catch [System.Management.Automation.ItemNotFoundException] { return $null }
    if ($k.GetValueNames() -notcontains $Name) { return $null }
    $kind = $k.GetValueKind($Name)
    if ($kind -ne [Microsoft.Win32.RegistryValueKind]::String -and $kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString) { throw "$Path\$Name 형식이 REG_SZ가 아님($kind)" }
    return "$($k.GetValue($Name))".Trim()
  }
  function Eff([string]$n) { $p = RegSz 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop' $n; if ($null -ne $p) { return @($p, '정책') }; return @((RegSz 'HKCU:\Control Panel\Desktop' $n), '사용자') }
  $a = Eff 'ScreenSaveActive'; $t = Eff 'ScreenSaveTimeOut'; $s = Eff 'ScreenSaverIsSecure'; $x = Eff 'SCRNSAVE.EXE'
  $ina = RegDword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
  $ev = "SCRNSAVE.EXE=$(Show $x[0])($($x[1])); ScreenSaveActive=$(Show $a[0])($($a[1])); ScreenSaveTimeOut=$(Show $t[0])초($($t[1])); ScreenSaverIsSecure=$(Show $s[0])($($s[1])); 참고 InactivityTimeoutSecs=$(Show $ina)"
  # 화면보호기 프로그램이 지정되지 않으면 Active=1이어도 동작하지 않는다. 시간 값이 없으면 기본값으로 짐작하지 않는다
  $okA = ("$($a[0])" -eq '1') -and [bool]"$($x[0])"
  $okT = ($null -ne $t[0]) -and ([int]$t[0] -gt 0) -and ([int]$t[0] -le 600)
  $okS = "$($s[0])" -eq '1'
  # 화면보호기는 사용자별 설정이라 활성 계정이 여럿이면 로그인 사용자 결과만으로 확정하지 않는다
  if ($okA -and $okT -and $okS -and $acctErr) { throw "로그인 사용자는 충족, 계정 조회 실패로 다른 계정 확인 불가: $acctErr" }
  if ($okA -and $okT -and $okS -and $accts.Count -gt 1) { Add-Result 'PC-16' '수동' "$ev — 로그인 사용자는 충족, 활성 계정 $($accts.Count)개라 다른 계정은 사람 확인" }
  elseif ($okA -and $okT -and $okS) { Add-Result 'PC-16' '양호' $ev } else { Add-Result 'PC-16' '취약' "$ev — 사용(프로그램 지정 포함)=$okA, 10분 이하=$okT, 암호=$okS" }
}

# ── PC-17 이동식 미디어 (p589~590): 혼합 — 자동 실행 차단(기술) + 관리 절차(사람)
#    조치 1(GPO "자동 실행 끄기"=모든 드라이브 → NoDriveTypeAutoRun=255, 컴퓨터 정책이 사용자 정책보다 우선) 또는
#    조치 2(제어판 "모든 미디어 및 장치에 자동 실행 사용" 해제 → DisableAutoplay=1)
Invoke-Check 'PC-17' {
  $d1 = RegDword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
  $n1 = RegDword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun'
  $gpo = $null; $src = ''
  if ($null -ne $d1) { $gpo = [int]$d1; $src = 'HKLM' }
  else {
    Assert-Hkcu
    $d2 = RegDword 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    if ($null -ne $d2) { $gpo = [int]$d2; $src = 'HKCU' }
  }
  if ($gpo -ne 255 -and $src -ne 'HKLM') { Assert-Hkcu }   # 컴퓨터 정책이 255 아닌 값으로 명시되면 HKCU 없이도 취약이 확정된다
  $da = if ($hkcuOk) { RegDword 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' 'DisableAutoplay' } else { $null }
  $ev = "NoDriveTypeAutoRun=$(Show $gpo)($src); NoAutorun(HKLM)=$(Show $n1); DisableAutoplay(HKCU)=$(if ($hkcuOk) { Show $da } else { '(계정 불일치로 안 읽음)' })"
  # 컴퓨터 정책이 255가 아닌 값으로 명시돼 있으면 관리자가 일부 드라이브 자동 실행을 허용한 것 — 사용자 제어판 값으로 덮지 않는다(해석)
  $hklmAllows = ($src -eq 'HKLM' -and $gpo -ne 255)
  $blocked = ($gpo -eq 255) -or (-not $hklmAllows -and $da -eq 1)
  if (-not $blocked) { Add-Result 'PC-17' '취약' "$ev — 모든 드라이브 자동 실행 차단 아님$(if ($hklmAllows -and $da -eq 1) { '(컴퓨터 정책이 255가 아닌 값으로 명시됨 — 해석)' })" }
  elseif ($gpo -eq 255 -and $src -eq 'HKLM') { Add-Result 'PC-17' '수동' "$ev — 자동 실행 차단됨(조치 1, 컴퓨터 정책), 관리 절차는 사람 판정" }
  elseif ($gpo -eq 255) { Add-Result 'PC-17' '수동' "$ev — 자동 실행 차단됨(조치 1, 사용자 정책). 단 로그인 사용자 1명 범위 — 다른 계정·관리 절차는 사람 판정" }
  else { Add-Result 'PC-17' '수동' "$ev — 자동 실행 차단됨(조치 2, 원문 p590). 단 로그인 사용자 1명에게만 적용되는 설정 — 다른 계정·관리 절차는 사람 판정" }
}

# ── PC-18 원격 지원 (p591~592): 원문 "'사용 안 함'으로 설정된 경우" — 제공 정책이 명시적으로 0이고 요청 허용도 꺼져야 양호(해석)
Invoke-Check 'PC-18' {
  $un1 = RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowUnsolicited'
  $gh1 = RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fAllowToGetHelp'
  $gh2 = RegDword 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
  $ev = "제공 정책 fAllowUnsolicited=$(Show $un1); 요청 정책 fAllowToGetHelp=$(Show $gh1); 시스템 속성 fAllowToGetHelp=$(Show $gh2)"
  $helpVal = if ($null -ne $gh1) { $gh1 } else { $gh2 }
  if ($null -eq $helpVal) { Add-Result 'PC-18' '점검불가' "$ev — 요청 허용 값 없음" }
  else {
    $offerOff = ($null -ne $un1) -and ([int]$un1 -eq 0)
    $helpOff = [int]$helpVal -eq 0
    if ($offerOff -and $helpOff) { Add-Result 'PC-18' '양호' $ev }
    else { Add-Result 'PC-18' '취약' "$ev — 제공 '사용 안 함' 설정=$offerOff, 요청 허용 꺼짐=$helpOff" }
  }
}

# ── 출력
$cnt = @{}; foreach ($v in '양호', '취약', '수동', '해당없음', '점검불가') { $cnt[$v] = @($script:Lines | Where-Object { ($_ -split ' \| ')[1] -eq $v }).Count }
$hdr = @("== KISA 2026 PC 점검 Label=$Label 시작 $($start.ToString('yyyy-MM-ddTHH:mm:ssZ')) 관리자=$isAdmin 실행 계정=$($me.Name) 로그인 사용자=$(Show $interactive) 컴퓨터=$env:COMPUTERNAME 빌드=$($cv.CurrentBuild).$($cv.UBR)")
$sum = 'SUMMARY | 양호 {0} / 취약 {1} / 수동 {2} / 해당없음 {3} / 점검불가 {4}' -f $cnt['양호'], $cnt['취약'], $cnt['수동'], $cnt['해당없음'], $cnt['점검불가']
$all = $hdr + $script:Lines + $sum
$all
$file = Join-Path $OutDir ("pc-{0}-{1}.txt" -f $Label, $start.ToString('yyyyMMddTHHmmssZ'))
try { [IO.File]::WriteAllLines($file, [string[]]$all, (New-Object Text.UTF8Encoding $false)); "저장: $file" } catch { "저장 실패: $file — $($_.Exception.Message)" }

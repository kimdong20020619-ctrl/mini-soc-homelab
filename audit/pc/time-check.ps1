# 시각 오차 점검(Windows, 읽기 전용, 약 7초). NTP 서버와의 차이와 실제로 쓰는 시간원을 본다.
# win11-target: powershell -ExecutionPolicy Bypass -File time-check.ps1
# 노트북:       powershell -ExecutionPolicy Bypass -File audit\pc\time-check.ps1 -Server time.google.com -Laptop
#   노트북은 시간 서비스가 필요할 때만 켜지므로(Windows 기본) 시간원 대신 설정값과 마지막 동기화를 본다.
param([string]$Server = '10.10.10.1', [double]$Limit = 1, [switch]$Laptop)
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$fail = 0
function Write-Result($ok, $text) { if (-not $ok) { $script:fail++ }; "$(if ($ok) { 'OK' } else { 'FAIL' }) $text" }
function Get-NtpOffset($name) {
  $u = New-Object Net.Sockets.UdpClient; $u.Client.ReceiveTimeout = 3000
  try {
    $q = New-Object byte[] 48; $q[0] = 0x23; $from = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
    $t = [Diagnostics.Stopwatch]::StartNew(); $a = [DateTime]::UtcNow
    [void]$u.Send($q, 48, $name, 123); $d = $u.Receive([ref]$from); $b = [DateTime]::UtcNow
    if ($d[1] -eq 0) { return $null }   # 거절
    $f = { param($i) $s = [BitConverter]::ToUInt32($d[($i + 3)..$i], 0); $r = [BitConverter]::ToUInt32($d[($i + 7)..($i + 4)], 0)
      ([DateTime]'1900-01-01').AddTicks([long]$s * 10000000L + [long]([double]$r / 4294967296.0 * 10000000)) }
    [pscustomobject]@{ Rtt = $t.Elapsed.TotalMilliseconds; Off = (($a - (& $f 32)).TotalSeconds + ($b - (& $f 40)).TotalSeconds) / 2; Stratum = $d[1]; Leap = $d[0] -shr 6 }
  } catch { return $null } finally { $u.Close() }
}
"== $(if ($Laptop) { '노트북' } else { 'win11-target' }) $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
if ($Laptop) {
  $cfg = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters').NtpServer
  $type = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters').Type
  Write-Result ($type -eq 'NTP' -and $cfg -match '^time\.windows\.com(,0x[0-9a-f]+)?$') "시간원 설정 $type $cfg"
  $e = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Time-Service'; Id = 35, 37 } -MaxEvents 20 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'time\.windows\.com,' } | Select-Object -First 1
  Write-Result ($e -and $e.TimeCreated -gt (Get-Date).AddDays(-14)) "마지막 동기화 $(if ($e) { $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '기록 없음' }) (14일 이내)"
} else {
  $src = ((w32tm /query /source 2>&1 | Out-String).Trim() -split "`n")[0].Trim()
  Write-Result (($src -split ',')[0] -eq $Server) "시간원 $src"
  # 시간원 이름은 동기화가 끊겨도 남을 수 있어 참조 주소와 마지막으로 받은 때도 본다(가장 긴 간격 32768초까지 허용)
  $st = (w32tm /query /status /verbose 2>&1 | Out-String)
  $ref = '0x' + ((([Net.IPAddress]$Server).GetAddressBytes() | ForEach-Object { $_.ToString('X2') }) -join '')
  $age = if ($st -match 'Time since Last Good Sync Time:\s*([\d.]+)s') { [double]$Matches[1] }   # 영문 Windows 출력 기준
  Write-Result ($st -match $ref) "참조 주소 $ref"
  Write-Result ($null -ne $age -and $age -le 32768) "마지막으로 받은 지 $(if ($null -ne $age) { "$([math]::Round($age))초" } else { '확인 못 함' })"
  ($st.Trim() -split "`r?`n") | Where-Object { $_ } | ForEach-Object { "  $_" }
}
$r = @(); for ($i = 0; $i -lt 3; $i++) { if ($i) { Start-Sleep 3 }; $x = Get-NtpOffset $Server; if ($x) { $r += $x } }
if (-not $r) { Write-Result $false "$Server 시각을 받지 못함" }
else {
  $m = $r | Sort-Object Rtt | Select-Object -First 1
  Write-Result ($m.Leap -ne 3 -and $m.Stratum -lt 16) "$Server 상태 stratum $($m.Stratum) leap $($m.Leap)"
  Write-Result ([math]::Abs($m.Off) -le $Limit) ("차이(이 PC - {0}) {1:+0.0000;-0.0000}초, 기준 {2}초, 왕복 {3:0.0}ms" -f $Server, $m.Off, $Limit, $m.Rtt)
}
"SUMMARY | $(if ($fail) { 'FAIL' } else { 'OK' })"
exit $fail
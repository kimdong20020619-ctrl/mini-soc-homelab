# 운영 노트북의 디스크 암호화 상태를 읽어 기록한다(M-08). 설정은 바꾸지 않는다.
# 사용: 관리자 PowerShell에서 powershell -NoProfile -ExecutionPolicy Bypass -File audit\pc\check-disk-encryption.ps1
# 복구 키 48자리는 읽지 않는다. 보관한 키와 맞춰 볼 키 ID 앞 8자리는 화면에만 보이고 결과 파일에는 남기지 않는다.
param([string]$OutDir = (Join-Path $PSScriptRoot 'results'))
$ErrorActionPreference = 'Stop'

function Get-Verdict($conv, $pct, $prot, $recovery) {
  # 범위("사용 중인 공간만")는 암호화 지침 1절이 인정하므로 판정에 넣지 않고 결과에 따로 적는다
  # 암호화가 끝나도 보호가 꺼져 있으면(일시 중지·활성화 대기) 키가 디스크에 그대로 있어 양호가 아니다
  if ($conv -ne 1 -or $pct -ne 100) { return '취약: 암호화가 끝나지 않음' }
  if ($prot -ne 1) { return '취약: 암호화했지만 보호가 꺼져 있음' }
  if ($recovery -lt 1) { return '확인 필요: 복구 키 보호기가 없음' }
  '양호'
}
function Invoke-Bde($vol, $method, $arg = @{}) {
  $r = Invoke-CimMethod -InputObject $vol -MethodName $method -Arguments $arg
  if ($r.ReturnValue -ne 0) { throw ('{0} 실패 0x{1:X8}' -f $method, $r.ReturnValue) }
  $r
}

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Output 'SUMMARY | 관리자 권한이 아니어서 확인하지 못함'
  exit 2
}
$convName = @{0='암호화 안 됨'; 1='모두 암호화됨'; 2='암호화 중'; 3='해독 중'; 4='암호화 멈춤'; 5='해독 멈춤'}
$methName = @{0='없음'; 3='AES-128'; 4='AES-256'; 6='XTS-AES-128'; 7='XTS-AES-256'}
$protName = @{0='꺼짐'; 1='켜짐'; 2='알 수 없음(잠김)'}
$kinds = [ordered]@{1='TPM'; 2='외부 키'; 3='복구 키(숫자 48자리)'; 4='TPM+PIN'; 8='암호'}

$now = (Get-Date).ToUniversalTime()
$os = Get-CimInstance Win32_OperatingSystem
$out = @("노트북 디스크 암호화 확인 $($now.ToString('yyyy-MM-ddTHH:mm:ssZ'))", "$($os.Caption) 빌드 $($os.BuildNumber)")
$fixed = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object DeviceID)
$vols = @(Get-CimInstance -Namespace root\cimv2\Security\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume)
$bad = 0; $ids = @()
foreach ($d in $fixed) {
  $v = $vols | Where-Object DriveLetter -eq $d
  if (-not $v) { $out += "$d 확인 필요: 암호화 정보를 읽을 수 없음"; $bad++; continue }
  $c = Invoke-Bde $v GetConversionStatus @{PrecisionFactor = [uint32]0}
  $m = [int](Invoke-Bde $v GetEncryptionMethod).EncryptionMethod
  $p = [int](Invoke-Bde $v GetProtectionStatus).ProtectionStatus
  $have = @(); $rec = 0
  foreach ($k in $kinds.Keys) {
    $id = @((Invoke-Bde $v GetKeyProtectors @{KeyProtectorType = [uint32]$k}).VolumeKeyProtectorID | Where-Object { $_ })
    if ($id.Count) { $have += "$($kinds[[object]$k]) $($id.Count)개" }
    if ($k -eq 3) { $rec = $id.Count; $ids += $id | ForEach-Object { "$d 복구 키 ID 앞 8자리: $($_.Trim('{}').Substring(0, 8))" } }
  }
  $verdict = Get-Verdict ([int]$c.ConversionStatus) ([int]$c.EncryptionPercentage) $p $rec
  if ($verdict -ne '양호') { $bad++ }
  $scope = if ([int64]$c.EncryptionFlags -band 1) { '사용 중인 공간만' } else { '디스크 전체' }
  $mn = if ($methName.ContainsKey($m)) { $methName[$m] } else { "기타($m)" }
  $out += "$d $($convName[[int]$c.ConversionStatus]) $($c.EncryptionPercentage)% / 방식 $mn / 범위 $scope / 보호 $($protName[$p]) / 보호기 $($have -join ', ')"
  $out += "$d 판정 $verdict"
}
$out += "SUMMARY | 디스크 암호화: 고정 드라이브 $($fixed.Count)개 중 양호 $($fixed.Count - $bad)개"
$file = Join-Path $OutDir "notebook-disk-$($now.ToString('yyyyMMddTHHmmssZ')).txt"
[IO.File]::WriteAllText($file, ($out -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
$ids | ForEach-Object { Write-Host "(파일에는 적지 않음) $_" }
$out | Write-Output

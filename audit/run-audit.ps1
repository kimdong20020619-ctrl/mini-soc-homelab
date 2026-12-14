# target-web 점검 실행기 (노트북 PowerShell 5.1)
# 사용: powershell -ExecutionPolicy Bypass -File audit\run-audit.ps1 -Label before [-Only U-01,U-02] [-Format text|csv]
# 스크립트를 gzip+base64로 실어 보내 target-web에서 `sudo bash -s`로 실행한다. target-web에는 파일을 남기지 않는다.
# sudo 비밀번호는 사용자가 이 창에서 입력한다(임시 NOPASSWD 쓰지 않음).
param(
  [Parameter(Mandatory = $true)][string]$Label,
  [string]$Only = '',
  [ValidateSet('text', 'csv')][string]$Format = 'text',
  [string]$ScriptPath = '',
  [switch]$NoSudo   # 실행 경로 시험용: sudo 없이 실행(권한이 필요한 항목은 점검불가로 나옴)
)
$ErrorActionPreference = 'Stop'
# PS 5.1은 param 기본값에서 $PSScriptRoot가 비어 있어 여기서 정한다.
if (-not $ScriptPath) { $ScriptPath = Join-Path $PSScriptRoot 'kisa-u-audit.sh' }

$bytes = [System.IO.File]::ReadAllBytes($ScriptPath)
if ($bytes -contains 13) {
  [Console]::Error.WriteLine("스크립트에 CR(\r)이 있습니다. LF 줄끝으로 바꾼 뒤 다시 실행하세요: $ScriptPath")
  exit 2
}
# gzip 후 base64: 원격 명령 길이를 Windows 한도 아래로 유지한다(파일은 여전히 남기지 않음).
$ms = New-Object System.IO.MemoryStream
$gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress)
$gz.Write($bytes, 0, $bytes.Length); $gz.Close()
$b64 = [Convert]::ToBase64String($ms.ToArray())

$remoteArgs = @('--format', $Format)
if ($Only) { $remoteArgs += @('--only', $Only) }
$runner = if ($NoSudo) { 'bash -s' } else { 'sudo bash -s' }
$remote = "echo $b64 | base64 -d | gunzip | $runner -- $($remoteArgs -join ' ')"
if ($remote.Length -gt 30000) {
  [Console]::Error.WriteLine("원격 명령이 너무 깁니다($($remote.Length)자, Windows 한도 32767). 실행 방식을 바꿔야 합니다.")
  exit 3
}

$key = Join-Path $HOME '.ssh\homelab_ed25519'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
if (-not $NoSudo) { Write-Host 'target-web의 sudo 비밀번호를 입력하세요(입력해도 화면에 안 보입니다).' }
$raw = & ssh -tt -i $key dongwoo@10.10.10.20 $remote
$rc = $LASTEXITCODE

# -tt 출력의 CR과 sudo 프롬프트 줄을 걷어 낸다.
$lines = @($raw | ForEach-Object { $_ -replace "`r", '' } | Where-Object { $_ -notmatch '^\[sudo\]' -and $_ -notmatch '^Connection to .* closed\.$' })

$dir = Join-Path $PSScriptRoot 'results'
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$ext = if ($Format -eq 'csv') { 'csv' } else { 'txt' }
$out = Join-Path $dir "$Label-$stamp.$ext"
[System.IO.File]::WriteAllLines($out, [string[]]$lines, (New-Object System.Text.UTF8Encoding($false)))

$lines | ForEach-Object { Write-Host $_ }
Write-Host "저장: $out (원격 종료코드 $rc, 원격 명령 길이 $($remote.Length)자)"

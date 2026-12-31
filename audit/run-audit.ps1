# target-web 점검 실행기 (노트북 PowerShell 5.1)
# 사용: powershell -ExecutionPolicy Bypass -File audit\run-audit.ps1 -Label before [-Only U-01,U-02] [-Format text|csv]
# 스크립트를 gzip+base64로 실어 보내 target-web에서 `sudo bash -s`로 실행한다. target-web에는 파일을 남기지 않는다.
# sudo 비밀번호는 사용자가 이 창에서 입력한다(임시 NOPASSWD 쓰지 않음).
param(
  [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Label,   # 결과 파일 이름에 쓰이므로 영문·숫자·-·_만
  [ValidatePattern('^(U-\d{2}(,U-\d{2})*)?$')][string]$Only = '',   # 원격 명령에 그대로 들어가므로 형식을 강제(명령 주입 방지 — 12-15 '; id' 주입 재현)
  [ValidateSet('text', 'csv')][string]$Format = 'text',
  [string]$ScriptPath = '',
  [string]$Target = '',   # 비우면 target-web(아래 파일). 다른 대상(예: soc@192.168.56.10 — 키 없이 비밀번호 로그인)
  [switch]$NoSudo   # 실행 경로 시험용: sudo 없이 실행(권한이 필요한 항목은 점검불가로 나옴)
)
$ErrorActionPreference = 'Stop'
# target-web 접속 주소(계정@10.10.10.20)는 공개하지 않으려고 레포 밖 파일에 둔다
if (-not $Target) { $Target = (Get-Content -LiteralPath (Join-Path $HOME 'homelab-iso\target-web.txt') -TotalCount 1).Trim() }
if ($Target -notmatch '^[a-z_][a-z0-9_-]*@[0-9.]+$') { [Console]::Error.WriteLine('접속 주소 형식이 계정@IP가 아닙니다.'); exit 5 }
$account = ($Target -split '@')[0]
# PS 5.1은 param 기본값에서 $PSScriptRoot가 비어 있어 여기서 정한다.
if (-not $ScriptPath) { $ScriptPath = Join-Path $PSScriptRoot 'kisa-u-audit.sh' }
# .NET 파일 API는 PowerShell 현재 위치가 아닌 프로세스 작업 폴더를 기준으로 하므로 절대 경로로 바꾼다
else { $ScriptPath = (Resolve-Path -LiteralPath $ScriptPath).Path }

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
# sudo 프롬프트가 줄바꿈 없이 나오면 PowerShell이 줄 단위로만 받아 화면에 안 보인다 → 먼저 sudo -v로 줄바꿈 있는 프롬프트를 띄운다
$runner = if ($NoSudo) { 'bash -s' } else { 'sudo bash -s' }
$prefix = if ($NoSudo) { '' } else { "sudo -v -p $'[sudo] %u password (typing is hidden):\n' && " }
$remote = "$($prefix)echo $b64 | base64 -d | gunzip | $runner -- $($remoteArgs -join ' ')"
if ($remote.Length -gt 30000) {
  [Console]::Error.WriteLine("원격 명령이 너무 깁니다($($remote.Length)자, Windows 한도 32767). 실행 방식을 바꿔야 합니다.")
  exit 3
}

$key = Join-Path $HOME '.ssh\homelab_ed25519'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
if (-not $NoSudo) { Write-Host 'target-web의 sudo 비밀번호를 입력하세요(입력해도 화면에 안 보입니다).' }
$sshArgs = @('-tt'); if ($Target -like '*@10.10.10.20') { $sshArgs += @('-i', $key) }
# 출력을 실시간으로 보여 주면서(Tee) 저장용으로도 받는다
& ssh @sshArgs $Target $remote | Tee-Object -Variable raw | ForEach-Object { Write-Host ($_ -replace "`r", '') }
$rc = $LASTEXITCODE

# -tt 출력의 CR과 sudo 프롬프트 줄을 걷어 낸다.
# -tt 출력은 줄 사이에 빈 줄이 끼므로 빈 줄도 뺀다.
$lines = @($raw | ForEach-Object { $_ -replace "`r", '' } | Where-Object { $_ -ne '' -and $_ -notmatch '\[sudo\] .*password|^Sorry, try again' -and $_ -notmatch '^Connection to .* closed\.$' })
# SUMMARY 줄이 없으면(비밀번호 오류·중단·base64/gunzip 실패로 빈 스크립트) 결과로 저장하지 않는다.
if (-not ($lines | Where-Object { $_ -like 'SUMMARY |*' })) {
  [Console]::Error.WriteLine("점검이 끝나지 않았습니다(SUMMARY 없음). 결과를 저장하지 않습니다. 원격 종료코드 $rc")
  exit 4
}

$dir = Join-Path $PSScriptRoot 'results'
if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$ext = if ($Format -eq 'csv') { 'csv' } else { 'txt' }
$out = Join-Path $dir "$Label-$stamp.$ext"
# 결과 파일은 공개 저장소에 올라가므로 target-web의 계정명을 가린다(soc는 역할 이름이라 그대로 둔다)
if ($account -ne 'soc') { $lines = @($lines | ForEach-Object { $_ -replace "(?<![A-Za-z0-9_])$([regex]::Escape($account))(?![A-Za-z0-9_])", '<계정>' }) }
[System.IO.File]::WriteAllLines($out, [string[]]$lines, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "저장: $out (원격 종료코드 $rc, 원격 명령 길이 $($remote.Length)자)"
# SUMMARY가 있어도 원격이 0이 아닌 코드로 끝났으면 그대로 돌려준다(호출 쪽에서 알 수 있게)
if ($rc -ne 0) { [Console]::Error.WriteLine("주의: 원격 종료코드 $rc"); exit $rc }
exit 0

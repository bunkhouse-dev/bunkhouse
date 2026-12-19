# Tests install.ps1 on Windows, as CI's windows job runs it: makes a release
# of the bunkhouse.exe given, signed with a throwaway key the way release.sh
# signs one, serves it on 127.0.0.1 with Python, and installs it with
# install.ps1 in PowerShell 7 and in Windows PowerShell 5.1. A tampered zip
# and a SHA256SUMS that does not match its signature are refused.
#
#   pwsh packaging/install/windows-test-install.ps1 bin\windows-amd64\bunkhouse.exe
param([Parameter(Mandatory = $true)][string]$Exe)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$root = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$Exe = (Resolve-Path $Exe).Path
$t = Join-Path ([IO.Path]::GetTempPath()) ('bunkhouse-install-test-' + [Guid]::NewGuid().ToString('N'))
$www = Join-Path $t 'www'
$good = Join-Path $www 'good'
New-Item -ItemType Directory -Force -Path $good | Out-Null
$failed = 0
function Quote([string]$s) { '"' + $s + '"' }
function SshKeygen([string[]]$arguments) {
	$p = Start-Process -FilePath (Get-Command ssh-keygen.exe).Source -ArgumentList $arguments -NoNewWindow -Wait -PassThru
	if ($p.ExitCode -ne 0) { throw "ssh-keygen $arguments failed" }
}

# The throwaway release key, pinned as make-keys.sh pins one.
$key = Join-Path $t 'release'
SshKeygen @('-q', '-t', 'ed25519', '-N', '""', '-C', 'bunkhouse-release', '-f', (Quote $key))
$pub = (Get-Content -LiteralPath "$key.pub" -Raw).Trim() -split ' '
$pinned = "bunkhouse-release namespaces=`"bunkhouse-release`" $($pub[0]) $($pub[1])"

# The release: the zip, install.ps1 with the key pinned and no address, and
# SHA256SUMS with its signature.
$native = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
$arch = if ($native -eq 'ARM64') { 'arm64' } else { 'amd64' }
$stage = Join-Path $t 'stage'
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item -LiteralPath $Exe -Destination (Join-Path $stage 'bunkhouse.exe')
Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination (Join-Path $stage 'LICENSE')
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath (Join-Path $good "bunkhouse-windows-$arch.zip")
$script = (Get-Content -LiteralPath (Join-Path $root 'packaging\release\install.ps1') -Raw)
$script = $script.Replace("`n@RELEASE_KEYS@`n", "`n$pinned`n").Replace('@RELEASE_BASE@', '')
[IO.File]::WriteAllText((Join-Path $good 'install.ps1'), $script)
$sums = foreach ($f in Get-ChildItem -LiteralPath $good | Sort-Object Name) {
	"$((Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName).Hash.ToLowerInvariant())  $($f.Name)"
}
[IO.File]::WriteAllText((Join-Path $good 'SHA256SUMS'), (($sums -join "`n") + "`n"))
SshKeygen @('-q', '-Y', 'sign', '-f', (Quote $key), '-n', 'bunkhouse-release', (Quote (Join-Path $good 'SHA256SUMS')))

# Two broken copies: a byte of the zip changed, and a SHA256SUMS that its
# signature does not cover.
$badZip = Join-Path $www 'bad-zip'
Copy-Item -Recurse -LiteralPath $good -Destination $badZip
$zip = Join-Path $badZip "bunkhouse-windows-$arch.zip"
$bytes = [IO.File]::ReadAllBytes($zip)
$bytes[$bytes.Length - 30] = $bytes[$bytes.Length - 30] -bxor 0xff
[IO.File]::WriteAllBytes($zip, $bytes)
$badSums = Join-Path $www 'bad-sums'
Copy-Item -Recurse -LiteralPath $good -Destination $badSums
$text = [IO.File]::ReadAllText((Join-Path $badSums 'SHA256SUMS'))
# Change the first character to a different one: always '0' would leave a
# file that already starts with '0' untouched, and its signature valid.
$first = if ($text[0] -eq '0') { '1' } else { '0' }
[IO.File]::WriteAllText((Join-Path $badSums 'SHA256SUMS'), $first + $text.Substring(1))

$server = Start-Process -FilePath (Get-Command python.exe).Source -ArgumentList @('-m', 'http.server', '8765', '--bind', '127.0.0.1', '--directory', (Quote $www)) -NoNewWindow -PassThru
$url = 'http://127.0.0.1:8765'
try {
	foreach ($i in 1..50) {
		try { Invoke-WebRequest -UseBasicParsing -Uri "$url/good/SHA256SUMS" | Out-Null; break } catch { Start-Sleep -Milliseconds 200 }
	}

	# Install RELEASE into DIR with SHELL, as the usage line says: irm | iex.
	function Install([string]$shell, [string]$release, [string]$dir) {
		$env:BUNKHOUSE_RELEASE_URL = "$url/$release"
		$env:BUNKHOUSE_INSTALL_DIR = $dir
		try {
			$out = & $shell -NoProfile -NonInteractive -Command "irm $url/$release/install.ps1 | iex" 2>&1 | Out-String
			return @{ code = $LASTEXITCODE; out = $out }
		} finally {
			Remove-Item Env:BUNKHOUSE_RELEASE_URL, Env:BUNKHOUSE_INSTALL_DIR
		}
	}
	function Check([string]$what, [bool]$ok, [string]$out) {
		if ($ok) { Write-Host "ok: $what" } else { Write-Host "FAIL: $what`n$out"; $script:failed++ }
	}

	foreach ($shell in 'pwsh', 'powershell') {
		$dir = Join-Path $t "installed-$shell"
		$r = Install $shell 'good' $dir
		$version = if (Test-Path (Join-Path $dir 'bunkhouse.exe')) { & (Join-Path $dir 'bunkhouse.exe') --version } else { '' }
		Check "install.ps1 installs bunkhouse.exe with $shell" ($r.code -eq 0 -and $version -like 'bunkhouse *' -and $r.out -match 'Installed bunkhouse') $r.out
		$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
		Check "  and puts its directory on the user's PATH" (($userPath -split ';') -contains $dir) $userPath
		$r = Install $shell 'good' $dir
		Check "  and installs over itself" ($r.code -eq 0) $r.out
	}
	$r = Install 'pwsh' 'bad-zip' (Join-Path $t 'bad-zip-dir')
	Check 'install.ps1 refuses a tampered zip, saying so' ($r.code -ne 0 -and $r.out -match 'is not the file SHA256SUMS lists' -and -not (Test-Path (Join-Path $t 'bad-zip-dir\bunkhouse.exe'))) $r.out
	$r = Install 'pwsh' 'bad-sums' (Join-Path $t 'bad-sums-dir')
	Check 'install.ps1 refuses a SHA256SUMS its signature does not cover, saying so' ($r.code -ne 0 -and $r.out -match 'is not signed by' -and -not (Test-Path (Join-Path $t 'bad-sums-dir\bunkhouse.exe'))) $r.out
} finally {
	Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
	Remove-Item -LiteralPath $t -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failed) { throw "$failed checks of install.ps1 failed" }
# The refused installs above exit non-zero on purpose; the step passes
# on the checks alone.
exit 0

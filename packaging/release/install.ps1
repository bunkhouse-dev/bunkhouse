# Installs the bunkhouse command on Windows, without administrator rights.
# In PowerShell, while the repository is private, through your GitHub login:
#
#   gh release download --repo bunkhouse-dev/bunkhouse --pattern install.ps1 --output - | Out-String | iex
#
# and once releases have an address anyone can read (packaging/release/base-url):
#
#   irm ADDRESS/install.ps1 | iex
#
# It picks the file for this computer, downloads it with SHA256SUMS and the
# signature of SHA256SUMS, checks the signature against Bunkhouse's release
# key, pinned below, with Windows' own ssh-keygen, and the file against
# SHA256SUMS, and puts bunkhouse.exe in %LOCALAPPDATA%\Programs\bunkhouse,
# which it adds to your PATH. Nothing is installed unless every check passes.
#
#   BUNKHOUSE_INSTALL_DIR   where to put it (default
#                           %LOCALAPPDATA%\Programs\bunkhouse)
#   BUNKHOUSE_VERSION       a release, such as v1.0.0 (default: the latest),
#                           through GitHub; refused with another address
#   BUNKHOUSE_RELEASE_URL   where the release's files are, in place of the
#                           address below
#
# While the repository is private there is no such address: the files come
# through GitHub with your own login, gh's or a GITHUB_TOKEN that can read
# the repository.
#
# It runs in Windows PowerShell 5.1 and in PowerShell 7, and ends with an
# error rather than closing the window it was pasted into.
& {
	$ErrorActionPreference = 'Stop'
	Set-StrictMode -Version 3
	$ProgressPreference = 'SilentlyContinue'
	# Windows PowerShell 5.1 may offer only old TLS versions by default.
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

	$repo = 'bunkhouse-dev/bunkhouse'
	$api = if ($env:BUNKHOUSE_GITHUB_API) { $env:BUNKHOUSE_GITHUB_API } else { 'https://api.github.com' }
	# Pinned when the release is built, from packaging/release/keys/allowed_signers
	# and packaging/release/base-url.
	$releaseKeys = @'
@RELEASE_KEYS@
'@
	$url = if ($env:BUNKHOUSE_RELEASE_URL) { $env:BUNKHOUSE_RELEASE_URL } else { '@RELEASE_BASE@' }
	$version = $env:BUNKHOUSE_VERSION
	$dir = if ($env:BUNKHOUSE_INSTALL_DIR) { $env:BUNKHOUSE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\bunkhouse' }

	function Fail([string]$message) { throw "install.ps1: $message" }
	function Quote([string]$s) { '"' + $s + '"' }

	# An address serves one release. GitHub's address of the latest release
	# has one beside it for each release; any other cannot be pinned to a
	# version.
	if ($url -and $version) {
		if ($url -match '/releases/latest/download/?$') {
			$url = $url -replace '/latest/download/?$', "/download/$version"
		} else {
			Fail "BUNKHOUSE_VERSION cannot choose a release at $url, which serves one release, so nothing was installed: set BUNKHOUSE_RELEASE_URL to where release $version's files are, and leave BUNKHOUSE_VERSION unset"
		}
	}

	$tmp = Join-Path ([IO.Path]::GetTempPath()) ('bunkhouse-install-' + [Guid]::NewGuid().ToString('N'))
	New-Item -ItemType Directory -Path $tmp | Out-Null
	try {
		$sshKeygen = Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue
		if (-not $sshKeygen) {
			Fail 'ssh-keygen is not installed: it checks the signature. Add the OpenSSH Client in Settings, System, Optional features, then run this again'
		}

		# Fetch NAME: downloads the release's file NAME into $tmp.
		$state = @{ release = $null }
		function Fetch([string]$name) {
			$to = Join-Path $tmp $name
			if ($url) {
				try {
					Invoke-WebRequest -UseBasicParsing -Uri "$url/$name" -OutFile $to
				} catch {
					Fail "could not download $url/$name : $($_.Exception.Message)"
				}
				return
			}
			$gh = Get-Command gh.exe -ErrorAction SilentlyContinue
			if ($gh) {
				& $gh.Source auth status *> $null
				if ($LASTEXITCODE -eq 0) {
					$tag = @()
					if ($version) { $tag = @($version) }
					& $gh.Source release download @tag --repo $repo --pattern $name --dir $tmp --clobber
					if ($LASTEXITCODE -ne 0) {
						Fail "gh could not download $name from $repo $version : check that your login can read the repository"
					}
					return
				}
			}
			if ($env:GITHUB_TOKEN) {
				$headers = @{ Authorization = "Bearer $env:GITHUB_TOKEN"; Accept = 'application/vnd.github+json' }
				if (-not $state.release) {
					$which = if ($version) { "tags/$version" } else { 'latest' }
					try {
						$state.release = Invoke-RestMethod -UseBasicParsing -Headers $headers -Uri "$api/repos/$repo/releases/$which"
					} catch {
						Fail "could not find the release $version of $repo : check that GITHUB_TOKEN can read the repository"
					}
				}
				$asset = $state.release.assets | Where-Object { $_.name -eq $name } | Select-Object -First 1
				if (-not $asset) { Fail "the release has no file $name" }
				$headers.Accept = 'application/octet-stream'
				try {
					Invoke-WebRequest -UseBasicParsing -Headers $headers -Uri $asset.url -OutFile $to
				} catch {
					Fail "could not download $name from $repo : $($_.Exception.Message)"
				}
				return
			}
			Fail "$repo is private for now, so the download needs your GitHub login: log in with gh auth login, or set GITHUB_TOKEN to a token that can read the repository"
		}

		# Verify NAME: checks SHA256SUMS's signature, then NAME against it.
		function Verify([string]$name) {
			$signers = Join-Path $tmp 'allowed_signers'
			$keys = ($releaseKeys -split "`r?`n" | Where-Object { $_ -match '\S' }) -join "`n"
			[IO.File]::WriteAllText($signers, $keys + "`n")
			$sums = Join-Path $tmp 'SHA256SUMS'
			$p = Start-Process -FilePath $sshKeygen.Source -NoNewWindow -Wait -PassThru `
				-ArgumentList @('-Y', 'verify', '-f', (Quote $signers), '-I', 'bunkhouse-release', '-n', 'bunkhouse-release', '-s', (Quote (Join-Path $tmp 'SHA256SUMS.sig'))) `
				-RedirectStandardInput $sums -RedirectStandardOutput (Join-Path $tmp 'verify.out') -RedirectStandardError (Join-Path $tmp 'verify.err')
			if ($p.ExitCode -ne 0) {
				Fail "SHA256SUMS is not signed by Bunkhouse's release key, so nothing was installed. Do not use these files; report it to the Bunkhouse maintainers"
			}
			$want = $null
			foreach ($line in Get-Content -LiteralPath $sums) {
				$fields = $line -split '\s+'
				if ($fields.Count -ge 2 -and $fields[1] -eq $name) { $want = $fields[0] }
			}
			$got = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $tmp $name)).Hash
			if (-not $want -or $got -ne $want.ToUpperInvariant()) {
				Fail "$name is not the file SHA256SUMS lists, so nothing was installed. Do not use it; download it again, and report it if it happens again"
			}
		}

		# The machine's own architecture, also from a process that runs
		# under emulation.
		$native = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
		$arch = switch ($native) {
			'AMD64' { 'amd64' }
			'ARM64' { 'arm64' }
			default { Fail "there is no bunkhouse command for $native : only amd64 and arm64" }
		}
		$file = "bunkhouse-windows-$arch.zip"

		Fetch 'SHA256SUMS'
		Fetch 'SHA256SUMS.sig'
		Fetch $file
		Verify $file

		$x = Join-Path $tmp 'x'
		try {
			Expand-Archive -LiteralPath (Join-Path $tmp $file) -DestinationPath $x
		} catch {
			Fail "could not unpack $file : $($_.Exception.Message)"
		}
		try {
			New-Item -ItemType Directory -Force -Path $dir | Out-Null
		} catch {
			Fail "could not make $dir : set BUNKHOUSE_INSTALL_DIR to a directory of yours"
		}
		# A running bunkhouse.exe cannot be overwritten, and can be renamed.
		$exe = Join-Path $dir 'bunkhouse.exe'
		$old = Join-Path $dir 'bunkhouse.old.exe'
		Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
		if (Test-Path -LiteralPath $exe) { Move-Item -LiteralPath $exe -Destination $old -Force }
		try {
			Copy-Item -LiteralPath (Join-Path $x 'bunkhouse.exe') -Destination $exe
		} catch {
			if (Test-Path -LiteralPath $old) { Move-Item -LiteralPath $old -Destination $exe -Force }
			Fail "could not write $exe : $($_.Exception.Message)"
		}
		Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue

		$installed = & $exe --version
		Write-Host "Installed $installed in $dir."
		$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
		$parts = @()
		if ($userPath) { $parts = $userPath -split ';' | Where-Object { $_ } }
		if ($parts -notcontains $dir) {
			[Environment]::SetEnvironmentVariable('Path', (($parts + $dir) -join ';'), 'User')
			$env:Path = "$env:Path;$dir"
			Write-Host "Added $dir to your PATH. Open a new terminal for other windows to see it."
		}
	} finally {
		Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
	}
}

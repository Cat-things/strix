<#
.SYNOPSIS
    Set up the Cat-things Strix fork on Windows (Windows 10/11, Windows Server).

.DESCRIPTION
    Installs what Strix needs (Git, uv, Go, and Docker Desktop on desktop
    Windows), installs the fork from its lockfile (so litellm stays pinned), and
    adds a `strix` command to your user PATH. Safe to run again: it updates in
    place.

    Uses winget where it exists. Without winget (common on Windows Server), uv and
    Go are downloaded from their official releases and checksum-verified, and the
    fork is downloaded as an archive if Git is missing.

    Strix scans from a Linux container, so it needs Linux containers: Docker
    Desktop with WSL 2 on Windows 10/11. Windows Server can't run Docker Desktop;
    the script explains the options there.

.EXAMPLE
    # from a checkout
    powershell -ExecutionPolicy Bypass -File scripts\setup.ps1

.EXAMPLE
    # download, read, then run
    Invoke-WebRequest https://raw.githubusercontent.com/Cat-things/strix/main/scripts/setup.ps1 -OutFile setup.ps1
    notepad setup.ps1
    powershell -ExecutionPolicy Bypass -File .\setup.ps1 -WithSbx
#>
[CmdletBinding()]
param(
    # Where to put the fork. Default: this checkout, or %LOCALAPPDATA%\strix-fork\strix.
    [string]$Dir = "",
    # Branch, tag or full commit SHA to install.
    [string]$Ref = "main",
    # Git URL to install from.
    [string]$Repo = "https://github.com/Cat-things/strix.git",
    # Don't install or check Docker.
    [switch]$NoDocker,
    # Also install Docker Sandboxes (sbx), which runs Strix in a microVM (see sbx\strix).
    [switch]$WithSbx,
    # Don't ask before installing anything.
    [switch]$Yes,
    # Show what would happen, change nothing.
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3

# Pinned fallbacks for machines without winget.
$UvVersion = "0.13.10"
$GoVersion = "1.27.5"
$GoMinMinor = 21   # Go 1.21+ fetches the toolchain the TUI's go.mod asks for

$Root = Join-Path $env:LOCALAPPDATA "strix-fork"
$BinDir = Join-Path $Root "bin"
$ToolsDir = Join-Path $Root "tools"

function Say([string]$Message) { Write-Host "==> $Message" -ForegroundColor Cyan }
function Ok([string]$Message) { Write-Host "OK  $Message" -ForegroundColor Green }
function Warn([string]$Message) { Write-Host "!   $Message" -ForegroundColor Yellow }
function Die([string]$Message) { Write-Host "X   $Message" -ForegroundColor Red; exit 1 }
function Has([string]$Name) { [bool](Get-Command $Name -ErrorAction SilentlyContinue) }

function Step([string]$Description, [scriptblock]$Action) {
    if ($DryRun) { Write-Host "+ $Description" -ForegroundColor DarkGray; return }
    & $Action
}

function Confirm-Step([string]$Question) {
    if ($Yes -or $DryRun) { return $true }
    $answer = Read-Host "$Question [Y/n]"
    return -not ($answer -match "^(n|no)$")
}

function Update-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $user = [Environment]::GetEnvironmentVariable("Path", "User")
    $env:Path = (@($BinDir, (Join-Path $ToolsDir "go\bin"), $machine, $user) |
        Where-Object { $_ }) -join ";"
}

function Get-Sha256([string]$Path) { (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant() }

function Get-Text([string]$Url) {
    # Binary content types come back as byte[]; decode instead of piping bytes.
    $content = (Invoke-WebRequest -UseBasicParsing -Uri $Url).Content
    if ($content -is [byte[]]) { return [Text.Encoding]::UTF8.GetString($content) }
    return [string]$content
}

function Save-Verified([string]$Url, [string]$Destination, [string]$ShaUrl) {
    $expected = ((Get-Text $ShaUrl) -split "\s+")[0].Trim().ToLowerInvariant()
    if ($expected -notmatch "^[0-9a-f]{64}$") { Die "No valid checksum at $ShaUrl" }
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Destination
    $actual = Get-Sha256 $Destination
    if ($actual -ne $expected) {
        Remove-Item -Force $Destination
        Die "Checksum mismatch for $Url (expected $expected, got $actual)"
    }
}

function Install-WithWinget([string]$Id, [string]$Label) {
    Step "winget install $Id" {
        & winget install --id $Id --exact --source winget --silent `
            --accept-package-agreements --accept-source-agreements | Out-Host
        # 0 = installed; these two mean "already installed / nothing to upgrade".
        if ($LASTEXITCODE -notin @(0, -1978335189, -1978335135)) {
            Die "winget couldn't install $Label (exit $LASTEXITCODE)."
        }
    }
    Update-SessionPath
}

function Get-GoMinor {
    if (-not (Has "go")) { return $null }
    $version = (& go env GOVERSION 2>$null)
    if ($version -match "^go1\.(\d+)") { return [int]$Matches[1] }
    return $null
}

# ------------------------------------------------------------------ platform

if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) {
    Die "This is the Windows script. On Linux or macOS, run scripts/setup.sh."
}
if ($PSVersionTable.PSVersion.Major -lt 5) { Die "Needs PowerShell 5.1 or newer." }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if ($Ref -notmatch "^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$") { Die "-Ref may only contain letters, digits and . _ / -" }
if ($Repo -notmatch "^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(\.git)?$") {
    Die "-Repo must be a https://github.com/OWNER/REPO URL"
}
$RepoOwner = $Matches[1]
$RepoName = $Matches[2]

$osInfo = Get-CimInstance Win32_OperatingSystem
$IsServer = $osInfo.ProductType -ne 1
switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { $UvArch = "x86_64"; $GoArch = "amd64" }
    "ARM64" { $UvArch = "aarch64"; $GoArch = "arm64" }
    default { Die "Unsupported CPU architecture: $($env:PROCESSOR_ARCHITECTURE). Needs 64-bit x64 or ARM64." }
}
$HasWinget = Has "winget"
Say "Platform: $($osInfo.Caption) build $($osInfo.BuildNumber) ($($env:PROCESSOR_ARCHITECTURE)), winget: $HasWinget"
New-Item -ItemType Directory -Force -Path $BinDir, $ToolsDir | Out-Null
Update-SessionPath

# ------------------------------------------------------------------ tools

$UseArchive = $false
if (Has "git") {
    Ok "Git $((& git --version) -replace 'git version ', '')"
} elseif ($HasWinget -and (Confirm-Step "Install Git with winget?")) {
    Install-WithWinget "Git.Git" "Git"
} else {
    Warn "No Git: the fork will be downloaded as an archive (it can't be updated with git later)."
    $UseArchive = $true
}

if (Has "uv") {
    Ok "uv $((& uv --version) -replace '^uv ', '')"
} elseif ($HasWinget -and (Confirm-Step "Install uv with winget?")) {
    Install-WithWinget "astral-sh.uv" "uv"
} else {
    Say "Installing uv $UvVersion (checksum-verified release build)"
    $target = "uv-$UvArch-pc-windows-msvc"
    $base = "https://github.com/astral-sh/uv/releases/download/$UvVersion"
    Step "download and verify $target.zip into $BinDir" {
        $zip = Join-Path $env:TEMP "$target.zip"
        Save-Verified "$base/$target.zip" $zip "$base/$target.zip.sha256"
        Expand-Archive -Force -Path $zip -DestinationPath $BinDir
        Remove-Item -Force $zip
    }
    Update-SessionPath
}

$goMinor = Get-GoMinor
if ($null -ne $goMinor -and $goMinor -ge $GoMinMinor) {
    Ok "Go 1.$goMinor"
} elseif ($HasWinget -and (Confirm-Step "Install Go with winget?")) {
    Install-WithWinget "GoLang.Go" "Go"
} else {
    Say "Installing Go $GoVersion into $ToolsDir (checksum-verified)"
    $file = "go$GoVersion.windows-$GoArch.zip"
    Step "download and verify $file into $ToolsDir" {
        $zip = Join-Path $env:TEMP $file
        Save-Verified "https://dl.google.com/go/$file" $zip "https://dl.google.com/go/$file.sha256"
        $goDir = Join-Path $ToolsDir "go"
        if (Test-Path $goDir) { Remove-Item -Recurse -Force $goDir }
        Expand-Archive -Force -Path $zip -DestinationPath $ToolsDir
        Remove-Item -Force $zip
    }
    Update-SessionPath
}

if (-not $DryRun) {
    foreach ($tool in @("uv", "go")) {
        if (-not (Has $tool)) { Die "$tool is still missing after installing it; open a new terminal and re-run." }
    }
}

# ------------------------------------------------------------------ Docker

if (-not $NoDocker) {
    if ($IsServer) {
        Warn "Windows Server can't run Docker Desktop, and Strix's sandbox is a Linux container."
        Warn "Pick one:"
        Warn "  1. WSL 2 (Server 2022+):  wsl --install -d Ubuntu   then run scripts/setup.sh inside Ubuntu"
        Warn "  2. A remote Linux Docker host:  set DOCKER_HOST=ssh://user@linux-box"
        Warn "  3. Docker Sandboxes (sbx), if your Server version supports it: re-run with -WithSbx"
        Warn "Strix itself is installed below; scans need one of the above."
    } elseif (Has "docker") {
        & docker info *> $null
        if ($LASTEXITCODE -eq 0) { Ok "Docker is running" } else { Warn "Docker is installed but not running. Start Docker Desktop before scanning." }
    } elseif ($HasWinget -and (Confirm-Step "Install Docker Desktop with winget? (free for personal use; needs WSL 2)")) {
        Install-WithWinget "Docker.DockerDesktop" "Docker Desktop"
        & wsl.exe --status *> $null
        if ($LASTEXITCODE -ne 0) {
            Warn "WSL 2 isn't set up. In an admin terminal run:  wsl --install   then reboot."
        }
        Warn "Start Docker Desktop once (and accept its terms) before scanning."
    } else {
        Warn "Docker is missing. Install Docker Desktop: https://docs.docker.com/desktop/setup/install/windows-install/"
    }
}

if ($WithSbx) {
    if ($HasWinget) {
        Install-WithWinget "Docker.sbx" "Docker Sandboxes (sbx)"
        Ok "sbx installed. See sbx\strix\README.md in the fork to run Strix in a microVM."
    } else {
        Warn "sbx needs winget here (winget install Docker.sbx). Skipping."
    }
}

# ------------------------------------------------------------------ the fork

$FromCheckout = $false
if (-not $Dir) {
    $checkout = Split-Path -Parent $PSScriptRoot
    $pyproject = Join-Path $checkout "pyproject.toml"
    if ($PSScriptRoot -and (Test-Path $pyproject) -and (Select-String -Quiet -Path $pyproject -Pattern '^name = "strix-agent"')) {
        $Dir = $checkout
        $FromCheckout = $true
    } else {
        $Dir = Join-Path $Root "strix"
    }
}

if ($FromCheckout) {
    Ok "Using this checkout: $Dir"
} elseif ($UseArchive) {
    Say "Downloading $RepoOwner/$RepoName ($Ref) into $Dir"
    Step "download https://github.com/$RepoOwner/$RepoName/archive/$Ref.zip" {
        $zip = Join-Path $env:TEMP "strix-fork.zip"
        $unpack = Join-Path $env:TEMP "strix-fork-src"
        Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/$RepoOwner/$RepoName/archive/$Ref.zip" -OutFile $zip
        if (Test-Path $unpack) { Remove-Item -Recurse -Force $unpack }
        Expand-Archive -Force -Path $zip -DestinationPath $unpack
        $src = Get-ChildItem -Directory $unpack | Select-Object -First 1
        if (Test-Path $Dir) { Remove-Item -Recurse -Force $Dir }
        Move-Item $src.FullName $Dir
        Remove-Item -Recurse -Force $zip, $unpack
    }
} else {
    if (Test-Path (Join-Path $Dir ".git")) {
        Say "Updating $Dir to $Ref"
        if (& git -C $Dir status --porcelain) { Die "$Dir has local changes; commit or stash them, or use -Dir." }
    } elseif ((Test-Path $Dir) -and (Get-ChildItem -Force $Dir | Select-Object -First 1)) {
        Die "$Dir exists and isn't a git checkout; pick another -Dir."
    } else {
        Say "Fetching $Repo ($Ref) into $Dir"
        Step "git init $Dir; git remote add origin $Repo" {
            New-Item -ItemType Directory -Force -Path $Dir | Out-Null
            & git -C $Dir init -q
            & git -C $Dir remote add origin $Repo
        }
    }
    Step "git fetch --depth 1 origin $Ref; git checkout FETCH_HEAD" {
        & git -C $Dir fetch -q --depth 1 origin $Ref
        if ($LASTEXITCODE -ne 0) { Die "git fetch failed." }
        & git -C $Dir -c advice.detachedHead=false checkout -q FETCH_HEAD
        if ($LASTEXITCODE -ne 0) { Die "git checkout failed." }
        if ($Ref -match "^[0-9a-f]{40}$" -and (& git -C $Dir rev-parse HEAD) -ne $Ref) {
            Die "Checked-out commit doesn't match $Ref."
        }
    }
}

Say "Installing Strix from the lockfile"
# --frozen: exactly the locked versions (litellm included). --no-editable builds
# the TUI now, so running Strix later doesn't need Go.
Step "uv sync --frozen --no-dev --no-editable (in $Dir)" {
    Push-Location $Dir
    try {
        & uv sync --frozen --no-dev --no-editable
        if ($LASTEXITCODE -ne 0) { Die "uv sync failed." }
    } finally {
        Pop-Location
    }
}

$launcher = Join-Path $BinDir "strix.cmd"
Step "write $launcher" {
    $exe = Join-Path $Dir ".venv\Scripts\strix.exe"
    Set-Content -Encoding ASCII -Path $launcher -Value @(
        "@echo off",
        "rem Launcher for the Cat-things Strix fork (installed by scripts\setup.ps1).",
        "`"$exe`" %*"
    )
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not (($userPath -split ";") -contains $BinDir)) {
    Step "add $BinDir to your user PATH" {
        $newPath = (@($userPath, $BinDir) | Where-Object { $_ }) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    }
    Warn "Added $BinDir to your PATH; open a new terminal to use 'strix'."
}

if ($DryRun) { Ok "Dry run finished; nothing was changed."; exit 0 }

$version = & (Join-Path $Dir ".venv\Scripts\strix.exe") --version 2>$null
if (-not $version) { Die "strix didn't start; see the output above." }
Ok "$version installed in $Dir"
Write-Host @"

Next (PowerShell):
  `$env:STRIX_LLM = "openrouter/z-ai/glm-5.3"   # any LiteLLM model id
  `$env:LLM_API_KEY = "..."                     # or the provider's own variable
  strix -n -t .\your-app --scan-mode quick --max-budget 5

Only scan what you own or have permission to test. Hardening notes: $Dir\HARDENING.md
"@

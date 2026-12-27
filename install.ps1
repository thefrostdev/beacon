# Beacon Firewall one-line installer for Windows x86_64.
#
#   irm https://raw.githubusercontent.com/thefrostdev/beacon/main/install.ps1 | iex
#
# Downloads a GitHub Release archive, checks its SHA-256 against
# SHA256SUMS.txt, and installs beacon-core.exe into
# %LOCALAPPDATA%\Beacon\bin.
#
# Optional settings:
#   -Version v0.19.4
#   $env:BEACON_VERSION = "v0.19.4"
#   $env:BEACON_INSTALL_DIR = "C:\Tools\Beacon"

[CmdletBinding()]
param(
    [string]$Version
)

$ErrorActionPreference = "Stop"

$repo = "thefrostdev/beacon"
$releases = "https://github.com/$repo/releases"

function Fail([string]$Message) {
    Write-Host "Beacon installer: $Message" -ForegroundColor Red
    throw $Message
}

function Normalize-Tag([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) {
        Fail "release version is empty."
    }
    $trimmed = $Value.Trim()
    if ($trimmed.StartsWith("v")) { return $trimmed }
    return "v$trimmed"
}

function Get-LatestTag {
    try {
        $request = [System.Net.HttpWebRequest]::Create("$releases/latest")
        $request.AllowAutoRedirect = $false
        $request.Method = "GET"
        $request.UserAgent = "beacon-installer"
        $response = $request.GetResponse()
        try {
            $location = [string]$response.Headers["Location"]
        } finally {
            $response.Close()
        }
        if ($location -match "/releases/tag/([^/?#]+)") {
            return $Matches[1]
        }
    } catch {
        # Fall through to the GitHub API if the HTML redirect is unavailable.
    }

    try {
        $headers = @{ "User-Agent" = "beacon-installer"; "Accept" = "application/vnd.github+json" }
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers $headers -UseBasicParsing
        if ($release.tag_name) { return [string]$release.tag_name }
    } catch {
        Fail "could not resolve the latest GitHub Release. $($_.Exception.Message)"
    }

    Fail "could not resolve the latest GitHub Release tag."
}

function Get-ArchiveKind([string]$Path) {
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $b0 = $stream.ReadByte()
        $b1 = $stream.ReadByte()
    } finally {
        $stream.Close()
    }
    if ($b0 -eq 0x50 -and $b1 -eq 0x4B) { return "zip" }
    return "tar"
}

function Expand-BeaconArchive([string]$Archive, [string]$Destination) {
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    $kind = Get-ArchiveKind $Archive
    if ($kind -eq "zip") {
        Expand-Archive -Path $Archive -DestinationPath $Destination -Force
        return
    }

    $tar = Get-Command tar -ErrorAction SilentlyContinue
    if (-not $tar) {
        Fail "the Windows archive is a tar file named .zip, and tar.exe was not found. Use Windows 10 or newer."
    }
    & tar -xf $Archive -C $Destination
    if ($LASTEXITCODE -ne 0) {
        Fail "could not unpack $Archive."
    }
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

$arch = $env:PROCESSOR_ARCHITEW6432
if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
if ($arch -eq "ARM64") {
    Write-Host "Windows ARM64 detected. Installing the Windows x86_64 build, which runs under emulation."
} elseif ($arch -and $arch -ne "AMD64") {
    Fail "unsupported CPU '$arch'. This installer ships the Windows x86_64 build."
}

if ($env:BEACON_INSTALL_DIR) {
    $installDir = $env:BEACON_INSTALL_DIR
} elseif ($env:LOCALAPPDATA) {
    $installDir = Join-Path (Join-Path $env:LOCALAPPDATA "Beacon") "bin"
} else {
    Fail "LOCALAPPDATA is not set. Set BEACON_INSTALL_DIR to choose an install folder."
}

$requested = $Version
if (-not $requested) { $requested = $env:BEACON_VERSION }

if ($requested) {
    $tag = Normalize-Tag $requested
} else {
    Write-Host "Resolving the latest Beacon Firewall release..."
    $tag = Get-LatestTag
}

$assetName = "beacon-$tag-windows-x86_64.zip"
$assetUrl = "$releases/download/$tag/$assetName"
$sumsUrl = "$releases/download/$tag/SHA256SUMS.txt"

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("beacon-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    $zipPath = Join-Path $tmp $assetName
    $sumsPath = Join-Path $tmp "SHA256SUMS.txt"
    Write-Host "Downloading $assetName from Beacon Firewall $tag..."
    Invoke-WebRequest -Uri $assetUrl -OutFile $zipPath -UseBasicParsing
    Invoke-WebRequest -Uri $sumsUrl -OutFile $sumsPath -UseBasicParsing

    $expected = $null
    foreach ($line in Get-Content $sumsPath) {
        $parts = $line.Trim() -split "\s+", 2
        if ($parts.Count -eq 2) {
            $name = $parts[1].Trim().TrimStart("*")
            if ($name -eq $assetName) { $expected = $parts[0].ToLower(); break }
        }
    }
    if (-not $expected) {
        Fail "SHA256SUMS.txt has no entry for $assetName."
    }

    $actual = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLower()
    if ($actual -ne $expected) {
        Fail "checksum mismatch for $assetName. Expected $expected, got $actual. Nothing was installed."
    }
    Write-Host "SHA-256 verified: $actual"

    $unpack = Join-Path $tmp "unpack"
    Expand-BeaconArchive -Archive $zipPath -Destination $unpack

    $corePath = Join-Path (Join-Path $unpack "beacon-$tag-windows-x86_64") "beacon-core.exe"
    if (-not (Test-Path -LiteralPath $corePath)) {
        $core = Get-ChildItem -Path $unpack -Recurse -Filter "beacon-core.exe" | Select-Object -First 1
        if ($core) { $corePath = $core.FullName }
    }
    if (-not (Test-Path -LiteralPath $corePath)) {
        Fail "beacon-core.exe was not found inside $assetName."
    }

    $appPath = Join-Path (Join-Path $unpack "beacon-$tag-windows-x86_64") "beacon-app.exe"
    if (-not (Test-Path -LiteralPath $appPath)) {
        $app = Get-ChildItem -Path $unpack -Recurse -Filter "beacon-app.exe" | Select-Object -First 1
        if ($app) { $appPath = $app.FullName } else { $appPath = $null }
    }

    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    Copy-Item -Path $corePath -Destination (Join-Path $installDir "beacon-core.exe") -Force
    if ($appPath -and (Test-Path -LiteralPath $appPath)) {
        Copy-Item -Path $appPath -Destination (Join-Path $installDir "beacon-app.exe") -Force
    }
} finally {
    Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Installed Beacon Firewall $tag to $installDir"
& (Join-Path $installDir "beacon-core.exe") --version

$onPath = $false
$normalized = $installDir.TrimEnd("\")
foreach ($p in ($env:Path -split ";")) {
    if ($p -and $p.TrimEnd("\") -ieq $normalized) { $onPath = $true }
}

Write-Host ""
if ($onPath) {
    Write-Host "Next, run:"
    Write-Host "  beacon-core demo"
} else {
    Write-Host "$installDir is not on your PATH yet. Next, run:"
    Write-Host ('  & "' + $installDir + '\beacon-core.exe" demo')
    Write-Host ""
    Write-Host "To use plain `"beacon-core`" later, add this folder to your user PATH:"
    Write-Host "  $installDir"
}

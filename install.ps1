#Requires -Version 5.1
<#
.SYNOPSIS
    Per-user installer for PROJECT QAT (Windows x64).

.DESCRIPTION
    Installs QAT into %LOCALAPPDATA%\QAT from a published GitHub release asset
    (default) or from a local release zip. The archive SHA-256 is checked against
    the release's CHECKSUMS.txt (or SHA256SUMS.txt) and every payload file is
    checked against the qat.release-manifest.v1 manifest inside the archive
    BEFORE the existing installation is touched.

    One-line install (Windows, inspect the script first for the high-assurance path):
      irm https://raw.githubusercontent.com/Yousofalali/qat/main/install.ps1 | iex

    The installer:
      * downloads qat-v<version>-windows-x64.zip and CHECKSUMS.txt or SHA256SUMS.txt (or uses -LocalArchive),
      * verifies SHA-256 and the in-archive manifest,
      * atomically replaces %LOCALAPPDATA%\QAT (old tree is kept as a backup until success),
      * adds the install directory to the HKCU user PATH unless -NoPath is given,
      * runs `qat doctor` unless -NoDoctor is given.

    It never requests elevation, never changes the machine PATH, and never pipes
    remote content into a shell.

.PARAMETER Version
    Release version to install (for example 1.0.0). Default: latest published release.
    Ignored for the download URL when -LocalArchive is used; with -LocalArchive the
    version is read from the archive manifest (and checked if -Version is given).

.PARAMETER LocalArchive
    Path to a local qat-v<version>-windows-x64.zip (for example dist\qat-v1.0.0-windows-x64.zip).

.PARAMETER ChecksumFile
    Path to the CHECKSUMS.txt or SHA256SUMS.txt that covers the archive. Default
    for -LocalArchive: CHECKSUMS.txt, SHA256SUMS.txt, or SHA256SUMS-windows-x64.txt
    next to the archive.

.PARAMETER Sha256
    Expected SHA-256 of the archive (64 hex characters). Overrides -ChecksumFile and
    the downloaded SHA256SUMS.txt. Useful for an out-of-band pinned digest.

.PARAMETER InstallDir
    Installation directory. Default: %LOCALAPPDATA%\QAT.

.PARAMETER NoPath
    Do not add the install directory to the current user's PATH (no registry writes).

.PARAMETER NoDoctor
    Do not run `qat doctor` after installation.

.PARAMETER RequireDoctor
    Treat a non-zero `qat doctor` exit code as an installation failure.

.EXAMPLE
    .\install.ps1
    Installs the latest published release for the current user.

.EXAMPLE
    .\install.ps1 -Version 1.0.0
    Installs a specific release.

.EXAMPLE
    .\install.ps1 -LocalArchive .\dist\qat-v1.0.0-windows-x64.zip -ChecksumFile .\dist\SHA256SUMS.txt
    Installs a locally built release zip after verifying its published checksum.

.NOTES
    Requires Windows 10 1903+ or Windows 11 (x64) with the Microsoft Visual C++
    2015-2022 x64 Redistributable. DirectML.dll is a Windows system component and is
    not bundled. The project is licensed under Apache-2.0 (see LICENSE).
#>
[CmdletBinding()]
param(
    [string]$Version = 'latest',
    [string]$LocalArchive = '',
    [string]$ChecksumFile = '',
    [string]$Sha256 = '',
    [string]$InstallDir = '',
    [switch]$NoPath,
    [switch]$NoDoctor,
    [switch]$RequireDoctor
)

# With `irm ... | iex` these lines run inside the user's own session: `exit` would
# close their window, and the settings below would stay behind in it.
$script:InSession = [string]::IsNullOrEmpty($PSCommandPath)
$script:OldErrorAction = $ErrorActionPreference
$script:OldProgress = $ProgressPreference

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    Write-Verbose "Could not adjust TLS defaults: $($_.Exception.Message)"
}

$script:Repository = 'Yousofalali/qat'
$script:ReleaseBase = "https://github.com/$($script:Repository)/releases/download"
$script:LatestApi = "https://api.github.com/repos/$($script:Repository)/releases/latest"
$script:ManifestSchema = 'qat.release-manifest.v1'
$script:Platform = 'windows-x64'
$script:RequiredCore = @(
    'qat.exe',
    'qat-hud.exe',
    'qat_core.dll',
    'flutter_windows.dll',
    'data',
    'tools/zword.exe',
    'tools/zword.LICENSE',
    'LICENSE',
    'NOTICE',
    'CREDITS.md',
    'THIRD_PARTY_NOTICES.md',
    'SHA256SUMS.txt'
)
$script:TempRoot = $null

function Write-Step {
    param([string]$Message)
    Write-Host ''
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    Write-Host "  [OK] $Message" -ForegroundColor Green
}

function Write-Note {
    param([string]$Message)
    Write-Host "  [i]  $Message"
}

function Write-Warn {
    param([string]$Message)
    Write-Host "  [!]  $Message" -ForegroundColor Yellow
}

function Assert-QatVersion {
    param([string]$Candidate)
    if ($Candidate -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$') {
        throw "Invalid version '$Candidate'. Expected a semantic version such as 1.0.0."
    }
}

function Get-Sha256Hex {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-ExpectedHashFromSumsFile {
    param(
        [string]$SumsPath,
        [string]$AssetName
    )
    if (-not (Test-Path -LiteralPath $SumsPath -PathType Leaf)) { return $null }
    foreach ($line in (Get-Content -LiteralPath $SumsPath)) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            $hash = $Matches[1].ToLowerInvariant()
            $name = $Matches[2].Trim()
            if ([IO.Path]::GetFileName($name) -ieq $AssetName) { return $hash }
        }
    }
    return $null
}

function Invoke-QatDownload {
    param(
        [string]$Uri,
        [string]$OutFile
    )
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            if (Test-Path -LiteralPath $OutFile) { Remove-Item -LiteralPath $OutFile -Force }
            Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing -UserAgent 'qat-installer/1.0' -TimeoutSec 300
            if (-not (Test-Path -LiteralPath $OutFile -PathType Leaf)) { throw 'download produced no file' }
            return
        } catch {
            if ($attempt -eq 3) {
                throw "Download failed after 3 attempts: $Uri ($($_.Exception.Message))"
            }
            Start-Sleep -Seconds (2 * $attempt)
        }
    }
}

function Resolve-LatestQatVersion {
    try {
        $headers = @{ Accept = 'application/vnd.github+json' }
        $release = Invoke-RestMethod -Uri $script:LatestApi -Headers $headers -UseBasicParsing -UserAgent 'qat-installer/1.0' -TimeoutSec 60
    } catch {
        throw ("Could not resolve the latest QAT release from $($script:LatestApi) ($($_.Exception.Message)). " +
            "The repository may be private or unreachable. Pass -Version <x.y.z> or -LocalArchive <zip> instead.")
    }
    $tag = [string]$release.tag_name
    if ($tag -notmatch '^v?([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)$') {
        throw "The latest release tag '$tag' is not a recognised QAT version. Pass -Version <x.y.z> explicitly."
    }
    return $Matches[1]
}

function Assert-QatExtractedTree {
    param(
        [string]$Root,
        [string]$RequestedVersion
    )
    $manifestPath = Join-Path $Root 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "The archive does not contain manifest.json at its root; refusing to install an unverifiable tree."
    }
    try {
        $manifest = [IO.File]::ReadAllText($manifestPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
    } catch {
        throw "manifest.json could not be parsed: $($_.Exception.Message)"
    }
    if ([string]$manifest.schema -ne $script:ManifestSchema) {
        throw "Unsupported manifest schema '$($manifest.schema)' (expected $($script:ManifestSchema))."
    }
    if ([string]$manifest.platform -ne $script:Platform) {
        throw "The archive is for platform '$($manifest.platform)', not '$($script:Platform)'."
    }
    Assert-QatVersion ([string]$manifest.version)
    if (-not [string]::IsNullOrWhiteSpace($RequestedVersion) -and ([string]$manifest.version -ne $RequestedVersion)) {
        throw "Version mismatch: requested $RequestedVersion but the archive manifest says $($manifest.version)."
    }
    $files = @($manifest.files)
    if ($files.Count -eq 0) { throw 'The archive manifest lists no files; refusing to install.' }

    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    foreach ($file in $files) {
        $relative = ([string]$file.path).Replace('\', '/')
        if ([string]::IsNullOrWhiteSpace($relative) -or [IO.Path]::IsPathRooted($relative) -or ($relative -split '/') -contains '..') {
            throw "Unsafe path in archive manifest: '$relative'"
        }
        $full = [IO.Path]::GetFullPath((Join-Path $rootFull ($relative -replace '/', '\')))
        if (-not $full.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw "Archive manifest path escapes the staging directory: '$relative'"
        }
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            throw "Archive is missing a file listed in its manifest: $relative"
        }
        $item = Get-Item -LiteralPath $full
        if ([int64]$item.Length -ne [int64]$file.size) {
            throw "Size mismatch for $relative (expected $($file.size), got $($item.Length)). The archive is corrupt or was modified."
        }
        $actualHash = Get-Sha256Hex $full
        if ($actualHash -ne ([string]$file.sha256).ToLowerInvariant()) {
            throw "SHA-256 mismatch for $relative (manifest lists $($file.sha256), got $actualHash). The archive is corrupt or was modified."
        }
    }
    foreach ($required in $script:RequiredCore) {
        $full = Join-Path $rootFull ($required -replace '/', '\')
        if (-not (Test-Path -LiteralPath $full)) {
            throw "Required payload item is missing from the archive: $required"
        }
    }
    return $manifest
}

function Invoke-QatDoctor {
    param([string]$Exe)
    # Native stderr must not become a terminating error while the doctor report is
    # being rendered. Return the exit code; diagnostics go straight to the host.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe doctor 2>&1 | ForEach-Object { Write-Host $_ }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return $code
}

function Send-EnvironmentChangeNotification {
    if (-not ('Qat.EnvironmentNotify' -as [type])) {
        Add-Type -Namespace Qat -Name EnvironmentNotify -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Auto)]
public static extern System.IntPtr SendMessageTimeout(System.IntPtr hWnd, uint msg, System.UIntPtr wParam, string lParam, uint flags, uint timeout, out System.UIntPtr result);
'@
    }
    $result = [UIntPtr]::Zero
    [void][Qat.EnvironmentNotify]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
}

function Add-UserPathEntry {
    param([string]$Directory)
    $normalized = $Directory.TrimEnd('\')
    if ([string]::IsNullOrWhiteSpace($normalized)) { throw 'Refusing to add an empty entry to the user PATH.' }
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    if ($null -eq $key) { throw 'Could not open HKCU\Environment for writing.' }
    $changed = $false
    try {
        $names = @($key.GetValueNames())
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        $raw = ''
        if ($names -contains 'Path') {
            $kind = $key.GetValueKind('Path')
            $raw = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
        $entries = @()
        if (-not [string]::IsNullOrEmpty($raw)) {
            $entries = @($raw -split ';' | Where-Object { $_.Trim() -ne '' })
        }
        foreach ($entry in $entries) {
            if ($entry.Trim().TrimEnd('\') -ieq $normalized) { return $false }
        }
        if (($kind -ne [Microsoft.Win32.RegistryValueKind]::String) -and ($kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString)) {
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        }
        $newValue = (@($entries) + @($normalized)) -join ';'
        $key.SetValue('Path', $newValue, $kind)
        $changed = $true
    } finally {
        $key.Close()
    }
    if ($changed) {
        try { Send-EnvironmentChangeNotification } catch { Write-Verbose "Environment broadcast skipped: $($_.Exception.Message)" }
    }
    return $changed
}

try {
    if ($NoDoctor -and $RequireDoctor) { throw '-NoDoctor and -RequireDoctor cannot be combined.' }
    if (-not [string]::IsNullOrWhiteSpace($Sha256)) {
        if ($Sha256 -notmatch '^[0-9a-fA-F]{64}$') { throw '-Sha256 must be exactly 64 hexadecimal characters.' }
        $Sha256 = $Sha256.ToLowerInvariant()
    }
    if (-not [string]::IsNullOrWhiteSpace($Sha256) -and -not [string]::IsNullOrWhiteSpace($ChecksumFile)) {
        throw 'Pass either -Sha256 or -ChecksumFile, not both.'
    }

    $isLocal = -not [string]::IsNullOrWhiteSpace($LocalArchive)
    $requestedVersion = $Version
    if ([string]::IsNullOrWhiteSpace($requestedVersion)) { $requestedVersion = 'latest' }
    $explicitVersion = $requestedVersion -ne 'latest'
    if ($explicitVersion) { Assert-QatVersion $requestedVersion }

    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { throw 'LOCALAPPDATA is not set; pass -InstallDir explicitly.' }
        $installPath = Join-Path $env:LOCALAPPDATA 'QAT'
    } else {
        $installPath = $InstallDir
    }
    $installPath = [IO.Path]::GetFullPath($installPath)
    if ($installPath.Length -gt 3) { $installPath = $installPath.TrimEnd('\') }
    if ($installPath.TrimEnd('\') -ieq ([IO.Path]::GetPathRoot($installPath)).TrimEnd('\')) {
        throw "Refusing to install into a drive root: $installPath"
    }
    if (Test-Path -LiteralPath $installPath -PathType Leaf) {
        throw "-InstallDir points to a file, not a directory: $installPath"
    }

    $script:TempRoot = Join-Path ([IO.Path]::GetTempPath()) ('qat-install-' + [Guid]::NewGuid().ToString('N'))
    $extractDir = Join-Path $script:TempRoot 'extract'
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null

    $resolvedVersion = $null
    $expectedHash = $null
    $archivePath = $null
    $assetName = $null
    $sumsLabel = $null

    if ($isLocal) {
        Write-Step 'Preparing local archive'
        try {
            $archivePath = (Resolve-Path -LiteralPath $LocalArchive).Path
        } catch {
            throw "Local archive not found: $LocalArchive"
        }
        if ((Get-Item -LiteralPath $archivePath).PSIsContainer) { throw "-LocalArchive must point to a .zip file: $archivePath" }
        if ([IO.Path]::GetExtension($archivePath) -ine '.zip') { throw "-LocalArchive must be a .zip release archive: $archivePath" }
        $assetName = [IO.Path]::GetFileName($archivePath)
        if ($explicitVersion) { $resolvedVersion = $requestedVersion }
        Write-Note "Archive: $archivePath"
        Write-Note "Asset:   $assetName"

        if (-not [string]::IsNullOrWhiteSpace($Sha256)) {
            $expectedHash = $Sha256
            $sumsLabel = '-Sha256 argument'
        } else {
            $candidates = @()
            if (-not [string]::IsNullOrWhiteSpace($ChecksumFile)) {
                try { $candidates = @((Resolve-Path -LiteralPath $ChecksumFile).Path) } catch { throw "Checksum file not found: $ChecksumFile" }
            } else {
                $archiveDir = Split-Path -Parent $archivePath
                foreach ($name in @('CHECKSUMS.txt', 'SHA256SUMS.txt', 'SHA256SUMS-windows-x64.txt')) {
                    $candidate = Join-Path $archiveDir $name
                    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $candidates += $candidate }
                }
            }
            if ($candidates.Count -eq 0) {
                throw ("No checksum source found for $assetName. Place the published CHECKSUMS.txt or SHA256SUMS.txt next to the archive, " +
                    'or pass -ChecksumFile <path> / -Sha256 <64 hex>. Refusing to install an unverified archive.')
            }
            foreach ($candidate in $candidates) {
                $expectedHash = Get-ExpectedHashFromSumsFile -SumsPath $candidate -AssetName $assetName
                if ($null -ne $expectedHash) { $sumsLabel = $candidate; break }
            }
            if ($null -eq $expectedHash) {
                throw ("No SHA-256 entry for '$assetName' in: $($candidates -join ', '). " +
                    'Pass the SHA256SUMS.txt from the same release with -ChecksumFile, or -Sha256.')
            }
        }
    } else {
        Write-Step 'Resolving release'
        if ($explicitVersion) {
            $resolvedVersion = $requestedVersion
        } else {
            Write-Note 'Resolving the latest published release through the GitHub API ...'
            $resolvedVersion = Resolve-LatestQatVersion
        }
        $assetName = "qat-v$resolvedVersion-windows-x64.zip"
        $baseUrl = "$($script:ReleaseBase)/v$resolvedVersion"
        $archivePath = Join-Path $script:TempRoot $assetName
        Write-Note "Release: v$resolvedVersion"
        Write-Note "Asset:   $assetName"

        Write-Step "Downloading $assetName"
        Invoke-QatDownload -Uri "$baseUrl/$assetName" -OutFile $archivePath
        Write-Ok "Downloaded $([Math]::Round((Get-Item -LiteralPath $archivePath).Length / 1MB, 1)) MB"

        if (-not [string]::IsNullOrWhiteSpace($Sha256)) {
            $expectedHash = $Sha256
            $sumsLabel = '-Sha256 argument'
        } else {
            $sumsPath = Join-Path $script:TempRoot 'CHECKSUMS.txt'
            $sumsLabel = 'release CHECKSUMS.txt'
            try {
                Invoke-QatDownload -Uri "$baseUrl/CHECKSUMS.txt" -OutFile $sumsPath
            } catch {
                $sumsPath = Join-Path $script:TempRoot 'SHA256SUMS.txt'
                $sumsLabel = 'release SHA256SUMS.txt'
                Invoke-QatDownload -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath
            }
            $expectedHash = Get-ExpectedHashFromSumsFile -SumsPath $sumsPath -AssetName $assetName
            if ($null -eq $expectedHash) {
                throw "$sumsLabel from the release does not list '$assetName'; refusing to install an unverified archive. Pass -Sha256 explicitly if you pinned the digest out of band."
            }
        }
    }

    Write-Step 'Verifying archive SHA-256'
    $actualHash = Get-Sha256Hex $archivePath
    if ($actualHash -ne $expectedHash) {
        throw ("SHA-256 mismatch for $assetName.`n  expected ($sumsLabel): $expectedHash`n  actual:                $actualHash`n" +
            'The archive was NOT extracted and the existing installation was NOT changed.')
    }
    Write-Ok "SHA-256 matches ($sumsLabel): $actualHash"

    Write-Step 'Extracting and verifying the archive manifest'
    try {
        Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force
    } catch {
        throw "Could not extract ${assetName}: $($_.Exception.Message)"
    }
    $root = $null
    if (Test-Path -LiteralPath (Join-Path $extractDir 'qat\qat.exe') -PathType Leaf) {
        $root = Join-Path $extractDir 'qat'
    } elseif (Test-Path -LiteralPath (Join-Path $extractDir 'qat.exe') -PathType Leaf) {
        $root = $extractDir
    }
    if ($null -eq $root) { throw 'Unexpected archive layout: neither qat\qat.exe nor qat.exe was found at the archive root.' }

    $manifest = Assert-QatExtractedTree -Root $root -RequestedVersion $resolvedVersion
    if ($null -eq $resolvedVersion) { $resolvedVersion = [string]$manifest.version }
    Write-Ok "Manifest verified: $($manifest.files.Count) files, version $resolvedVersion, platform $($manifest.platform)"

    Write-Step "Installing to $installPath"
    $parent = Split-Path -Parent $installPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $stage = Join-Path $parent ('.qat-stage-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    try {
        Get-ChildItem -LiteralPath $root -Force | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination $stage -Recurse -Force
        }
    } catch {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        throw "Could not stage the new installation beside ${installPath}: $($_.Exception.Message)"
    }

    $backup = $null
    $hadExisting = Test-Path -LiteralPath $installPath
    if ($hadExisting) {
        if (-not (Test-Path -LiteralPath $installPath -PathType Container)) {
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
            throw "-InstallDir is not a directory: $installPath"
        }
        $backup = Join-Path $parent ('.qat-old-' + [Guid]::NewGuid().ToString('N'))
        try {
            Move-Item -LiteralPath $installPath -Destination $backup
        } catch {
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
            throw ("Could not move the existing installation aside. Close QAT HUD and any running qat.exe, then retry. " +
                "($($_.Exception.Message))")
        }
    }
    try {
        Move-Item -LiteralPath $stage -Destination $installPath
    } catch {
        if ($null -ne $backup -and (Test-Path -LiteralPath $backup) -and -not (Test-Path -LiteralPath $installPath)) {
            try { Move-Item -LiteralPath $backup -Destination $installPath } catch { Write-Warn "Could not restore the previous installation from $backup." }
        }
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        throw ("Could not move the new installation into place. Close QAT HUD and any running qat.exe, then retry. " +
            "($($_.Exception.Message))")
    }
    if ($null -ne $backup) {
        try {
            Remove-Item -LiteralPath $backup -Recurse -Force
        } catch {
            Write-Warn "The new version is installed, but the old tree could not be removed (close QAT HUD and delete later): $backup"
        }
    }
    $exe = Join-Path $installPath 'qat.exe'
    $hud = Join-Path $installPath 'qat-hud.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Installation finished but $exe is missing." }
    if (-not (Test-Path -LiteralPath $hud -PathType Leaf)) { throw "Installation finished but $hud is missing." }
    Write-Ok "Installed QAT $resolvedVersion"

    if ($NoPath) {
        Write-Note 'User PATH was not modified (-NoPath).'
        Write-Note "Run QAT with: `"$exe`""
    } else {
        try {
            $added = Add-UserPathEntry -Directory $installPath
            if ($added) {
                Write-Ok "Added to the user PATH: $installPath"
                Write-Note 'Open a new terminal (or sign out and back in) so `qat` resolves on PATH.'
            } else {
                Write-Note "User PATH already contains: $installPath"
            }
        } catch {
            Write-Warn "Could not update the user PATH: $($_.Exception.Message)"
            Write-Note "Add it manually: $installPath  (or run `"$exe`" by full path)"
        }
    }

    if ($NoDoctor) {
        Write-Note 'Skipped `qat doctor` (-NoDoctor).'
    } else {
        Write-Step 'Running qat doctor'
        $doctorExit = Invoke-QatDoctor -Exe $exe
        if ($doctorExit -eq 0) {
            Write-Ok 'qat doctor passed its required checks.'
        } elseif ($RequireDoctor) {
            throw "qat doctor exited with code $doctorExit; -RequireDoctor was requested."
        } else {
            Write-Warn ("qat doctor exited with code $doctorExit. The installation is in place, but review the report above. " +
                'The doctor requires the Rust wasm32-wasip2 target for a green result; see docs/INSTALL.md.')
        }
    }

    Write-Host ''
    Write-Host "QAT $resolvedVersion is installed." -ForegroundColor Green
    Write-Host "  CLI:    $exe"
    Write-Host "  HUD:    $hud"
    Write-Host "  Verify: & `"$exe`" doctor"
    if (-not $NoPath) { Write-Host '  New terminal: qat doctor    (or just: qat   for the HUD)' }
    Write-Host ''
    if (-not $script:InSession) { exit 0 }
} catch {
    Write-Host ''
    Write-Host "install failed: $($_.Exception.Message)" -ForegroundColor Red
    if (-not $script:InSession) { exit 1 }
} finally {
    if (-not [string]::IsNullOrWhiteSpace($script:TempRoot) -and (Test-Path -LiteralPath $script:TempRoot)) {
        Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($script:InSession) {
        $ErrorActionPreference = $script:OldErrorAction
        $ProgressPreference = $script:OldProgress
        Set-StrictMode -Off
    }
}

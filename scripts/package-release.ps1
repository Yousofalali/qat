#Requires -Version 5.1
<#
.SYNOPSIS
    Stage and package a QAT Windows x64 release (CLI + HUD + companions + MCP + zword + docs).

.DESCRIPTION
    Builds (by default) the release CLI and the Flutter Windows release, then
    assembles the distributable tree at dist\qat, writes manifest.json and
    SHA256SUMS.txt, and creates dist\qat-v<version>-windows-x64.zip.

    Optional: -BuildInstaller compiles installer\qat.iss with Inno Setup (ISCC).
    If ISCC is found on PATH or in the default Inno Setup 6 location, the
    installer is built automatically; pass -BuildInstaller to make that a hard
    requirement, or -SkipInstaller to skip it even when ISCC is present.

    Nothing outside the known staging/output paths is deleted. An existing
    dist\qat is replaced only if it carries the qat.release-manifest.v1 marker
    (or is empty); any other directory is left untouched.

.PARAMETER Version
    Release version. Default: [workspace.package] version from Cargo.toml. Must match Cargo.toml.

.PARAMETER DistDir
    Output directory. Default: <repo>\dist.

.PARAMETER SkipCliBuild
    Do not run `cargo build --release -p qat-cli --locked`; reuse target\release\qat.exe.

.PARAMETER SkipCompanionBuild
    Do not build the companion binaries listed in docs\COMMANDS.md; reuse the
    existing target\release copies. The MCP server sources are still copied.

.PARAMETER SkipFlutterBuild
    Do not run `flutter build windows --release`; reuse the existing Flutter release bundle.

.PARAMETER SkipCliSmoke
    Do not attempt to execute the freshly built qat.exe --version.

.PARAMETER BuildInstaller
    Require Inno Setup and compile installer\qat.iss. Without this switch ISCC is
    used when found and skipped (with a note) when absent.

.PARAMETER SkipInstaller
    Never compile the Inno Setup installer.

.PARAMETER IsccPath
    Explicit path to ISCC.exe.

.PARAMETER FlutterExe
    Explicit path to flutter.bat (or flutter). Also honoured: $env:QAT_FLUTTER.

.EXAMPLE
    .\scripts\package-release.ps1 -SkipFlutterBuild
    Build the CLI, reuse the existing Flutter bundle, stage, hash and zip.

.EXAMPLE
    .\scripts\package-release.ps1 -SkipCliBuild -SkipFlutterBuild -BuildInstaller
    Package already-built artifacts and require the Inno Setup installer.
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [string]$DistDir = '',
    [switch]$SkipCliBuild,
    [switch]$SkipCompanionBuild,
    [switch]$SkipFlutterBuild,
    [switch]$SkipCliSmoke,
    [switch]$BuildInstaller,
    [switch]$SkipInstaller,
    [string]$IsccPath = '',
    [string]$FlutterExe = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$script:EmitWarnings = @()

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
    $script:EmitWarnings += $Message
}

function Get-Sha256Hex {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-SemVer {
    param([string]$Candidate, [string]$What = 'version')
    if ($Candidate -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$') {
        throw "Invalid $What '$Candidate'; expected a semantic version such as 1.0.0."
    }
}

function Get-WorkspaceVersion {
    param([string]$CargoToml)
    $match = Select-String -LiteralPath $CargoToml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
    if ($null -eq $match) { throw "Could not find [workspace.package] version in $CargoToml" }
    return $match.Matches[0].Groups[1].Value
}

function Write-TextFileLf {
    param([string]$Path, [string]$Text)
    $normalized = $Text -replace "`r`n", "`n"
    if (-not $normalized.EndsWith("`n")) { $normalized += "`n" }
    [IO.File]::WriteAllText($Path, $normalized, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-RelativeUnixPath {
    param([string]$Root, [string]$FullPath)
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    return ($FullPath.Substring($rootFull.Length).TrimStart('\', '/') -replace '\\', '/')
}

# Copy the contents of a directory (not the directory itself) into an existing destination.
function Copy-DirectoryContents {
    param([string]$Source, [string]$Destination)
    Get-ChildItem -LiteralPath $Source -Force | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination $Destination -Recurse -Force
    }
}

# Deterministic zip with forward-slash entry names and a single top-level folder.
function New-QatZip {
    param([string]$SourceDir, [string]$ZipPath, [string]$RootName)
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $sourceFull = [IO.Path]::GetFullPath($SourceDir).TrimEnd('\')
    if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
    $files = @(Get-ChildItem -LiteralPath $sourceFull -Recurse -Force -File | Sort-Object FullName)
    if ($files.Count -eq 0) { throw "Refusing to zip an empty staging directory: $sourceFull" }
    $stream = [IO.File]::Open($ZipPath, [IO.FileMode]::CreateNew)
    try {
        $archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            foreach ($file in $files) {
                $relative = $file.FullName.Substring($sourceFull.Length).TrimStart('\', '/') -replace '\\', '/'
                $entryName = "$RootName/$relative"
                $entry = $archive.CreateEntry($entryName, [IO.Compression.CompressionLevel]::Optimal)
                try { $entry.LastWriteTime = [DateTimeOffset]$file.LastWriteTime } catch { }
                $entryStream = $entry.Open()
                try {
                    $input = [IO.File]::OpenRead($file.FullName)
                    try { $input.CopyTo($entryStream) } finally { $input.Dispose() }
                } finally {
                    $entryStream.Dispose()
                }
            }
        } finally {
            $archive.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

# Merge entries into a sha256sum-compatible file, preserving unrelated lines.
function Update-ChecksumsFile {
    param([string]$SumsPath, [System.Collections.IDictionary]$Entries)
    $existing = [ordered]@{}
    if (Test-Path -LiteralPath $SumsPath) {
        foreach ($line in [IO.File]::ReadAllLines($SumsPath)) {
            if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
                $existing[$Matches[2].Trim()] = $Matches[1].ToLowerInvariant()
            }
        }
    }
    foreach ($name in $Entries.Keys) { $existing[$name] = ([string]$Entries[$name]).ToLowerInvariant() }
    $lines = @($existing.Keys | Sort-Object | ForEach-Object { "$($existing[$_])  $_" })
    Write-TextFileLf -Path $SumsPath -Text ($lines -join "`n")
}

function Write-PlatformChecksumsFile {
    param([string]$SumsPath, [System.Collections.IDictionary]$Entries)
    $lines = @($Entries.Keys | Sort-Object | ForEach-Object { "$(([string]$Entries[$_]).ToLowerInvariant())  $_" })
    Write-TextFileLf -Path $SumsPath -Text ($lines -join "`n")
}

function Find-Iscc {
    param([string]$ExplicitPath)
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) { throw "ISCC.exe not found at -IsccPath: $ExplicitPath" }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $cmd) { $cmd = Get-Command ISCC -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if ($null -ne $cmd) { return $cmd.Source }
    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
        $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 7\ISCC.exe')
    }
    if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
        $candidates += (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe')
    }
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
        $candidates += (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    return $null
}

# Replace $TargetDir with $StagingDir only when the existing target is clearly our
# own staging tree (or empty). Never recursively delete an unrecognised directory.
function Publish-StagingDirectory {
    param([string]$StagingDir, [string]$TargetDir)
    $backup = $null
    if (Test-Path -LiteralPath $TargetDir) {
        if (-not (Test-Path -LiteralPath $TargetDir -PathType Container)) {
            throw "Refusing to replace '$TargetDir': it exists and is not a directory."
        }
        $looksLikeQat = $false
        $manifestPath = Join-Path $TargetDir 'manifest.json'
        if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
            $manifestText = [IO.File]::ReadAllText($manifestPath)
            if ($manifestText -match '"schema"\s*:\s*"qat\.release-manifest\.v1"') { $looksLikeQat = $true }
        }
        $children = @(Get-ChildItem -LiteralPath $TargetDir -Force)
        if (-not $looksLikeQat -and $children.Count -ne 0) {
            throw "Refusing to delete '$TargetDir': it is not a QAT staging directory (no qat.release-manifest.v1 manifest). Use a clean -DistDir or remove it manually."
        }
        $backup = Join-Path (Split-Path -Parent $TargetDir) ('.qat-old-' + [Guid]::NewGuid().ToString('N'))
        Move-Item -LiteralPath $TargetDir -Destination $backup
    }
    try {
        Move-Item -LiteralPath $StagingDir -Destination $TargetDir
    } catch {
        if ($null -ne $backup -and -not (Test-Path -LiteralPath $TargetDir)) {
            try { Move-Item -LiteralPath $backup -Destination $TargetDir } catch { Write-Warn "Could not restore previous staging directory from $backup." }
        }
        throw "Could not publish staging directory to ${TargetDir}: $($_.Exception.Message)"
    }
    if ($null -ne $backup) { Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue }
}

function Invoke-CliVersionSmoke {
    param([string]$Exe, [string]$ExpectedVersion)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = (& $Exe --version 2>&1 | Out-String).Trim()
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return [pscustomobject]@{ ExitCode = $code; Output = $output }
}

try {
    Write-Step 'Checking repository layout'
    foreach ($requiredPath in @('Cargo.toml', 'crates\qat-cli\Cargo.toml', 'app\windows\CMakeLists.txt', 'installer\qat.iss')) {
        if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot $requiredPath))) {
            throw "Not a QAT repository root (missing $requiredPath): $RepoRoot"
        }
    }
    $cargoToml = Join-Path $RepoRoot 'Cargo.toml'
    $workspaceVersion = Get-WorkspaceVersion -CargoToml $cargoToml
    if ([string]::IsNullOrWhiteSpace($Version)) { $Version = $workspaceVersion }
    Assert-SemVer -Candidate $Version -What '-Version'
    if ($Version -ne $workspaceVersion) {
        throw "Version mismatch: -Version $Version does not match [workspace.package] version $workspaceVersion in Cargo.toml."
    }
    Write-Ok "Version $Version (Cargo.toml)"
    Write-Ok "Repository root: $RepoRoot"

    if ([string]::IsNullOrWhiteSpace($DistDir)) { $DistDir = Join-Path $RepoRoot 'dist' }
    $distFull = [IO.Path]::GetFullPath($DistDir)
    if (-not (Test-Path -LiteralPath $distFull -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $distFull | Out-Null
    }
    Write-Ok "Dist directory: $distFull"

    # ---- inputs that must exist before any expensive build ------------------
    $optionalDocs = @('README.md')
    $requiredDocs = @('LICENSE', 'NOTICE', 'CREDITS.md', 'THIRD_PARTY_NOTICES.md')
    foreach ($doc in $requiredDocs) {
        if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot $doc) -PathType Leaf)) {
            throw "Required release document is missing: $doc (refusing to build a release without it)."
        }
    }
    $zwordExe = Join-Path $RepoRoot 'tools\zword.exe'
    foreach ($requiredToolFile in @('tools\zword.exe', 'tools\zword.LICENSE', 'tools\zword.BUILD_COMMIT.txt')) {
        if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot $requiredToolFile) -PathType Leaf)) {
            throw "Required zword file is missing: $requiredToolFile"
        }
    }
    $companionBins = @(
        'qat-exec.exe',
        'qat-flow.exe',
        'qat-quorum.exe',
        'qat-zk.exe',
        'qat-immunity.exe',
        'qat_verify.exe'
    )
    $mcpFiles = @('mcp\qat_mcp_server.py', 'mcp\configure.py', 'mcp\README.md')
    foreach ($mcpFile in $mcpFiles) {
        if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot $mcpFile) -PathType Leaf)) {
            throw "Required MCP file is missing: $mcpFile"
        }
    }
    $guestWasm = Join-Path $RepoRoot 'crates\qat-immunity\guest\target\wasm32-wasip2\release\qat_immunity_guest.wasm'

    # ---- builds -------------------------------------------------------------
    if ($SkipCliBuild) {
        Write-Note 'Skipping CLI build (-SkipCliBuild); reusing target\release\qat.exe.'
    } else {
        Write-Step 'Building release CLI (cargo build --release -p qat-cli --locked)'
        $cargo = Get-Command cargo.exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $cargo) { $cargo = Get-Command cargo -ErrorAction SilentlyContinue | Select-Object -First 1 }
        if ($null -eq $cargo) { throw 'cargo was not found on PATH. Install Rust or pass -SkipCliBuild to reuse an existing binary.' }
        Push-Location $RepoRoot
        try {
            & $cargo.Source build --release -p qat-cli --locked
            $buildExit = $LASTEXITCODE
        } finally {
            Pop-Location
        }
        if ($buildExit -ne 0) { throw "cargo build --release -p qat-cli --locked failed with exit code $buildExit." }
        Write-Ok 'CLI release build finished.'
    }

    if ($SkipCompanionBuild) {
        Write-Note 'Skipping companion build (-SkipCompanionBuild); reusing target\release companion binaries and the existing immunity guest wasm.'
    } else {
        Write-Step 'Building companion binaries (qat-exec, qat-flow, qat-quorum, qat-zk, qat-immunity, qat_verify)'
        $cargo = Get-Command cargo.exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $cargo) { $cargo = Get-Command cargo -ErrorAction SilentlyContinue | Select-Object -First 1 }
        if ($null -eq $cargo) { throw 'cargo was not found on PATH. Install Rust or pass -SkipCompanionBuild to reuse existing companion binaries.' }
        Push-Location $RepoRoot
        try {
            & $cargo.Source build --release --locked -p qat-exec -p qat-flow -p qat-quorum -p qat-zk -p qat-immunity
            $companionExit = $LASTEXITCODE
            if ($companionExit -eq 0) {
                & $cargo.Source build --release --locked -p qat-verify-wasm --bin qat_verify
                $companionExit = $LASTEXITCODE
            }
            if ($companionExit -eq 0) {
                & $cargo.Source build --manifest-path (Join-Path $RepoRoot 'crates\qat-immunity\guest\Cargo.toml') --target wasm32-wasip2 --release
                $companionExit = $LASTEXITCODE
            }
        } finally {
            Pop-Location
        }
        if ($companionExit -ne 0) { throw "companion cargo build failed with exit code $companionExit." }
        Write-Ok 'Companion release build finished.'
    }
    if (-not (Test-Path -LiteralPath $guestWasm -PathType Leaf)) {
        throw "Immunity guest wasm not found: $guestWasm (build it first or omit -SkipCompanionBuild)."
    }
    if ((Get-Item -LiteralPath $guestWasm).Length -le 0) {
        throw "Immunity guest wasm is empty: $guestWasm"
    }

    if ($SkipFlutterBuild) {
        Write-Note 'Skipping Flutter build (-SkipFlutterBuild); reusing the existing Flutter Windows release bundle.'
    } else {
        Write-Step 'Building Flutter Windows HUD (flutter build windows --release)'
        $flutter = ''
        if (-not [string]::IsNullOrWhiteSpace($FlutterExe)) {
            if (-not (Test-Path -LiteralPath $FlutterExe -PathType Leaf)) { throw "Flutter executable not found at -FlutterExe: $FlutterExe" }
            $flutter = (Resolve-Path -LiteralPath $FlutterExe).Path
        } elseif (-not [string]::IsNullOrWhiteSpace($env:QAT_FLUTTER)) {
            if (-not (Test-Path -LiteralPath $env:QAT_FLUTTER -PathType Leaf)) { throw "QAT_FLUTTER does not point to a file: $env:QAT_FLUTTER" }
            $flutter = (Resolve-Path -LiteralPath $env:QAT_FLUTTER).Path
        } else {
            $flutterCmd = Get-Command flutter.bat -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -eq $flutterCmd) { $flutterCmd = Get-Command flutter -ErrorAction SilentlyContinue | Select-Object -First 1 }
            if ($null -ne $flutterCmd) {
                $flutter = $flutterCmd.Source
            } elseif (Test-Path -LiteralPath 'C:\flutter\bin\flutter.bat' -PathType Leaf) {
                $flutter = 'C:\flutter\bin\flutter.bat'
            }
        }
        if ([string]::IsNullOrWhiteSpace($flutter)) {
            throw 'Flutter was not found (PATH, QAT_FLUTTER, -FlutterExe or C:\flutter\bin\flutter.bat). Install Flutter or pass -SkipFlutterBuild to reuse an existing bundle.'
        }
        Write-Note "Flutter: $flutter"
        Push-Location (Join-Path $RepoRoot 'app')
        try {
            & $flutter build windows --release
            $flutterExit = $LASTEXITCODE
        } finally {
            Pop-Location
        }
        if ($flutterExit -ne 0) { throw "flutter build windows --release failed with exit code $flutterExit." }
        Write-Ok 'Flutter Windows release build finished.'
    }

    # ---- locate and sanity-check build outputs ------------------------------
    $cliSource = Join-Path $RepoRoot 'target\release\qat.exe'
    if (-not (Test-Path -LiteralPath $cliSource -PathType Leaf)) { throw "CLI binary not found: $cliSource (build it first or omit -SkipCliBuild)." }
    if ((Get-Item -LiteralPath $cliSource).Length -le 0) { throw "CLI binary is empty: $cliSource" }

    if (-not $SkipCliSmoke) {
        $smoke = Invoke-CliVersionSmoke -Exe $cliSource -ExpectedVersion $Version
        if ($smoke.ExitCode -eq 0) {
            if ($smoke.Output -notmatch ("^qat\s+" + [regex]::Escape($Version) + "(\s|$)")) {
                throw "CLI --version reported '$($smoke.Output)' but the release version is $Version."
            }
            Write-Ok "CLI smoke test: $($smoke.Output)"
        } else {
            Write-Warn ("CLI smoke test failed at $cliSource (exit $($smoke.ExitCode)): $($smoke.Output). " +
                'On Windows Server runners DirectML.dll is usually absent; it is a Windows 10 1903+/11 system component. ' +
                'The package is still staged and hashed. Use -SkipCliSmoke to silence this check.')
        }
    } else {
        Write-Note 'Skipping CLI smoke test (-SkipCliSmoke).'
    }

    $flutterRelease = Join-Path $RepoRoot 'app\build\windows\x64\runner\Release'
    foreach ($flutterFile in @('qat.exe', 'qat_core.dll', 'flutter_windows.dll', 'data')) {
        if (-not (Test-Path -LiteralPath (Join-Path $flutterRelease $flutterFile))) {
            throw "Flutter release bundle is incomplete (missing $flutterFile): $flutterRelease. Run `flutter build windows --release` in app\ or omit -SkipFlutterBuild."
        }
    }
    $hudSourceItem = Get-Item -LiteralPath (Join-Path $flutterRelease 'qat.exe')
    Write-Ok "Flutter bundle: $flutterRelease (qat.exe built $($hudSourceItem.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')))"

    # ---- stage --------------------------------------------------------------
    $stage = Join-Path $distFull ('.qat-staging-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    $noticeGaps = @()
    try {
        Write-Step 'Staging dist\qat payload'
        Copy-Item -LiteralPath $cliSource -Destination (Join-Path $stage 'qat.exe')
        Write-Ok 'qat.exe (CLI)'

        foreach ($companion in $companionBins) {
            $companionSource = Join-Path $RepoRoot "target\release\$companion"
            if (-not (Test-Path -LiteralPath $companionSource -PathType Leaf)) {
                throw "Companion binary not found: $companionSource (build it first or omit -SkipCompanionBuild)."
            }
            if ((Get-Item -LiteralPath $companionSource).Length -le 0) {
                throw "Companion binary is empty: $companionSource"
            }
            Copy-Item -LiteralPath $companionSource -Destination (Join-Path $stage $companion)
        }
        Write-Ok ($companionBins -join ', ')

        Copy-Item -LiteralPath $guestWasm -Destination (Join-Path $stage 'qat-immunity-filter.wasm')
        Write-Ok 'qat-immunity-filter.wasm'

        $mcpStage = Join-Path $stage 'mcp'
        New-Item -ItemType Directory -Force -Path $mcpStage | Out-Null
        foreach ($mcpFile in $mcpFiles) {
            Copy-Item -LiteralPath (Join-Path $RepoRoot $mcpFile) -Destination (Join-Path $mcpStage (Split-Path -Leaf $mcpFile))
        }
        Write-Ok 'mcp\qat_mcp_server.py, mcp\configure.py, mcp\README.md'

        # Flutter runtime: the release runner qat.exe ships as qat-hud.exe so the
        # CLI (find_hud -> qat-hud.exe) can launch it. DirectML.dll is a Windows
        # system component and is deliberately NOT bundled (see THIRD_PARTY_NOTICES.md).
        $flutterChildren = @(Get-ChildItem -LiteralPath $flutterRelease -Force)
        foreach ($child in $flutterChildren) {
            if ($child.PSIsContainer) {
                Copy-Item -LiteralPath $child.FullName -Destination $stage -Recurse -Force
                continue
            }
            if ($child.Name -ieq 'qat.exe') {
                Copy-Item -LiteralPath $child.FullName -Destination (Join-Path $stage 'qat-hud.exe')
                continue
            }
            if ($child.Name -ieq 'DirectML.dll') {
                Write-Note 'Skipped DirectML.dll from the Flutter bundle (Windows system component; not redistributed by this package).'
                continue
            }
            Copy-Item -LiteralPath $child.FullName -Destination $stage
        }
        foreach ($requiredHud in @('qat-hud.exe', 'qat_core.dll', 'flutter_windows.dll', 'data')) {
            if (-not (Test-Path -LiteralPath (Join-Path $stage $requiredHud))) {
                throw "Staged HUD payload is missing $requiredHud after copying $flutterRelease."
            }
        }
        $hudItem = Get-Item -LiteralPath (Join-Path $stage 'qat-hud.exe')
        if ($hudItem.Length -le 0) { throw 'qat-hud.exe is empty after staging.' }
        Write-Ok 'qat-hud.exe, qat_core.dll, flutter_windows.dll, data\ (Flutter HUD)'

        $toolsStage = Join-Path $stage 'tools'
        New-Item -ItemType Directory -Force -Path $toolsStage | Out-Null
        Copy-Item -LiteralPath $zwordExe -Destination (Join-Path $toolsStage 'zword.exe')
        Copy-Item -LiteralPath (Join-Path $RepoRoot 'tools\zword.LICENSE') -Destination (Join-Path $toolsStage 'zword.LICENSE')
        Copy-Item -LiteralPath (Join-Path $RepoRoot 'tools\zword.BUILD_COMMIT.txt') -Destination (Join-Path $toolsStage 'zword.BUILD_COMMIT.txt')
        $zwordNoticeSource = Join-Path $RepoRoot 'tools\zword.THIRD-PARTY-NOTICES.txt'
        if (-not (Test-Path -LiteralPath $zwordNoticeSource -PathType Leaf)) {
            # tools\ is the canonical drop point, but packaging\zword\ is an
            # alternate source for the same generated notice so release
            # packaging does not have to modify tools\.
            $zwordNoticeFallback = Join-Path $RepoRoot 'packaging\zword\zword.THIRD-PARTY-NOTICES.txt'
            if (Test-Path -LiteralPath $zwordNoticeFallback -PathType Leaf) { $zwordNoticeSource = $zwordNoticeFallback }
        }
        if (Test-Path -LiteralPath $zwordNoticeSource -PathType Leaf) {
            Copy-Item -LiteralPath $zwordNoticeSource -Destination (Join-Path $toolsStage 'zword.THIRD-PARTY-NOTICES.txt')
            Write-Ok 'tools\zword.THIRD-PARTY-NOTICES.txt'
        } else {
            Write-Warn 'tools\zword.THIRD-PARTY-NOTICES.txt is absent: zword''s own third-party notice is NOT bundled (gated in THIRD_PARTY_NOTICES.md).'
            $noticeGaps += 'zword third-party dependency notice (tools/zword.THIRD-PARTY-NOTICES.txt) is not bundled'
        }
        Write-Ok 'tools\zword.exe + zword.LICENSE + zword.BUILD_COMMIT.txt'

        foreach ($doc in $requiredDocs) {
            Copy-Item -LiteralPath (Join-Path $RepoRoot $doc) -Destination (Join-Path $stage $doc)
        }
        Write-Ok ($requiredDocs -join ', ')
        foreach ($doc in $optionalDocs) {
            if (Test-Path -LiteralPath (Join-Path $RepoRoot $doc) -PathType Leaf) {
                Copy-Item -LiteralPath (Join-Path $RepoRoot $doc) -Destination (Join-Path $stage $doc)
                Write-Ok $doc
            }
        }
        # Optional extra notices collected under packaging\notices (copied to licenses\).
        $extraNotices = Join-Path $RepoRoot 'packaging\notices'
        if (Test-Path -LiteralPath $extraNotices -PathType Container) {
            $extraFiles = @(Get-ChildItem -LiteralPath $extraNotices -File -Recurse -Force | Where-Object { $_.Name -ne 'README.md' })
            if ($extraFiles.Count -gt 0) {
                $licensesStage = Join-Path $stage 'licenses'
                New-Item -ItemType Directory -Force -Path $licensesStage | Out-Null
                foreach ($extra in $extraFiles) {
                    $rel = Get-RelativeUnixPath -Root $extraNotices -FullPath $extra.FullName
                    $target = Join-Path $licensesStage ($rel -replace '/', '\')
                    $parentDir = Split-Path -Parent $target
                    if (-not (Test-Path -LiteralPath $parentDir)) { New-Item -ItemType Directory -Force -Path $parentDir | Out-Null }
                    Copy-Item -LiteralPath $extra.FullName -Destination $target
                }
                Write-Ok "licenses\ ($($extraFiles.Count) extra notice file(s) from packaging\notices)"
            }
        }
        $onnxNotice = Join-Path $stage 'licenses\onnxruntime-ThirdPartyNotices.txt'
        if (-not (Test-Path -LiteralPath $onnxNotice -PathType Leaf)) {
            $noticeGaps += 'ONNX Runtime ThirdPartyNotices.txt (v1.31.0) is not bundled; place it at packaging/notices/onnxruntime-ThirdPartyNotices.txt and restage'
            Write-Warn 'ONNX Runtime ThirdPartyNotices.txt (v1.31.0) is not bundled; place it at packaging/notices/onnxruntime-ThirdPartyNotices.txt (see THIRD_PARTY_NOTICES.md section 3).'
        }

        # sanity: no zero-byte files in the staged payload
        $empty = @(Get-ChildItem -LiteralPath $stage -Recurse -Force -File | Where-Object { $_.Length -eq 0 })
        if ($empty.Count -gt 0) {
            throw ("Refusing to package zero-byte payload files: " + (($empty | ForEach-Object { Get-RelativeUnixPath -Root $stage -FullPath $_.FullName }) -join ', '))
        }

        # ---- zword metadata -------------------------------------------------
        $zwordVersion = $null
        $zwordCommit = (Get-Content -LiteralPath (Join-Path $RepoRoot 'tools\zword.BUILD_COMMIT.txt') -Raw).Trim()
        try {
            $previous = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $zwordLines = @(& $zwordExe --version 2>&1)
            $zwordExit = $LASTEXITCODE
            $ErrorActionPreference = $previous
            $zwordFirstLine = ''
            if ($zwordLines.Count -gt 0) { $zwordFirstLine = ([string]$zwordLines[0]).Trim() }
            if ($zwordExit -eq 0 -and $zwordFirstLine -match 'zword\s+([0-9]+\.[0-9]+\.[0-9]+)') { $zwordVersion = $Matches[1] }
            if ($zwordExit -eq 0 -and $zwordFirstLine -match 'commit\s+([0-9a-f]{7,40})') { $zwordCommit = $Matches[1] }
        } catch {
            Write-Verbose "zword --version probe skipped: $($_.Exception.Message)"
        }
        if ([string]::IsNullOrWhiteSpace($zwordVersion)) { Write-Warn 'Could not read zword --version; manifest will omit the zword version string.' }

        # ---- manifest -------------------------------------------------------
        Write-Step 'Writing manifest.json and SHA256SUMS.txt'
        $fileRecords = @()
        $hashEntries = [ordered]@{}
        $payloadFiles = @(Get-ChildItem -LiteralPath $stage -Recurse -Force -File | Sort-Object FullName)
        foreach ($file in $payloadFiles) {
            $rel = Get-RelativeUnixPath -Root $stage -FullPath $file.FullName
            $hash = Get-Sha256Hex $file.FullName
            $fileRecords += [ordered]@{ path = $rel; size = [int64]$file.Length; sha256 = $hash }
            $hashEntries[$rel] = $hash
        }

        $sourceCommit = $null
        $sourceDirty = $true
        try {
            # Do not pipe a native command into Select-Object -First: stopping the
            # pipeline early can leave $LASTEXITCODE = -1 in Windows PowerShell 5.1.
            $commitLines = @(& git -C $RepoRoot rev-parse HEAD 2>$null)
            $gitExit = $LASTEXITCODE
            if ($gitExit -eq 0 -and $commitLines.Count -gt 0) {
                $candidateCommit = ([string]$commitLines[0]).Trim()
                if ($candidateCommit -match '^[0-9a-f]{40}$') {
                    $sourceCommit = $candidateCommit
                    $statusLines = @(& git -C $RepoRoot status --porcelain 2>$null)
                    $sourceDirty = (@($statusLines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count -gt 0)
                }
            }
        } catch { Write-Verbose "git metadata unavailable: $($_.Exception.Message)" }

        $zwordInfo = [ordered]@{
            bundled = $true
            version = $zwordVersion
            commit = $zwordCommit
            license = 'Apache-2.0'
            binary = 'tools/zword.exe'
            license_file = 'tools/zword.LICENSE'
            build_record = 'tools/zword.BUILD_COMMIT.txt'
        }
        $manifest = [ordered]@{
            schema = 'qat.release-manifest.v1'
            name = 'QAT'
            version = $Version
            platform = 'windows-x64'
            target = 'x86_64-pc-windows-msvc'
            artifact = "qat-v$Version-windows-x64.zip"
            entrypoints = [ordered]@{
                cli = 'qat.exe'
                hud = 'qat-hud.exe'
                companions = @($companionBins)
                mcp = 'mcp/qat_mcp_server.py'
            }
            built_utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
            source_commit = $sourceCommit
            source_dirty = [bool]$sourceDirty
            zword = $zwordInfo
            files = $fileRecords
            notice_gaps = $noticeGaps
            notes = @(
                'HUD is the Flutter Windows release runner qat.exe renamed to qat-hud.exe; the CLI finds it next to qat.exe.',
                'DirectML.dll is a Windows 10 1903+/Windows 11 system component and is not bundled; ONNX Runtime is statically linked into qat.exe.',
                'Requires the Microsoft Visual C++ 2015-2022 x64 Redistributable.',
                'Linux builds are CLI-only and are produced by the Linux CI job; this manifest describes the Windows x64 artifact.'
            )
        }
        $manifestJson = ConvertTo-Json -InputObject $manifest -Depth 12
        if ($manifestJson -notmatch '"files"\s*:\s*\[') { throw 'Internal error: manifest files array was not serialized as an array.' }
        Write-TextFileLf -Path (Join-Path $stage 'manifest.json') -Text $manifestJson
        $hashEntries['manifest.json'] = Get-Sha256Hex (Join-Path $stage 'manifest.json')
        Write-TextFileLf -Path (Join-Path $stage 'SHA256SUMS.txt') -Text ((@($hashEntries.Keys | Sort-Object | ForEach-Object { "$($hashEntries[$_])  $_" })) -join "`n")
        Write-Ok "manifest.json: $($fileRecords.Count) payload files hashed; SHA256SUMS.txt covers manifest.json too"

        # ---- publish the staging tree to dist\qat ---------------------------
        $finalStage = Join-Path $distFull 'qat'
        Publish-StagingDirectory -StagingDir $stage -TargetDir $finalStage
        $stage = $null
        Write-Ok "Staged tree: $finalStage"
    } finally {
        if ($null -ne $stage -and (Test-Path -LiteralPath $stage)) {
            # Only ever clean up the unique staging directory this run created.
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # ---- zip ----------------------------------------------------------------
    $zipPath = Join-Path $distFull "qat-v$Version-windows-x64.zip"
    Write-Step "Creating $([IO.Path]::GetFileName($zipPath))"
    New-QatZip -SourceDir (Join-Path $distFull 'qat') -ZipPath $zipPath -RootName 'qat'
    $zipHash = Get-Sha256Hex $zipPath
    $winEntries = [ordered]@{ "qat-v$Version-windows-x64.zip" = $zipHash }
    Write-PlatformChecksumsFile -SumsPath (Join-Path $distFull 'SHA256SUMS-windows-x64.txt') -Entries $winEntries
    Update-ChecksumsFile -SumsPath (Join-Path $distFull 'SHA256SUMS.txt') -Entries $winEntries
    Write-Ok ("{0}  ({1:N1} MB, sha256 {2})" -f [IO.Path]::GetFileName($zipPath), ((Get-Item -LiteralPath $zipPath).Length / 1MB), $zipHash)

    # ---- optional Inno Setup installer --------------------------------------
    $setupPath = $null
    $iscc = $null
    if ($SkipInstaller) {
        Write-Note 'Skipping Inno Setup installer (-SkipInstaller).'
    } else {
        $iscc = Find-Iscc -ExplicitPath $IsccPath
        if ($null -eq $iscc) {
            if ($BuildInstaller) {
                throw 'Inno Setup (ISCC.exe) was not found. Install Inno Setup 6.3+ or pass -IsccPath <ISCC.exe>, or omit -BuildInstaller / pass -SkipInstaller.'
            }
            Write-Note 'Inno Setup (ISCC.exe) not found: skipping installer/qat.iss. Install Inno Setup 6.3+ and rerun, or pass -BuildInstaller to require it.'
        } else {
            Write-Step "Compiling installer/qat.iss with $iscc"
            $issPath = Join-Path $RepoRoot 'installer\qat.iss'
            Push-Location $RepoRoot
            try {
                & $iscc "/DAppVersion=$Version" "/DSourceDir=$(Join-Path $distFull 'qat')" "/DOutputDir=$distFull" $issPath
                $isccExit = $LASTEXITCODE
            } finally {
                Pop-Location
            }
            if ($isccExit -ne 0) { throw "ISCC failed with exit code $isccExit." }
            $setupPath = Join-Path $distFull "qat-v$Version-windows-x64-setup.exe"
            if (-not (Test-Path -LiteralPath $setupPath -PathType Leaf)) {
                throw "ISCC reported success but $setupPath was not produced."
            }
            $setupHash = Get-Sha256Hex $setupPath
            $winEntries["qat-v$Version-windows-x64-setup.exe"] = $setupHash
            Write-PlatformChecksumsFile -SumsPath (Join-Path $distFull 'SHA256SUMS-windows-x64.txt') -Entries $winEntries
            Update-ChecksumsFile -SumsPath (Join-Path $distFull 'SHA256SUMS.txt') -Entries $winEntries
            Write-Ok ("{0}  ({1:N1} MB, sha256 {2})" -f [IO.Path]::GetFileName($setupPath), ((Get-Item -LiteralPath $setupPath).Length / 1MB), $setupHash)
        }
    }

    # ---- summary ------------------------------------------------------------
    Write-Step 'Package summary'
    Write-Host "  Staged tree: $([IO.Path]::Combine($distFull, 'qat'))"
    Write-Host "  Zip:         $zipPath"
    if ($null -ne $setupPath) { Write-Host "  Installer:   $setupPath" } else { Write-Host '  Installer:   (not built)' }
    Write-Host "  Checksums:   $(Join-Path $distFull 'SHA256SUMS.txt')"
    Write-Host "  Checksums:   $(Join-Path $distFull 'SHA256SUMS-windows-x64.txt')"
    if ($script:EmitWarnings.Count -gt 0) {
        Write-Host ''
        Write-Host '  Warnings / open notice gates:' -ForegroundColor Yellow
        foreach ($warning in $script:EmitWarnings) { Write-Host "    - $warning" -ForegroundColor Yellow }
    }
    Write-Host ''
    Write-Ok 'Windows package staging complete.'
    exit 0
} catch {
    Write-Host ''
    Write-Host "package-release failed: $($_.Exception.Message)" -ForegroundColor Red
    if ($script:EmitWarnings.Count -gt 0) {
        foreach ($warning in $script:EmitWarnings) { Write-Host "  warning: $warning" -ForegroundColor Yellow }
    }
    exit 1
}

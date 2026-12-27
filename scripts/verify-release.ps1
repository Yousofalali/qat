<#
.SYNOPSIS
  Verify a QAT Aegis preview release zip offline after download.
.DESCRIPTION
  Checks the zip against a SHA256SUMS file, extracts it to a temporary directory,
  verifies the tracked example bundles with the packaged qat.exe, runs compose,
  and runs the demo in an isolated output directory. No network is used.
.EXAMPLE
  pwsh -File scripts/verify-release.ps1 `
    -ZipPath dist/release/qat-aegis-preview-win64.zip `
    -SumsPath dist/release/SHA256SUMS.txt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ZipPath,
    [Parameter(Mandatory)][string]$SumsPath
)

$ErrorActionPreference = 'Stop'
$zip = (Resolve-Path $ZipPath).Path
$sums = (Resolve-Path $SumsPath).Path
$zipName = Split-Path $zip -Leaf
$expected = $null
foreach ($line in Get-Content -LiteralPath $sums) {
    if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$' -and $Matches[2] -eq $zipName) {
        $expected = $Matches[1].ToLower()
    }
}
if (-not $expected) { throw "No checksum line for $zipName in $sums" }
$actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "Checksum mismatch for $zipName`: expected $expected, got $actual" }
Write-Host "OK  checksum $zipName $actual"

$tmp = Join-Path $env:TEMP ("qat-release-verify-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
    $qat = Join-Path $tmp 'qat.exe'
    if (-not (Test-Path $qat)) { $qat = Join-Path $tmp 'qat' }
    if (-not (Test-Path $qat)) { throw 'qat binary not found in archive' }
    $examples = Join-Path $tmp 'examples'
    if (-not (Test-Path $examples)) { throw 'examples folder not found in archive' }

    Push-Location $tmp
    try {
    & $qat aegis verify examples/allowed.aegis.json | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "allowed bundle verify failed ($LASTEXITCODE)" }
    & $qat aegis verify examples/blocked.aegis.json | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "blocked bundle verify failed ($LASTEXITCODE)" }
    & $qat aegis compose examples/allowed.aegis.json examples/allowed.aegis.json | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "compose failed ($LASTEXITCODE)" }
    $demoOut = Join-Path $tmp 'demo-out'
    & $qat aegis demo --out $demoOut | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "demo failed ($LASTEXITCODE)" }
    Write-Host "OK  release package verified offline: $zipName"
    }
    finally { Pop-Location }
}
finally {
    if (Test-Path $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

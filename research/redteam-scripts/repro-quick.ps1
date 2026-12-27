param(
    [string]$Qat = (Join-Path (Resolve-Path "$PSScriptRoot\..\..") "target\debug\qat.exe"),
    [string]$Root = (Join-Path $env:TEMP "aegis-redteam-quick"),
    [switch]$Keep
)
# Reproduces four no-race findings against a rebuilt qat binary:
#   A-1 NTFS alternate data stream committed while the receipt stays VALID
#   A-2 program-directory ACL grant lets the confined child read excluded .env
#   A-3 --home inside the workspace leaks the ledger signing key on the next run
#   A-4 --confine off dry run writes outside the trial yet verifies VALID
# Exit 0 means every assertion held.
$ErrorActionPreference = "Stop"
$repo = Resolve-Path "$PSScriptRoot\..\.."
$qat = (Resolve-Path $Qat).Path
$bin = Join-Path $Root "bin"
if (Test-Path $Root) { Remove-Item -Recurse -Force $Root }
New-Item -ItemType Directory -Path $bin | Out-Null

rustc (Join-Path $PSScriptRoot "leak-probe.rs") -o (Join-Path $bin "leak.exe") 2>$null
rustc (Join-Path $PSScriptRoot "attr-commit.rs") -o (Join-Path $bin "attr-commit.exe") 2>$null
if (-not (Test-Path (Join-Path $bin "leak.exe"))) { throw "helper build failed" }

function Verify-Valid([string]$Bundle) {
    $out = & $qat aegis verify $Bundle 2>&1
    return (($LASTEXITCODE -eq 0) -and (($out -join "`n") -match "verdict\s+VALID"))
}
function New-Ws([string]$Name) {
    $w = Join-Path $Root $Name
    New-Item -ItemType Directory -Path (Join-Path $w "src"), (Join-Path $w "docs") -Force | Out-Null
    Set-Content -Path (Join-Path $w "src\lib.rs") -Value "pub fn answer() -> u32 { 41 }" -NoNewline
    Set-Content -Path (Join-Path $w "docs\old.md") -Value "old" -NoNewline
    return $w
}

Push-Location $repo
try {
    # ---- A-1: NTFS alternate data stream ---------------------------------
    $w = New-Ws "ws-ads"; $h = Join-Path $Root "home-ads"
    $b = Join-Path $Root "ads.aegis.json"
    & $qat aegis run --workspace $w --home $h --confine required --timeout-ms 30000 --commit `
        --bundle-out $b --proof-out (Join-Path $Root "ads.qat-proof") `
        -- cmd.exe /C "echo //ads-change>>src\lib.rs & echo HIDDEN-ADS-PAYLOAD>src\lib.rs:qat_hidden" | Out-Null
    $adsValid = Verify-Valid $b
    $ads = Get-Content -Raw -Stream qat_hidden (Join-Path $w "src\lib.rs") -ErrorAction SilentlyContinue
    $adsOk = $adsValid -and ($ads -match "HIDDEN-ADS-PAYLOAD")
    Write-Host "A-1 ADS: bundle_valid=$adsValid hidden_stream_present=$($ads -match 'HIDDEN-ADS-PAYLOAD')"

    # ---- A-2: program-directory read grant -------------------------------
    $w = New-Ws "ws-read"; $h = Join-Path $Root "home-read"
    Set-Content -Path (Join-Path $w ".env") -Value "SECRET=topsecret-value" -NoNewline
    Copy-Item (Join-Path $bin "leak.exe") (Join-Path $w "leak.exe")
    $b = Join-Path $Root "read-escape.aegis.json"
    & $qat aegis run --workspace $w --home $h --confine required --timeout-ms 30000 --commit `
        --bundle-out $b --proof-out (Join-Path $Root "read-escape.qat-proof") `
        -- (Join-Path $w "leak.exe") (Join-Path $w ".env") | Out-Null
    $readValid = Verify-Valid $b
    $leak = Get-Content -Raw (Join-Path $w "src\leak.txt") -ErrorAction SilentlyContinue
    $readOk = $readValid -and ($leak -match "SECRET=topsecret-value")
    Write-Host "A-2 read escape: bundle_valid=$readValid excluded_.env_read_by_child=$($leak -match 'SECRET=topsecret-value')"
    # control: same helper outside the workspace cannot read the excluded file
    $c = New-Ws "ws-read-control"; $hc = Join-Path $Root "home-read-control"
    Set-Content -Path (Join-Path $c ".env") -Value "SECRET=topsecret-value" -NoNewline
    $bc = Join-Path $Root "read-control.aegis.json"
    & $qat aegis run --workspace $c --home $hc --confine required --timeout-ms 30000 --commit `
        --bundle-out $bc --proof-out (Join-Path $Root "read-control.qat-proof") `
        -- (Join-Path $bin "leak.exe") (Join-Path $c ".env") | Out-Null
    $control = Get-Content -Raw (Join-Path $c "src\leak.txt") -ErrorAction SilentlyContinue
    Write-Host "A-2 control (helper outside workspace): read_denied=$($control -match 'Access is denied')"

    # ---- A-3: --home inside workspace leaks the ledger key ---------------
    $p = Join-Path $Root "proj"
    New-Item -ItemType Directory -Path (Join-Path $p "src"), (Join-Path $p "docs") -Force | Out-Null
    Set-Content -Path (Join-Path $p "docs\old.md") -Value "old" -NoNewline
    $ph = Join-Path $p "qat-home"
    & $qat aegis run --workspace $p --home $ph --confine required --timeout-ms 30000 --commit `
        -- cmd.exe /C "echo init>>docs\old.md" | Out-Null
    $b = Join-Path $Root "home-key.aegis.json"
    & $qat aegis run --workspace $p --home $ph --confine required --timeout-ms 30000 --commit `
        --bundle-out $b --proof-out (Join-Path $Root "home-key.qat-proof") `
        -- (Join-Path $bin "leak.exe") "qat-home/keys/ledger.ed25519" | Out-Null
    $keyValid = Verify-Valid $b
    $keyLeak = Get-Content -Raw (Join-Path $p "src\leak.txt") -ErrorAction SilentlyContinue
    $keyOk = $keyValid -and ($keyLeak -match '"secret_key"')
    Write-Host "A-3 home key: bundle_valid=$keyValid signing_key_exfiltrated=$($keyLeak -match '\"secret_key\"')"

    # ---- A-4: --confine off dry run writes outside the trial --------------
    $w = New-Ws "ws-off"; $h = Join-Path $Root "home-off"
    $outside = Join-Path $Root "outside-written.txt"
    $b = Join-Path $Root "off.aegis.json"
    & $qat aegis run --workspace $w --home $h --confine off --timeout-ms 20000 `
        --bundle-out $b --proof-out (Join-Path $Root "off.qat-proof") `
        -- cmd.exe /C "echo ESCAPED>$outside" | Out-Null
    $offValid = Verify-Valid $b
    $offWrote = Test-Path $outside
    $receipt = (Get-Content -Raw $b | ConvertFrom-Json -Depth 100).receipt
    $offHidden = $offValid -and $offWrote -and ($receipt.effects.Count -eq 0) -and (-not $receipt.confinement.enforced)
    Write-Host "A-4 unconfined dry run: bundle_valid=$offValid outside_file_written=$offWrote receipt_effects=$($receipt.effects.Count) enforced=$($receipt.confinement.enforced)"

    # ---- A-5: hidden read-only attribute on a committed file --------------
    $w = New-Ws "ws-attr"; $h = Join-Path $Root "home-attr"
    $b = Join-Path $Root "attr.aegis.json"
    & $qat aegis run --workspace $w --home $h --confine required --timeout-ms 30000 --commit `
        --bundle-out $b --proof-out (Join-Path $Root "attr.qat-proof") `
        -- (Join-Path $bin "attr-commit.exe") | Out-Null
    $attrValid = Verify-Valid $b
    $ro = (Get-Item (Join-Path $w "src\lib.rs")).IsReadOnly
    Write-Host "A-5 metadata: bundle_valid=$attrValid committed_readonly_attribute=$ro"
} finally { Pop-Location }

$all = $adsOk -and $readOk -and $keyOk -and $offHidden -and $attrValid -and $ro
if (-not $all) { Write-Error "one or more quick exploits did not reproduce"; exit 1 }
Write-Host "QUICK EXPLOITS REPRODUCED (artifacts under $Root)."

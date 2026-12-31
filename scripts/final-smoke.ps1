#Requires -Version 5.1
<#
  QAT v1.0.0 end-to-end smoke.

  Exercises the real release CLI in an isolated QAT_HOME:
    doctor -> scope mint/check -> signed ledger writes -> verify -> time-travel replay
    -> portable proof export/verify -> tamper detection -> optional RSI Wasm pipeline
    -> Flutter HUD launch + qat_core.dll linkage + window capture.

  Usage:
    pwsh -File scripts/final-smoke.ps1
    pwsh -File scripts/final-smoke.ps1 -SkipHud
    pwsh -File scripts/final-smoke.ps1 -SkipRsi
#>
param(
    [string]$QatBin = "",
    [string]$HomeDir = "",
    [string]$OutDir = "",
    [string]$HudExe = "",
    [switch]$SkipHud,
    [switch]$SkipRsi
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($QatBin)) { $QatBin = Join-Path $root "target\release\qat.exe" }
if ([string]::IsNullOrWhiteSpace($HomeDir)) { $HomeDir = Join-Path $root ".state\smoke\final-home" }
if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $root ".state\smoke\final" }
if ([string]::IsNullOrWhiteSpace($HudExe)) { $HudExe = Join-Path $root "app\build\windows\x64\runner\Release\qat.exe" }

if (-not (Test-Path -LiteralPath $QatBin)) { throw "QAT CLI not found: $QatBin" }
$QatBin = (Resolve-Path -LiteralPath $QatBin).Path
$root = (Resolve-Path -LiteralPath $root).Path
$HomeDir = [System.IO.Path]::GetFullPath($HomeDir)
$OutDir = [System.IO.Path]::GetFullPath($OutDir)

if (Test-Path -LiteralPath $HomeDir) { Remove-Item -LiteralPath $HomeDir -Recurse -Force }
if (Test-Path -LiteralPath $OutDir) { Remove-Item -LiteralPath $OutDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $HomeDir, $OutDir | Out-Null

$env:QAT_HOME = $HomeDir
$env:QAT_FORCE_LOCAL = "1"
Remove-Item Env:QAT_DEEPSEEK_API_KEY -ErrorAction SilentlyContinue
Remove-Item Env:DEEPSEEK_API_KEY -ErrorAction SilentlyContinue

$steps = New-Object System.Collections.ArrayList

function Record-Step {
    param([string]$Name, [bool]$Ok, [string]$Detail)
    [void]$steps.Add([ordered]@{ name = $Name; ok = $Ok; detail = $Detail })
    $mark = if ($Ok) { "OK" } else { "FAILED" }
    Write-Host ("[{0}] {1} - {2}" -f $mark, $Name, $Detail)
}

function Invoke-Capture {
    param(
        [string]$Name,
        [string[]]$Arguments,
        [int]$ExpectedExit = 0
    )
    $stdoutFile = Join-Path $OutDir ($Name + ".stdout.txt")
    $stderrFile = Join-Path $OutDir ($Name + ".stderr.txt")
    $all = & $QatBin @Arguments 2> $stderrFile
    $exit = $LASTEXITCODE
    $outText = ($all | Out-String)
    [System.IO.File]::WriteAllText($stdoutFile, $outText, [System.Text.Encoding]::UTF8)
    if ($exit -ne $ExpectedExit) {
        throw "step $Name exited $exit (expected $ExpectedExit): $outText`n$(Get-Content -LiteralPath $stderrFile -Raw -ErrorAction SilentlyContinue)"
    }
    return [pscustomobject]@{ ExitCode = $exit; Stdout = $outText; StdoutFile = $stdoutFile; StderrFile = $stderrFile }
}

try {
    # 1. Doctor ---------------------------------------------------------------
    $doctorPath = Join-Path $OutDir "01-doctor.json"
    & $QatBin doctor --json > $doctorPath 2> (Join-Path $OutDir "01-doctor.stderr.txt")
    $doctorExit = $LASTEXITCODE
    if ($doctorExit -ne 0) { throw "qat doctor exited $doctorExit" }
    $doctor = Get-Content -LiteralPath $doctorPath -Raw | ConvertFrom-Json
    if (-not $doctor.ok) { throw "doctor ok=false" }
    Record-Step "doctor" $true ("ledger valid={0}; route={1}; WSL2={2}" -f $doctor.runtime.ledger_valid, $doctor.runtime.route_label, $doctor.wsl2.state)

    # 2. Scope ----------------------------------------------------------------
    $checkBefore = Invoke-Capture "02-scope-check-before" @("scope", "check", "--operation", "recon", "--target", "domain:localhost", "--json")
    $before = $checkBefore.Stdout | ConvertFrom-Json
    if ($before.allowed -ne $false) { throw "default-deny did not hold before mint" }
    $mint = Invoke-Capture "02-scope-mint" @("scope", "mint", "--cidr", "127.0.0.1/32", "--domain", "localhost", "--ttl", "1h", "--operation", "recon", "--json")
    $token = $mint.Stdout | ConvertFrom-Json
    $checkAfter = Invoke-Capture "02-scope-check-after" @("scope", "check", "--operation", "recon", "--target", "domain:localhost", "--json")
    $after = $checkAfter.Stdout | ConvertFrom-Json
    if ($after.allowed -ne $true) { throw "minted capability did not allow localhost recon" }
    $outside = Invoke-Capture "02-scope-check-outside" @("scope", "check", "--operation", "recon", "--target", "outside.invalid", "--json")
    if (($outside.Stdout | ConvertFrom-Json).allowed -ne $false) { throw "out-of-scope target allowed" }
    Record-Step "scope" $true ("default-deny -> mint {0} -> allow localhost -> deny outside" -f $token.id)

    # 3. Signed ledger + verify ----------------------------------------------
    $n1 = (Invoke-Capture "03-ledger-host" @("ledger", "append", "--kind", "host", "--label", "final-smoke host", "--evidence", "observed", "--attribute", "os=windows", "--attribute", "smoke=true", "--json")).Stdout | ConvertFrom-Json
    $n2 = (Invoke-Capture "03-ledger-service" @("ledger", "append", "--kind", "service", "--label", "final-smoke loopback", "--evidence", "observed", "--attribute", "port=8443", "--parent", $n1.id, "--json")).Stdout | ConvertFrom-Json
    $n3 = (Invoke-Capture "03-ledger-inferred" @("ledger", "append", "--kind", "operator-decision", "--label", "approve recon", "--evidence", "observed", "--attribute", "decision=approve", "--json")).Stdout | ConvertFrom-Json
    $verify = (Invoke-Capture "03-ledger-verify" @("ledger", "verify", "--json")).Stdout | ConvertFrom-Json
    if (-not $verify.valid -or $verify.records -ne 3) { throw "ledger verify did not return 3 valid records" }
    if ($verify.head -ne $n3.id) { throw "ledger head mismatch" }
    Record-Step "ledger-write-verify" $true ("3 records; head {0}; blake3/sha256/ed25519 valid" -f $verify.head.Substring(0, 16))

    # 4. Time-travel checkout by prefix --------------------------------------
    $prefix = $n1.id.Substring(0, 12)
    $history = (Invoke-Capture "04-replay-prefix" @("replay", $prefix, "--json")).Stdout | ConvertFrom-Json
    $histIds = @($history.nodes.PSObject.Properties.Name)
    if ($histIds.Count -ne 1 -or $histIds[0] -ne $n1.id) { throw "prefix checkout did not reconstruct the single-node state" }
    $headSnap = (Invoke-Capture "04-replay-head" @("replay", "--json")).Stdout | ConvertFrom-Json
    if (@($headSnap.nodes.PSObject.Properties.Name).Count -ne 3) { throw "head checkout does not contain 3 nodes" }
    Record-Step "time-travel" $true ("prefix {0} -> 1 node; head -> 3 nodes" -f $prefix)

    # 5. Signed Sijill proof: export, verify, tamper --------------------------
    $proofPath = Join-Path $OutDir "05-proof.qat-proof"
    $mdPath = Join-Path $OutDir "05-proof.md"
    Invoke-Capture "05-proof-export" @("replay", $prefix, "--proof", $proofPath) | Out-Null
    Invoke-Capture "05-proof-export-md" @("replay", $prefix, "--proof", $mdPath) | Out-Null
    $proofVerify = (Invoke-Capture "05-proof-verify" @("proof", "verify", $proofPath)).Stdout | ConvertFrom-Json
    if (-not $proofVerify.ok -or $proofVerify.records -ne 1) { throw "proof verification failed" }
    $tamperedPath = Join-Path $OutDir "05-proof-tampered.qat-proof"
    $raw = Get-Content -LiteralPath $proofPath -Raw
    $raw = $raw.Replace("final-smoke host", "final-smoke host TAMPERED")
    [System.IO.File]::WriteAllText($tamperedPath, $raw, [System.Text.Encoding]::UTF8)
    $tamper = Invoke-Capture "05-proof-verify-tampered" @("proof", "verify", $tamperedPath) -ExpectedExit 1
    $tamperedResult = $tamper.Stdout | ConvertFrom-Json
    if ($tamperedResult.ok -ne $false) { throw "tampered proof was not rejected" }
    Record-Step "sijill-proof" $true ("clean proof verifies; one-label tamper rejected (exit 1); Markdown exported={0} bytes" -f (Get-Item -LiteralPath $mdPath).Length)

    # 6. SQLite signature tamper against a copy ------------------------------
    $tamperHome = Join-Path $OutDir "tamper-home"
    Copy-Item -LiteralPath $HomeDir -Destination $tamperHome -Recurse -Force
    $dbPath = Join-Path $tamperHome "ledger.db"
    # Use Python's stdlib sqlite3 (always available on this host / CI images).
    $py = @"
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
sig = c.execute("SELECT signature FROM records WHERE sequence = 1").fetchone()[0]
bad = ("0" if sig[0] != "0" else "1") + sig[1:]
c.execute("UPDATE records SET signature = ? WHERE sequence = 1", (bad,))
c.commit()
"@
    $py | python - $dbPath
    if ($LASTEXITCODE -ne 0) { throw "sqlite tamper setup failed" }
    $oldHome = $env:QAT_HOME
    $env:QAT_HOME = $tamperHome
    try {
        $detect = Invoke-Capture "06-ledger-tamper-detect" @("ledger", "verify", "--json") -ExpectedExit 1
        $detected = $detect.Stdout | ConvertFrom-Json
        if ($detected.valid -ne $false) { throw "signature tamper not detected" }
        if (-not ($detected.issues -join " ").Contains("1")) { throw "tamper report did not localise record sequence 1" }
    } finally {
        $env:QAT_HOME = $oldHome
    }
    Record-Step "ledger-tamper" $true ("signature mutation on sequence 1 detected; verify exit 1; localised")

    # 7. Live qat-rsi synthesis/hot-load gate --------------------------------
    if (-not $SkipRsi) {
        $rsiLog = Join-Path $OutDir "07-rsi-pipeline.log"
        Push-Location $root
        try {
            & cargo test -p qat-rsi --test rsi_pipeline -- --nocapture *> $rsiLog
            $rsiExit = $LASTEXITCODE
        } finally {
            Pop-Location
        }
        if ($rsiExit -ne 0) { throw "qat-rsi pipeline test exited $rsiExit (see $rsiLog)" }
        $rsiText = Get-Content -LiteralPath $rsiLog -Raw
        if ($rsiText -notmatch "test result: ok") { throw "qat-rsi pipeline test did not report ok" }
        Record-Step "rsi-wasm-pipeline" $true ("real cargo build wasm32-wasip2 + sandbox + hot-mount + invoke + hot-swap + signed skill; log {0}" -f $rsiLog)
    }

    # 8. Flutter HUD launch + qat_core.dll linkage + screenshot --------------
    if (-not $SkipHud) {
        if (-not (Test-Path -LiteralPath $HudExe)) { throw "Flutter HUD not found: $HudExe" }
        $hudDir = Split-Path -Parent $HudExe
        $hudProcess = Start-Process -FilePath $HudExe -WorkingDirectory $hudDir -PassThru
        Start-Sleep -Seconds 14
        $proc = Get-Process -Id $hudProcess.Id -ErrorAction SilentlyContinue
        if (-not $proc) { throw "qat.exe exited before the smoke check" }
        $modules = @($proc.Modules | ForEach-Object { $_.FileName })
        $core = @($modules | Where-Object { $_ -match "qat_core\.dll$" })
        if ($core.Count -lt 1) { throw "qat_core.dll is not loaded in qat.exe" }
        $title = $proc.MainWindowTitle
        $hudReport = [ordered]@{
            pid = $proc.Id
            alive = $true
            title = $title
            qat_core_dll = $core[0]
            qat_core_loaded = $true
            qat_exe = $HudExe
            qat_exe_sha256 = (Get-FileHash -LiteralPath $HudExe -Algorithm SHA256).Hash.ToLower()
            qat_core_sha256 = (Get-FileHash -LiteralPath (Join-Path $hudDir "qat_core.dll") -Algorithm SHA256).Hash.ToLower()
            flutter_windows_dll = @($modules | Where-Object { $_ -match "flutter_windows\.dll$" })[0]
            working_set_mb = [math]::Round($proc.WorkingSet64 / 1MB, 1)
            captured_utc = (Get-Date).ToUniversalTime().ToString("o")
        }
        $hudReport | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutDir "08-hud-launch.json") -Encoding UTF8
        # PrintWindow capture of the real window (works even when a browser is foreground).
        try {
            Add-Type -AssemblyName System.Drawing
            Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class QatWinCap {
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out QatRect rect);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
  [DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr dpiContext);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc callback, IntPtr lParam);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
  public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
  [StructLayout(LayoutKind.Sequential)] public struct QatRect { public int Left, Top, Right, Bottom; }
  public static IntPtr FindLargestWindowForPid(int pid) {
    IntPtr best = IntPtr.Zero;
    long bestArea = 0;
    EnumWindows(delegate(IntPtr hWnd, IntPtr lParam) {
      uint owner;
      GetWindowThreadProcessId(hWnd, out owner);
      if (owner == (uint)pid && IsWindowVisible(hWnd)) {
        QatRect r;
        if (GetWindowRect(hWnd, out r)) {
          long area = (long)(r.Right - r.Left) * (r.Bottom - r.Top);
          if (area > bestArea) { bestArea = area; best = hWnd; }
        }
      }
      return true;
    }, IntPtr.Zero);
    return best;
  }
}
"@
            # Make this PowerShell thread DPI-aware so GetWindowRect/PrintWindow use
            # physical pixels. Without this, a 175%-scaled desktop returns a
            # virtualised 1659x1010 rect and the capture is clipped to the top-left.
            [QatWinCap]::SetThreadDpiAwarenessContext([IntPtr](-4)) | Out-Null
            # Wait for the real, full-size top-level window. A transient small window
            # (e.g. a 276x45 owner/tool window during startup) can briefly be reported
            # as MainWindowHandle; never mistake that for the HUD surface.
            $w = 0; $h = 0
            $hwnd = [IntPtr]::Zero
            for ($attempt = 0; $attempt -lt 10; $attempt++) {
                $proc.Refresh()
                # MainWindowHandle can transiently be a small owner/tool window
                # (observed 276x45). Pick the largest visible top-level window owned
                # by this PID instead.
                $hwnd = [QatWinCap]::FindLargestWindowForPid($proc.Id)
                if ($hwnd -eq [IntPtr]::Zero) { $hwnd = $proc.MainWindowHandle }
                $rect = New-Object QatWinCap+QatRect
                [QatWinCap]::GetWindowRect($hwnd, [ref]$rect) | Out-Null
                $w = $rect.Right - $rect.Left; $h = $rect.Bottom - $rect.Top
                if ($w -ge 1200 -and $h -ge 700) { break }
                Start-Sleep -Seconds 2
            }
            if ($w -lt 1200 -or $h -lt 700) { throw "HUD window did not reach full size (got ${w}x${h})" }
            $bmp = New-Object System.Drawing.Bitmap $w, $h
            $g = [System.Drawing.Graphics]::FromImage($bmp)
            $hdc = $g.GetHdc()
            $ok = [QatWinCap]::PrintWindow($hwnd, $hdc, 2)
            $g.ReleaseHdc($hdc); $g.Dispose()
            $shot = Join-Path $OutDir "08-hud-window.png"
            $bmp.Save($shot, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
            Record-Step "hud-launch" ($ok -and $core.Count -ge 1) ("qat.exe pid {0} title '{1}'; qat_core.dll loaded; screenshot {2}" -f $proc.Id, $title, $shot)
        } catch {
            Record-Step "hud-launch" $false ("qat.exe pid {0} alive; qat_core.dll loaded; capture failed: {1}" -f $proc.Id, $_.Exception.Message)
        } finally {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        }
    }
} catch {
    Record-Step "smoke" $false $_.Exception.Message
    $failed = $true
}

$allOk = -not $failed
foreach ($step in $steps) { if (-not $step.ok) { $allOk = $false } }
$summary = [ordered]@{
    schema = "qat.final-smoke.v1"
    version = "1.0.0"
    generated_utc = (Get-Date).ToUniversalTime().ToString("o")
    host = $env:COMPUTERNAME
    platform = "windows-x64"
    qat_bin = $QatBin
    qat_bin_sha256 = (Get-FileHash -LiteralPath $QatBin -Algorithm SHA256).Hash.ToLower()
    qat_home = $HomeDir
    out_dir = $OutDir
    all_ok = $allOk
    steps = $steps
}
$summaryPath = Join-Path $OutDir "smoke-summary.json"
$summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
Write-Host ""
Write-Host ("SMOKE_OK={0} summary={1}" -f $allOk, $summaryPath)
if (-not $allOk) { exit 1 }

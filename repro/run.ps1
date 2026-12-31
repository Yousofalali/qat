$ErrorActionPreference = 'Stop'
$Repo = Split-Path -Parent $PSScriptRoot
$DefaultVenv = Join-Path $env:USERPROFILE 'qat-repro-venv\Scripts\python.exe'
if ($env:QAT_REPRO_PYTHON) {
    $Py = $env:QAT_REPRO_PYTHON
} elseif (Test-Path $DefaultVenv) {
    $Py = $DefaultVenv
} else {
    $Py = 'python'
}
Push-Location $Repo
try {
    & $Py (Join-Path $PSScriptRoot 'verify.py') --all @args
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py (Join-Path $PSScriptRoot 'scorecard.py')
    exit $LASTEXITCODE
} finally {
    Pop-Location
}

# Create the virtual environment, install the pinned dependencies and run the tests.
# Usage, from the repository root:
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

# The project is pinned to Python 3.12.
$version = & python -c "import sys; print('%d.%d' % sys.version_info[:2])"
if ($version -ne "3.12") {
    Write-Error "Python 3.12 is required, found $version. Install it from python.org."
}

if (-not (Test-Path ".venv")) {
    & python -m venv .venv
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
$py = Join-Path ".venv" "Scripts\python.exe"

& $py -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $py -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Exit code 5 means that no test was collected yet, which is fine on day 1.
& $py -m pytest -q
if ($LASTEXITCODE -eq 5) { Write-Host "No tests yet." ; exit 0 }
exit $LASTEXITCODE

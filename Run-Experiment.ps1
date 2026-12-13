[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [ValidateRange(1,65535)][int]$DevicePort = 8765
)

$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw "Project Python not found: $python. Install requirements.txt in .venv first."
}
Push-Location -LiteralPath $PSScriptRoot
try {
    $options = @('-B', '-m', 'src.distributed.experiment')
    if (-not $CheckOnly) {
        $url = "http://127.0.0.1:$DevicePort"
        try {
            $health = Invoke-RestMethod -Uri "$url/health" -TimeoutSec 5
        } catch {
            throw "Phone service unavailable at $url. Start the Termux service with --manual-sas and open the SSH tunnel. See deployment/README.md."
        }
        if ($health.result.service -ne 'E2EECS Device' -or -not $health.result.ready) {
            throw "Port $DevicePort does not lead to the expected phone service."
        }
        $options += @('--run', '--device-url', $url)
    }
    & $python @options
    if ($LASTEXITCODE -ne 0) { throw "Experiment command failed (exit $LASTEXITCODE). See the error above." }
} finally {
    Pop-Location
}

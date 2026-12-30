# Cross-OS PowerShell wrapper (Windows 10/11 + WSL2 host) for Chaos Terminal companion + APK / xtool iOS IPA setup (#337).
[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$InstallerArgs = @()
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallerPy = Join-Path $ScriptDir "install_and_sign.py"

if (-not (Test-Path -LiteralPath $InstallerPy)) {
    [Console]::Error.WriteLine("[install-companion-and-mobile] ERROR: Missing $InstallerPy")
    exit 2
}

$PythonExe = $null
$PythonPrefix = @()
$Candidates = @()
if ($env:CHAOSTERM_PYTHON_BIN) {
    $Candidates += $env:CHAOSTERM_PYTHON_BIN
}
$Candidates += @("python", "python3", "py")

foreach ($cand in $Candidates) {
    $cmd = Get-Command $cand -ErrorAction SilentlyContinue
    if ($null -eq $cmd) {
        continue
    }
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        if ($cand -eq "py") {
            & $cmd.Source -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) {
                $PythonExe = $cmd.Source
                $PythonPrefix = @("-3")
                break
            }
        } else {
            & $cmd.Source -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) {
                $PythonExe = $cmd.Source
                break
            }
        }
    } catch {
        # Ignore Windows Store stub errors and continue probing next candidate.
    } finally {
        $ErrorActionPreference = $prevPref
    }
}

if (-not $PythonExe) {
    [Console]::Error.WriteLine("[install-companion-and-mobile] ERROR: Python 3.10+ is required on PATH.")
    exit 2
}

& $PythonExe @PythonPrefix $InstallerPy @InstallerArgs
exit $LASTEXITCODE

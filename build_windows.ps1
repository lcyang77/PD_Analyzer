param(
    [switch]$OneFile
)

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot
$Python = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $Python)) {
    throw "Missing .venv. Create it and install the project before packaging."
}

& $Python -m pip install -e "${ProjectRoot}[package]"

$Arguments = @(
    "--noconfirm",
    "--clean",
    "--windowed",
    "--name", "PDAnalyzer"
)
if ($OneFile) {
    $Arguments += "--onefile"
}
$Arguments += (Join-Path $ProjectRoot "run_gui.py")

Push-Location $ProjectRoot
try {
    & $Python -m PyInstaller @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller exited with code $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}

Write-Host "Windows package created under: $(Join-Path $ProjectRoot 'dist')"

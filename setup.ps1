# One-time local setup. Run from PowerShell in this folder.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $MyInvocation.MyCommand.Path)

if (Get-Command py -ErrorAction SilentlyContinue) {
    $python = "py"
    $pythonArgs = @("-3.12")
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $python = "python"
    $pythonArgs = @()
} else {
    throw "Python 3.10+ not found. Install it from python.org, or run: uv python install 3.12"
}

if (-not (Test-Path ".venv")) {
    & $python @pythonArgs -m venv .venv
}

& .\.venv\Scripts\python.exe -m ensurepip --upgrade
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -e .
& .\.venv\Scripts\python.exe -m playwright install chromium

if (-not (Test-Path "config.yaml")) {
    Write-Host "Create config.yaml manually - see the Configure section in README.md."
}
if (-not (Test-Path ".env")) {
    New-Item -ItemType File ".env" | Out-Null
    Write-Host "Created an empty .env - add your secrets."
}

Write-Host ""
Write-Host "Setup complete. Next:"
Write-Host "  .\.venv\Scripts\Activate.ps1"
Write-Host "  pwrot doctor"
Write-Host "  pwrot plan"
Write-Host "  pwrot run --live"
Write-Host ""
Write-Host "For the AI fallback, install Ollama and pull the model in config.yaml:"
Write-Host "  ollama pull qwen3.5:4b"

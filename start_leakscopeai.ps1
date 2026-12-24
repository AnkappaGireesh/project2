$ErrorActionPreference = "Stop"
if (-not (Test-Path ".venv")) {
    py -3.11 -m venv .venv
}
& .\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e .
python -m spacy download en_core_web_sm
Write-Host ""
Write-Host "Starting LeakScopeAI API at http://127.0.0.1:8000"
uvicorn securepdf.api:app --host 127.0.0.1 --port 8000

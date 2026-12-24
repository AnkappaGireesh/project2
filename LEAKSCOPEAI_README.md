# LeakScopeAI – Simplified Local AI Data Protection Gateway

This folder is an adaptation of the MIT-licensed SecurePDF project. The original SecurePDF modules remain in place; LeakScopeAI adds a local FastAPI gateway and a basic Chrome Manifest V3 extension.

## What this starter currently provides

- Text prompt scanning through `POST /api/v1/scan/text`.
- Detection using the existing Presidio + Gemma/Ollama pipeline.
- Additional format-based recognizers for PAN-like values, Aadhaar-like 12-digit values, Indian mobile numbers, password assignments, and API-key assignments.
- A basic risk score and `ALLOW`, `WARN`, `REDACT`, or `BLOCK` response.
- File content extraction and scanning through `POST /api/v1/scan/file` for PDF, common image formats, TXT, DOCX, and XLSX.
- Existing SecurePDF PDF extraction/OCR and true PDF redaction workflow remains available.
- A basic ChatGPT browser extension that scans prompts before the send action.

## Important limitations

This is a starter implementation, not a production DLP product.

1. The browser extension is an initial ChatGPT DOM integration. Website changes can break it; it is not a guaranteed universal interception mechanism.
2. The file endpoint scans extracted content and returns sanitized text. It does **not** yet rewrite DOCX, XLSX, or image files into safe sanitized files.
3. PDF extraction uses the existing SecurePDF OCR fallback. Actual PDF output redaction is available through the existing SecurePDF redaction pipeline/GUI; the new API file endpoint does not automatically produce a redacted PDF.
4. PAN/Aadhaar recognizers are format checks only. They do not validate a real identity or government record.
5. Ollama is optional for basic scanning. If it is unavailable, the Presidio/regex stages can still work. Configure policy appropriately; do not treat a missing LLM as proof that content is safe.
6. The API binds to `127.0.0.1` and is intended for local development. CORS is permissive for local extension development; restrict it before any network deployment.
7. No claim of complete detection is made. Test using synthetic data only.

## Windows setup

Install:
- Python 3.10 or newer (Python 3.11 recommended)
- Tesseract OCR (needed for scanned PDFs and images)
- Ollama (optional, for contextual detection)

Open PowerShell in this project folder:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e .
python -m spacy download en_core_web_sm
```

If PowerShell blocks activation, run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

For local contextual detection:
```powershell
ollama pull gemma2:2b
```

If Tesseract is not automatically found, add its install directory to Windows PATH and reopen the terminal. The existing SecurePDF OCR module uses the Tesseract executable through `pytesseract`.

## Start the API

```powershell
uvicorn securepdf.api:app --host 127.0.0.1 --port 8000
```

Health check:
- http://127.0.0.1:8000/health
- API docs: http://127.0.0.1:8000/docs

Text scan example (PowerShell):
```powershell
$body = @{ text = "Contact me at demo@example.com. PAN-like value ABCDE1234F"; use_ollama = $false } | ConvertTo-Json
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/scan/text -Method Post -ContentType "application/json" -Body $body
```

File scan:
```powershell
curl.exe -X POST "http://127.0.0.1:8000/api/v1/scan/file?use_ollama=false" -F "file=@.\sample.pdf"
```

## Load the Chrome extension

1. Start the FastAPI backend first.
2. Open `chrome://extensions`.
3. Enable **Developer mode**.
4. Select **Load unpacked**.
5. Select the `browser-extension` folder inside this project.
6. Open ChatGPT and test with synthetic text, for example: `My email is demo@example.com and PAN-like value ABCDE1234F`.

The extension blocks or prompts for confirmation based on the API decision. If the API is unavailable, the extension stops the submission rather than silently sending the prompt.

## API endpoints

| Endpoint | Purpose |
|---|---|
| `GET /health` | API and Ollama status |
| `POST /api/v1/scan/text` | Scan a text prompt |
| `POST /api/v1/scan/file` | Extract and scan a supported file |

## Suggested next development steps

1. Add secure user authentication and policy configuration.
2. Add file-type-specific sanitization and safe export for DOCX/XLSX/images.
3. Add reliable PDF redaction export endpoint and verify that hidden text cannot be recovered.
4. Add a browser attachment interception flow and explicit file-size/type safeguards.
5. Add tests for precision, recall, false positives, false negatives, bypass attempts, and latency.
6. Replace permissive development CORS with the exact extension origin and add audit storage.

## Attribution

The original SecurePDF source code and its existing modules are retained under the repository's MIT License. Review `LICENSE` before redistribution and preserve the copyright/license notices. LeakScopeAI additions are documented separately in this file.

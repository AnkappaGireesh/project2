# LeakScopeAI adaptation changes

- Added `src/securepdf/api.py`: FastAPI health, text-scan and file-scan endpoints.
- Added Indian format-oriented regex recognizers in the API layer.
- Added `browser-extension/`: minimal Manifest V3 ChatGPT prompt scanning extension.
- Updated `pyproject.toml` with FastAPI, Uvicorn, multipart, DOCX and XLSX dependencies.
- Added `LEAKSCOPEAI_README.md` with Windows setup, run and testing steps.
- Added helper tests under `tests/test_leakscope_api_helpers.py`.
- Preserved original SecurePDF source modules and MIT license notice.

The new API currently scans extracted file content. It does not yet create sanitized DOCX/XLSX/image files. The extension only targets ChatGPT and may need maintenance if its DOM changes.

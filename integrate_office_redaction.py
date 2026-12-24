from pathlib import Path

path = Path("src/securepdf/api.py")
source = path.read_text(encoding="utf-8")

# 1. Add the Office redaction import.
import_marker = "from securepdf.pdf.models import PageContent, TextSpan"

office_import = (
    "from securepdf.office_redaction import redact_docx, redact_xlsx"
)

if office_import not in source:
    if import_marker not in source:
        raise SystemExit("PDF models import not found. No changes made.")
    source = source.replace(
        import_marker,
        import_marker + "\n" + office_import,
        1,
    )

# 2. Replace the duplicate PDF blocks with one strict PDF + Office block.
start_marker = "    # PDF redaction response defaults"
end_marker = "    # Save scan metadata in SQLite"

start = source.find(start_marker, source.find("async def scan_file"))
end = source.find(end_marker, start)

if start == -1 or end == -1 or end <= start:
    raise SystemExit("Could not locate redaction section. No changes made.")

replacement = '''    # PDF redaction response defaults
    pdf_redaction_status = "not_applicable"
    redacted_pdf_base64 = None
    pdf_redaction_applied = []
    pdf_redaction_skipped = []

    # Office redaction response defaults
    office_redaction_status = "not_applicable"
    redacted_office_base64 = None
    redacted_office_filename = None
    office_redaction_applied = []
    office_redaction_skipped = []

    # PDF redaction: expose output only when the strict safety gate passes.
    if extension == ".pdf" and findings:
        try:
            (
                redacted_bytes,
                pdf_redaction_applied,
                pdf_redaction_skipped,
            ) = _auto_redact_pdf(raw)

            if pdf_redaction_skipped or not pdf_redaction_applied:
                pdf_redaction_status = "incomplete"
                redacted_pdf_base64 = None
            else:
                pdf_redaction_status = "verified"
                redacted_pdf_base64 = base64.b64encode(
                    redacted_bytes
                ).decode("ascii")

        except Exception as exc:
            raise HTTPException(
                status_code=422,
                detail=(
                    "PDF redaction failed. "
                    f"The original file was not modified: {exc}"
                ),
            ) from exc

    # DOCX/XLSX redaction: use the same strict safety gate.
    if extension in {".docx", ".xlsx"} and findings:
        try:
            redaction_function = (
                redact_docx if extension == ".docx" else redact_xlsx
            )

            (
                redacted_bytes,
                office_redaction_applied,
                office_redaction_skipped,
                verified,
            ) = redaction_function(raw, findings_json)

            if (
                verified
                and office_redaction_applied
                and not office_redaction_skipped
            ):
                office_redaction_status = "verified"
                redacted_office_base64 = base64.b64encode(
                    redacted_bytes
                ).decode("ascii")

                original_path = Path(filename)
                redacted_office_filename = (
                    f"{original_path.stem}_redacted{extension}"
                )
            else:
                office_redaction_status = "incomplete"
                redacted_office_base64 = None
                redacted_office_filename = None

        except Exception as exc:
            raise HTTPException(
                status_code=422,
                detail=(
                    "Office redaction failed. "
                    f"The original file was not modified: {exc}"
                ),
            ) from exc

'''

source = source[:start] + replacement + source[end:]

# 3. Add Office fields to the API response.
response_marker = '''        "pdf_redaction_skipped": pdf_redaction_skipped,

        "note": ('''

response_replacement = '''        "pdf_redaction_skipped": pdf_redaction_skipped,

        "office_redaction_status": office_redaction_status,
        "office_redaction_applied": office_redaction_applied,
        "office_redaction_skipped": office_redaction_skipped,
        "redacted_office_filename": redacted_office_filename,
        "redacted_office_base64": redacted_office_base64,

        "note": ('''

if response_marker not in source:
    raise SystemExit("API response marker not found. No changes made.")

source = source.replace(response_marker, response_replacement, 1)

# 4. Update the response note.
old_note = '''            "Supported PDF findings are automatically redacted into "
            "a separate output when verification succeeds. "
            "The original uploaded file is not modified. "
            "Other file formats are scanned but not rewritten. "
            "PDFs containing unsupported findings or pages requiring "
            "OCR redaction are marked incomplete."'''

new_note = '''            "Supported PDF, DOCX, and XLSX findings are redacted into "
            "separate outputs only when verification succeeds. "
            "The original uploaded file is never modified. "
            "Unsupported findings or incomplete redaction require manual review. "
            "Other file formats are scanned but not rewritten."'''

if old_note not in source:
    raise SystemExit("API note text not found. No changes made.")

source = source.replace(old_note, new_note, 1)

# Save only after all expected sections have been found.
backup = Path("src/securepdf/api.py.office_backup")
if not backup.exists():
    backup.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")

path.write_text(source, encoding="utf-8")

print("API integration completed.")
print("Backup:", backup)

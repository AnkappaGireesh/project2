import base64
import io
import os
from pathlib import Path

import fitz
from docx import Document
from openpyxl import Workbook, load_workbook
from fastapi.testclient import TestClient
from securepdf.api import app

client = TestClient(app)

TEST_EMAIL = "leakscope.audit@example.com"
TEST_DIR = Path("audit_test_files")
TEST_DIR.mkdir(exist_ok=True)

results = []

def report(name, passed, details):
    status = "PASS" if passed else "FAIL"
    results.append((name, passed))
    print(f"\n[{status}] {name}")
    print(details)

# --------------------------------------------------
# 1. Create synthetic PDF
# --------------------------------------------------
pdf_path = TEST_DIR / "audit_test.pdf"

pdf = fitz.open()
page = pdf.new_page()
page.insert_text(
    (72, 100),
    f"Confidential audit document. Contact {TEST_EMAIL} for details."
)
pdf.save(pdf_path)
pdf.close()

pdf_original = pdf_path.read_bytes()

# --------------------------------------------------
# 2. Create synthetic DOCX
# --------------------------------------------------
docx_path = TEST_DIR / "audit_test.docx"

doc = Document()
doc.add_heading("LeakScopeAI Audit Test", level=1)
doc.add_paragraph(
    f"Confidential document. Contact {TEST_EMAIL} for details."
)
doc.save(docx_path)

docx_original = docx_path.read_bytes()

# --------------------------------------------------
# 3. Create synthetic XLSX
# --------------------------------------------------
xlsx_path = TEST_DIR / "audit_test.xlsx"

wb = Workbook()
ws = wb.active
ws["A1"] = "LeakScopeAI Audit Test"
ws["A2"] = f"Contact {TEST_EMAIL} for details."
wb.save(xlsx_path)
wb.close()

xlsx_original = xlsx_path.read_bytes()

# --------------------------------------------------
# Helper: call file scan API
# --------------------------------------------------
def scan_file(path, content_type):
    with path.open("rb") as file_handle:
        response = client.post(
            "/api/v1/scan/file",
            params={
                "use_ollama": "false",
                "source": "document_redaction_audit"
            },
            files={
                "file": (
                    path.name,
                    file_handle.read(),
                    content_type
                )
            }
        )

    print("HTTP status:", response.status_code)

    if response.status_code != 200:
        print("API error:", response.text)
        return None

    return response.json()

# --------------------------------------------------
# PDF verification
# --------------------------------------------------
print("\n========== PDF TEST ==========")

result = scan_file(pdf_path, "application/pdf")

if result:
    print("Decision:", result.get("decision"))
    print("Redaction status:", result.get("pdf_redaction_status"))
    print("Applied:", result.get("pdf_redaction_applied"))
    print("Skipped:", result.get("pdf_redaction_skipped"))

    encoded = result.get("redacted_pdf_base64")

    if encoded and result.get("pdf_redaction_status") == "verified":
        output = base64.b64decode(encoded)
        output_path = TEST_DIR / "audit_test_redacted.pdf"
        output_path.write_bytes(output)

        check = fitz.open(stream=output, filetype="pdf")
        extracted = "\n".join(p.get_text() for p in check)
        check.close()

        report(
            "PDF sensitive text removed",
            TEST_EMAIL.casefold() not in extracted.casefold(),
            f"Output file: {output_path}"
        )
    else:
        report(
            "PDF redaction output",
            False,
            "No verified redacted PDF was returned."
        )

    report(
        "PDF original unchanged",
        pdf_path.read_bytes() == pdf_original,
        "Original file integrity check."
    )

# --------------------------------------------------
# DOCX verification
# --------------------------------------------------
print("\n========== DOCX TEST ==========")

result = scan_file(
    docx_path,
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
)

if result:
    print("Decision:", result.get("decision"))
    print("Redaction status:", result.get("office_redaction_status"))
    print("Applied:", result.get("office_redaction_applied"))
    print("Skipped:", result.get("office_redaction_skipped"))

    encoded = result.get("redacted_office_base64")

    if encoded and result.get("office_redaction_status") == "verified":
        output = base64.b64decode(encoded)
        output_path = TEST_DIR / result.get(
            "redacted_office_filename", "audit_test_redacted.docx"
        )
        output_path.write_bytes(output)

        check = Document(io.BytesIO(output))
        extracted = "\n".join(p.text for p in check.paragraphs)

        report(
            "DOCX sensitive text removed",
            TEST_EMAIL.casefold() not in extracted.casefold(),
            f"Output file: {output_path}"
        )
    else:
        report(
            "DOCX redaction output",
            False,
            "No verified redacted DOCX was returned."
        )

    report(
        "DOCX original unchanged",
        docx_path.read_bytes() == docx_original,
        "Original file integrity check."
    )

# --------------------------------------------------
# XLSX verification
# --------------------------------------------------
print("\n========== XLSX TEST ==========")

result = scan_file(
    xlsx_path,
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
)

if result:
    print("Decision:", result.get("decision"))
    print("Redaction status:", result.get("office_redaction_status"))
    print("Applied:", result.get("office_redaction_applied"))
    print("Skipped:", result.get("office_redaction_skipped"))

    encoded = result.get("redacted_office_base64")

    if encoded and result.get("office_redaction_status") == "verified":
        output = base64.b64decode(encoded)
        output_path = TEST_DIR / result.get(
            "redacted_office_filename", "audit_test_redacted.xlsx"
        )
        output_path.write_bytes(output)

        check = load_workbook(
            io.BytesIO(output),
            read_only=True,
            data_only=False
        )

        extracted = "\n".join(
            str(cell.value)
            for sheet in check.worksheets
            for row in sheet.iter_rows()
            for cell in row
            if cell.value is not None
        )
        check.close()

        report(
            "XLSX sensitive text removed",
            TEST_EMAIL.casefold() not in extracted.casefold(),
            f"Output file: {output_path}"
        )
    else:
        report(
            "XLSX redaction output",
            False,
            "No verified redacted XLSX was returned."
        )

    report(
        "XLSX original unchanged",
        xlsx_path.read_bytes() == xlsx_original,
        "Original file integrity check."
    )

# --------------------------------------------------
# Final summary
# --------------------------------------------------
print("\n========== FINAL SUMMARY ==========")

for name, passed in results:
    print(("PASS" if passed else "FAIL") + " - " + name)

print(
    f"\nPassed: {sum(p for _, p in results)}"
    f" / {len(results)}"
)
print("Test files saved in:", TEST_DIR.resolve())

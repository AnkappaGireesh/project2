from io import BytesIO
from docx import Document
from openpyxl import Workbook

from securepdf.security import validate_file_content

# Generate a realistic DOCX document.
doc = Document()
doc.add_heading("LeakScopeAI Security Audit", 0)
doc.add_paragraph(
    "This is a realistic document validation test. "
    "It contains ordinary business and audit information."
)
doc.add_paragraph("Document reference: LS-AUDIT-2026-001")

doc_buffer = BytesIO()
doc.save(doc_buffer)
docx_bytes = doc_buffer.getvalue()

# Generate a realistic XLSX workbook.
wb = Workbook()
ws = wb.active
ws.title = "Audit Records"
ws.append(["Reference", "Description", "Status"])
ws.append(["LS-001", "Document validation", "Completed"])
ws.append(["LS-002", "Archive security", "Under review"])

xlsx_buffer = BytesIO()
wb.save(xlsx_buffer)
xlsx_bytes = xlsx_buffer.getvalue()

tests = [
    ("Normal DOCX", "audit.docx", docx_bytes),
    ("Normal XLSX", "audit.xlsx", xlsx_bytes),
]

for label, filename, content in tests:
    try:
        result = validate_file_content(
            filename,
            content,
            max_bytes=15 * 1024 * 1024
        )
        print(f"{label}: PASS ({result})")
        print("File size:", len(content), "bytes")
    except Exception as exc:
        print(f"{label}: FAIL ({type(exc).__name__}: {exc})")

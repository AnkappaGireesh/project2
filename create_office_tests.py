from docx import Document
from openpyxl import Workbook

# Create Word document
doc = Document()
doc.add_heading("LeakScopeAI DOCX Test", level=1)
doc.add_paragraph("Email: demo@example.com")
doc.add_paragraph("Mobile: 9876543210")
doc.add_paragraph("Medical Record Number: MRN12345678")
doc.add_paragraph("Synthetic test data only.")
doc.save("test_sensitive.docx")

# Create Excel workbook
wb = Workbook()
ws = wb.active
ws.title = "Security Test"
ws.append(["Type", "Synthetic Value"])
ws.append(["Email", "demo@example.com"])
ws.append(["Mobile", "9876543210"])
ws.append(["Medical Record Number", "MRN12345678"])
wb.save("test_sensitive.xlsx")

print("Created test_sensitive.docx")
print("Created test_sensitive.xlsx")
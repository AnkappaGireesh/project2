import pymupdf

doc = pymupdf.open()
page = doc.new_page()

text = """LeakScopeAI Complete Redaction Test

Email: demo@example.com
Mobile: 9876543210
Medical Record Number: MRN12345678

Synthetic test data only.
"""

page.insert_text((72, 100), text, fontsize=12)

doc.save("test_supported_only.pdf")
doc.close()

print("Created test_supported_only.pdf")

import pymupdf

doc = pymupdf.open("test_supported_only_redacted.pdf")
text = "\n".join(page.get_text() for page in doc)
doc.close()

for value in [
    "demo@example.com",
    "9876543210",
    "MRN12345678",
]:
    print(f"{value}: {'FOUND' if value in text else 'NOT FOUND'}")

print("\nRemaining text:")
print(text)

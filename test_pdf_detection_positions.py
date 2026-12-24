
import pymupdf
from securepdf.api import _run_detection

doc = pymupdf.open("test_sensitive.pdf")

for page_number, page in enumerate(doc, start=1):
    page_text = page.get_text("text")

    print(f"\n--- Page {page_number} ---")

    findings = _run_detection(
        page_text,
        use_ollama=False,
    )

    for finding in findings:
        rectangles = page.search_for(finding.text)

        print({
            "entity": finding.entity_type,
            "text": finding.text,
            "rectangles_found": len(rectangles),
            "positions": [tuple(rect) for rect in rectangles],
        })

doc.close()

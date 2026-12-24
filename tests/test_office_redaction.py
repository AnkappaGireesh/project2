from io import BytesIO
from unittest import result

from docx import Document
from openpyxl import Workbook, load_workbook

from securepdf.office_redaction import redact_docx, redact_xlsx


def _mrn_finding(text):
    value = "MRN12345678"
    start = text.index(value)

    return {
        "entity_type": "MRN",
        "text": value,
        "start": start,
        "end": start + len(value),
    }


def test_docx_mrn_is_redacted_and_verified():
    text = "Medical Record Number: MRN12345678"

    document = Document()
    document.add_paragraph(text)

    source = BytesIO()
    document.save(source)

    output, applied, skipped, verified = redact_docx(
        source.getvalue(),
        [_mrn_finding(text)],
    )

    assert verified is True
    assert output is not None
    assert len(applied) == 1
    assert skipped == []

    # with Document(BytesIO(output)) as result:
    #     result_text = "\n".join(p.text for p in result.paragraphs)
    result = Document(BytesIO(output))
    result_text = "\n".join(p.text for p in result.paragraphs)

    assert "MRN12345678" not in result_text
    assert "[REDACTED_MRN]" in result_text


def test_xlsx_mrn_is_redacted_and_verified():
    text = "Medical Record Number: MRN12345678"

    workbook = Workbook()
    workbook.active["A1"] = text

    source = BytesIO()
    workbook.save(source)

    output, applied, skipped, verified = redact_xlsx(
        source.getvalue(),
        [_mrn_finding(text)],
    )

    assert verified is True
    assert output is not None
    assert len(applied) == 1
    assert skipped == []

    result = load_workbook(BytesIO(output), data_only=False)
    result_text = result.active["A1"].value
    result.close()

    assert "MRN12345678" not in result_text
    assert "[REDACTED_MRN]" in result_text

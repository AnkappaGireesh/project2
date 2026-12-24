
"""Conservative DOCX/XLSX redaction with post-save verification.

The module redacts only explicitly approved entity types. It never overwrites
the uploaded file. Formatting is retained at the paragraph/run and cell level
where possible.
"""

from __future__ import annotations

from io import BytesIO
from typing import Any

from docx import Document
from openpyxl import load_workbook


OFFICE_AUTO_REDACT_TYPES = {
    "EMAIL_ADDRESS",
    "INDIAN_PHONE",
    "PHONE_NUMBER",
    "MRN",
    "MEDICAL_RECORD_NUMBER",
    "PAN_LIKE",
    "AADHAAR_LIKE",
    "CREDIT_CARD",
    "PASSWORD",
    "API_KEY",
    "AWS_ACCESS_KEY",
}


def _placeholder(entity_type: str) -> str:
    return f"[REDACTED_{entity_type}]"


def _finding_value(finding: dict[str, Any], key: str, default: Any = None):
    return finding.get(key, default)


# ---------------------------------------------------------------------
# DOCX extraction and position mapping
# ---------------------------------------------------------------------

def _docx_text_and_segments(doc):
    """Return extracted text and mappings from text offsets to paragraphs."""
    lines: list[str] = []
    segments: list[dict[str, Any]] = []

    def add_paragraph_line(paragraph, prefix: str = ""):
        text = paragraph.text or ""
        line_index = len(lines)
        lines.append(prefix + text)

        if text:
            segments.append({
                "start": None,  # Filled after all lines are joined.
                "end": None,
                "paragraph": paragraph,
                "local_start": 0,
                "local_end": len(text),
                "line_index": line_index,
                "line_offset": len(prefix),
            })

    # Main document paragraphs.
    for paragraph in doc.paragraphs:
        add_paragraph_line(paragraph)

    # Table rows, with cells separated by " | ".
    for table in doc.tables:
        for row in table.rows:
            row_cells = []
            row_segments = []

            for cell in row.cells:
                cell_text = cell.text or ""
                cell_offset = sum(len(value) for value in row_cells)
                if row_cells:
                    cell_offset += 3 * (len(row_cells))

                row_cells.append(cell_text)

                # cell.text joins its paragraphs with newline characters.
                local_offset = 0
                for paragraph_index, paragraph in enumerate(cell.paragraphs):
                    paragraph_text = paragraph.text or ""
                    if paragraph_text:
                        row_segments.append({
                            "paragraph": paragraph,
                            "local_start": 0,
                            "local_end": len(paragraph_text),
                            "cell_offset": cell_offset + local_offset,
                        })
                    local_offset += len(paragraph_text)
                    if paragraph_index < len(cell.paragraphs) - 1:
                        local_offset += 1

            line_index = len(lines)
            lines.append(" | ".join(row_cells))

            for segment in row_segments:
                segments.append({
                    "start": None,
                    "end": None,
                    "paragraph": segment["paragraph"],
                    "local_start": segment["local_start"],
                    "local_end": segment["local_end"],
                    "line_index": line_index,
                    "line_offset": segment["cell_offset"],
                })

    full_text = "\n".join(lines)

    # Convert line-relative offsets into full-document offsets.
    line_starts = []
    position = 0
    for line in lines:
        line_starts.append(position)
        position += len(line) + 1

    for segment in segments:
        start = (
            line_starts[segment["line_index"]]
            + segment["line_offset"]
        )
        segment["start"] = start
        segment["end"] = start + (
            segment["local_end"] - segment["local_start"]
        )

    return full_text, segments


def _replace_paragraph_range(paragraph, start: int, end: int, replacement: str):
    """Replace a paragraph character range while retaining run formatting."""
    if start < 0 or end <= start:
        return False

    runs = paragraph.runs
    positions = []
    cursor = 0

    for run in runs:
        run_start = cursor
        cursor += len(run.text)
        positions.append((run_start, cursor))

    start_run_index = None
    end_run_index = None

    for index, (run_start, run_end) in enumerate(positions):
        if run_start <= start < run_end:
            start_run_index = index
        if run_start < end <= run_end:
            end_run_index = index
            break

    if start_run_index is None or end_run_index is None:
        return False

    first_run = runs[start_run_index]
    last_run = runs[end_run_index]

    first_start = positions[start_run_index][0]
    last_start = positions[end_run_index][0]
    last_end = positions[end_run_index][1]

    prefix = first_run.text[:start - first_start]
    suffix = last_run.text[end - last_start:]

    if start_run_index == end_run_index:
        first_run.text = prefix + replacement + suffix
    else:
        first_run.text = prefix + replacement
        for index in range(start_run_index + 1, end_run_index):
            runs[index].text = ""
        last_run.text = suffix

    return True


def redact_docx(
    raw: bytes,
    findings: list[dict[str, Any]],
) -> tuple[bytes, list[dict], list[dict], bool]:
    """Redact supported findings in a DOCX file.

    Returns:
        output_bytes, applied_findings, skipped_findings, verified
    """
    doc = Document(BytesIO(raw))
    extracted_text, segments = _docx_text_and_segments(doc)

    applied: list[dict] = []
    skipped: list[dict] = []
    replacements: dict[int, list[tuple[int, int, str]]] = {}

    for finding in findings:
        entity_type = _finding_value(finding, "entity_type", "UNKNOWN")
        start = _finding_value(finding, "start")
        end = _finding_value(finding, "end")
        original_text = _finding_value(finding, "text", "")

        if entity_type not in OFFICE_AUTO_REDACT_TYPES:
            skipped.append({
                "entity_type": entity_type,
                "text": original_text,
                "reason": "Entity type is not approved for automatic Office redaction",
            })
            continue

        if not isinstance(start, int) or not isinstance(end, int) or end <= start:
            skipped.append({
                "entity_type": entity_type,
                "text": original_text,
                "reason": "Finding has invalid text offsets",
            })
            continue

        matched_segments = []
        for segment in segments:
            overlap_start = max(start, segment["start"])
            overlap_end = min(end, segment["end"])

            if overlap_start < overlap_end:
                local_start = (
                    segment["local_start"]
                    + overlap_start - segment["start"]
                )
                local_end = (
                    segment["local_start"]
                    + overlap_end - segment["start"]
                )
                matched_segments.append((
                    segment["paragraph"],
                    local_start,
                    local_end,
                ))

        if not matched_segments:
            skipped.append({
                "entity_type": entity_type,
                "text": original_text,
                "reason": "Finding could not be mapped to a DOCX paragraph",
            })
            continue

        for paragraph, local_start, local_end in matched_segments:
            key = id(paragraph)
            replacements.setdefault(key, []).append((
                paragraph,
                local_start,
                local_end,
                _placeholder(entity_type),
            ))

        applied.append({
            "entity_type": entity_type,
            "text": original_text,
            "reason": "Mapped to DOCX paragraph",
        })

    # Replace from right to left so earlier offsets remain valid.
    for items in replacements.values():
        items.sort(key=lambda item: item[1], reverse=True)
        for paragraph, start, end, replacement in items:
            if not _replace_paragraph_range(
                paragraph, start, end, replacement
            ):
                skipped.append({
                    "reason": "Could not safely replace text across DOCX runs",
                    "start": start,
                    "end": end,
                })

    output = BytesIO()
    doc.save(output)
    output_bytes = output.getvalue()

    # Reopen and independently verify that each redacted value is absent.
    verified = True
    try:
        check_doc = Document(BytesIO(output_bytes))
        check_text, _ = _docx_text_and_segments(check_doc)
        normalized_check = " ".join(check_text.split()).casefold()

        for item in applied:
            value = item.get("text")
            if not value:
                continue
            normalized_val = " ".join(str(value).split()).casefold()
            if value in check_text or (normalized_val and normalized_val in normalized_check):
                verified = False
                break
    except Exception:
        verified = False

    if skipped:
        verified = False

    if not verified:
        return None, applied, skipped, False

    return output_bytes, applied, skipped, True


# ---------------------------------------------------------------------
# XLSX extraction and position mapping
# ---------------------------------------------------------------------

def _xlsx_text_and_segments(source_workbook, target_workbook):
    """Mirror the API's data_only=True extraction and map offsets to editable cells."""
    lines: list[str] = []
    segments: list[dict[str, Any]] = []

    for source_sheet in source_workbook.worksheets:
        target_sheet = target_workbook[source_sheet.title]

        for row in source_sheet.iter_rows():
            line_parts = []
            line_segments = []
            cursor = 0

            for source_cell in row:
                value = source_cell.value

                # Match _extract_upload: exclude None, but retain empty strings.
                if value is None:
                    continue

                text_value = str(value)

                if line_parts:
                    cursor += 3  # " | "

                start = cursor
                end = start + len(text_value)

                target_cell = target_sheet.cell(
                    row=source_cell.row,
                    column=source_cell.column,
                )

                line_parts.append(text_value)
                line_segments.append({
                    "cell": target_cell,
                    "local_start": 0,
                    "local_end": len(text_value),
                    "line_offset": start,
                })
                cursor = end

            if not line_parts:
                continue

            line_index = len(lines)
            lines.append(" | ".join(line_parts))

            for segment in line_segments:
                segments.append({
                    **segment,
                    "line_index": line_index,
                    "start": None,
                    "end": None,
                })

    full_text = "\n".join(lines)

    line_starts = []
    position = 0
    for line in lines:
        line_starts.append(position)
        position += len(line) + 1

    for segment in segments:
        start = (
            line_starts[segment["line_index"]]
            + segment["line_offset"]
        )
        segment["start"] = start
        segment["end"] = start + (
            segment["local_end"] - segment["local_start"]
        )

    return full_text, segments


def redact_xlsx(
    raw: bytes,
    findings: list[dict[str, Any]],
) -> tuple[bytes, list[dict], list[dict], bool]:
    """Redact supported findings in XLSX cell values.

    Formula cells are not modified. If a finding maps to a formula cell,
    it is skipped rather than changing the formula.
    """
    # Editable workbook preserves formulas. A separate read-only workbook
    # mirrors the API's data_only=True extraction for exact offset mapping.
    workbook = load_workbook(
        BytesIO(raw),
        read_only=False,
        data_only=False,
    )
    source_workbook = load_workbook(
        BytesIO(raw),
        read_only=True,
        data_only=True,
    )

    try:
        extracted_text, segments = _xlsx_text_and_segments(
            source_workbook,
            workbook,
        )
    finally:
        source_workbook.close()

    applied: list[dict] = []
    skipped: list[dict] = []
    replacements: dict[tuple[str, str], list[tuple[int, int, str]]] = {}

    for finding in findings:
        entity_type = _finding_value(finding, "entity_type", "UNKNOWN")
        start = _finding_value(finding, "start")
        end = _finding_value(finding, "end")
        original_text = _finding_value(finding, "text", "")

        if entity_type not in OFFICE_AUTO_REDACT_TYPES:
            skipped.append({
                "entity_type": entity_type,
                "text": original_text,
                "reason": "Entity type is not approved for automatic Office redaction",
            })
            continue

        if not isinstance(start, int) or not isinstance(end, int) or end <= start:
            skipped.append({
                "entity_type": entity_type,
                "text": original_text,
                "reason": "Finding has invalid text offsets",
            })
            continue

        matched = []
        for segment in segments:
            overlap_start = max(start, segment["start"])
            overlap_end = min(end, segment["end"])

            if overlap_start < overlap_end:
                cell = segment["cell"]

                if cell.data_type == "f":
                    skipped.append({
                        "entity_type": entity_type,
                        "text": original_text,
                        "location": f"{cell.parent.title}!{cell.coordinate}",
                        "reason": "Formula cells are not modified automatically",
                    })
                    matched = []
                    break

                local_start = (
                    segment["local_start"]
                    + overlap_start - segment["start"]
                )
                local_end = (
                    segment["local_start"]
                    + overlap_end - segment["start"]
                )
                matched.append((cell, local_start, local_end))

        if not matched:
            if not any(
                item.get("text") == original_text
                and item.get("entity_type") == entity_type
                for item in skipped
            ):
                skipped.append({
                    "entity_type": entity_type,
                    "text": original_text,
                    "reason": "Finding could not be mapped to an XLSX cell",
                })
            continue

        for cell, local_start, local_end in matched:
            key = (cell.parent.title, cell.coordinate)
            replacements.setdefault(key, []).append((
                local_start,
                local_end,
                _placeholder(entity_type),
            ))

        applied.append({
            "entity_type": entity_type,
            "text": original_text,
            "reason": "Mapped to XLSX cell",
        })

    for (sheet_name, coordinate), ranges in replacements.items():
        cell = workbook[sheet_name][coordinate]
        value = str(cell.value)

        for start, end, replacement in sorted(
            ranges, key=lambda item: item[0], reverse=True
        ):
            value = value[:start] + replacement + value[end:]

        cell.value = value

    output = BytesIO()
    workbook.save(output)
    output_bytes = output.getvalue()
    workbook.close()

    # Reopen the saved workbook and verify the redacted values are absent.
    verified = True
    try:
        check_workbook = load_workbook(
            BytesIO(output_bytes),
            read_only=True,
            data_only=False,
        )
        check_text, _ = _xlsx_text_and_segments(check_workbook, check_workbook)
        check_workbook.close()
        normalized_check = " ".join(check_text.split()).casefold()

        for item in applied:
            value = item.get("text")
            if not value:
                continue
            normalized_val = " ".join(str(value).split()).casefold()
            if value in check_text or (normalized_val and normalized_val in normalized_check):
                verified = False
                break
    except Exception:
        verified = False

    if skipped:
        verified = False

    if not verified:
        return None, applied, skipped, False

    return output_bytes, applied, skipped, True

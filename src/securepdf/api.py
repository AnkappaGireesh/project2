"""LeakScopeAI local security gateway built on SecurePDF's detection components.

Local-first API for prompt, PDF, image, and Office document scanning.
This is not a universal network proxy.
"""

from __future__ import annotations

import base64
from contextlib import asynccontextmanager
import io
import logging
from pathlib import Path
import re
import tempfile
from typing import Any

import cv2
from fastapi import Depends, FastAPI, File, HTTPException, Request, Response, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
import numpy as np
from PIL import Image
from pydantic import BaseModel, Field
import pymupdf

from securepdf.database import (
    dashboard_stats,
    get_policy,
    init_db,
    list_scan_events,
    save_policy,
    save_scan_event,
)
from securepdf.detection import detect
from securepdf.detection.financial_recognizers import luhn_checksum_valid
from securepdf.detection.merger import merge_detections
from securepdf.detection.models import Detection
from securepdf.office_redaction import redact_docx, redact_xlsx
from securepdf.pdf.models import PageContent, TextSpan
from securepdf.pdf.ocr import configure_tesseract, ocr_page_content
from securepdf.security import (
    FileValidationError,
    MAX_IMAGE_PIXELS,
    MAX_PDF_PAGES,
    SESSION_COOKIE_NAME,
    auth_manager,
    configure_safe_logging,
    require_policy_auth,
    sanitize_filename,
    validate_file_content,
)

log = logging.getLogger("securepdf.api")

# --------------------------------------------------
# Configuration
# --------------------------------------------------

MAX_FILE_BYTES = 15 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".tif",
    ".tiff",
    ".bmp",
    ".txt",
    ".docx",
    ".xlsx",
}

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp"}

# Entities commonly creating noise in general prose/documents.
NON_SENSITIVE_ENTITIES = {
    "ORGANIZATION",
    "DATE_TIME",
    "NRP",
}

# High-confidence structured/credential entities approved for automatic PDF redaction.
# Ambiguous NLP entities (e.g. PERSON, LOCATION) remain flagged for manual review.
PDF_AUTO_REDACT_TYPES = {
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

_PLACEHOLDER_SECRETS = frozenset({
    "changeme",
    "change_me",
    "your_password",
    "your_api_key",
    "placeholder",
    "redacted",
    "example",
    "null",
    "none",
    "********",
})


class RedactionVerificationError(RuntimeError):
    """Raised when post-redaction verification detects residual sensitive values."""


# --------------------------------------------------
# PDF Auto-Redaction (Native + OCR Scanned Pages)
# --------------------------------------------------

def _auto_redact_pdf(
    raw: bytes,
) -> tuple[bytes, list[dict[str, Any]], list[dict[str, Any]]]:
    """Create a separately redacted PDF without modifying original bytes.

    Supports native PDF text (PyMuPDF text search) and scanned/image-only
    pages (Tesseract OCR bounding boxes + pixel destruction).
    Unsupported or unlocated findings are reported in `skipped` for manual review.
    """
    document = pymupdf.open(stream=raw, filetype="pdf")
    if document.needs_pass:
        document.close()
        raise ValueError("Encrypted or password-protected PDFs cannot be processed automatically.")
    if len(document) > MAX_PDF_PAGES:
        total = len(document)
        document.close()
        raise ValueError(f"PDF page count ({total}) exceeds {MAX_PDF_PAGES}-page limit.")

    applied: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    try:
        for page_number, page in enumerate(document, start=1):
            native_text = page.get_text("text")
            is_ocr_page = not native_text.strip()

            if is_ocr_page:
                content = ocr_page_content(page)
                page_text = content.text
                spans = content.spans
                if not page_text.strip():
                    skipped.append({
                        "page": page_number,
                        "reason": "OCR returned no readable text",
                    })
                    continue
            else:
                page_text = native_text
                spans = []

            findings = _run_detection(page_text, use_ollama=False)
            page_has_redactions = False
            used_rectangles: set[tuple[float, float, float, float]] = set()

            for finding in findings:
                entity = finding.entity_type
                value = finding.text

                if entity not in PDF_AUTO_REDACT_TYPES:
                    skipped.append({
                        "page": page_number,
                        "entity": entity,
                        "text": value,
                        "reason": "Manual review required",
                    })
                    continue

                rectangles = []
                if is_ocr_page:
                    char_position = 0
                    for span in spans:
                        span_start = char_position
                        span_end = span_start + len(span.text)
                        char_position = span_end + 1
                        if span_end > finding.char_start and span_start < finding.char_end:
                            rect = pymupdf.Rect(span.bbox) & page.rect
                            if not rect.is_empty:
                                rectangles.append(rect)
                else:
                    rectangles = page.search_for(value)
                    if not rectangles and "\n" in value:
                        for part in value.splitlines():
                            token = part.strip()
                            if len(token) >= 4:
                                rectangles.extend(page.search_for(token))

                if not rectangles:
                    skipped.append({
                        "page": page_number,
                        "entity": entity,
                        "text": value,
                        "reason": "Text location could not be identified",
                    })
                    continue

                added_count = 0
                for rectangle in rectangles:
                    key = (
                        round(rectangle.x0, 2),
                        round(rectangle.y0, 2),
                        round(rectangle.x1, 2),
                        round(rectangle.y1, 2),
                    )
                    if key in used_rectangles:
                        continue
                    used_rectangles.add(key)
                    page.add_redact_annot(rectangle, fill=(0, 0, 0), cross_out=False)
                    added_count += 1

                if added_count:
                    page_has_redactions = True
                    applied.append({
                        "page": page_number,
                        "entity": entity,
                        "text": value,
                        "rectangles": added_count,
                        "source": "ocr" if is_ocr_page else "pdf",
                    })

            if page_has_redactions:
                page.apply_redactions(
                    images=pymupdf.PDF_REDACT_IMAGE_PIXELS,
                    graphics=pymupdf.PDF_REDACT_LINE_ART_NONE,
                    text=pymupdf.PDF_REDACT_TEXT_REMOVE,
                )

        if not applied:
            skipped.append({
                "reason": "No supported sensitive findings were redacted",
            })

        document.set_metadata({})
        output_bytes = document.tobytes(garbage=4, deflate=True)
    finally:
        document.close()

    # Independently verify that no applied sensitive strings remain extractable or OCR-readable.
    verification_doc = pymupdf.open(stream=output_bytes, filetype="pdf")
    try:
        verified_page_text = []
        for page in verification_doc:
            native_text = page.get_text("text")
            if native_text.strip():
                verified_page_text.append(native_text)
            else:
                content = ocr_page_content(page)
                verified_page_text.append(content.text)
        output_text = "\n".join(verified_page_text)
    finally:
        verification_doc.close()

    normalized_output = re.sub(r"\s+", " ", output_text).casefold()
    for item in applied:
        normalized_finding = re.sub(r"\s+", " ", item["text"]).casefold()
        if normalized_finding and normalized_finding in normalized_output:
            raise RedactionVerificationError(
                f"PDF redaction verification failed for {item['entity']}: sensitive text remains detectable"
            )

    return output_bytes, applied, skipped


# --------------------------------------------------
# FastAPI application
# --------------------------------------------------

@asynccontextmanager
async def _lifespan(_app: FastAPI):
    configure_safe_logging()
    init_db()
    yield


app = FastAPI(
    title="LeakScopeAI Local Security Gateway",
    version="0.7.0",
    description="Local-first prompt and attachment scanning API.",
    lifespan=_lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
    allow_origin_regex=r"^(chrome-extension://[a-p]{32}|https://chatgpt\.com)$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-API-Key"],
)


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response


# --------------------------------------------------
# Request & response models
# --------------------------------------------------

class TextScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=100_000)
    use_ollama: bool = True
    policy_threshold: int | None = Field(default=None, ge=1, le=100)
    source: str = Field(default="dashboard", max_length=40)


class PolicyUpdateRequest(BaseModel):
    warn_threshold: int = Field(ge=1, le=100)
    redact_threshold: int = Field(ge=1, le=100)
    block_threshold: int = Field(ge=1, le=100)
    fail_closed: bool = True
    ollama_enabled: bool = True
    category_actions: dict[str, str] = Field(default_factory=dict)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=128)


# --------------------------------------------------
# Face detection helper (presence only, no identity)
# --------------------------------------------------

def detect_faces(image_bytes: bytes) -> dict[str, Any]:
    """Detect human faces in an image (presence and count only, not identity)."""
    try:
        Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
        image = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        image_array = np.array(image)
        gray = cv2.cvtColor(image_array, cv2.COLOR_RGB2GRAY)

        cascade_path = cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
        face_detector = cv2.CascadeClassifier(cascade_path)
        if face_detector.empty():
            raise RuntimeError("Face detection model could not load")

        faces = face_detector.detectMultiScale(
            gray,
            scaleFactor=1.05,
            minNeighbors=3,
            minSize=(25, 25),
        )
        return {
            "face_detected": len(faces) > 0,
            "face_count": len(faces),
            "status": "success",
        }
    except Exception as exc:
        return {
            "face_detected": False,
            "face_count": 0,
            "status": "error",
            "message": str(exc),
        }


# --------------------------------------------------
# Text preparation (line-aware spans with exact char mapping)
# --------------------------------------------------

def _build_line_page_with_map(text: str) -> tuple[PageContent, list[tuple[int, int]]]:
    """Split text into line-level TextSpans so NER does not bleed across newlines,
    returning `(PageContent, [(orig_start, orig_end), ...])` for each span."""
    spans: list[TextSpan] = []
    orig_ranges: list[tuple[int, int]] = []
    pos = 0
    line_idx = 0

    for raw_line in text.splitlines(keepends=True):
        stripped = raw_line.rstrip("\r\n")
        line_len = len(stripped)
        if stripped:
            y0 = float(line_idx * 16)
            spans.append(
                TextSpan(
                    text=stripped,
                    bbox=(0.0, y0, max(1.0, float(line_len) * 6.0), y0 + 12.0),
                    page=0,
                    source="pdf",
                )
            )
            orig_ranges.append((pos, pos + line_len))
            line_idx += 1
        pos += len(raw_line)

    if not spans:
        spans = [TextSpan(text=text, bbox=(0.0, 0.0, 1.0, 1.0), page=0, source="pdf")]
        orig_ranges = [(0, len(text))]

    page = PageContent(
        page_number=0,
        width=1000.0,
        height=max(20.0, float(line_idx * 16 + 16)),
        spans=spans,
        source="pdf",
    )
    return page, orig_ranges


def _make_text_page(text: str) -> PageContent:
    """Create a PageContent for text detection (preserves single-line exact text)."""
    page, _ = _build_line_page_with_map(text)
    return page


def _map_page_detections_to_original(
    text: str,
    page: PageContent,
    orig_ranges: list[tuple[int, int]],
    detections: list[Detection],
) -> list[Detection]:
    """Remap detection offsets from `page.text` back to exact offsets in original `text`."""
    if page.text == text:
        return detections

    from securepdf.detection.span_mapping import build_span_offsets

    page_offsets = build_span_offsets(page)

    def to_orig(page_idx: int, is_end: bool) -> int:
        for i, (ps, pe) in enumerate(page_offsets):
            os_, oe_ = orig_ranges[i]
            if not is_end and ps <= page_idx < pe:
                return os_ + (page_idx - ps)
            if is_end and ps < page_idx <= pe:
                return os_ + (page_idx - ps)
            if page_idx <= ps:
                return os_
        return orig_ranges[-1][1]

    remapped: list[Detection] = []
    for d in detections:
        os_ = to_orig(d.char_start, is_end=False)
        oe_ = to_orig(d.char_end, is_end=True)
        if 0 <= os_ < oe_ <= len(text):
            remapped.append(
                Detection(
                    text=text[os_:oe_],
                    entity_type=d.entity_type,
                    page=d.page,
                    bbox=d.bbox,
                    char_start=os_,
                    char_end=oe_,
                    confidence=d.confidence,
                    source=d.source,
                    span_indices=d.span_indices,
                )
            )
    return remapped


# --------------------------------------------------
# Hybrid detection
# --------------------------------------------------

def _is_placeholder_secret(raw_value: str) -> bool:
    cleaned = raw_value.strip().strip("'\"").lower()
    if cleaned in _PLACEHOLDER_SECRETS or cleaned.startswith("[redacted"):
        return True
    if set(cleaned) <= {"*", "x", "."}:
        return True
    return False


def _run_detection(
    text: str,
    use_ollama: bool,
) -> list[Detection]:
    """Run Stage 1 (Presidio + custom recognizers), optional Stage 2 (Ollama),
    and high-precision LeakScopeAI format recognizers with clean overlap merging."""
    page, orig_ranges = _build_line_page_with_map(text)
    presidio_findings = detect([page], use_stage2=use_ollama)
    findings = _map_page_detections_to_original(text, page, orig_ranges, presidio_findings)

    # 1. Credit cards (Luhn-validated)
    regex_findings: list[Detection] = []
    for m in re.finditer(r"(?<![\d-])(?:\d[ -]?){13,19}(?![\d-])", text):
        raw_card = m.group(0).strip()
        if luhn_checksum_valid(raw_card):
            regex_findings.append(
                Detection(
                    text=raw_card,
                    entity_type="CREDIT_CARD",
                    page=0,
                    bbox=(0.0, 0.0, 1.0, 1.0),
                    char_start=m.start(),
                    char_end=m.start() + len(raw_card),
                    confidence=0.99,
                    source="regex",
                    span_indices=(0,),
                )
            )

    # 2. Format-based Indian & credential patterns (format checks only, not identity verification)
    patterns: list[tuple[str, str, float]] = [
        ("PAN_LIKE", r"(?<![A-Z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Z0-9])", 0.99),
        ("AADHAAR_LIKE", r"(?<![\d+-])([2-9]\d{3}(?:[ -]?\d{4}){2})(?![\d-])", 0.98),
        ("INDIAN_PHONE", r"(?<![\d-])(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?![\d-])", 0.99),
        (
            "PASSWORD",
            r"(?i)\b(?:password|passwd|pwd|passphrase|db_pass)\b\s*(?:is\s+|[:=]\s*)['\"]?([^\s'\",;]{3,})['\"]?",
            0.99,
        ),
        (
            "API_KEY",
            r"(?i)\b(?:api[\s_-]?key|secret[\s_-]?key|access[\s_-]?token|client[\s_-]?secret|auth[\s_-]?token)\b"
            r"\s*(?:is\s+|[:=]\s*)['\"]?([A-Za-z0-9_./-]{8,})['\"]?",
            0.99,
        ),
        (
            "API_KEY",
            r"\b(?:sk-(?:proj-|ant-|live-|test-|synth-)?[A-Za-z0-9_-]{16,}"
            r"|sk_(?:live|test|synth)_[A-Za-z0-9]{12,}"
            r"|gh[pousr]_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|AIza[0-9A-Za-z\-_]{35}"
            r"|xox[baprs]-[A-Za-z0-9-]{10,})\b",
            0.99,
        ),
        ("AWS_ACCESS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0.99),
        (
            "MEDICAL_RECORD_NUMBER",
           r"(?i)\b(?:MRN|MEDICAL\s+RECORD\s+NUMBER)\s*[:#-]?\s*(?:MRN[- ]?)?(?=[A-Z0-9]{6,12}\b)(?=[A-Z0-9]*\d)[A-Z0-9]{6,12}\b",
            0.99,
        ),
    ]

    for entity, pattern, confidence in patterns:
        for match in re.finditer(pattern, text):
            matched_text = match.group(0)
            if entity == "AADHAAR_LIKE":
                digits = re.sub(r"\D", "", matched_text)
                if len(set(digits)) == 1:
                    continue
                # Skip if overlapping a Luhn-valid credit card
                if any(
                    not (match.end() <= c.char_start or match.start() >= c.char_end)
                    for c in regex_findings
                ):
                    continue
            if entity == "INDIAN_PHONE":
                if any(
                    not (match.end() <= c.char_start or match.start() >= c.char_end)
                    for c in regex_findings
                ):
                    continue
            if entity in {"PASSWORD", "API_KEY"} and match.lastindex:
                if _is_placeholder_secret(match.group(1)):
                    continue

            regex_findings.append(
                Detection(
                    text=matched_text,
                    entity_type=entity,
                    page=0,
                    bbox=(0.0, 0.0, 1.0, 1.0),
                    char_start=match.start(),
                    char_end=match.end(),
                    confidence=confidence,
                    source="regex",
                    span_indices=(0,),
                )
            )

    # Deduplicate overlapping regex_findings cleanly (prefer longer / higher confidence)
    deduped_regex: list[Detection] = []
    for cand in sorted(regex_findings, key=lambda d: (d.confidence, d.char_end - d.char_start), reverse=True):
        if not any(not (cand.char_end <= ex.char_start or cand.char_start >= ex.char_end) for ex in deduped_regex):
            deduped_regex.append(cand)

    # Drop generic Presidio findings that overlap higher-specificity format/credential matches
    specific_types = {
        "CREDIT_CARD", "PAN_LIKE", "AADHAAR_LIKE", "INDIAN_PHONE",
        "API_KEY", "AWS_ACCESS_KEY", "PASSWORD", "MEDICAL_RECORD_NUMBER",
    }
    filtered_presidio: list[Detection] = []
    for det in findings:
        entity = det.entity_type.upper()
        if entity in NON_SENSITIVE_ENTITIES:
            continue
        if entity == "CREDIT_CARD" and not luhn_checksum_valid(det.text):
            continue
        if entity == "MRN":
            preceding = text[max(0, det.char_start - 40):det.char_start]
            if not re.search(r"(?i)\b(?:MRN|MEDICAL\s+RECORD\s+NUMBER)\s*[:#-]?\s*$", preceding):
                continue

        # If a specific regex match overlaps this generic Presidio match, let specific win.
        overlaps_specific = any(
            not (det.char_end <= sp.char_start or det.char_start >= sp.char_end)
            for sp in deduped_regex
            if sp.entity_type in specific_types
        )
        if overlaps_specific:
            continue

        # Also avoid generic PERSON falsely shadowing street LOCATION like "221B Baker Street"
        if entity == "PERSON":
            overlaps_location = any(
                other.entity_type.upper() == "LOCATION"
                and other.confidence >= det.confidence
                and not (det.char_end <= other.char_start or det.char_start >= other.char_end)
                for other in findings
            )
            if overlaps_location:
                continue

        filtered_presidio.append(det)

    combined = filtered_presidio + deduped_regex
    # Merge any remaining overlaps directly on a single full-text page so char_start/char_end stay in `text` space.
    full_page = PageContent(
        page_number=0,
        width=1000.0,
        height=20.0,
        spans=[TextSpan(text=text, bbox=(0.0, 0.0, 1.0, 1.0), page=0, source="pdf")],
        source="pdf",
    )
    return merge_detections(combined, [full_page])


# --------------------------------------------------
# Risk scoring & policy enforcement
# --------------------------------------------------

_DECISION_ORDER = {"ALLOW": 0, "WARN": 1, "REDACT": 2, "BLOCK": 3}

_ENTITY_WEIGHTS = {
    "CREDIT_CARD": 45,
    "IBAN_CODE": 40,
    "US_SSN": 45,
    "EMAIL_ADDRESS": 40,
    "PHONE_NUMBER": 40,
    "INDIAN_PHONE": 40,
    "PERSON": 15,
    "LOCATION": 20,
    "PAN": 40,
    "PAN_LIKE": 40,
    "AADHAAR": 45,
    "AADHAAR_LIKE": 45,
    "PASSWORD": 50,
    "API_KEY": 55,
    "AWS_ACCESS_KEY": 55,
    "MEDICAL": 40,
    "MRN": 40,
    "MEDICAL_RECORD_NUMBER": 40,
    "ICD10": 25,
    "MEDICAL_CONDITION": 25,
}


def _risk(findings: list[Detection], policy: dict[str, Any] | None = None) -> tuple[int, str]:
    """Compute risk score (0-100) and policy decision (`ALLOW`, `WARN`, `REDACT`, `BLOCK`)."""
    if not findings:
        return 0, "ALLOW"

    score = min(
        100,
        sum(_ENTITY_WEIGHTS.get(d.entity_type.upper(), 15) for d in findings),
    )

    warn_th = int((policy or {}).get("warn_threshold", 15))
    redact_th = int((policy or {}).get("redact_threshold", 40))
    block_th = int((policy or {}).get("block_threshold", 70))

    if score >= block_th:
        decision = "BLOCK"
    elif score >= redact_th:
        decision = "REDACT"
    elif score >= warn_th:
        decision = "WARN"
    else:
        decision = "ALLOW"

    overrides = (policy or {}).get("category_actions") or {}
    explicit_decisions = []
    for det in findings:
        action = str(overrides.get(det.entity_type.upper(), "DEFAULT")).upper()
        if action in _DECISION_ORDER:
            explicit_decisions.append(action)

    if explicit_decisions:
        strictest_override = max(explicit_decisions, key=lambda a: _DECISION_ORDER[a])
        if _DECISION_ORDER[strictest_override] > _DECISION_ORDER[decision]:
            decision = strictest_override

    return score, decision


# --------------------------------------------------
# Text sanitization
# --------------------------------------------------

def _sanitize(text: str, findings: list[Detection]) -> str:
    """Replace findings from right to left so earlier offsets remain valid."""
    ranges = sorted(
        {(d.char_start, d.char_end, d.entity_type) for d in findings},
        reverse=True,
    )
    result = text
    for start, end, entity_type in ranges:
        if 0 <= start < end <= len(result):
            result = result[:start] + f"[REDACTED_{entity_type}]" + result[end:]
    return result



def _is_txt_email_label_finding(text: str, finding: Detection) -> bool:
    """Identify Email field labels incorrectly classified as PERSON."""
    if finding.entity_type != "PERSON":
        return False

    start, end = finding.char_start, finding.char_end
    if not (0 <= start < end <= len(text)):
        return False

    detected = text[start:end]
    if detected != finding.text:
        return False

    if not re.fullmatch(r"Email(?:\s+\d+)?", detected, re.IGNORECASE):
        return False

    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)

    prefix = text[line_start:start]
    suffix = text[end:line_end]

    # Ordinary field label: Email: person@example.com
    if re.match(
        r"^\s*:\s*[^\s@]+@[^\s@]+\.[^\s@]+(?:\s|$)",
        suffix,
    ):
        return True

    # Table header: Department | Email
    # The following row contains an email address in the same column.
    if re.search(r"\|\s*$", prefix):
        next_line_start = line_end + 1
        next_line_end = text.find("\n", next_line_start)
        if next_line_end == -1:
            next_line_end = len(text)

        next_line = text[next_line_start:next_line_end]

        return bool(re.search(
            r"\|\s*[^\s@]+@[^\s@]+\.[^\s@]+\s*$",
            next_line,
        ))

    return False

#     """Identify only Email field labels incorrectly classified as PERSON."""
#     if finding.entity_type != "PERSON":
#         return False

#     start, end = finding.char_start, finding.char_end
#     if not (0 <= start < end <= len(text)):
#         return False

#     detected = text[start:end]
#     if detected != finding.text:
#         return False

#     if not re.fullmatch(r"Email(?:\s+\d+)?", detected, re.IGNORECASE):
#         return False

#     line_end = text.find("\n", end)
#     if line_end == -1:
#         line_end = len(text)

#     suffix = text[end:line_end]
#     return bool(re.match(
#         r"^\s*:\s*[^\s@]+@[^\s@]+\.[^\s@]+(?:\s|$)",
#         suffix,
#     ))


def _verified_txt_redaction(
    text: str,
    findings: list[Detection],
) -> tuple[str, str | None]:
    """Return sanitized TXT only after a clean second detection pass."""
    try:
        effective_findings = [
            finding for finding in findings
            if not _is_txt_email_label_finding(text, finding)
        ]
        sanitized = _sanitize(text, effective_findings)

        if not sanitized or sanitized == text:
            return "verification_failed", None

        # A generic "Email:" field label can be misclassified as PERSON
        # after its actual email value has been replaced. Neutralize only
        # this exact label pattern in the verification copy. The delivered
        # sanitized text remains unchanged.
        verification_text = re.sub(
            r"(?im)\bEmail(?:\s+\d+)?(?=\s*:\s*\[REDACTED_[A-Z0-9_]+\])",
            "field",
            sanitized,
        )

        remaining = _run_detection(verification_text, False)

        if not isinstance(remaining, list) or remaining:
            return "verification_failed", None

        encoded = base64.b64encode(
            sanitized.encode("utf-8")
        ).decode("ascii")

        return "verified", encoded
    except Exception:
        return "verification_failed", None


def _findings_json(findings: list[Detection]) -> list[dict[str, Any]]:
    return [
        {
            "text": detection.text,
            "entity_type": detection.entity_type,
            "confidence": round(detection.confidence, 3),
            "source": detection.source,
            "start": detection.char_start,
            "end": detection.char_end,
        }
        for detection in findings
    ]


# --------------------------------------------------
# Health, Auth, Policies & Dashboard endpoints
# --------------------------------------------------

@app.get("/health")
def health():
    from securepdf.detection.ollama_client import DEFAULT_MODEL, OllamaClient

    client = OllamaClient()
    policy = get_policy()
    return {
        "status": "ok",
        "service": "LeakScopeAI",
        "ollama_available": client.is_available(),
        "ollama_model": DEFAULT_MODEL,
        "auth_enabled": auth_manager.is_auth_enabled(),
        "fail_closed": policy["fail_closed"],
    }


@app.get("/api/v1/auth/status")
def auth_status(request: Request):
    enabled = auth_manager.is_auth_enabled()
    cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
    user = auth_manager.verify_session_token(cookie_tok)
    return {
        "auth_enabled": enabled,
        "authenticated": (not enabled) or (user is not None),
        "username": user or ("local-dev" if not enabled else None),
    }


@app.post("/api/v1/auth/login")
def auth_login(payload: LoginRequest, response: Response):
    if not auth_manager.is_auth_enabled():
        return {"authenticated": True, "username": "local-dev", "auth_enabled": False}
    if not auth_manager.verify_admin_credentials(payload.username, payload.password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")
    token = auth_manager.create_session(payload.username.strip())
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="strict",
        secure=False,
        max_age=28800,
        path="/",
    )
    return {"authenticated": True, "username": payload.username.strip(), "token": token, "auth_enabled": True}


@app.post("/api/v1/auth/logout")
def auth_logout(request: Request, response: Response):
    auth_manager.revoke_session(request.cookies.get(SESSION_COOKIE_NAME))
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


@app.get("/api/v1/policies")
def get_policies(_actor: str = Depends(require_policy_auth)):
    """Return active configurable risk thresholds and per-entity actions."""
    return get_policy()


@app.put("/api/v1/policies")
def update_policies(
    payload: PolicyUpdateRequest,
    _actor: str = Depends(require_policy_auth),
):
    """Update configurable risk thresholds and per-entity policy actions."""
    if not (payload.warn_threshold <= payload.redact_threshold <= payload.block_threshold):
        raise HTTPException(
            status_code=422,
            detail="Thresholds must satisfy warn_threshold <= redact_threshold <= block_threshold.",
        )
    allowed_actions = {"DEFAULT", "ALLOW", "WARN", "REDACT", "BLOCK"}
    clean_actions = {}
    for k, v in payload.category_actions.items():
        act = str(v).upper()
        if act not in allowed_actions:
            raise HTTPException(status_code=422, detail=f"Invalid policy action '{v}' for '{k}'.")
        clean_actions[str(k).upper()] = act

    return save_policy({
        "warn_threshold": payload.warn_threshold,
        "redact_threshold": payload.redact_threshold,
        "block_threshold": payload.block_threshold,
        "fail_closed": payload.fail_closed,
        "ollama_enabled": payload.ollama_enabled,
        "category_actions": clean_actions,
    })


@app.get("/api/v1/dashboard/stats")
def get_dashboard_stats(_actor: str = Depends(require_policy_auth)):
    """Return aggregate scan statistics and risk distribution for the dashboard."""
    return dashboard_stats()


@app.get("/api/v1/history")
def get_scan_history(limit: int = 50, _actor: str = Depends(require_policy_auth)):
    """Return recent safe scan metadata events (never raw prompts)."""
    safe_limit = max(1, min(limit, 500))
    return {"history": list_scan_events(limit=safe_limit)}


# --------------------------------------------------
# Text scanning endpoint
# --------------------------------------------------

@app.post("/api/v1/scan/text")
def scan_text(request: TextScanRequest, _actor: str = Depends(require_policy_auth)):
    policy = get_policy()
    use_ollama = bool(request.use_ollama and policy.get("ollama_enabled", True))

    try:
        findings = _run_detection(request.text, use_ollama)
    except Exception as exc:
        log.error("Detection engine failure: %s", type(exc).__name__)
        if policy.get("fail_closed", True):
            raise HTTPException(
                status_code=503,
                detail="Detection engine unavailable; fail-closed policy blocked submission.",
            ) from exc
        return {
            "decision": "WARN",
            "risk_score": 0,
            "findings": [],
            "sanitized_text": request.text,
            "message": "Detection degraded; fail-open warning issued.",
        }

    score, decision = _risk(findings, policy=policy)
    sanitized = _sanitize(request.text, findings)

    if (
        request.policy_threshold is not None
        and decision == "WARN"
        and score < request.policy_threshold
    ):
        decision = "ALLOW"

    findings_json = _findings_json(findings)
    save_scan_event(
        source=request.source,
        scan_type="text",
        risk_score=score,
        decision=decision,
        findings=findings_json,
    )

    return {
        "decision": decision,
        "risk_score": score,
        "findings": findings_json,
        "sanitized_text": sanitized,
        "message": "Review the findings before sending this content to an external AI service.",
    }


# --------------------------------------------------
# File extraction & scanning endpoint
# --------------------------------------------------

def _extract_upload(filename: str, raw: bytes) -> tuple[str, str]:
    safe_name = sanitize_filename(filename)
    try:
        ext = validate_file_content(safe_name, raw, max_bytes=MAX_FILE_BYTES)
    except FileValidationError as exc:
        msg = str(exc)
        code = 413 if "exceeds" in msg else (400 if "empty" in msg else 415)
        raise HTTPException(status_code=code, detail=msg) from exc

    if ext == ".txt":
        return raw.decode("utf-8", errors="replace"), "text"

    if ext == ".pdf":
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
            tmp.write(raw)
            tmp_path = tmp.name
        try:
            doc_probe = pymupdf.open(tmp_path)
            try:
                if doc_probe.needs_pass:
                    raise HTTPException(status_code=422, detail="Encrypted PDFs cannot be scanned.")
                if len(doc_probe) > MAX_PDF_PAGES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"PDF exceeds {MAX_PDF_PAGES}-page limit.",
                    )
            finally:
                doc_probe.close()

            from securepdf.pdf.pipeline import extract

            pages = extract(tmp_path)
            return "\n".join(page.text for page in pages), "pdf"
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"PDF extraction failed: {type(exc).__name__}") from exc
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    if ext in IMAGE_EXTENSIONS:
        try:
            import pytesseract

            configure_tesseract()
            Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
            with Image.open(io.BytesIO(raw)) as probe:
                probe.verify()
            with Image.open(io.BytesIO(raw)) as image:
                ocr_text = pytesseract.image_to_string(image)

            # Reconstruct email addresses split across OCR lines.
            ocr_text = re.sub(
                r"(?i)([A-Z0-9._%+-]+@[A-Z0-9.-]+)\s*[\r\n]+\s*[\"'‘’“”]?([A-Z]{2,24}\.[A-Z]{2,})",
                r"\1\2",
                ocr_text,
            )
            return ocr_text, "image_ocr"
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Image OCR failed: {type(exc).__name__}") from exc

    if ext == ".docx":
        try:
            from docx import Document

            doc = Document(io.BytesIO(raw))
            paragraphs = [paragraph.text for paragraph in doc.paragraphs]
            for table in doc.tables:
                paragraphs.extend(
                    " | ".join(cell.text for cell in row.cells)
                    for row in table.rows
                )
            return "\n".join(paragraphs), "docx_extraction"
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"DOCX extraction failed: {type(exc).__name__}") from exc

    if ext == ".xlsx":
        try:
            from openpyxl import load_workbook

            workbook = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
            lines = []
            try:
                for worksheet in workbook.worksheets:
                    for row in worksheet.iter_rows(values_only=True):
                        values = [str(value) for value in row if value is not None]
                        if values:
                            lines.append(" | ".join(values))
            finally:
                workbook.close()
            return "\n".join(lines), "xlsx_extraction"
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"XLSX extraction failed: {type(exc).__name__}") from exc

    raise HTTPException(status_code=415, detail="Unsupported file")


@app.post("/api/v1/scan/file")
async def scan_file(
    file: UploadFile = File(...),
    use_ollama: bool = True,
    source: str = "dashboard",
    _actor: str = Depends(require_policy_auth),
):
    raw = await file.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 15 MB limit.")

    filename = sanitize_filename(file.filename or "upload")
    extension = Path(filename).suffix.lower()

    extracted, source_type = _extract_upload(filename, raw)

    face_detection = None
    if extension in IMAGE_EXTENSIONS:
        face_detection = detect_faces(raw)

    if not extracted.strip():
        if extension not in IMAGE_EXTENSIONS:
            raise HTTPException(
                status_code=422,
                detail="No readable text found in the uploaded file.",
            )
        if face_detection is None or face_detection["status"] != "success":
            raise HTTPException(
                status_code=422,
                detail="No readable text or successful face detection.",
            )

    policy = get_policy()
    effective_ollama = bool(use_ollama and policy.get("ollama_enabled", True))

    findings: list[Detection] = []
    if extracted.strip():
        try:
            findings = _run_detection(extracted, effective_ollama)
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Detection engine unavailable: {type(exc).__name__}",
            ) from exc

    score, decision = _risk(findings, policy=policy)
    findings_json = _findings_json(findings)
    sanitized = _sanitize(extracted, findings)

    pdf_redaction_status = "not_applicable"
    redacted_pdf_base64 = None
    pdf_redaction_applied: list[dict[str, Any]] = []
    pdf_redaction_skipped: list[dict[str, Any]] = []

    office_redaction_status = "not_applicable"
    redacted_office_base64 = None
    redacted_office_filename = None
    office_redaction_applied: list[dict[str, Any]] = []
    office_redaction_skipped: list[dict[str, Any]] = []
    txt_redaction_status = "not_applicable"
    redacted_txt_base64 = None
    redacted_txt_filename = None


    image_redaction_status = "unavailable" if extension in IMAGE_EXTENSIONS else "not_applicable"

    if extension == ".pdf" and findings:
        try:
            redacted_bytes, pdf_redaction_applied, pdf_redaction_skipped = _auto_redact_pdf(raw)
            if pdf_redaction_skipped or not pdf_redaction_applied:
                pdf_redaction_status = "incomplete"
                redacted_pdf_base64 = None
            else:
                pdf_redaction_status = "verified"
                redacted_pdf_base64 = base64.b64encode(redacted_bytes).decode("ascii")
        except RedactionVerificationError:
            pdf_redaction_status = "verification_failed"
            redacted_pdf_base64 = None
        except Exception as exc:
            raise HTTPException(
                status_code=422,
                detail=f"PDF redaction failed. The original file was not modified: {exc}",
            ) from exc
      
    if extension in {".docx", ".xlsx"} and findings:
        try:
            # Exclude only the exact false-positive PERSON finding
            # for an Email field label followed by an email address.
            # Keep all original findings for risk scoring and reporting.
            office_findings = [
                finding
                for finding in findings
                if not _is_txt_email_label_finding(extracted, finding)
            ]

            office_findings_json = _findings_json(office_findings)

            redaction_function = (
                redact_docx if extension == ".docx" else redact_xlsx
            )

            (
                redacted_bytes,
                office_redaction_applied,
                office_redaction_skipped,
                verified,
            ) = redaction_function(raw, office_findings_json)

            if verified and office_redaction_applied and not office_redaction_skipped:
                office_redaction_status = "verified"
                redacted_office_base64 = base64.b64encode(
                    redacted_bytes
                ).decode("ascii")
                redacted_office_filename = (
                    f"{Path(filename).stem}_redacted{extension}"
                )
            else:
                office_redaction_status = (
                    "incomplete"
                    if office_redaction_skipped
                    else "verification_failed"
                )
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

    # if extension in {".docx", ".xlsx"} and findings:
    #     try:
    #         redaction_function = redact_docx if extension == ".docx" else redact_xlsx
    #         (
    #             redacted_bytes,
    #             office_redaction_applied,
    #             office_redaction_skipped,
    #             verified,
    #         ) = redaction_function(raw, findings_json)

    #         if verified and office_redaction_applied and not office_redaction_skipped:
    #             office_redaction_status = "verified"
    #             redacted_office_base64 = base64.b64encode(redacted_bytes).decode("ascii")
    #             redacted_office_filename = f"{Path(filename).stem}_redacted{extension}"
    #         else:
    #             office_redaction_status = "incomplete" if office_redaction_skipped else "verification_failed"
    #             redacted_office_base64 = None
    #             redacted_office_filename = None
    #     except Exception as exc:
    #         raise HTTPException(
    #             status_code=422,
    #             detail=f"Office redaction failed. The original file was not modified: {exc}",
    #         ) from exc

    if extension == ".txt" and findings:
        txt_redaction_status, redacted_txt_base64 = _verified_txt_redaction(
            extracted, findings
        )
        if txt_redaction_status == "verified":
            redacted_txt_filename = f"{Path(filename).stem}_redacted.txt"

    save_scan_event(
        source=source,
        scan_type=source_type,
        risk_score=score,
        decision=decision,
        findings=findings_json,
    )

    return {
        "filename": filename,
        "source_type": source_type,
        "decision": decision,
        "risk_score": score,
        "findings": findings_json,
        "sanitized_text": sanitized,
        "txt_redaction_status": txt_redaction_status,
        "redacted_txt_filename": redacted_txt_filename,
        "redacted_txt_base64": redacted_txt_base64,
        "face_detection": face_detection,
        "image_redaction_status": image_redaction_status,
        "pdf_redaction_status": pdf_redaction_status,
        "pdf_redaction_applied": pdf_redaction_applied,
        "redacted_pdf_base64": redacted_pdf_base64,
        "pdf_redaction_skipped": pdf_redaction_skipped,
        "office_redaction_status": office_redaction_status,
        "office_redaction_applied": office_redaction_applied,
        "office_redaction_skipped": office_redaction_skipped,
        "redacted_office_filename": redacted_office_filename,
        "redacted_office_base64": redacted_office_base64,
        "note": (
            "Uploaded files are scanned locally for sensitive information. "
            "Supported TXT, PDF, DOCX, and XLSX findings are redacted into separate outputs "
            "only when post-redaction verification succeeds. Original uploaded files are "
            "never modified. Images undergo OCR and face-presence checks only (automatic "
            "image file redaction is unavailable). PAN_LIKE and AADHAAR_LIKE checks are "
            "format-based only and do not validate real identities."
        ),
    }

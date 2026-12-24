"""Stage 1 detection: Microsoft Presidio with our custom PHI/financial recognizers.

This module wraps `AnalyzerEngine` and adapts its results to our `Detection`
data model, mapping character offsets back to PDF span bboxes via `span_mapping`.

Design notes
------------
- We construct the analyzer once and reuse it. spaCy model load takes ~1s; doing
  it per page would dominate latency.
- The default spaCy model is `en_core_web_sm` (fast, ~12 MB). For production,
  call `make_engine(spacy_model="en_core_web_lg")` for better PERSON/LOCATION
  recall. We surface this as a parameter so tests can stay fast.
- Custom recognizers are registered alongside Presidio's defaults. Disabling
  the defaults is a deliberate non-feature for now — over-detection followed by
  user review is safer than under-detection followed by an LLM leak.
"""

from __future__ import annotations
import re
import logging
from functools import lru_cache
from typing import Iterable

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

from securepdf.detection.address_recognizers import ADDRESS_RECOGNIZERS
from securepdf.detection.financial_recognizers import FINANCIAL_RECOGNIZERS, luhn_checksum_valid
from securepdf.detection.models import Detection
from securepdf.detection.phi_recognizers import PHI_RECOGNIZERS
from securepdf.detection.span_mapping import (
    build_span_offsets,
    find_overlapping_spans,
    union_bbox,
)
from securepdf.pdf.models import PageContent

log = logging.getLogger(__name__)

# Default minimum score to surface. Below this, Presidio considers the match
# "borderline noise" — usually safer to drop it (Gemma's contextual pass will
# pick up real borderline cases).
DEFAULT_SCORE_THRESHOLD = 0.4


@lru_cache(maxsize=2)
def make_engine(spacy_model: str = "en_core_web_sm") -> AnalyzerEngine:
    """Construct an AnalyzerEngine with our custom recognizers registered.

    Cached per `spacy_model` because spaCy model load is the dominant init cost.
    """
    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": spacy_model}],
        }
    )
    nlp_engine = provider.create_engine()
    analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])

    # Layer our custom recognizers on top of Presidio's built-in registry.
    for recognizer in PHI_RECOGNIZERS + FINANCIAL_RECOGNIZERS + ADDRESS_RECOGNIZERS:
        analyzer.registry.add_recognizer(recognizer)

    log.info(
        "Presidio engine ready (spaCy=%s, recognizers=%d)",
        spacy_model,
        len(analyzer.registry.recognizers),
    )
    return analyzer


# def detect_page(
#     page: PageContent,
#     analyzer: AnalyzerEngine,
#     *,
#     entities: Iterable[str] | None = None,
#     score_threshold: float = DEFAULT_SCORE_THRESHOLD,
# ) -> list[Detection]:
#     """Run Presidio over a single page and convert results to `Detection`s.

#     Skips pages with no spans (e.g. image-only pages where OCR is unavailable —
#     no text means nothing for Stage 1 to analyze).
#     """
#     if not page.spans:
#         return []

#     text = page.text
#     results = analyzer.analyze(
#         text=text,
#         entities=list(entities) if entities else None,
#         language="en",
#         score_threshold=score_threshold,
#     )

#     offsets = build_span_offsets(page)
#     detections: list[Detection] = []
#     for r in results:
#         span_indices = find_overlapping_spans(offsets, r.start, r.end)
#         if not span_indices:
#             # Defensive: a Presidio match that doesn't land on any span shouldn't
#             # happen (we constructed `text` from the spans), but if it does we
#             # skip rather than crash — a Detection without a bbox is unusable.
#             log.warning(
#                 "Presidio match for %s at [%d,%d) didn't map to any span; skipping",
#                 r.entity_type,
#                 r.start,
#                 r.end,
#             )
#             continue
#         detections.append(
#             Detection(
#                 text=text[r.start : r.end],
#                 entity_type=r.entity_type,
#                 page=page.page_number,
#                 bbox=union_bbox(page, span_indices),
#                 char_start=r.start,
#                 char_end=r.end,
#                 confidence=float(r.score),
#                 source="presidio",
#                 span_indices=span_indices,
#             )
#         )

#     log.debug("Page %d: Presidio → %d detections", page.page_number, len(detections))
#     return detections

def detect_page(
    page: PageContent,
    analyzer: AnalyzerEngine,
    *,
    entities: Iterable[str] | None = None,
    score_threshold: float = DEFAULT_SCORE_THRESHOLD,
) -> list[Detection]:
    """Detect entities and map their offsets to PDF spans.

    Structured entities use full-page text. PERSON and ORGANIZATION
    use visual lines reconstructed from span bounding boxes.
    """
    if not page.spans:
        return []

    text = page.text
    offsets = build_span_offsets(page)
    requested_entities = list(entities) if entities is not None else None

    ner_entities = ["PERSON", "ORGANIZATION"]
    if requested_entities is not None:
        ner_entities = [
            entity for entity in ner_entities
            if entity in requested_entities
        ]

    # Detect structured entities using the complete page text.
    full_results = analyzer.analyze(
        text=text,
        entities=requested_entities,
        language="en",
        score_threshold=score_threshold,
    )

    # mapped_results = [
    #     (result, result.start, result.end)
    #     for result in full_results
    #     if result.entity_type not in {"PERSON", "ORGANIZATION"}
    # ]
    mapped_results = []

# for result in full_results:
#     if result.entity_type in {"PERSON", "ORGANIZATION"}:
#         continue

#     # A ten-digit number labelled as a mobile or phone number
#     # should not be classified as a UK NHS number.
#     if result.entity_type == "UK_NHS":
#         preceding_text = text[max(0, result.start - 50):result.start]

#         phone_label_pattern = (
#             r"\b(?:mobile|phone|telephone|cell(?:ular)?|contact)"
#             r"\s*(?:number)?\s*[:#-]?\s*$"
#         )

#         if re.search(phone_label_pattern, preceding_text, re.IGNORECASE):
#             log.debug(
#                 "Skipping UK_NHS classification for phone-labelled number: %s",
#                 text[result.start:result.end],
#             )
#             continue

#     mapped_results.append((result, result.start, result.end))
    for result in full_results:
        if result.entity_type in {"PERSON", "ORGANIZATION"}:
            continue

        # Avoid classifying phone-labelled numbers as UK NHS numbers.
        if result.entity_type == "UK_NHS":
            preceding_text = text[max(0, result.start - 50):result.start]

            phone_label_pattern = (
                r"\b(?:mobile|phone|telephone|cell(?:ular)?|contact)"
                r"\s*(?:number)?\s*[:#-]?\s*$"
            )

            if re.search(phone_label_pattern, preceding_text, re.IGNORECASE):
                log.debug(
                    "Skipping UK_NHS classification for phone-labelled number: %s",
                    text[result.start:result.end],
                )
                continue

        # Validate CREDIT_CARD detections via Luhn checksum to reduce numeric false positives.
        if result.entity_type == "CREDIT_CARD":
            candidate = text[result.start:result.end]
            if not luhn_checksum_valid(candidate):
                log.debug("Dropping CREDIT_CARD candidate failing Luhn checksum.")
                continue

        mapped_results.append((result, result.start, result.end))
    # Group consecutive word spans into visual lines using vertical overlap.
    if ner_entities:
        line_groups: list[list[int]] = []

        for index, span in enumerate(page.spans):
            _, y0, _, y1 = span.bbox

            if not line_groups:
                line_groups.append([index])
                continue

            previous = page.spans[line_groups[-1][-1]]
            _, previous_y0, _, previous_y1 = previous.bbox

            overlap = max(
                0.0,
                min(y1, previous_y1) - max(y0, previous_y0),
            )
            current_height = max(0.0, y1 - y0)
            previous_height = max(0.0, previous_y1 - previous_y0)
            smaller_height = min(current_height, previous_height)

            overlap_ratio = (
                overlap / smaller_height
                if smaller_height > 0
                else 0.0
            )

            if overlap_ratio >= 0.5:
                line_groups[-1].append(index)
            else:
                line_groups.append([index])

        # Analyze each visual line and restore absolute page offsets.
        for group in line_groups:
            line_start = offsets[group[0]][0]
            line_end = offsets[group[-1]][1]
            line_text = text[line_start:line_end]

            if not line_text.strip():
                continue

            line_results = analyzer.analyze(
                text=line_text,
                entities=ner_entities,
                language="en",
                score_threshold=score_threshold,
            )

            for result in line_results:
                mapped_results.append(
                    (
                        result,
                        line_start + result.start,
                        line_start + result.end,
                    )
                )

    detections: list[Detection] = []

    for result, start, end in mapped_results:
        if start < 0 or end > len(text) or start >= end:
            log.warning(
                "Invalid detection offsets for %s: [%d,%d)",
                result.entity_type,
                start,
                end,
            )
            continue

        span_indices = find_overlapping_spans(offsets, start, end)

        if not span_indices:
            log.warning(
                "Presidio match for %s at [%d,%d) did not map to any span; skipping",
                result.entity_type,
                start,
                end,
            )
            continue

        detections.append(
            Detection(
                text=text[start:end],
                entity_type=result.entity_type,
                page=page.page_number,
                bbox=union_bbox(page, span_indices),
                char_start=start,
                char_end=end,
                confidence=float(result.score),
                source="presidio",
                span_indices=span_indices,
            )
        )

    detections.sort(
        key=lambda item: (item.char_start, item.char_end)
    )

    log.debug(
        "Page %d: Presidio -> %d detections",
        page.page_number,
        len(detections),
    )

    return detections


def detect_pages(
    pages: list[PageContent],
    *,
    spacy_model: str = "en_core_web_sm",
    entities: Iterable[str] | None = None,
    score_threshold: float = DEFAULT_SCORE_THRESHOLD,
) -> list[Detection]:
    """Run Stage 1 over every page; returns flat list of Detections."""
    analyzer = make_engine(spacy_model=spacy_model)
    out: list[Detection] = []
    for page in pages:
        out.extend(
            detect_page(
                page,
                analyzer,
                entities=entities,
                score_threshold=score_threshold,
            )
        )
    return out

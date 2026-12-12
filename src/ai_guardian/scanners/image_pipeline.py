"""Shared fail-closed image processing for the public SDK.

The hook and file-scanner paths intentionally retain their historical
fail-open behaviour.  SDK image operations use this module so direct and
daemon-backed calls share validation, OCR, scanner dispatch, and redaction
semantics.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ai_guardian.config.loaders import _IMAGE_SCANNING_DEFAULTS
from ai_guardian.scanners.scanner_registry import ScannerName
from ai_guardian.scanners.image_scanner import (
    ImageMetadata,
    ImageProcessingError,
    ImageRedactor,
    ImageScanResult,
    TextRegion,
    scan_image,
    validate_image_bytes,
)
from ai_guardian.scanners.pipeline import scan_content
from ai_guardian.scanners.scan_result import ScanResult
from ai_guardian.scanners.sanitizer import sanitize_text


def resolve_image_config(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Merge image policy defaults with the session's effective config."""
    image_config = dict(_IMAGE_SCANNING_DEFAULTS)
    if isinstance(config, dict) and isinstance(config.get("image_scanning"), dict):
        image_config.update(config["image_scanning"])
    # SDK image operations currently cover OCR text only.  QR and face
    # detection are separate capabilities and are not implied by this API.
    image_config["qr_scanning"] = False
    image_config["face_detection"] = False
    return image_config


def scan_image_content(
    image_data: bytes,
    *,
    config: Optional[Dict[str, Any]],
) -> Tuple[ImageMetadata, ImageScanResult, List[ScanResult]]:
    """Validate, OCR, and scan an image through the normal content pipeline."""
    image_config = resolve_image_config(config)
    metadata = validate_image_bytes(image_data, image_config)
    if image_config.get("enabled") is False:
        return metadata, ImageScanResult(skipped=True), []
    image_result = scan_image(image_data, image_config, strict=True, metadata=metadata)

    extracted_text = image_result.extracted_text.strip()
    if not extracted_text and image_result.text_regions:
        extracted_text = "\n".join(
            region.text.strip() for region in image_result.text_regions if region.text
        ).strip()
    if not extracted_text:
        return metadata, image_result, []

    scan_results = scan_content(
        extracted_text,
        config=config,
        filename="image-ocr",
        source_type="image_ocr",
        scanner_kwargs={
            ScannerName.SECRET: {
                "secret_context": {
                    "_defer_secret_violation_logging": True,
                    "_suppress_secret_violation_logging": True,
                }
            }
        },
    )
    if any(_is_scan_error(result) for result in scan_results):
        raise ImageProcessingError("image content scanning failed")
    return metadata, image_result, scan_results


def sanitize_image_content(
    image_data: bytes,
    *,
    config: Optional[Dict[str, Any]],
    redact_strategy: str = "blackout",
) -> Dict[str, Any]:
    """Sanitize OCR-detected regions and return only safe image metadata."""
    if redact_strategy not in {"blur", "blackout", "pixelate"}:
        raise ImageProcessingError("unsupported image redaction strategy")

    full_config = config if isinstance(config, dict) else {}
    image_config = resolve_image_config(full_config)
    metadata = validate_image_bytes(image_data, image_config)
    image_result = scan_image(image_data, image_config, strict=True, metadata=metadata)

    regions = list(image_result.text_regions)
    region_text = "\n".join(region.text for region in regions)
    text = image_result.extracted_text or region_text
    sanitized = _sanitize_ocr_text(text, full_config)
    stats = _safe_stats(sanitized.get("stats"))
    stats["total"] = sum(stats.values())
    region_stats: List[Dict[str, int]] = [{} for _ in regions]
    if _stats_total(sanitized.get("stats")):
        spans = sanitized.get("source_spans")
        if (
            text != region_text
            or not isinstance(spans, list)
            or len(spans) != stats["total"]
        ):
            raise ImageProcessingError(
                "image findings could not be mapped to OCR regions"
            )

        # OCR joins regions in recognition order. Keep their exact source
        # offsets; sanitizer offsets refer to this text before any transforms.
        region_spans = []
        cursor = 0
        for region in regions:
            region_end = cursor + len(region.text)
            region_spans.append((cursor, region_end))
            cursor = region_end + 1

        mapped_stats: Dict[str, int] = {}
        for span in spans:
            if not isinstance(span, dict):
                raise ImageProcessingError(
                    "image findings could not be mapped to OCR regions"
                )
            start, end, category = (
                span.get("start"),
                span.get("end"),
                span.get("category"),
            )
            if (
                not isinstance(start, int)
                or not isinstance(end, int)
                or not 0 <= start < end <= len(text)
                or not isinstance(category, str)
                or category not in stats
                or category == "total"
            ):
                raise ImageProcessingError(
                    "image findings could not be mapped to OCR regions"
                )
            overlaps = [
                index
                for index, (left, right) in enumerate(region_spans)
                if left < right and start < right and left < end
            ]
            if not overlaps:
                raise ImageProcessingError(
                    "image findings could not be mapped to OCR regions"
                )
            mapped_stats[category] = mapped_stats.get(category, 0) + 1
            for index in overlaps:
                counts = region_stats[index]
                counts[category] = counts.get(category, 0) + 1
        if mapped_stats != {
            key: value for key, value in stats.items() if key != "total"
        }:
            raise ImageProcessingError(
                "image findings could not be mapped to OCR regions"
            )

    image_regions: List[TextRegion] = []
    redactions: List[Dict[str, Any]] = []
    for region, counts in zip(regions, region_stats):
        if not counts:
            continue

        bbox = _normalize_bbox(region.bbox, metadata.width, metadata.height)
        image_regions.append(
            TextRegion(
                text=region.text,
                bbox=bbox,
                confidence=region.confidence,
            )
        )
        redactions.append(
            {
                "bbox": list(bbox),
                "categories": counts,
            }
        )

    sanitized_bytes = image_data
    if image_regions:
        try:
            sanitized_bytes = ImageRedactor(redact_strategy).redact_regions(
                image_data,
                image_regions,
                output_format=metadata.format,
            )
        except ImageProcessingError:
            raise
        except Exception as exc:
            raise ImageProcessingError("image redaction failed") from exc

        output_metadata = validate_image_bytes(sanitized_bytes, image_config)
        if output_metadata.format != metadata.format:
            raise ImageProcessingError("image redaction returned an invalid format")

    return {
        "sanitized_image": sanitized_bytes,
        "media_type": metadata.media_type,
        "format": metadata.format.lower(),
        "redactions": redactions,
        "redaction_count": len(redactions),
        "stats": stats,
        "image": {
            "width": metadata.width,
            "height": metadata.height,
            "frame_count": metadata.frame_count,
            "text_regions": len(regions),
            "ocr_confidence": round(float(image_result.ocr_confidence), 4),
        },
    }


def _sanitize_ocr_text(text: str, config: Dict[str, Any]) -> Dict[str, Any]:
    """Run the existing text sanitizer without exposing its raw redactions."""
    try:
        return sanitize_text(
            text,
            include_source_spans=True,
            pi_config=(
                config.get("prompt_injection")
                if isinstance(config.get("prompt_injection"), dict)
                else None
            ),
            password_config=(
                config.get("password_likelihood")
                if isinstance(config.get("password_likelihood"), dict)
                else None
            ),
        )
    except Exception:
        raise ImageProcessingError("image sanitization failed") from None


def _safe_stats(stats: Any) -> Dict[str, int]:
    if not isinstance(stats, dict):
        return {}
    return {
        str(key): int(value)
        for key, value in stats.items()
        if key != "total" and isinstance(value, int) and value > 0
    }


def _stats_total(stats: Any) -> int:
    if not isinstance(stats, dict):
        return 0
    total = stats.get("total")
    if isinstance(total, int):
        return total
    return sum(value for key, value in _safe_stats(stats).items() if key != "total")


def _normalize_bbox(
    bbox: Iterable[Any], width: int, height: int
) -> Tuple[int, int, int, int]:
    try:
        x, y, box_width, box_height = (int(value) for value in bbox)
    except (TypeError, ValueError):
        raise ImageProcessingError("OCR returned an invalid region") from None
    left = max(0, min(x, width))
    top = max(0, min(y, height))
    right = max(left, min(x + box_width, width))
    bottom = max(top, min(y + box_height, height))
    if right <= left or bottom <= top:
        raise ImageProcessingError("OCR returned an invalid region")
    return left, top, right - left, bottom - top


def _is_scan_error(result: ScanResult) -> bool:
    extra = result.extra if isinstance(result.extra, dict) else {}
    return bool(extra.get("scan_error")) or (
        not result.detected and bool(result.error_message)
    )


def safe_image_scan_result(result: ScanResult) -> ScanResult:
    """Remove OCR text and scanner payloads before logging or returning data."""
    extra = result.extra if isinstance(result.extra, dict) else {}
    return replace(
        result,
        matched_text="",
        matched_pattern="",
        findings=None,
        redactions=None,
        redacted_content=None,
        error_message=("image content scan failed" if _is_scan_error(result) else ""),
        file_path=None,
        line_number=None,
        end_line=None,
        start_column=None,
        end_column=None,
        extra={
            "scanner_name": extra.get("scanner_name", "image_ocr"),
            "source_type": "image_ocr",
        },
    )

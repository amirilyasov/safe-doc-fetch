"""safe-doc-fetch: Hardened, read-only HTTPS document text extractor for sandboxed AI agents."""

from .fetcher import (
    DEFAULT_MAX_CHARS,
    MAX_ALLOWED_CHARS,
    MAX_DECOMPRESSED_BYTES,
    MAX_DOWNLOAD_BYTES,
    UNTRUSTED_END,
    UNTRUSTED_START,
    detect_and_extract,
    extract_docx_text,
    extract_html_text,
    extract_pdf_text,
    extract_pptx_text,
    extract_xlsx_text,
    fetch_https_bytes,
    format_output,
    is_forbidden_ip,
    normalize_public_url,
    sanitize_delimiters,
    validate_url_ssrf,
)

__all__ = [
    "DEFAULT_MAX_CHARS",
    "MAX_ALLOWED_CHARS",
    "MAX_DECOMPRESSED_BYTES",
    "MAX_DOWNLOAD_BYTES",
    "UNTRUSTED_END",
    "UNTRUSTED_START",
    "detect_and_extract",
    "extract_docx_text",
    "extract_html_text",
    "extract_pdf_text",
    "extract_pptx_text",
    "extract_xlsx_text",
    "fetch_https_bytes",
    "format_output",
    "is_forbidden_ip",
    "normalize_public_url",
    "sanitize_delimiters",
    "validate_url_ssrf",
]
__version__ = "0.1.0"

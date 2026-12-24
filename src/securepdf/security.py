"""Security helpers: content validation, secret-safe logging, CORS, and optional local auth."""

from __future__ import annotations

import hashlib
import hmac
from io import BytesIO
import logging
import os
from pathlib import Path
import re
import secrets
import time
import zipfile

from fastapi import Header, HTTPException, Request, status

# ---------------------------------------------------------------------------
# Secret-safe logging
# ---------------------------------------------------------------------------

_LOG_REDACTION_PATTERNS = [
    (re.compile(r"(?i)(authorization|x-api-key)\s*[:=]\s*(?:bearer\s+)?[^\s,;]+"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)\b(?:password|passwd|pwd|api_key|secret_key)\b\s*[:=]\s*[^\s,;]+"), "[CREDENTIAL_REDACTED]"),
]


class SensitiveLogFilter(logging.Filter):
    """Ensure raw credentials or bearer tokens are never written to logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        for pat, repl in _LOG_REDACTION_PATTERNS:
            message = pat.sub(repl, message)
        record.msg = message
        record.args = ()
        return True


def configure_safe_logging() -> None:
    """Attach SensitiveLogFilter to LeakScopeAI/SecurePDF loggers."""
    for name in ("securepdf", "uvicorn.access", "uvicorn.error"):
        logger = logging.getLogger(name)
        if not any(isinstance(f, SensitiveLogFilter) for f in logger.filters):
            logger.addFilter(SensitiveLogFilter())


# ---------------------------------------------------------------------------
# File content & magic-byte validation
# ---------------------------------------------------------------------------

MAX_PDF_PAGES = 50
MAX_IMAGE_PIXELS = 40_000_000

# Office ZIP archive safety limits.
MAX_OFFICE_ZIP_ENTRIES = 1000
MAX_OFFICE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_OFFICE_ENTRY_BYTES = 50 * 1024 * 1024
MAX_OFFICE_COMPRESSION_RATIO = 100


class FileValidationError(ValueError):
    """Raised when an uploaded file fails content, size, or signature checks."""


def sanitize_filename(raw_name: str | None) -> str:
    """Strip directory components and dangerous characters from upload filenames."""
    base = Path(raw_name or "upload.bin").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip(".")
    return cleaned[:120] or "upload.bin"


def validate_file_content(filename: str, raw: bytes, max_bytes: int) -> str:
    """Validate file size, safe extension, and true magic bytes/container structure.

    Returns the normalized lowercase extension.
    """
    if not raw:
        raise FileValidationError("Uploaded file is empty.")
    if len(raw) > max_bytes:
        raise FileValidationError(f"File exceeds {max_bytes // (1024 * 1024)} MB limit.")

    ext = Path(filename).suffix.lower()

    if ext == ".pdf":
        if not raw.lstrip().startswith(b"%PDF-"):
            raise FileValidationError("Invalid PDF signature: file content does not match .pdf extension.")
        return ext

    if ext == ".png":
        if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
            raise FileValidationError("Invalid PNG signature: file content does not match .png extension.")
        return ext

    if ext in {".jpg", ".jpeg"}:
        if not raw.startswith(b"\xff\xd8\xff"):
            raise FileValidationError("Invalid JPEG signature: file content does not match image extension.")
        return ext

    if ext == ".bmp":
        if not raw.startswith(b"BM"):
            raise FileValidationError("Invalid BMP signature: file content does not match .bmp extension.")
        return ext

    if ext in {".tif", ".tiff"}:
        if not (raw.startswith(b"II*\x00") or raw.startswith(b"MM\x00*")):
            raise FileValidationError("Invalid TIFF signature: file content does not match TIFF extension.")
        return ext

    if ext in {".docx", ".xlsx"}:
        if not raw.startswith(b"PK\x03\x04"):
            raise FileValidationError(f"Invalid Office archive signature for {ext}.")

        try:
            with zipfile.ZipFile(BytesIO(raw)) as zf:
                entries = zf.infolist()

                if len(entries) > MAX_OFFICE_ZIP_ENTRIES:
                    raise FileValidationError("Office archive contains too many entries.")

                names = set()
                total_uncompressed = 0

                for entry in entries:
                    name = entry.filename
                    normalized_name = name.replace("\\", "/")
                    parts = normalized_name.split("/")

                    if (
                        not name
                        or "\x00" in name
                        or normalized_name.startswith("/")
                        or any(part == ".." for part in parts)
                        or (parts and ":" in parts[0])
                    ):
                        raise FileValidationError("Unsafe path in Office archive.")

                    # Reject symbolic links and encrypted entries.
                    unix_mode = (entry.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000:
                        raise FileValidationError(
                            "Symbolic links are not allowed in Office archives."
                        )

                    if entry.flag_bits & 0x1:
                        raise FileValidationError(
                            "Encrypted Office archive entries are not supported."
                        )

                    if entry.file_size > MAX_OFFICE_ENTRY_BYTES:
                        raise FileValidationError(
                            "Office archive entry exceeds the 50 MB limit."
                        )

                    total_uncompressed += entry.file_size
                    if total_uncompressed > MAX_OFFICE_UNCOMPRESSED_BYTES:
                        raise FileValidationError(
                            "Office archive exceeds the 100 MB expanded-size limit."
                        )

                    if entry.file_size and entry.compress_size == 0:
                        raise FileValidationError(
                            "Invalid Office archive compression metadata."
                        )

                    if entry.compress_size > 0:
                        ratio = entry.file_size / entry.compress_size
                        if ratio > MAX_OFFICE_COMPRESSION_RATIO:
                            raise FileValidationError(
                                "Office archive compression ratio exceeds 100:1."
                            )

                    names.add(name)

                if "[Content_Types].xml" not in names:
                    raise FileValidationError(
                        f"Missing [Content_Types].xml in {ext} archive."
                    )

                required_prefix = "word/" if ext == ".docx" else "xl/"
                if not any(n.startswith(required_prefix) for n in names):
                    raise FileValidationError(
                        f"Archive structure does not match {ext} format."
                    )

        except zipfile.BadZipFile as exc:
            raise FileValidationError(f"Corrupted {ext} archive.") from exc
        except (OSError, EOFError, RuntimeError) as exc:
            raise FileValidationError(
                f"Unable to validate {ext} archive."
            ) from exc

        return ext

    if ext == ".txt":
        if b"\x00" in raw[:4096] or raw.startswith(b"MZ") or raw.startswith(b"\x7fELF"):
            raise FileValidationError("Binary content is not allowed in .txt uploads.")
        return ext

    raise FileValidationError(f"Unsupported file type: {ext or '(none)'}")


# ---------------------------------------------------------------------------
# Practical local dashboard authentication & API key support
# ---------------------------------------------------------------------------

SESSION_COOKIE_NAME = "leakscope_session"


class LocalAuthManager:
    """In-memory session store for local dashboard authorization.

    Auth enforcement is controlled by env vars so local development stays
    explicit and testable:
      - LEAKSCOPE_AUTH_ENABLED=true|false (default: false for frictionless local demo,
        automatically enabled if LEAKSCOPE_ADMIN_PASSWORD or LEAKSCOPE_API_KEY is set,
        or explicitly toggled in tests).
      - LEAKSCOPE_ADMIN_USER (default: admin)
      - LEAKSCOPE_ADMIN_PASSWORD (plaintext or scrypt; never logged)
      - LEAKSCOPE_API_KEY (optional shared header key X-API-Key)
    """

    def __init__(self) -> None:
        self._sessions: dict[str, tuple[str, float]] = {}

    @staticmethod
    def is_auth_enabled() -> bool:
        raw = os.environ.get("LEAKSCOPE_AUTH_ENABLED", "").strip().lower()
        if raw in {"1", "true", "yes"}:
            return True
        if raw in {"0", "false", "no"}:
            return False
        return bool(os.environ.get("LEAKSCOPE_ADMIN_PASSWORD") or os.environ.get("LEAKSCOPE_API_KEY"))

    @staticmethod
    def configured_username() -> str:
        return os.environ.get("LEAKSCOPE_ADMIN_USER", "admin").strip() or "admin"

    @staticmethod
    def verify_admin_credentials(username: str, password: str) -> bool:
        expected_user = LocalAuthManager.configured_username()
        expected_pass = os.environ.get("LEAKSCOPE_ADMIN_PASSWORD", "").strip()
        if not expected_pass:
            return False
        user_ok = hmac.compare_digest(username.strip(), expected_user)
        pass_ok = hmac.compare_digest(password, expected_pass)
        return user_ok and pass_ok

    def create_session(self, username: str, ttl_seconds: int = 28800) -> str:
        token = secrets.token_urlsafe(32)
        self._sessions[self._hash(token)] = (username, time.time() + ttl_seconds)
        return token

    def verify_session_token(self, raw_token: str | None) -> str | None:
        if not raw_token:
            return None
        digest = self._hash(raw_token)
        rec = self._sessions.get(digest)
        if not rec:
            return None
        username, expires_at = rec
        if time.time() > expires_at:
            self._sessions.pop(digest, None)
            return None
        return username

    def revoke_session(self, raw_token: str | None) -> None:
        if raw_token:
            self._sessions.pop(self._hash(raw_token), None)

    @staticmethod
    def _hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()


auth_manager = LocalAuthManager()


def require_policy_auth(
    request: Request,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> str:
    """Protect policy mutations when local authentication is enabled."""
    if not auth_manager.is_auth_enabled():
        return "local-dev"

    expected_key = os.environ.get("LEAKSCOPE_API_KEY", "").strip()
    if expected_key and x_api_key and hmac.compare_digest(x_api_key.strip(), expected_key):
        return "api-key"

    if authorization and authorization.lower().startswith("bearer "):
        bearer = authorization.split(" ", 1)[1].strip()
        user = auth_manager.verify_session_token(bearer)
        if user:
            return user

    cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
    user = auth_manager.verify_session_token(cookie_tok)
    if user:
        return user

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required to modify policy settings.",
    )

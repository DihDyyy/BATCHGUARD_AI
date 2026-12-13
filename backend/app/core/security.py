"""Security validation helpers for handling untrusted Windows Batch scripts.

CRITICAL SECURITY INVARIANT:
Uploaded `.bat` / `.cmd` files are treated strictly as inert text/byte data.
This module NEVER executes files, spawns shells, or evaluates script commands.
"""

import hashlib
import re
from pathlib import Path

from app.core.exceptions import FileValidationError

_SAFE_FILENAME_PATTERN = re.compile(r"[^A-Za-z0-9._-]")


def compute_sha256(content: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of raw bytes."""
    return hashlib.sha256(content).hexdigest()


def sanitize_filename(filename: str) -> str:
    """Strip directory traversal components and unsafe characters from a filename."""
    base_name = Path(filename).name
    if not base_name:
        raise FileValidationError("Filename cannot be empty.")
    sanitized = _SAFE_FILENAME_PATTERN.sub("_", base_name)
    return sanitized[:255]


def validate_batch_upload(
    filename: str,
    content: bytes,
    allowed_extensions: list[str],
    max_size_bytes: int,
    allowed_encodings: list[str],
) -> tuple[str, str, str]:
    """Validate an uploaded Batch file without executing it.

    Returns:
        Tuple of `(sanitized_filename, decoded_text, encoding_used)`.

    Raises:
        FileValidationError: If extension, size, null-byte check, or encoding fails.
    """
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    normalized_allowed = {e.lower() for e in allowed_extensions}
    if ext not in normalized_allowed:
        raise FileValidationError(
            f"Unsupported file extension '{ext}'. Allowed: {sorted(normalized_allowed)}."
        )

    if len(content) == 0:
        raise FileValidationError("Uploaded file is empty.")

    if len(content) > max_size_bytes:
        raise FileValidationError(
            f"File size ({len(content)} bytes) exceeds maximum allowed ({max_size_bytes} bytes)."
        )

    if b"\x00" in content:
        raise FileValidationError(
            "Binary null bytes detected. File does not appear to be a valid text Batch script."
        )

    for enc in allowed_encodings:
        try:
            decoded = content.decode(enc)
            return safe_name, decoded, enc
        except UnicodeDecodeError:
            continue

    raise FileValidationError(
        f"Unable to decode file with supported encodings: {allowed_encodings}."
    )

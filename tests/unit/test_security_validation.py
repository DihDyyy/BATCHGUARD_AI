"""Unit tests for BatchGuard AI file security and validation controls."""

import hashlib
import pytest

from app.core.exceptions import FileValidationError
from app.core.security import (
    compute_sha256,
    sanitize_filename,
    validate_batch_upload,
)


def test_compute_sha256_matches_hashlib() -> None:
    payload = b"@echo off\r\necho Hello BatchGuard\r\n"
    assert compute_sha256(payload) == hashlib.sha256(payload).hexdigest()


def test_sanitize_filename_strips_traversal() -> None:
    assert sanitize_filename("../../evil/test script!.bat") == "test_script_.bat"


def test_validate_batch_upload_accepts_valid_bat() -> None:
    content = b"@echo off\r\necho Safe sample\r\n"
    safe_name, text, enc = validate_batch_upload(
        filename="sample.bat",
        content=content,
        allowed_extensions=[".bat", ".cmd"],
        max_size_bytes=1024,
        allowed_encodings=["utf-8", "cp1252"],
    )
    assert safe_name == "sample.bat"
    assert "@echo off" in text
    assert enc == "utf-8"


def test_validate_batch_upload_rejects_disallowed_extension() -> None:
    with pytest.raises(FileValidationError, match="Unsupported file extension"):
        validate_batch_upload(
            filename="payload.exe",
            content=b"echo test",
            allowed_extensions=[".bat", ".cmd"],
            max_size_bytes=1024,
            allowed_encodings=["utf-8"],
        )


def test_validate_batch_upload_rejects_empty_file() -> None:
    with pytest.raises(FileValidationError, match="empty"):
        validate_batch_upload(
            filename="empty.bat",
            content=b"",
            allowed_extensions=[".bat", ".cmd"],
            max_size_bytes=1024,
            allowed_encodings=["utf-8"],
        )


def test_validate_batch_upload_rejects_oversized_file() -> None:
    with pytest.raises(FileValidationError, match="exceeds maximum"):
        validate_batch_upload(
            filename="large.cmd",
            content=b"a" * 2048,
            allowed_extensions=[".bat", ".cmd"],
            max_size_bytes=1024,
            allowed_encodings=["utf-8"],
        )


def test_validate_batch_upload_rejects_null_bytes() -> None:
    with pytest.raises(FileValidationError, match="Binary null bytes"):
        validate_batch_upload(
            filename="binary.bat",
            content=b"MZ\x00\x00not_a_batch_script",
            allowed_extensions=[".bat", ".cmd"],
            max_size_bytes=1024,
            allowed_encodings=["utf-8"],
        )

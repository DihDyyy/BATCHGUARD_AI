"""Static string, IOC, entropy, and safe Base64 payload analyzer for Batch scripts."""

import base64
import math
import re
from collections import Counter

from app.static_analysis.schemas import ExtractedStringsSummary, ParsedBatchScript

_URL_RE = re.compile(r"https?://[^\s'\"<>|&^`]+", re.IGNORECASE)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]{2,63}\.)+(?:com|net|org|io|xyz|top|ru|cn|tk|pw|cc|info|biz|me|gg|sh|dev|app|zip|exe)\b",
    re.IGNORECASE,
)
_FILE_PATH_RE = re.compile(
    r"(?:(?:[A-Za-z]:\\|%(?:TEMP|TMP|APPDATA|LOCALAPPDATA|PROGRAMDATA|USERPROFILE|SYSTEMROOT|WINDIR|PUBLIC)%\\)[^\s'\"<>|&]+)",
    re.IGNORECASE,
)
_REG_KEY_RE = re.compile(
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT)\\[^\s'\"<>|&]+",
    re.IGNORECASE,
)
_BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{32,}={0,2}\b")

_SUSPICIOUS_KEYWORDS = [
    "encodedcommand",
    "frombase64string",
    "invoke-expression",
    "downloadstring",
    "downloadfile",
    "bypass",
    "hidden",
    "disableantivirus",
    "disablerealtimemonitoring",
    "exclusionpath",
    "vssadmin",
    "shadowcopy",
    "mimikatz",
    "amsiutils",
    "currentversion\\run",
    "startup",
    "certutil",
    "bitsadmin",
    "mshta",
    "rundll32",
    "regsvr32",
    "schtasks",
    "netsh",
    "bcdedit",
    "wevtutil",
    "wmic",
]


def compute_shannon_entropy(text: str) -> float:
    """Calculate character-level Shannon entropy (bits/char)."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy, 4)


def _try_decode_base64_preview(candidate: str) -> str | None:
    """Safely decode Base64 in memory (supporting UTF-8 and UTF-16LE PowerShell payloads)."""
    padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    if len(raw) < 8:
        return None

    # PowerShell -EncodedCommand typically uses UTF-16LE
    for enc in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(enc)
            printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
            if text.strip() and (printable / len(text)) >= 0.85:
                cleaned = " ".join(text.split())
                return cleaned[:240]
        except UnicodeDecodeError:
            continue
    return None


def analyze_strings(parsed: ParsedBatchScript, raw_script: str) -> ExtractedStringsSummary:
    """Extract URLs, IPs, domains, file paths, registry keys, Base64 strings, and entropy."""
    urls: set[str] = set()
    ips: set[str] = set()
    domains: set[str] = set()
    file_paths: set[str] = set()
    registry_keys: set[str] = set()
    b64_candidates: list[str] = []
    b64_previews: list[str] = []
    seen_b64: set[str] = set()
    found_keywords: set[str] = set()

    combined_texts: list[str] = []
    for line in parsed.lines:
        if line.is_blank or line.is_comment:
            continue
        # Inspect both raw and statically deobfuscated representations
        for text in (line.raw, line.deobfuscated):
            combined_texts.append(text)
            for m in _URL_RE.findall(text):
                urls.add(m.rstrip(").,;\"'"))
            for m in _IPV4_RE.findall(text):
                ips.add(m)
            for m in _DOMAIN_RE.findall(text):
                domains.add(m.lower())
            for m in _FILE_PATH_RE.findall(text):
                file_paths.add(m.rstrip(").,;\"'"))
            for m in _REG_KEY_RE.findall(text):
                registry_keys.add(m.rstrip(").,;\"'"))
            for m in _BASE64_RE.findall(text):
                if m not in seen_b64 and len(b64_candidates) < 20:
                    seen_b64.add(m)
                    b64_candidates.append(m[:120] + ("..." if len(m) > 120 else ""))
                    preview = _try_decode_base64_preview(m)
                    if preview:
                        b64_previews.append(preview)

    joined_lower = "\n".join(combined_texts).lower()
    for kw in _SUSPICIOUS_KEYWORDS:
        if kw in joined_lower:
            found_keywords.add(kw)

    # Also check decoded Base64 previews for suspicious keywords & URLs
    for preview in b64_previews:
        for m in _URL_RE.findall(preview):
            urls.add(m.rstrip(").,;\"'"))
        for m in _IPV4_RE.findall(preview):
            ips.add(m)
        pl = preview.lower()
        for kw in _SUSPICIOUS_KEYWORDS:
            if kw in pl:
                found_keywords.add(kw)

    return ExtractedStringsSummary(
        urls=sorted(urls)[:50],
        ips=sorted(ips)[:50],
        domains=sorted(domains)[:50],
        file_paths=sorted(file_paths)[:50],
        registry_keys=sorted(registry_keys)[:50],
        base64_candidates=b64_candidates,
        decoded_base64_previews=b64_previews[:10],
        suspicious_keywords=sorted(found_keywords),
        shannon_entropy=compute_shannon_entropy(raw_script),
    )

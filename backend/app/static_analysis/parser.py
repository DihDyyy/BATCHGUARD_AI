"""Non-executing Windows Batch (.bat / .cmd) lexical parser & safe static deobfuscator.

Strictly processes script text in memory. Never spawns shells or evaluates commands.
"""

import re
from app.static_analysis.schemas import ParsedBatchScript, ParsedLine

_LABEL_RE = re.compile(r"^\s*:([A-Za-z0-9_.-]+)\s*$")
_COMMENT_RE = re.compile(r"^\s*(?:@?rem(?:\s|$|[\.,;/])|::)", re.IGNORECASE)
_ECHO_OFF_RE = re.compile(r"^\s*@?echo\s+off\b", re.IGNORECASE)
_SET_LITERAL_RE = re.compile(
    r'^\s*@?set\s+(?:"([^"=]+)=([^"]*)"|([A-Za-z0-9_.\-$]+)=(.*))$',
    re.IGNORECASE,
)
_ENV_REF_RE = re.compile(r"%([A-Za-z0-9_.\-]+)(?::[^%]*)?%|!([A-Za-z0-9_.\-]+)(?::[^!]*)?!")
_CARET_ESCAPE_RE = re.compile(r"\^([A-Za-z0-9_./:\\\-])")
_QUOTE_SPLIT_RE = re.compile(r'""')
_SUBSTR_SLICE_RE = re.compile(r"%([A-Za-z0-9_.\-]+):~(-?\d+)(?:,(-?\d+))?%", re.IGNORECASE)
_CMD_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||&|\|)\s*")

# Safe static table of standard Windows environment variable constants used in DOSfuscation
_KNOWN_STATIC_ENV: dict[str, str] = {
    "comspec": r"C:\Windows\system32\cmd.exe",
    "systemroot": r"C:\Windows",
    "windir": r"C:\Windows",
    "public": r"C:\Users\Public",
    "programdata": r"C:\ProgramData",
    "homedrive": "C:",
    "os": "Windows_NT",
}


def _strip_caret_and_quotes(text: str) -> str:
    """Safely remove caret character escaping and empty quote-splitting."""
    cleaned = _CARET_ESCAPE_RE.sub(r"\1", text)
    cleaned = _QUOTE_SPLIT_RE.sub("", cleaned)
    return cleaned


def _resolve_static_slices(text: str, env_map: dict[str, str]) -> str:
    """Resolve %VAR:~start,len% slices using purely static literal variable maps."""

    def _replace_slice(match: re.Match[str]) -> str:
        var_name = match.group(1).lower()
        source = env_map.get(var_name) or _KNOWN_STATIC_ENV.get(var_name)
        if source is None:
            return match.group(0)
        start = int(match.group(2))
        length_str = match.group(3)
        try:
            if length_str is None:
                return source[start:]
            length = int(length_str)
            if length >= 0:
                end = start + length if start >= 0 else (len(source) + start + length)
                return source[start:end] if start >= 0 else source[len(source) + start : end]
            return source[start:length]
        except Exception:
            return match.group(0)

    return _SUBSTR_SLICE_RE.sub(_replace_slice, text)


def _resolve_simple_vars(text: str, env_map: dict[str, str]) -> str:
    """Substitute statically defined simple %var% / !var! references (bounded to 2 passes)."""
    if not env_map:
        return text
    result = text
    for _ in range(2):
        changed = False
        for k, v in env_map.items():
            if len(v) > 200:
                continue
            pattern = re.compile(rf"[%!]{re.escape(k)}[%!]", re.IGNORECASE)
            updated = pattern.sub(lambda _m, val=v: val, result)
            if updated != result:
                result = updated
                changed = True
        if not changed:
            break
    return result


def _extract_command_heads(line: str) -> list[str]:
    """Extract leading command tokens from compound Batch statements."""
    stripped = line.strip()
    if not stripped:
        return []
    segments = _CMD_SPLIT_RE.split(stripped)
    heads: list[str] = []
    for seg in segments:
        s = seg.strip().lstrip("@(").strip()
        if not s:
            continue
        tokens = s.split()
        if not tokens:
            continue
        head = tokens[0].strip('"\'').lower()
        # Unwrap common control keywords to inspect the actual invoked command
        if head in {"call", "start"} and len(tokens) > 1:
            heads.append(head)
            next_tok = next((t for t in tokens[1:] if not t.startswith("/")), None)
            if next_tok:
                heads.append(next_tok.strip('"\'').lower())
            continue
        if head == "if" and len(tokens) > 3:
            heads.append("if")
            continue
        if head:
            heads.append(head)
    return heads


def parse_batch_script(script_text: str) -> ParsedBatchScript:
    """Parse a Windows Batch script statically into logical lines, variables, and structure."""
    raw_lines = script_text.splitlines()
    logical_lines: list[tuple[int, str]] = []

    # Merge caret line continuations while preserving starting line number
    idx = 0
    while idx < len(raw_lines):
        start_num = idx + 1
        current = raw_lines[idx]
        while current.rstrip().endswith("^") and (idx + 1) < len(raw_lines):
            # Avoid merging comment lines
            if _COMMENT_RE.match(current):
                break
            current = current.rstrip()[:-1] + raw_lines[idx + 1]
            idx += 1
        logical_lines.append((start_num, current))
        idx += 1

    env_vars_defined: dict[str, str] = {}
    env_vars_referenced: set[str] = set()
    labels: list[str] = []
    parsed_lines: list[ParsedLine] = []

    non_empty = 0
    comment_count = 0
    uses_delayed_expansion = False
    uses_echo_off = False
    lengths: list[int] = []

    for line_no, raw in logical_lines:
        stripped = raw.strip()
        if not stripped:
            parsed_lines.append(
                ParsedLine(
                    line_number=line_no,
                    raw=raw,
                    normalized="",
                    deobfuscated="",
                    is_blank=True,
                )
            )
            continue

        non_empty += 1
        lengths.append(len(raw))

        if _COMMENT_RE.match(raw):
            comment_count += 1
            parsed_lines.append(
                ParsedLine(
                    line_number=line_no,
                    raw=raw,
                    normalized=stripped,
                    deobfuscated=stripped,
                    is_comment=True,
                )
            )
            continue

        label_match = _LABEL_RE.match(raw)
        if label_match:
            labels.append(label_match.group(1))
            parsed_lines.append(
                ParsedLine(
                    line_number=line_no,
                    raw=raw,
                    normalized=stripped,
                    deobfuscated=stripped,
                    is_label=True,
                )
            )
            continue

        if _ECHO_OFF_RE.match(raw):
            uses_echo_off = True

        if "enabledelayedexpansion" in stripped.lower():
            uses_delayed_expansion = True

        # Track referenced environment variables
        for m in _ENV_REF_RE.finditer(raw):
            var_ref = m.group(1) or m.group(2)
            if var_ref:
                env_vars_referenced.add(var_ref.upper())

        # Static deobfuscation pass
        deob = _strip_caret_and_quotes(stripped)
        deob = _resolve_static_slices(deob, env_vars_defined)
        deob = _resolve_simple_vars(deob, env_vars_defined)
        deob = _strip_caret_and_quotes(deob)

        # Capture static variable definitions (`set x=value`) after resolving RHS
        set_match = _SET_LITERAL_RE.match(deob)
        if set_match:
            var_key = (set_match.group(1) or set_match.group(3) or "").strip()
            var_val = (set_match.group(2) if set_match.group(1) is not None else set_match.group(4)) or ""
            if var_key and not var_key.startswith("/"):
                env_vars_defined[var_key.lower()] = var_val.strip()

        commands = _extract_command_heads(deob)
        parsed_lines.append(
            ParsedLine(
                line_number=line_no,
                raw=raw,
                normalized=stripped,
                deobfuscated=deob,
                commands=commands,
            )
        )

    max_len = max(lengths) if lengths else 0
    avg_len = round(sum(lengths) / len(lengths), 2) if lengths else 0.0

    return ParsedBatchScript(
        total_lines=len(raw_lines),
        non_empty_lines=non_empty,
        comment_lines=comment_count,
        label_count=len(labels),
        labels=labels[:50],
        env_vars_defined=env_vars_defined,
        env_vars_referenced=sorted(env_vars_referenced)[:100],
        uses_delayed_expansion=uses_delayed_expansion,
        uses_echo_off=uses_echo_off,
        max_line_length=max_len,
        avg_line_length=avg_len,
        lines=parsed_lines,
    )

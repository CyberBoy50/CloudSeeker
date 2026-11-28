"""Minimal YAML subset parser (stdlib only).

CloudSeeker prefers stdlib so students can run it with plain Python 3.
This parser handles the subset of YAML used by CloudSeeker config files:
nested mappings by indentation, lists of scalars and lists of mappings,
quoted strings, booleans, integers, floats and null. It is NOT a full
YAML implementation — for arbitrary YAML, use JSON configs instead.
"""

from __future__ import annotations


class YamlError(ValueError):
    pass


def _scalar(text: str):
    text = text.strip()
    if text in ("", "~", "null", "Null", "NULL"):
        return None
    if text in ("true", "True", "TRUE", "yes", "Yes", "YES", "on", "On", "ON"):
        return True
    if text in ("false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF"):
        return False
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    return text


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def parse_yaml(text: str):
    """Parse a small YAML subset into Python objects."""
    lines = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        lines.append(raw.rstrip())
    if not lines:
        return {}
    value, pos = _parse_block(lines, 0, _indent(lines[0]))
    if pos != len(lines):
        raise YamlError(f"Unexpected content at line {pos + 1}: {lines[pos]!r}")
    return value


def _parse_block(lines, pos, indent):
    if pos >= len(lines):
        return {}, pos
    if _indent(lines[pos]) < indent:
        return {}, pos
    if lines[pos].strip().startswith("- ") or lines[pos].strip() == "-":
        return _parse_list(lines, pos, indent)
    if lines[pos].strip() == "[]":
        return [], pos + 1
    return _parse_map(lines, pos, indent)


def _parse_map(lines, pos, indent):
    result = {}
    while pos < len(lines):
        line = lines[pos]
        cur = _indent(line)
        if cur < indent or not line.strip():
            break
        if cur > indent:
            raise YamlError(f"Bad indentation at line {pos + 1}: {line!r}")
        stripped = line.strip()
        if stripped.startswith("- "):
            break
        if ":" not in stripped:
            raise YamlError(f"Expected 'key: value' at line {pos + 1}: {line!r}")
        key, _, rest = stripped.partition(":")
        key = key.strip().strip("'\"")
        rest = rest.strip()
        if rest == "":
            # Nested block, or empty value.
            if pos + 1 < len(lines) and _indent(lines[pos + 1]) > indent:
                value, pos = _parse_block(lines, pos + 1, _indent(lines[pos + 1]))
            else:
                value, pos = None, pos + 1
            result[key] = value
        elif rest.startswith("[") and rest.endswith("]"):
            inner = rest[1:-1].strip()
            result[key] = [] if not inner else [_scalar(x) for x in inner.split(",")]
            pos += 1
        else:
            result[key] = _scalar(rest)
            pos += 1
    return result, pos


def _parse_list(lines, pos, indent):
    result = []
    while pos < len(lines):
        line = lines[pos]
        cur = _indent(line)
        if cur < indent or not line.strip():
            break
        stripped = line.strip()
        if not stripped.startswith("-"):
            break
        item_text = stripped[1:].strip()
        if item_text == "":
            if pos + 1 < len(lines) and _indent(lines[pos + 1]) > indent:
                value, pos = _parse_block(lines, pos + 1, _indent(lines[pos + 1]))
            else:
                value, pos = None, pos + 1
            result.append(value)
        elif ":" in item_text and not item_text.startswith(('"', "'")):
            # Inline start of a mapping: "- port: 22" then indented keys.
            first_key, _, first_val = item_text.partition(":")
            sub_indent = cur + 2
            synthetic = " " * sub_indent + item_text
            block_lines = [synthetic] + lines[pos + 1:]
            value, consumed = _parse_map(block_lines, 0, sub_indent)
            result.append(value)
            pos += 1 + consumed - 1  # consumed counts the synthetic line
            # _parse_map consumed `consumed` lines of block_lines; the
            # first is synthetic, so advance past the real lines it used.
            pos = pos  # already advanced correctly
        else:
            result.append(_scalar(item_text))
            pos += 1
    return result, pos

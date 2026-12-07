#!/usr/bin/env python3
"""Migrate legacy Aide Obfuscator YAML configuration files to JSON.

Aide Obfuscator used to read ``config.yml`` / ``spigot.yml`` through a YAML
library.  The current build reads a JSON document through Gson, so old
configuration files must be converted once.

Usage
-----
    python3 yaml_to_json.py config.yml              # writes config.json
    python3 yaml_to_json.py config.yml cfg.json     # explicit output path
    python3 yaml_to_json.py --check config.yml      # validate only
    python3 yaml_to_json.py --stdout config.yml     # print, do not write

The converter preserves key order, block/sequence structure, scalar types
(strings, booleans, integers, floats and null), and UTF-8 text.  It refuses to
overwrite an existing file unless ``--force`` is given.

PyYAML is used when it is installed.  When it is not, a small built-in parser
handles the YAML subset used by Aide configuration files (block mappings,
block sequences, flow sequences/mappings, quoted scalars, and comments); the
result is identical for those files.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any

try:  # pragma: no cover - exercised implicitly by the environment
    import yaml as _yaml
except ImportError:  # pragma: no cover
    _yaml = None


class ConversionError(ValueError):
    """Raised when the input is not a well-formed configuration document."""


# ---------------------------------------------------------------------------
# Optional PyYAML path
# ---------------------------------------------------------------------------

def _load_with_pyyaml(text: str) -> Any:
    yaml = _yaml
    assert yaml is not None

    class UniqueKeyLoader(yaml.SafeLoader):
        pass

    # Keep timestamps as plain strings.  Config values such as
    # "1980.01.01 00:00:01" must survive as text, not become datetime objects.
    UniqueKeyLoader.yaml_implicit_resolvers = {
        ch: [(tag, regexp) for tag, regexp in resolvers
             if tag != "tag:yaml.org,2002:timestamp"]
        for ch, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def construct_mapping(loader, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            raise ConversionError(f"expected a mapping, got {node.id}")
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if isinstance(key, (dict, list)):
                raise ConversionError("mapping keys must be scalars")
            if key in mapping:
                raise ConversionError(
                    f"duplicate key {key!r} at line {key_node.start_mark.line + 1}"
                )
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    UniqueKeyLoader.add_constructor(
        "tag:yaml.org,2002:map", construct_mapping
    )
    return yaml.load(text, Loader=UniqueKeyLoader)


# ---------------------------------------------------------------------------
# Dependency-free fallback parser (Aide config subset)
# ---------------------------------------------------------------------------

def _strip_comment(line: str) -> str:
    """Remove a ``#`` comment that is outside quotes."""
    quote = None
    escaped = False
    for index, char in enumerate(line):
        if quote is not None:
            if quote == '"' and char == "\\" and not escaped:
                escaped = True
                continue
            if char == quote and not escaped:
                quote = None
            escaped = False
        else:
            if char in "'\"":
                quote = char
            elif char == "#" and (index == 0 or line[index - 1].isspace()):
                return line[:index]
    return line


def _split_mapping_entry(text: str) -> tuple[str, str]:
    """Split ``key: value`` at the first unquoted, unbracketed colon."""
    quote = None
    escaped = False
    depth = 0
    for index, char in enumerate(text):
        if quote is not None:
            if quote == '"' and char == "\\" and not escaped:
                escaped = True
                continue
            if char == quote and not escaped:
                quote = None
            escaped = False
        else:
            if char in "'\"":
                quote = char
            elif char in "[{(":
                depth += 1
            elif char in "]})":
                depth -= 1
            elif char == ":" and depth == 0:
                if index + 1 == len(text) or text[index + 1].isspace():
                    return text[:index], text[index + 1:]
    raise ConversionError(f"expected 'key: value', got {text!r}")


def _split_flow_items(text: str) -> list[str]:
    """Split comma-separated flow items outside quotes and brackets."""
    parts: list[str] = []
    start = 0
    quote = None
    escaped = False
    depth = 0
    for index, char in enumerate(text):
        if quote is not None:
            if quote == '"' and char == "\\" and not escaped:
                escaped = True
                continue
            if char == quote and not escaped:
                quote = None
            escaped = False
        else:
            if char in "'\"":
                quote = char
            elif char in "[{":
                depth += 1
            elif char in "]}":
                depth -= 1
            elif char == "," and depth == 0:
                parts.append(text[start:index])
                start = index + 1
    parts.append(text[start:])
    return parts


def _parse_scalar(text: str) -> Any:
    text = text.strip()
    if text == "":
        return None
    if text.startswith('"'):
        try:
            value, end = json.JSONDecoder().raw_decode(text)
        except ValueError as exc:
            raise ConversionError(f"invalid double-quoted string {text!r}") from exc
        if text[end:].strip():
            raise ConversionError(f"trailing text after string: {text!r}")
        return value
    if text.startswith("'"):
        if len(text) < 2 or not text.endswith("'"):
            raise ConversionError(f"unterminated single-quoted string {text!r}")
        return text[1:-1].replace("''", "'")

    lowered = text.lower()
    if lowered in ("null", "~"):
        return None
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    if lowered in (".inf", "+.inf"):
        return float("inf")
    if lowered == "-.inf":
        return float("-inf")
    if lowered == ".nan":
        return float("nan")
    if re.fullmatch(r"[-+]?0x[0-9a-fA-F]+", text):
        return int(text, 16)
    if re.fullmatch(r"[-+]?\d+", text):
        return int(text)
    if (re.fullmatch(r"[-+]?(?:\d+\.\d*|\.\d+)(?:[eE][-+]?\d+)?", text)
            or re.fullmatch(r"[-+]?\d+[eE][-+]?\d+", text)):
        return float(text)
    return text


def _parse_flow_value(text: str) -> Any:
    text = text.strip()
    if text.startswith("["):
        if not text.endswith("]"):
            raise ConversionError(f"unterminated flow sequence: {text!r}")
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_flow_value(item) for item in _split_flow_items(inner)]
    if text.startswith("{"):
        if not text.endswith("}"):
            raise ConversionError(f"unterminated flow mapping: {text!r}")
        inner = text[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _split_flow_items(inner):
            key_text, value_text = _split_mapping_entry(item)
            key = _parse_scalar(key_text)
            if not isinstance(key, str):
                key = str(key)
            if key in result:
                raise ConversionError(f"duplicate key {key!r} in flow mapping")
            result[key] = _parse_flow_value(value_text)
        return result
    return _parse_scalar(text)


class _FallbackParser:
    def __init__(self, text: str) -> None:
        self.lines: list[tuple[int, str, int]] = []
        for line_number, raw in enumerate(text.splitlines(), start=1):
            if "\t" in raw[: len(raw) - len(raw.lstrip())]:
                raise ConversionError(
                    f"tab indentation is not supported (line {line_number})"
                )
            stripped = _strip_comment(raw).rstrip()
            if not stripped.strip() or stripped.strip() in ("---", "..."):
                continue
            indent = len(stripped) - len(stripped.lstrip(" "))
            self.lines.append((line_number, stripped[indent:], indent))
        self.index = 0

    def _peek(self):
        if self.index >= len(self.lines):
            return None
        return self.lines[self.index]

    def parse(self) -> Any:
        first = self._peek()
        if first is None:
            return None
        _, _, indent = first
        value = self._parse_block(indent)
        if self.index != len(self.lines):
            line_number, content, actual = self.lines[self.index]
            raise ConversionError(
                f"unexpected indentation at line {line_number}: {content!r} "
                f"(indent {actual})"
            )
        return value

    def _parse_block(self, indent: int) -> Any:
        first = self._peek()
        if first is None:
            return None
        _, content, actual = first
        if actual != indent:
            raise ConversionError(
                f"unexpected indentation at line {first[0]}: {content!r}"
            )
        if content == "-" or content.startswith("- "):
            return self._parse_sequence(indent)
        return self._parse_mapping(indent)

    def _parse_sequence(self, indent: int) -> list[Any]:
        result: list[Any] = []
        while True:
            current = self._peek()
            if current is None:
                break
            line_number, content, actual = current
            if actual != indent or not (content == "-" or content.startswith("- ")):
                if actual > indent:
                    raise ConversionError(
                        f"unexpected indentation at line {line_number}: {content!r}"
                    )
                break
            rest = content[1:].lstrip(" ")
            self.index += 1
            if not rest:
                nested = self._peek()
                if nested is not None and nested[2] > indent:
                    result.append(self._parse_block(nested[2]))
                else:
                    result.append(None)
                continue
            if rest.startswith("- ") or rest == "-":
                raise ConversionError(
                    f"nested inline sequence at line {line_number} is not supported"
                )
            if self._looks_like_mapping(rest):
                result.append(self._parse_sequence_mapping(rest, indent, line_number))
            else:
                result.append(_parse_flow_value(rest))
        return result

    def _parse_sequence_mapping(self, first_entry: str, indent: int, line_number: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        content = first_entry
        current_line = line_number
        while True:
            key_text, value_text = _split_mapping_entry(content)
            key = _parse_scalar(key_text)
            if not isinstance(key, str):
                key = str(key)
            if key in result:
                raise ConversionError(
                    f"duplicate key {key!r} at line {current_line}"
                )
            if value_text.strip():
                result[key] = _parse_flow_value(value_text)
            else:
                nested = self._peek()
                if nested is not None and nested[2] > indent:
                    result[key] = self._parse_block(nested[2])
                else:
                    result[key] = None
            current = self._peek()
            if current is None:
                break
            current_line, content, actual = current
            if actual <= indent:
                break
            if actual != indent + 2:
                raise ConversionError(
                    f"unexpected indentation at line {current_line}: {content!r}"
                )
            self.index += 1
            if content.startswith("- ") or content == "-":
                raise ConversionError(
                    f"sequence item inside mapping at line {current_line} is not supported"
                )
        return result

    @staticmethod
    def _looks_like_mapping(text: str) -> bool:
        try:
            _split_mapping_entry(text)
        except ConversionError:
            return False
        return True

    def _parse_mapping(self, indent: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        while True:
            current = self._peek()
            if current is None:
                break
            line_number, content, actual = current
            if actual != indent or content.startswith("- ") or content == "-":
                if actual > indent:
                    raise ConversionError(
                        f"unexpected indentation at line {line_number}: {content!r}"
                    )
                break
            key_text, value_text = _split_mapping_entry(content)
            key = _parse_scalar(key_text)
            if not isinstance(key, str):
                key = str(key)
            if key in result:
                raise ConversionError(
                    f"duplicate key {key!r} at line {line_number}"
                )
            self.index += 1
            if value_text.strip():
                result[key] = _parse_flow_value(value_text)
            else:
                nested = self._peek()
                if nested is not None and nested[2] > indent:
                    result[key] = self._parse_block(nested[2])
                else:
                    result[key] = None
        return result


def _load_with_fallback(text: str) -> Any:
    return _FallbackParser(text).parse()


# ---------------------------------------------------------------------------
# Normalisation and CLI
# ---------------------------------------------------------------------------

def _normalise(value: Any, path: str = "$") -> Any:
    """Make a loaded document safe for ``json.dumps``."""
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ConversionError(f"non-finite number at {path}")
        return value
    if isinstance(value, list):
        return [_normalise(item, f"{path}[{index}]") for index, item in enumerate(value)]
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                key = str(key)
            if key in result:
                raise ConversionError(f"duplicate key {key!r} at {path}")
            result[key] = _normalise(item, f"{path}.{key}")
        return result
    # PyYAML can produce date/datetime/set objects; stringify them explicitly.
    return str(value)


def convert(text: str, *, force_fallback: bool = False
            ) -> tuple[Any, str]:
    """Convert YAML text into a JSON-ready Python object."""
    if _yaml is not None and not force_fallback:
        data = _load_with_pyyaml(text)
        engine = "PyYAML"
    else:
        data = _load_with_fallback(text)
        engine = "builtin"
    normalised = _normalise(data)
    if not isinstance(normalised, dict):
        raise ConversionError(
            "the configuration root must be a mapping (key/value object)"
        )
    return normalised, engine


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert an Aide Obfuscator legacy YAML config to JSON.",
    )
    parser.add_argument(
        "input", nargs="?", default="config.yml",
        help="legacy YAML file (default: config.yml)",
    )
    parser.add_argument(
        "output", nargs="?",
        help="JSON output file (default: input path with .json suffix)",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="overwrite an existing output file",
    )
    parser.add_argument(
        "--indent", type=int, default=2,
        help="JSON indentation width (default: 2)",
    )
    parser.add_argument(
        "--stdout", action="store_true",
        help="print JSON to stdout instead of writing a file",
    )
    parser.add_argument(
        "--check", action="store_true",
        help="validate the YAML and report what would be written",
    )
    parser.add_argument(
        "--fallback", action="store_true",
        help="use the built-in parser even when PyYAML is installed",
    )
    args = parser.parse_args(argv)

    if args.indent < 0:
        parser.error("--indent must be >= 0")

    input_path = os.path.abspath(args.input)
    output_path = None
    if args.output:
        output_path = os.path.abspath(args.output)
    elif not args.stdout:
        stem, _ = os.path.splitext(input_path)
        output_path = stem + ".json"

    if not os.path.isfile(input_path):
        print(f"error: input file not found: {input_path}", file=sys.stderr)
        return 2
    if output_path and os.path.abspath(input_path) == os.path.abspath(output_path):
        print("error: input and output are the same file", file=sys.stderr)
        return 2
    if output_path and os.path.exists(output_path) and not args.force and not args.check:
        print(
            f"error: output file already exists: {output_path}\n"
            "       pass --force to overwrite it",
            file=sys.stderr,
        )
        return 2

    try:
        with open(input_path, "r", encoding="utf-8-sig") as handle:
            text = handle.read()
    except OSError as exc:
        print(f"error: cannot read {input_path}: {exc}", file=sys.stderr)
        return 2

    try:
        data, engine = convert(text, force_fallback=args.fallback)
    except (ConversionError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(data, indent=args.indent, ensure_ascii=False) + "\n"

    # Round-trip check: the produced document must be valid JSON.
    try:
        json.loads(rendered)
    except json.JSONDecodeError as exc:  # pragma: no cover - defensive
        print(f"error: generated invalid JSON: {exc}", file=sys.stderr)
        return 1

    if args.stdout:
        sys.stdout.write(rendered)
        return 0

    if args.check:
        print(
            f"ok: {input_path} parses as a mapping with {len(data)} top-level "
            f"keys ({engine} parser); would write {len(rendered)} bytes to "
            f"{output_path}"
        )
        return 0

    assert output_path is not None
    try:
        with open(output_path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(rendered)
    except OSError as exc:
        print(f"error: cannot write {output_path}: {exc}", file=sys.stderr)
        return 2

    print(
        f"converted: {input_path} -> {output_path} "
        f"({len(data)} top-level keys, {len(rendered)} bytes, {engine} parser)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

# Generated from the reference implementation. Do not edit by hand:
# changes are made there and regenerated.
"""How a browser picks a document's encoding from its bytes, before parsing.

WHATWG's HTML Standard sniffs a byte order mark, then prescans the first
1024 bytes for a ``meta`` that declares a charset. The prescan reads
attributes from the bytes as written: it decodes no character reference, so
``char&#115;et`` is not ``charset`` to it, while to the parser it is. The
reader here follows the standard's "prescan a byte stream to determine its
encoding" and "get an attribute"; html5lib's own prescan departs from it (no
``<meta/``, one ``charset`` looked for in ``content``, duplicates kept).
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

# html5lib's own dependency: the Encoding Standard's label table.
import webencodings

if TYPE_CHECKING:
    from collections.abc import Iterator

PRESCAN_BYTES = 1024

_SPACE = "\t\n\f\r "
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_ASCII_LETTER = re.compile(r"[A-Za-z]")
_META = re.compile(r"<meta[\t\n\f\r /]", re.IGNORECASE | re.ASCII)
_TAG_NAME_END = re.compile(r"[\t\n\f\r >]")
# The standard's "get an attribute": skip spaces and slashes, a name up to
# "=", a space, "/" or ">", then a quoted or unquoted value after "=". An
# opening quote never closed runs to the end of the input.
_ATTRIBUTE = re.compile(
    r"[\t\n\f\r /]*"
    r"(?P<name>[^\t\n\f\r />][^\t\n\f\r /=>]*)"
    r"(?:[\t\n\f\r ]*=[\t\n\f\r ]*"
    r"""(?:"(?P<dq>[^"]*)"|'(?P<sq>[^']*)'|(?P<open>["'])|(?P<uq>[^\t\n\f\r >]*)))?"""
)
# After the first ``encoding`` of a leading ``<?xml``: "=" and a quoted value
# holding no byte at or below 0x20.
_XML_VALUE = re.compile(rb"""[\x00-\x20]*=[\x00-\x20]*(["'])([\x21-\xff]*?)\1""")
# What a browser reads in place of the encoding a meta names.
_META_REPLACEMENTS = {
    "utf-16be": "utf-8",
    "utf-16le": "utf-8",
    "x-user-defined": "windows-1252",
}


def sniffed_encoding(data: bytes) -> str | None:
    """The encoding a browser takes from ``data``'s byte order mark or prescan, else None.

    A WHATWG encoding name (``utf-8``, ``windows-1252``, ``iso-2022-jp``...).
    """
    if data.startswith(b"\xef\xbb\xbf"):
        return "utf-8"
    if data.startswith(b"\xfe\xff"):
        return "utf-16be"
    if data.startswith(b"\xff\xfe"):
        return "utf-16le"
    head = data[:PRESCAN_BYTES]
    # An XML declaration in UTF-16, before any meta.
    if head.startswith(b"<\x00?\x00x\x00"):
        return "utf-16le"
    if head.startswith(b"\x00<\x00?\x00x"):
        return "utf-16be"
    for attributes in meta_attributes(head.decode("latin-1")):
        encoding = _meta_encoding(attributes)
        if encoding is not None:
            return _META_REPLACEMENTS.get(encoding, encoding)
    return _xml_encoding(head)


def _xml_encoding(head: bytes) -> str | None:
    """The encoding an XML declaration names, the prescan's last resort ("get an XML encoding")."""
    declaration_end = head.find(b">")
    if not head.startswith(b"<?xml") or declaration_end < 0:
        return None
    found = head.find(b"encoding", 0, declaration_end)
    match = _XML_VALUE.match(head, found + len(b"encoding")) if found >= 0 else None
    if match is None:
        return None
    encoding = whatwg_encoding(match[2].decode("latin-1"))
    if encoding in ("utf-16be", "utf-16le"):
        return "utf-8"
    return encoding


def meta_attributes(text: str) -> Iterator[list[tuple[str, str]]]:
    """Each ``meta`` tag's attributes as the prescan reads them, names and values ASCII-lowercased.

    Tags are walked as the prescan walks them: a comment, and the attributes
    of any other tag, are skipped, so a ``meta`` inside them is not read.
    The walk stops at a tag the text ends inside: the prescan then runs out
    of bytes and gives up, and a parser drops a tag cut off at the end.
    """
    position = 0
    end = len(text)
    while (position := text.find("<", position)) >= 0:
        if text.startswith("<!--", position):
            close = text.find("-->", position + 2)
            if close < 0:
                return
            position = close + 3
        elif _META.match(text, position):
            attributes, after = _attributes(text, position + 5)
            if after is None:
                return
            yield attributes
            position = after
        elif _ASCII_LETTER.match(text, position + 1) or (
            text.startswith("</", position) and _ASCII_LETTER.match(text, position + 2)
        ):
            name_end = _TAG_NAME_END.search(text, position + 1)
            after = _attributes(text, name_end.start() if name_end else end)[1]
            if after is None:
                return
            position = after
        elif text.startswith(("<!", "</", "<?"), position):
            close = text.find(">", position + 1)
            if close < 0:
                return
            position = close + 1
        else:
            position += 1


def _attributes(text: str, position: int) -> tuple[list[tuple[str, str]], int | None]:
    """The attributes from ``position`` to the tag's end, and the position after its ``>``.

    The position is None when the text ends before the ``>``.
    """
    attributes: list[tuple[str, str]] = []
    while (match := _ATTRIBUTE.match(text, position)) is not None:
        if match["open"] is not None:
            return attributes, None
        value = match["dq"] if match["dq"] is not None else match["sq"]
        if value is None:
            value = match["uq"] or ""
        attributes.append(
            (match["name"].translate(_ASCII_LOWER), value.translate(_ASCII_LOWER))
        )
        position = match.end()
    # No attribute follows: past any spaces and slashes, a ">" or the end.
    while position < len(text) and text[position] in "\t\n\f\r /":
        position += 1
    return attributes, position + 1 if position < len(text) else None


def _meta_encoding(attributes: list[tuple[str, str]]) -> str | None:
    """The encoding one ``meta`` declares to the prescan, else None."""
    seen: set[str] = set()
    got_pragma = False
    need_pragma: bool | None = None
    # "" stands for the standard's failure: a charset naming no encoding.
    charset: str | None = None
    for name, value in attributes:
        if name in seen:
            continue
        seen.add(name)
        if name == "http-equiv":
            got_pragma = got_pragma or value == "content-type"
        elif name == "content":
            label = content_charset(value)
            encoding = whatwg_encoding(label) if label is not None else None
            if encoding is not None and charset is None:
                charset, need_pragma = encoding, True
        elif name == "charset":
            charset, need_pragma = whatwg_encoding(value) or "", False
    if need_pragma is None or (need_pragma and not got_pragma) or not charset:
        return None
    return charset


def content_charset(value: str) -> str | None:
    """The label HTML's "extracting a character encoding from a meta element" finds, else None."""
    folded = value.translate(_ASCII_LOWER)
    position = 0
    while (found := folded.find("charset", position)) >= 0:
        position = found + len("charset")
        while position < len(value) and value[position] in _SPACE:
            position += 1
        if position >= len(value) or value[position] != "=":
            continue
        position += 1
        while position < len(value) and value[position] in _SPACE:
            position += 1
        if position >= len(value):
            return None
        quote = value[position]
        if quote in "\"'":
            close = value.find(quote, position + 1)
            return value[position + 1 : close] if close >= 0 else None
        end = position
        while end < len(value) and value[end] not in _SPACE + ";":
            end += 1
        return value[position:end]
    return None


def whatwg_encoding(label: str) -> str | None:
    """The Encoding Standard's name for ``label``, trimmed and ASCII case-insensitive, else None."""
    if not label.isascii():
        return None
    encoding = webencodings.lookup(label)
    return encoding.name if encoding is not None else None

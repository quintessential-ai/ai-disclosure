# Generated from the reference implementation. Do not edit by hand:
# changes are made there and regenerated.
"""Canonical content and the markup allowlist (``text-links/2``).

The digest binds a marker to what a recipient reads and what the message
links to or loads, not to the markup carrying it: mail servers and clients
rewrite HTML, re-wrap lines and swap spaces for ``&nbsp;``. Text keeps its
characters but loses its whitespace; each link and image URL enters the
stream where its element starts. The walk writes a URL as ``text-links/1``
does (as written); ``canonical_as`` rewrites that stream into the form a
marker's ``canon`` names, which for ``text-links/2`` serialises http(s) URLs.

What may carry that content is a fixed allowlist of elements, attributes and
URL schemes. Anything else (CSS, comments, foreign content, forms, embedded
documents, content the parser moved out of a table) is a violation. The
detector reports violations rather than predicting how a client would render
them, so "verified" means the content container holds only allowlisted
markup, whose text and links are what was signed. The issuer signs content as
written: it only closes what each part leaves open, so a
violation in the content reads as such, never as "verified".

Both sides read html5lib's HTML5 parse of a whole document, and the issuer
digests the exact string it sends. The rule is specified in
``SPEC.md``; keep the two in step.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import parse_qsl
from xml.etree import ElementTree

import html5lib
from html5lib._tokenizer import HTMLTokenizer
from html5lib.constants import tableInsertModeElements, tokenTypes

from ai_disclosure_verify.jws import MalformedTokenError, b64url_encode, decode_compact
from ai_disclosure_verify.prescan import meta_attributes

if TYPE_CHECKING:
    from collections.abc import Mapping
    from xml.etree.ElementTree import Element

    # html5lib ships no type stubs here: a token is a plain dict.
    _Token = dict[str, Any]

# The canonicalisation the issuer signs messages under. A detector also
# accepts text-links/1, which keeps each URL as written; text-links/2 writes
# each http and https URL in its WHATWG serialisation (``serialise_url``).
CANONICALISATION = "text-links/2"
CANONICALISATION_V1 = "text-links/1"
MESSAGE_CANONICALISATIONS = frozenset({CANONICALISATION_V1, CANONICALISATION})

CONTENT_ATTR = "data-ai-content"
MARKER_ATTR = "data-ai-disclosure"
MARKER_STYLE = "display:none"

type ContentFormat = Literal["html", "text"]

URL_OPEN = "\x1e"
ATTRIBUTE_TEXT_OPEN = "\x1d"
ITEM_CLOSE = "\x1f"

# Larger documents, deeper nesting or more attributes on one tag are refused
# before or during parsing: html5lib's cost grows with the square of the
# nesting depth and of the attributes on one tag.
MAX_DOCUMENT_BYTES = 5 * 1024 * 1024
MAX_DEPTH = 256
MAX_ATTRIBUTES = 64
# Each element costs html5lib up to a scan of the open elements, so a
# document of nothing but tags is slow at the byte cap. Mail with a large
# table stays well under it.
MAX_ELEMENTS = 200_000
# html5lib builds text, attribute values, comments and names by appending to
# a string, and places foster-parented content by scanning the foster
# parent's children, so many short pieces cost the square of their count.
# The parse stops once the characters it copies, or the children it scans,
# pass these.
MAX_COPIED_CHARACTERS = 1 << 31
MAX_FOSTER_SCANS = 1 << 24
# Each container nested in another is digested on its own, so the digests
# cost up to the nesting depth times the document. Containers nest only when
# content copies a labelled message.
MAX_NESTED_CONTAINERS = 4

# Not ``s``, ``del``, ``ins``, ``sub`` or ``sup``: each changes what the text
# says ("We <s>approve</s>", "10<sup>6</sup>") without changing the digest.
ALLOWED_ELEMENTS = frozenset(
    {
        *("p", "br", "div", "span", "a", "b", "strong", "i", "em", "u"),
        *("small", "blockquote", "pre", "code", "hr"),
        *("h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li"),
        *("table", "thead", "tbody", "tfoot", "tr", "td", "th", "caption", "img"),
    }
)
# The parser's document scaffolding; ``title`` and ``meta`` only inside ``head``.
SCAFFOLDING = frozenset({"html", "head", "body"})
HEAD_ELEMENTS = frozenset({"title", "meta"})

# ``dir`` is not global: on a span it isolates digit groups, and reverses
# their order ("2000 3000" shows as "3000 2000") without adding a glyph.
GLOBAL_ATTRIBUTES = frozenset({"lang"})
ELEMENT_ATTRIBUTES: dict[str, frozenset[str]] = {
    "html": frozenset({"dir"}),
    "body": frozenset({"dir"}),
    "a": frozenset({"href", "title"}),
    "img": frozenset({"src", "alt"}),
    "table": frozenset({"border", "cellpadding", "cellspacing", "width"}),
    "td": frozenset({"colspan", "rowspan", "align", "valign", "width"}),
    "th": frozenset({"colspan", "rowspan", "align", "valign", "width"}),
    # A charset declaration only: Exchange adds one to every HTML body.
    "meta": frozenset({"charset", "http-equiv", "content"}),
}
# Outlook's Safe Links attributes: dropped while they fit ``ignored_value_fits``.
IGNORED_ATTRIBUTES: dict[str, frozenset[str]] = {
    "a": frozenset({"originalsrc", "shash"}),
}
URL_SCHEMES: dict[tuple[str, str], frozenset[str]] = {
    ("a", "href"): frozenset({"http", "https", "mailto", "tel"}),
    ("img", "src"): frozenset({"https"}),
}
_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):")
# The digest covers no attribute value but href, title, src and alt, so any
# other value that could hold free text would carry unmarked content. Every listed attribute without a check of its
# own must match its grammar whole, as written: no surrounding whitespace.
# re.ASCII keeps IGNORECASE from folding non-ASCII letters (U+017F, U+212A).
_COUNT = re.compile(r"[0-9]{1,5}", re.ASCII)
VALUE_GRAMMARS: dict[str, re.Pattern[str]] = {
    # A primary language, an optional script and an optional region; no
    # variants or extensions, which could spell hyphenated words. ``x-none``
    # is what Word writes for "no language".
    "lang": re.compile(
        r"(?:[a-z]{2,3}(?:-[a-z]{4})?(?:-(?:[a-z]{2}|[0-9]{3}))?|x-none)?",
        re.ASCII | re.IGNORECASE,
    ),
    "border": _COUNT,
    "cellpadding": _COUNT,
    "cellspacing": _COUNT,
    "colspan": _COUNT,
    "rowspan": _COUNT,
    "width": re.compile(
        r"[0-9]{1,5}(?:\.[0-9]{1,5})?(?:%|px)?", re.ASCII | re.IGNORECASE
    ),
    "align": re.compile(r"left|center|right|justify|char", re.ASCII | re.IGNORECASE),
    "valign": re.compile(r"top|middle|bottom|baseline", re.ASCII | re.IGNORECASE),
}
MAX_LANG_LENGTH = 64
# An ignored attribute stays out of the digest only while its value fits:
# Safe Links writes a URL and a standard base64 hash, never free text.
_SHASH = re.compile(r"(?=.{1,88}\Z)[A-Za-z0-9+/]+={0,2}", re.ASCII | re.DOTALL)

# The doctypes a sender may write, as (public identifier, system identifier),
# None for an absent one. Every other identifier would be free text outside
# the digest.
_DOCTYPE_IDS: frozenset[tuple[str | None, str | None]] = frozenset(
    {
        (None, None),
        (None, "about:legacy-compat"),
        *(
            pair
            for public, system in (
                ("-//W3C//DTD HTML 4.01//EN", "http://www.w3.org/TR/html4/strict.dtd"),
                (
                    "-//W3C//DTD HTML 4.01 Transitional//EN",
                    "http://www.w3.org/TR/html4/loose.dtd",
                ),
                (
                    "-//W3C//DTD HTML 4.01 Frameset//EN",
                    "http://www.w3.org/TR/html4/frameset.dtd",
                ),
                (
                    "-//W3C//DTD HTML 4.0//EN",
                    "http://www.w3.org/TR/REC-html40/strict.dtd",
                ),
                (
                    "-//W3C//DTD HTML 4.0 Transitional//EN",
                    "http://www.w3.org/TR/REC-html40/loose.dtd",
                ),
                (
                    "-//W3C//DTD HTML 4.0 Frameset//EN",
                    "http://www.w3.org/TR/REC-html40/frameset.dtd",
                ),
                (
                    "-//W3C//DTD XHTML 1.0 Strict//EN",
                    "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd",
                ),
                (
                    "-//W3C//DTD XHTML 1.0 Transitional//EN",
                    "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd",
                ),
                (
                    "-//W3C//DTD XHTML 1.0 Frameset//EN",
                    "http://www.w3.org/TR/xhtml1/DTD/xhtml1-frameset.dtd",
                ),
            )
            # Exchange writes the public identifier alone.
            for pair in ((public, system), (public, None))
        ),
    }
)

# Elements whose content a browser never renders as text. Matched by local
# name in any namespace. Each is also a violation; this only decides what
# counts as text before or outside a container.
NON_RENDERED = frozenset(
    {"script", "style", "template", "title", "iframe", "noembed", "noframes"}
)

# Spelled out rather than ``\s`` so every implementation removes the same
# set: Python's and JavaScript's ``\s`` differ (U+001C-U+001F, U+FEFF).
_TEXT_WHITESPACE = re.compile(
    r"[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200d\u2028\u2029\u202f\u205f\u2060\u3000\ufeff]"
)
_ASCII_WHITESPACE = frozenset("\t\n\f\r ")
_CONTROLS = re.compile(r"[\x00-\x1f\x7f]")
# WHATWG URL preprocessing: trim C0 controls and spaces, drop tab and newline.
_URL_EDGES = "".join(chr(c) for c in range(0x21))
_URL_TAB_OR_NEWLINE = re.compile(r"[\t\n\r]")

# Microsoft Defender Safe Links rewrites links on delivery into this host,
# carrying the original target in the ``url`` query parameter. Only a host
# that a WHATWG parser would also read as exactly this is unwrapped.
_SAFELINKS_HOST = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.safelinks\.protection\.outlook\.com"
)

_DOCUMENT_ROOT = "DOCUMENT_ROOT"
_DOCTYPE = "<!DOCTYPE>"
_COMMENT: Any = ElementTree.Comment


class UnparseableHtmlError(ValueError):
    """The document is too large or too deep, or the HTML parser failed on it."""


_EtreeBuilder: Any = html5lib.getTreeBuilder("etree", fullTree=True)


class _TreeBuilder(_EtreeBuilder):
    """html5lib's etree builder, recording foster parenting, capping depth, size and work.

    Every foster-parenting insertion goes through
    ``getTableMisnestedNodePosition``; the table it moves content in front of
    is recorded, so the walk can place the violation.
    """

    max_depth = MAX_DEPTH
    max_elements = MAX_ELEMENTS
    max_bytes = MAX_DOCUMENT_BYTES
    max_copied = MAX_COPIED_CHARACTERS
    max_scans = MAX_FOSTER_SCANS

    def reset(self) -> None:
        super().reset()
        self.fostered: list[Element] = []
        # Tokens the parser drops, each with the element open when it came
        # (None before the root exists), so the walk can place the violation.
        self.discarded: list[tuple[Element | None, str]] = []
        # The start tag being processed, and whether an element was built
        # from it; one that builds nothing was ignored.
        self.pending: Any = None
        self.pending_used = False
        self.inserted = 0
        self.copied = 0
        self.scans = 0

    def current_anchor(self) -> Element | None:
        """The element a token arriving now would be placed in, or None before the root."""
        return self.openElements[-1]._element if self.openElements else None

    def discard(self, name: str, anchor: Element | None) -> None:
        """Record a violation ``name`` for a token the parser drops."""
        self.discarded.append((anchor, name))

    def _use(self, token: Any) -> None:
        if token is self.pending:
            self.pending_used = True

    def insertRoot(self, token: Any) -> None:
        self._use(token)
        super().insertRoot(token)

    def createElement(self, token: Any) -> Any:
        self._use(token)
        return super().createElement(token)

    def charge(self, copied: int) -> None:
        """Count ``copied`` characters of string building against ``max_copied``."""
        self.copied += copied
        if self.copied > self.max_copied:
            msg = f"parsing the HTML copies more than {self.max_copied} characters"
            raise UnparseableHtmlError(msg)

    def insertElementNormal(self, token: Any) -> Any:
        self._check_depth()
        self._use(token)
        return super().insertElementNormal(token)

    def insertElementTable(self, token: Any) -> Any:
        self._check_depth()
        self._use(token)
        return super().insertElementTable(token)

    def insertText(self, data: str, parent: Any = None) -> None:
        # html5lib appends ``data`` to the text or the last child's tail; a
        # foster-parented insertion is charged where its position is found.
        fostering = (
            self.insertFromTable
            and self.openElements[-1].name in tableInsertModeElements
        )
        if not fostering:
            element = (self.openElements[-1] if parent is None else parent)._element
            text = element[-1].tail if len(element) else element.text
            self.charge(len(data) + len(text or ""))
        super().insertText(data, parent)

    def getTableMisnestedNodePosition(self) -> Any:
        parent, insert_before = super().getTableMisnestedNodePosition()
        anchor = insert_before if insert_before is not None else parent
        self.fostered.append(anchor._element)
        # html5lib lists the foster parent's children to insert before the
        # table, and may append to the text in front of it; so does this.
        element = parent._element
        self.scans += 2 * len(element)
        if self.scans > self.max_scans:
            msg = f"placing foster-parented content scans more than {self.max_scans} elements"
            raise UnparseableHtmlError(msg)
        children = list(element)
        index = (
            children.index(insert_before._element)
            if insert_before is not None
            else len(children)
        )
        text = children[index - 1].tail if index else element.text
        self.charge(len(text or ""))
        return parent, insert_before

    def _check_depth(self) -> None:
        if len(self.openElements) >= self.max_depth:
            msg = f"elements nested more than {self.max_depth} deep"
            raise UnparseableHtmlError(msg)
        self.inserted += 1
        if self.inserted > self.max_elements:
            msg = f"more than {self.max_elements} elements"
            raise UnparseableHtmlError(msg)


class _Tokenizer(HTMLTokenizer):
    """html5lib's tokenizer, capping the attributes on one tag and charging its work.

    html5lib checks each new attribute against every earlier one on the tag,
    so the cost of one tag grows with the square of its attribute count.
    """

    def __iter__(self) -> Any:
        # html5lib's own loop, plus a charge per step for the string the
        # token being built holds: a step appends to it at most once.
        self.tokenQueue = deque([])
        parser: Any = self.parser
        tree = parser.tree
        finished = None
        self._seen_token = False
        self._duplicated: Any = None
        # A doctype the tokenizer raised a parse error on while reading it:
        # html5lib leaves ``correct`` set for junk after its identifiers.
        self._errored_doctype: Any = None
        while self.state():
            token = self.currentToken
            if token is not None and token is not finished:
                tree.charge(_building_length(token))
            # Taken whole: popping a list from the front is linear per pop, so
            # a run of invalid code points made the parse quadratic.
            reading_doctype = (
                token is not None
                and token is not finished
                and token.get("type") == _DOCTYPE_TOKEN
            )
            if self.stream.errors:
                errors = self.stream.errors[:]
                self.stream.errors.clear()
                if reading_doctype:
                    self._errored_doctype = token
                for error in errors:
                    yield {"type": _PARSE_ERROR, "data": error}
            while self.tokenQueue:
                queued = self.tokenQueue.popleft()
                if queued is token:
                    finished = token
                elif reading_doctype and queued["type"] == _PARSE_ERROR:
                    self._errored_doctype = token
                anchor = self._note_discards(queued, tree)
                before = _tree_state(tree)
                yield queued
                # Resumed once the tree builder has processed ``queued``.
                if queued is tree.pending:
                    if not tree.pending_used and _start_tag_dropped(queued, tree):
                        tree.discard(f"<{queued['name']}>[ignored]", anchor)
                    tree.pending = None
                elif (
                    queued["type"] == _END_TAG_TOKEN
                    and not queued["data"]
                    and queued["name"] not in _NAMED_ELEMENTS
                    and _tree_state(tree) == before
                ):
                    # Ignored: it closed nothing and inserted nothing.
                    tree.discard(f"</{queued['name']}>", anchor)
        # At the end of input html5lib drops a tag still open, unread.
        token = self.currentToken
        if (
            token is not None
            and token is not finished
            and token.get("type") in (_START_TAG_TOKEN, _END_TAG_TOKEN)
        ):
            slash = "/" if token["type"] == _END_TAG_TOKEN else ""
            name = str(token.get("name") or "").translate(_ASCII_LOWER)
            tree.discard(f"<{slash}{name}>[truncated]", tree.current_anchor())

    def _note_discards(self, token: _Token, tree: Any) -> Element | None:
        """Record what the parser will drop of ``token``; the element it arrives in."""
        anchor = tree.current_anchor()
        kind = token["type"]
        if kind == _DOCTYPE_TOKEN:
            # Only a correct doctype as the first token is kept and checked;
            # html5lib drops a later one, and the bogus part of an incorrect one.
            if (
                self._seen_token
                or not token.get("correct", False)
                or token is self._errored_doctype
            ):
                tree.discard("!doctype", anchor)
        elif kind == _END_TAG_TOKEN:
            if token["data"]:
                tree.discard(f"</{token['name']}>[attributes]", anchor)
        elif kind == _START_TAG_TOKEN:
            if token is self._duplicated:
                tree.discard(f"<{token['name']}>[duplicate-attribute]", anchor)
            tree.pending = token
            tree.pending_used = False
        if kind not in (_SPACE_TOKEN, _PARSE_ERROR):
            self._seen_token = True
        return anchor

    def bogusDoctypeState(self) -> bool:
        # html5lib skips to the doctype's end here, dropping what it skips.
        self._errored_doctype = self.currentToken
        return super().bogusDoctypeState()

    def emitCurrentToken(self) -> None:
        # html5lib keeps the first of two attributes with one name and drops
        # the other's value unread.
        token = self.currentToken
        if token is not None and token["type"] == _START_TAG_TOKEN:
            data: Any = token["data"]
            names = [name for name, _ in data]
            if len(set(names)) != len(names):
                self._duplicated = token
        super().emitCurrentToken()

    def beforeAttributeNameState(self) -> bool:
        result = super().beforeAttributeNameState()
        self._check_attributes()
        return result

    def afterAttributeNameState(self) -> bool:
        result = super().afterAttributeNameState()
        self._check_attributes()
        return result

    def _check_attributes(self) -> None:
        token = self.currentToken
        data = token.get("data") if token is not None else None
        if isinstance(data, list) and len(data) > MAX_ATTRIBUTES:
            msg = f"a tag carries more than {MAX_ATTRIBUTES} attributes"
            raise UnparseableHtmlError(msg)


_PARSE_ERROR = tokenTypes["ParseError"]
_COMMENT_TOKEN = tokenTypes["Comment"]
_DOCTYPE_TOKEN = tokenTypes["Doctype"]
_START_TAG_TOKEN = tokenTypes["StartTag"]
_END_TAG_TOKEN = tokenTypes["EndTag"]
_SPACE_TOKEN = tokenTypes["SpaceCharacters"]
# Tag names a dropped tag may carry: they hold no text of their own.
_NAMED_ELEMENTS = ALLOWED_ELEMENTS | SCAFFOLDING | HEAD_ELEMENTS


def _start_tag_dropped(token: _Token, tree: Any) -> bool:
    """True when a start tag the builder built nothing from carries a name or value it dropped.

    html5lib builds no element from an ``html`` or ``body`` tag after the
    first; it copies each attribute the element lacks onto it and drops the
    others' values.
    """
    name = token["name"]
    attributes = token["data"]
    if not isinstance(attributes, dict):
        return True
    if name in ("html", "body"):
        target = next((e for e in tree.openElements if e.name == name), None)
        if target is not None:
            kept = target._element.attrib
            return any(kept.get(key) != value for key, value in attributes.items())
    return bool(attributes) or name not in _NAMED_ELEMENTS


def _tree_state(tree: Any) -> tuple[int, int, int]:
    """The open-element stack and the insertion count: unchanged by a token the builder ignored."""
    top = id(tree.openElements[-1]) if tree.openElements else 0
    return len(tree.openElements), top, tree.inserted


def _building_length(token: Mapping[str, Any]) -> int:
    """Characters in the strings an unfinished token is being built into."""
    kind = token.get("type")
    if kind == _COMMENT_TOKEN:
        return len(token.get("data") or "")
    if kind == _DOCTYPE_TOKEN:
        return sum(len(token.get(k) or "") for k in ("name", "publicId", "systemId"))
    data = token.get("data")
    last = data[-1] if isinstance(data, list) and data else ("", "")
    return len(token.get("name") or "") + len(last[0]) + len(last[1])


class _Parser(html5lib.HTMLParser):
    def reset(self) -> None:
        # ``_parse`` creates the tokenizer and calls ``reset`` straight after,
        # before reading any input: the one point to swap in the capped one.
        self.tokenizer.__class__ = _Tokenizer
        super().reset()


@dataclass(frozen=True)
class _ParseNotes:
    """What the parser recorded beside the tree: foster parenting and dropped tokens."""

    fostered: list[Element]
    discarded: list[tuple[Element | None, str]]


def _parse_document(
    document: str, builder: type[_TreeBuilder]
) -> tuple[Element, _ParseNotes]:
    """Parse ``document`` within the caps.

    Raises:
        UnparseableHtmlError: Larger, more deeply nested or with more
            elements than the builder allows, over ``MAX_ATTRIBUTES`` on one
            tag, or html5lib failed on it.

    """
    max_bytes = builder.max_bytes
    if len(document) > max_bytes or (
        len(document) * 4 > max_bytes
        and len(document.encode("utf-8", errors="surrogatepass")) > max_bytes
    ):
        msg = f"the HTML is larger than {max_bytes} bytes"
        raise UnparseableHtmlError(msg)
    parser = _Parser(tree=builder, namespaceHTMLElements=False)
    try:
        root = parser.parse(document)
    except UnparseableHtmlError:
        raise
    except Exception as exc:
        # html5lib asserts on some inputs; any failure reads as unparseable.
        msg = f"the HTML parser failed: {type(exc).__name__}"
        raise UnparseableHtmlError(msg) from exc
    return root, _ParseNotes(parser.tree.fostered, parser.tree.discarded)


def attribute_allowed(tag: str, name: str, value: str) -> bool:
    """True when the allowlist lets ``tag`` carry ``name="value"`` (HTML namespace)."""
    if name not in GLOBAL_ATTRIBUTES and name not in ELEMENT_ATTRIBUTES.get(tag, ()):
        return False
    schemes = URL_SCHEMES.get((tag, name))
    if schemes is not None:
        return _scheme_allowed(value, schemes) and not _has_dot_segment(value)
    if tag == "meta" and name == "http-equiv":
        return _ascii_folded(value) == "content-type"
    # A browser decodes a body that declares another charset differently from
    # the checker, which reads it as UTF-8 text.
    if tag == "meta" and name == "charset":
        return label_encoding(value) == "utf-8"
    if tag == "meta" and name == "content":
        return _content_allowed(value)
    # On the root or the body, a direction applies to the whole message.
    if tag in ("html", "body") and name == "dir":
        return _ascii_folded(value) == "ltr"
    if name == "lang" and len(value) > MAX_LANG_LENGTH:
        return False
    grammar = VALUE_GRAMMARS.get(name)
    return grammar is None or grammar.fullmatch(value) is not None


def _content_allowed(value: str) -> bool:
    """A meta ``content`` that is ``text/html``, optionally with a UTF-8 charset.

    Nothing else fits: an allowed meta is scaffolding outside the digest, so
    any other parameter, type or trailing text would be unsigned free text.
    """
    match = _META_CONTENT.fullmatch(_ascii_folded(value))
    if match is None:
        return False
    label = next((group for group in match.groups() if group is not None), None)
    return label is None or label in _UTF8_LABELS


# The only meta ``content`` forms allowed, after ASCII trimming and folding:
# ``text/html``, optionally ``;``, ASCII whitespace and one charset label,
# bare or quoted.
_META_CONTENT = re.compile(
    r"""text/html(?:;[\t\n\f\r ]*charset=(?:"([a-z0-9_.:-]+)"|'([a-z0-9_.:-]+)'|([a-z0-9_.:-]+)))?""",
    re.ASCII,
)


def content_charsets(value: str) -> list[str]:
    """The labels of every ``charset`` parameter in a content-type value."""
    return [
        next(group for group in match.groups() if group is not None)
        for match in _CONTENT_CHARSET.finditer(value)
    ]


# The WHATWG Encoding Standard's labels for UTF-8 and for windows-1252.
_UTF8_LABELS = frozenset(
    {
        "unicode-1-1-utf-8",
        "unicode11utf8",
        "unicode20utf8",
        "utf-8",
        "utf8",
        "x-unicode20utf8",
    }
)
_WINDOWS_1252_LABELS = frozenset(
    {
        "ansi_x3.4-1968",
        "ascii",
        "cp1252",
        "cp819",
        "csisolatin1",
        "ibm819",
        "iso-8859-1",
        "iso-ir-100",
        "iso8859-1",
        "iso88591",
        "iso_8859-1",
        "iso_8859-1:1987",
        "l1",
        "latin1",
        "us-ascii",
        "windows-1252",
        "x-cp1252",
    }
)
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
# The charset parameter of a content-type value, as HTML extracts it from a
# meta. ASCII only: under Unicode case folding "charſet" matches.
_CONTENT_CHARSET = re.compile(
    r"""charset[\t\n\f\r ]*=[\t\n\f\r ]*(?:"([^"]*)"|'([^']*)'|([^\t\n\f\r ;]+))""",
    re.IGNORECASE | re.ASCII,
)


def _ascii_folded(value: str) -> str:
    """``value`` trimmed of ASCII whitespace, with only A-Z lower-cased."""
    return value.strip("\t\n\f\r ").translate(_ASCII_LOWER)


def label_encoding(label: str) -> Literal["utf-8", "windows-1252"] | None:
    """The encoding the WHATWG Encoding Standard maps ``label`` to, when it is UTF-8 or windows-1252.

    The label is trimmed of ASCII whitespace and compared ASCII
    case-insensitively, as the standard's "get an encoding" does. Any other
    label, known to the standard or not, gives None.
    """
    folded = _ascii_folded(label)
    if folded in _UTF8_LABELS:
        return "utf-8"
    if folded in _WINDOWS_1252_LABELS:
        return "windows-1252"
    return None


def ignored_value_fits(name: str, value: str, attributes: Mapping[str, str]) -> bool:
    """True when an ignored Safe Links attribute on an ``a`` holds what Safe Links writes.

    ``originalsrc`` fits only when, after WHATWG preprocessing, it is exactly
    the link's target: the preprocessed ``href``, or the preprocessed target a
    strictly valid Safe Links ``href`` wraps. The comparison is of plain
    strings, and ``originalsrc`` is never unwrapped: any lossy step (dot
    segments, case folding, a wrapper's other parameters) could hide text the
    digest does not cover. ``shash`` fits only as standard base64 of at most
    88 characters, on an ``a`` whose ``originalsrc`` fits.
    """
    href = attributes.get("href")
    if name == "originalsrc":
        return href is not None and _preprocess_url(value) == _link_target(href)
    original = attributes.get("originalsrc")
    return (
        _SHASH.fullmatch(value) is not None
        and original is not None
        and ignored_value_fits("originalsrc", original, attributes)
    )


def _has_dot_segment(value: str) -> bool:
    """True when an http(s) URL, or the Safe Links target it wraps, has a ``.`` or ``..`` path segment.

    Serialisation resolves those segments, so text in a segment they remove
    would not reach the digest.
    """
    url = _preprocess_url(value)
    target = _safelinks_target(url)
    return any(
        segment.translate(_ASCII_LOWER) in _SINGLE_DOT | _DOUBLE_DOT
        for candidate in (url, None if target is None else _preprocess_url(target))
        if candidate is not None
        for segment in _http_path(candidate).replace("\\", "/").split("/")
    )


def _http_path(url: str) -> str:
    """The path of an http(s) URL as written, else the empty string."""
    match = _SPECIAL_AUTHORITY.match(url)
    if match is None or match.group(1).translate(_ASCII_LOWER) not in _DEFAULT_PORTS:
        return ""
    return re.split(r"[?#]", match.group(3), maxsplit=1)[0]


def _link_target(href: str) -> str:
    """The preprocessed ``href``, or the preprocessed target of a Safe Links ``href``."""
    url = _preprocess_url(href)
    target = _safelinks_target(url)
    return url if target is None else _preprocess_url(target)


def _scheme_allowed(value: str, schemes: frozenset[str]) -> bool:
    """The URL, and a Safe Links target it wraps, has a scheme in ``schemes``."""
    url = _preprocess_url(value)
    match = _SCHEME.match(url)
    if match is None or match.group(1).translate(_ASCII_LOWER) not in schemes:
        return False
    target = _safelinks_target(url)
    if target is None:
        return True
    match = _SCHEME.match(_preprocess_url(target))
    return match is not None and match.group(1).translate(_ASCII_LOWER) in schemes


def _attribute_items(tag: str, attributes: Mapping[str, str]) -> list[tuple[str, str]]:
    """The URL and attribute-text items ``tag`` contributes, in stream order."""
    names = _ITEM_ATTRIBUTES.get(tag)
    if names is None:
        return []
    url_name, text_name = names
    found: list[tuple[str, str]] = []
    url = normalise_url(attributes.get(url_name) or "")
    if url:
        found.append(("url", url))
    text = attributes.get(text_name)
    if text is not None and _finish_text([text]):
        found.append(("attribute", text))
    return found


# The URL attribute, then the attribute text, an element contributes.
_ITEM_ATTRIBUTES: dict[str, tuple[str, str]] = {
    "a": ("href", "title"),
    "img": ("src", "alt"),
}


def digest_of_canonical(canonical: str) -> str:
    """Digest of content already in canonical form."""
    return b64url_encode(hashlib.sha256(_utf8(canonical)).digest())


_SURROGATE = re.compile("[\ud800-\udfff]")


def _scalar_values(text: str) -> str:
    """``text`` as WHATWG's scalar value string, as a JavaScript ``TextEncoder`` reads it."""
    if _SURROGATE.search(text):
        return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    return text


def _utf8(text: str) -> bytes:
    return _scalar_values(text).encode("utf-8")


def normalise_url(value: str) -> str:
    """A URL attribute value as it enters the stream (without the delimiters).

    A URL is trimmed of C0 controls and spaces and loses tabs and newlines,
    as WHATWG URL parsing does; a strictly valid Safe Links wrapper is
    replaced by its target. Remaining controls are percent-encoded. No case
    folding.
    """
    url = _preprocess_url(value)
    target = _safelinks_target(url)
    if target is not None:
        url = _preprocess_url(target)
    return _CONTROLS.sub(lambda m: f"%{ord(m.group()):02X}", url)


# ---------------------------------------------------------------------------
# text-links/2: URL serialisation
# ---------------------------------------------------------------------------

_URL_ITEM = re.compile(
    f"{URL_OPEN}([^{ATTRIBUTE_TEXT_OPEN}{URL_OPEN}{ITEM_CLOSE}]*){ITEM_CLOSE}"
)


def canonical_as(canonical: str, canon: str) -> str:
    """The text-links/1 form ``canonical`` rewritten as ``canon`` reads it.

    The two differ only in URL items, which the stream delimits
    unambiguously, so text-links/2 rewrites each one through ``serialise_url``.
    """
    if canon == CANONICALISATION_V1:
        return canonical
    if canon != CANONICALISATION:
        msg = f"unsupported canonicalisation {canon!r}"
        raise ValueError(msg)
    return _URL_ITEM.sub(
        lambda m: f"{URL_OPEN}{serialise_url(m.group(1))}{ITEM_CLOSE}", canonical
    )


# WHATWG percent-encode sets, minus the C0 control set (code points below
# U+0020 or above U+007E), which ``_percent_encode`` always applies.
_FRAGMENT_SET = frozenset(' "<>`')
_QUERY_SET = frozenset(' "#<>')
_SPECIAL_QUERY_SET = _QUERY_SET | {"'"}
_PATH_SET = _QUERY_SET | frozenset("?^`{}")
_USERINFO_SET = _PATH_SET | frozenset("/:;=@[\\]^|")

_DEFAULT_PORTS = {"http": 80, "https": 443}
_SPECIAL_AUTHORITY = re.compile(
    r"([A-Za-z][A-Za-z0-9+.\-]*)://([^/?#]*)(.*)\Z", re.DOTALL
)
_HOST_LABEL = re.compile(r"[a-z0-9-]+\Z")
_NUMERIC_LABEL = re.compile(r"[0-9]+\Z|0[xX][0-9A-Fa-f]*\Z")
_SINGLE_DOT = frozenset({".", "%2e"})
_DOUBLE_DOT = frozenset({"..", ".%2e", "%2e.", "%2e%2e"})


def serialise_url(url: str) -> str:
    """WHATWG's serialisation of an http(s) URL the spec covers; any other URL as written."""
    return _serialise_http_url(url) or url


def _serialise_http_url(url: str) -> str | None:
    """WHATWG's serialisation of an http(s) URL this handles, else None."""
    match = _SPECIAL_AUTHORITY.match(url)
    if match is None or "\\" in url:
        return None
    scheme = match.group(1).translate(_ASCII_LOWER)
    if scheme not in _DEFAULT_PORTS:
        return None
    authority, rest = match.group(2), match.group(3)
    userinfo, at, host_port = authority.rpartition("@")
    host, colon, port_text = host_port.partition(":")
    # A non-ASCII host is kept as written.
    if not host or not host.isascii():
        return None
    host = host.translate(_ASCII_LOWER)
    if not _host_handled(host):
        return None
    port = ""
    if colon and port_text:
        if not port_text.isascii() or not port_text.isdigit():
            return None
        # WHATWG allows any number of leading zeros; past them, more than five
        # digits is out of range, and int() refuses a very long digit string.
        digits = port_text.lstrip("0") or "0"
        if len(digits) > 5 or int(digits) > 65535:
            return None
        if int(digits) != _DEFAULT_PORTS[scheme]:
            port = f":{int(digits)}"
    rest, hash_sign, fragment = rest.partition("#")
    path, question, query = rest.partition("?")
    try:
        credentials = ""
        if at:
            user, _, password = userinfo.partition(":")
            user = _percent_encode(user, _USERINFO_SET)
            password = _percent_encode(password, _USERINFO_SET)
            if user or password:
                credentials = f"{user}:{password}@" if password else f"{user}@"
        serialised = (
            f"{scheme}://{credentials}{host}{port}{_serialise_path(path)}"
            + (f"?{_percent_encode(query, _SPECIAL_QUERY_SET)}" if question else "")
            + (f"#{_percent_encode(fragment, _FRAGMENT_SET)}" if hash_sign else "")
        )
    except UnicodeEncodeError:  # a lone surrogate has no UTF-8 form
        return None
    return serialised


def _host_handled(host: str) -> bool:
    """A lower-case ASCII domain WHATWG keeps as it is, else False."""
    labels = host.split(".")
    if labels[-1] == "" and len(labels) > 1:
        labels = labels[:-1]
    if _NUMERIC_LABEL.match(labels[-1]):
        return False  # an IPv4 address, or one WHATWG refuses
    return all(
        _HOST_LABEL.match(label) and not label.startswith("xn--") for label in labels
    )


def _serialise_path(path: str) -> str:
    """WHATWG's path of a special URL: dot segments resolved, percent-encoded."""
    segments = path[1:].split("/") if path else [""]
    out: list[str] = []
    for index, raw in enumerate(segments):
        segment = _percent_encode(raw, _PATH_SET)
        last = index == len(segments) - 1
        if segment.translate(_ASCII_LOWER) in _DOUBLE_DOT:
            if out:
                out.pop()
            if last:
                out.append("")
        elif segment.translate(_ASCII_LOWER) in _SINGLE_DOT:
            if last:
                out.append("")
        else:
            out.append(segment)
    return "/" + "/".join(out)


def _percent_encode(text: str, extra: frozenset[str]) -> str:
    """``text`` with the C0 control set and ``extra`` percent-encoded as UTF-8."""
    return "".join(
        "".join(f"%{byte:02X}" for byte in char.encode("utf-8"))
        if not " " < char < "\x7f" or char in extra
        else char
        for char in text
    )


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------


@dataclass
class ContentRegion:
    """A ``data-ai-content`` container found in a document.

    Its items are ``stream[start:end]``: the walk stores each item once, in
    the document's stream, however many containers hold it.
    """

    mid: str
    text_before: bool
    in_blockquote: bool
    nested: bool
    stream: list[tuple[str, str]] = field(default_factory=list, repr=False)
    start: int = 0
    end: int | None = None
    _form: str | None = field(default=None, init=False, repr=False)
    _digests: dict[str, str] = field(default_factory=dict, init=False, repr=False)

    @property
    def leads(self) -> bool:
        """True when the region opens the document: nothing before it, not quoted, not nested."""
        return not (self.text_before or self.in_blockquote or self.nested)

    @property
    def items(self) -> list[tuple[str, str]]:
        """The text, URL and attribute-text items inside the container."""
        return self.stream[self.start : self.end]

    @property
    def canonical(self) -> str:
        """The region's content in canonical form, computed once."""
        if self._form is None:
            self._form = _canonical(self.items)
        return self._form

    def digest(self, canon: str) -> str:
        """The digest of the region's content under ``canon``, computed once per canon.

        Raises:
            ValueError: ``canon`` is not a message canonicalisation.

        """
        if canon not in self._digests:
            self._digests[canon] = digest_of_canonical(
                canonical_as(self.canonical, canon)
            )
        return self._digests[canon]


@dataclass(frozen=True)
class BodyMarker:
    """A ``data-ai-disclosure`` attribute value found in a document.

    ``leads`` is True when nothing that counts as content comes before the
    element, and it is neither in a ``blockquote`` nor in a container.
    """

    value: str
    order: int
    leads: bool = False


@dataclass(frozen=True)
class Violation:
    """Markup outside the allowlist, and the content containers it sits in.

    ``name`` is an element (``style``), an element's attribute
    (``p[style]``), or one of ``#comment``, ``#foster-parented``,
    ``#text-in-head``, ``#content-not-in-body``, ``#conflicting-charset``,
    ``#escape-character``, ``#prescan-charset``, ``#undeclared-encoding``
    and ``#invalid-bytes``.
    """

    name: str
    containers: tuple[str, ...]

    def located(self, mid: str | None) -> str:
        """``inside:NAME`` when it sits in the container for ``mid``, else ``outside:NAME``."""
        where = "inside" if mid is not None and mid in self.containers else "outside"
        return f"{where}:{self.name}"


@dataclass
class DocumentScan:
    """What a parsed document carries: regions, markers, items, violations, elements."""

    regions: dict[str, ContentRegion]
    markers: list[BodyMarker]
    items: list[tuple[str, str]]
    violations: list[Violation]
    # Content elements and items, by the mid of the outermost container
    # holding them (None: none). Counted rather than compared by length, so a
    # combining mark after a container cannot compose into it unseen.
    elements: dict[str | None, int]
    content_items: dict[str | None, int]
    # Hidden blocks in their issued shape, by the ``order`` of their marker.
    hidden_blocks: list[int] = field(default_factory=list)

    def has_content_outside(
        self, region: ContentRegion, own_block: int | None = None
    ) -> bool:
        """True when the document has text, URLs or elements the region does not hold.

        Any element counts, even one with no text or URL. Of the hidden
        blocks, only the one holding marker ``own_block`` (its ``order``) is
        not content.
        """
        return any(
            count
            for counts in (self.elements, self.content_items)
            for mid, count in counts.items()
            if mid != region.mid
        ) or any(order != own_block for order in self.hidden_blocks)


def scan_html(document: str, encoding: str | None = None) -> DocumentScan:
    """Parse ``document`` as HTML5 and walk the whole tree once.

    ``encoding`` is the encoding a MIME charset established for the
    document: a ``meta`` declaring another is ``#conflicting-charset``.

    Raises:
        UnparseableHtmlError: The document is over one of the caps
            (``MAX_DOCUMENT_BYTES``, ``MAX_DEPTH``, ``MAX_ATTRIBUTES``,
            ``MAX_ELEMENTS``, ``MAX_COPIED_CHARACTERS``, ``MAX_FOSTER_SCANS``,
            ``MAX_NESTED_CONTAINERS``), or the parser or the walk failed on it.

    """
    root, notes = _parse_document(document, _TreeBuilder)
    scan = _scan(root, notes, encoding)
    # The parser decodes a character reference the prescan reads as written,
    # and past the prescan's 1024 bytes a browser may still act on a meta.
    # Read without a parser, as the prescan reads tags: a meta it skips, in
    # a comment or another tag's attribute, is not checked here.
    for attributes in meta_attributes(document):
        for name, value in attributes:
            if name in ("charset", "content") and "&" in value:
                scan.violations.append(Violation(name=f"meta[{name}]", containers=()))
    return scan


def _scan(
    root: Element, notes: _ParseNotes, encoding: str | None = None
) -> DocumentScan:
    walker = _Walker(notes, encoding)
    try:
        walker.walk(root)
    except UnparseableHtmlError:
        raise
    except Exception as exc:
        # Any failure of the walk reads as unparseable, never as a verdict.
        msg = f"the HTML walk failed: {type(exc).__name__}"
        raise UnparseableHtmlError(msg) from exc
    return DocumentScan(
        regions=walker.regions,
        markers=walker.markers,
        items=walker.items,
        violations=walker.violations,
        elements=walker.elements,
        content_items=walker.content_items,
        hidden_blocks=walker.hidden_blocks,
    )


def _canonical(items: list[tuple[str, str]]) -> str:
    """Text runs NFC-normalised and stripped of whitespace; other items delimited."""
    parts: list[str] = []
    run: list[str] = []
    for kind, value in items:
        if kind == "text":
            run.append(value)
            continue
        parts.append(_finish_text(run))
        run = []
        if kind == "url":
            parts.append(f"{URL_OPEN}{value}{ITEM_CLOSE}")
        else:
            parts.append(f"{ATTRIBUTE_TEXT_OPEN}{_finish_text([value])}{ITEM_CLOSE}")
    parts.append(_finish_text(run))
    return "".join(parts)


def _finish_text(run: list[str]) -> str:
    text = _CONTROLS.sub("", "".join(run))
    return _TEXT_WHITESPACE.sub("", unicodedata.normalize("NFC", text))


def _preprocess_url(value: str) -> str:
    return _URL_TAB_OR_NEWLINE.sub("", value.strip(_URL_EDGES))


def _safelinks_target(url: str) -> str | None:
    """The ``url`` parameter of a strictly valid Safe Links URL, else None."""
    if url[:8].translate(_ASCII_LOWER) != "https://":
        return None
    rest = url[8:]
    host_end = min((i for i in map(rest.find, "/?#") if i >= 0), default=len(rest))
    host = rest[:host_end]
    # The pattern admits no backslash, "@", ":", "%" or non-ASCII character,
    # so userinfo, ports, percent-encoding and IDNA tricks all fail it.
    if not host.isascii() or not _SAFELINKS_HOST.fullmatch(
        host.translate(_ASCII_LOWER)
    ):
        return None
    query = rest[host_end:].partition("#")[0].partition("?")[2]
    for name, value in parse_qsl(query, keep_blank_values=True):
        if name == "url":
            return value
    return None


def _doctype_allowed(element: Element) -> bool:
    """True for a doctype named ``html`` with identifiers from ``_DOCTYPE_IDS``."""
    name = (element.text or "").translate(_ASCII_LOWER)
    ids = (element.get("publicId") or None, element.get("systemId") or None)
    return name == "html" and ids in _DOCTYPE_IDS


def _token_mid(value: str) -> str | None:
    """The ``mid`` claim of ``value`` read as a compact JWS, unverified; else None."""
    try:
        payload = decode_compact(value).payload
    except MalformedTokenError:
        return None
    mid = payload.get("mid")
    return mid if isinstance(mid, str) else None


def _is_blank(text: str) -> bool:
    return all(char in _ASCII_WHITESPACE for char in text)


@dataclass(frozen=True)
class _Context:
    """Where a node sits: its depth, its parent's tag, and what encloses it."""

    depth: int = 0
    parent: str = ""
    in_head: bool = False
    rendered: bool = True


class _Walker:
    """Pre-order walk of a parsed document: items, regions, markers and violations."""

    def __init__(self, notes: _ParseNotes, encoding: str | None = None) -> None:
        self.regions: dict[str, ContentRegion] = {}
        self.markers: list[BodyMarker] = []
        self.items: list[tuple[str, str]] = []
        self.violations: list[Violation] = []
        self.elements: dict[str | None, int] = {}
        self.content_items: dict[str | None, int] = {}
        self.hidden_blocks: list[int] = []
        self._fostered: dict[int, int] = {}
        for anchor in notes.fostered:
            self._fostered[id(anchor)] = self._fostered.get(id(anchor), 0) + 1
        # Dropped tokens by the element they arrived in; those before the
        # root are outside everything.
        self._document_discards: list[str] = []
        self._discarded: dict[int, list[str]] = {}
        for element, name in notes.discarded:
            if element is None:
                self._document_discards.append(name)
            else:
                self._discarded.setdefault(id(element), []).append(name)
        self._open: list[tuple[ContentRegion, Element]] = []
        self._blockquotes: list[Element] = []
        self._seen_content = False
        # Encodings declared so far: the MIME charset's, then each meta's.
        self._charsets: set[str] = {encoding} if encoding is not None else set()

    def walk(self, root: Element) -> None:
        """Walk ``root``; iterative, so a deeply nested message cannot exhaust the stack."""
        stack: list[tuple[str, Element, _Context]] = [("node", root, _Context())]
        for name in self._document_discards:
            self._violation(name)
        while stack:
            step, element, context = stack.pop()
            if step == "tail":
                if element.tail:
                    self._text(element.tail, context)
            elif step == "leave":
                self._leave(element)
            elif element.tag is _COMMENT:
                self._violation("#comment")
            elif element.tag == _DOCTYPE:
                if not _doctype_allowed(element):
                    self._violation("!doctype")
            elif isinstance(element.tag, str):
                self._visit(element, context, stack)
        # An element the parser later removed (a body a frameset replaced)
        # is not visited; its dropped tokens are still violations.
        for names in self._discarded.values():
            for name in names:
                self._violation(name)
        if self._fostered:
            # Every anchor is in the tree, so the walk visits it; an unvisited
            # one means the tree is not what the parser was assumed to build.
            msg = "content moved out of a table could not be placed"
            raise UnparseableHtmlError(msg)
        for region in self.regions.values():
            if region.end is None:
                region.end = len(self.items)

    def _visit(
        self,
        element: Element,
        context: _Context,
        stack: list[tuple[str, Element, _Context]],
    ) -> None:
        if context.depth > MAX_DEPTH:
            msg = f"elements nested more than {MAX_DEPTH} deep"
            raise UnparseableHtmlError(msg)
        tag = element.tag
        local = tag.rpartition("}")[2]
        html_element = not tag.startswith("{")
        self._enter(element, local, context, html_element=html_element)
        if self._check(element, local, context, html_element=html_element):
            outermost = self._open[0][0].mid if self._open else None
            self.elements[outermost] = self.elements.get(outermost, 0) + 1
        for _ in range(self._fostered.pop(id(element), 0)):
            self._violation("#foster-parented")
        for name in self._discarded.pop(id(element), ()):
            self._violation(name)
        if html_element and context.rendered:
            self._emit_attributes(element, local)
        stack.append(("leave", element, context))
        inner = _Context(
            depth=context.depth + 1,
            parent=local if html_element else tag,
            in_head=context.in_head or (html_element and local == "head"),
            rendered=context.rendered and local not in NON_RENDERED,
        )
        if element.text:
            self._text(element.text, inner)
        for child in reversed(list(element)):
            stack.append(("tail", child, inner))
            stack.append(("node", child, inner))

    def _emit_attributes(self, element: Element, local: str) -> None:
        for kind, value in _attribute_items(local, element.attrib):
            self._emit(kind, value)

    def _check(
        self, element: Element, local: str, context: _Context, *, html_element: bool
    ) -> bool:
        """Record the element's violations; True when it counts as content.

        Only the scaffolding, ``title`` and ``meta`` in ``head``, and the
        marker block as issued are not content.
        """
        if not html_element:
            self._violation(local)
            return True
        if local == _DOCUMENT_ROOT:
            return False
        content = local not in SCAFFOLDING
        if local in HEAD_ELEMENTS:
            content = context.parent != "head"
            if content:
                self._violation(local)
        elif content and (local not in ALLOWED_ELEMENTS or context.in_head):
            self._violation(local)
        attributes = element.attrib
        if MARKER_ATTR in attributes:
            if self._is_marker_block(element, attributes):
                # ``_enter`` has just recorded this element's marker.
                self.hidden_blocks.append(len(self.markers) - 1)
                return False
            self._violation(f"{local}[{MARKER_ATTR}]")
            return True
        container = CONTENT_ATTR in attributes
        # A container is valid only as the region it opened, and not nested
        # in another: a duplicate mid or a nested one is a violation.
        opened = len(self._open) == 1 and self._open[0][1] is element
        if container and not opened:
            self._violation(f"{local}[{CONTENT_ATTR}]")
        ignored = IGNORED_ATTRIBUTES.get(local, frozenset())
        for name, value in attributes.items():
            if name == CONTENT_ATTR:
                continue
            if name in ignored:
                if not ignored_value_fits(name, value, attributes):
                    self._violation(f"{local}[{name}]")
                continue
            if container or not attribute_allowed(local, name, value):
                self._violation(f"{local}[{name}]")
        if local == "meta":
            self._declare_charsets(attributes)
        return content

    def _declare_charsets(self, attributes: dict[str, str]) -> None:
        """Record a meta's charset declarations; two encodings, the MIME charset's included, is a violation."""
        labels = content_charsets(attributes.get("content", ""))
        if "charset" in attributes:
            labels.append(attributes["charset"])
        conflicted = len(self._charsets) > 1
        for label in labels:
            self._charsets.add(label_encoding(label) or _ascii_folded(label))
        if len(self._charsets) > 1 and not conflicted:
            self._violation("#conflicting-charset")

    def _is_marker_block(self, element: Element, attributes: dict[str, str]) -> bool:
        """True for a hidden block in its issued shape.

        As issued, the block is outside any container, empty, and carries a
        compact JWS naming a ``mid``; any other value is free text a reader of
        the markup sees.
        """
        if not (
            element.tag == "div"
            and attributes.keys() == {MARKER_ATTR, "style", "aria-hidden"}
            and attributes["style"] == MARKER_STYLE
            and attributes["aria-hidden"] == "true"
            and not self._open
            and not element.text
            and len(element) == 0
        ):
            return False
        return _token_mid(attributes[MARKER_ATTR]) is not None

    def _enter(
        self, element: Element, local: str, context: _Context, *, html_element: bool
    ) -> None:
        marker = element.get(MARKER_ATTR)
        # An empty value is still an attempt at a marker, and reads as one.
        if marker is not None:
            leads = not (self._seen_content or self._blockquotes or self._open)
            self.markers.append(
                BodyMarker(value=marker, order=len(self.markers), leads=leads)
            )
        if not html_element:
            return
        if local == "blockquote":
            self._blockquotes.append(element)
        mid = element.get(CONTENT_ATTR)
        if local == "div" and mid and mid not in self.regions:
            # Anything wrapping the container (``<s>``, ``<div dir="rtl">``)
            # changes how it is shown without changing its text.
            if context.parent != "body":
                self._violation("#content-not-in-body")
            if len(self._open) >= MAX_NESTED_CONTAINERS:
                msg = (
                    f"content containers nested more than {MAX_NESTED_CONTAINERS} deep"
                )
                raise UnparseableHtmlError(msg)
            region = ContentRegion(
                mid=mid,
                text_before=self._seen_content,
                in_blockquote=bool(self._blockquotes),
                nested=bool(self._open),
                stream=self.items,
                start=len(self.items),
            )
            self.regions[mid] = region
            self._open.append((region, element))

    def _leave(self, element: Element) -> None:
        if self._blockquotes and self._blockquotes[-1] is element:
            self._blockquotes.pop()
        if self._open and self._open[-1][1] is element:
            region, _ = self._open.pop()
            region.end = len(self.items)

    def _violation(self, name: str) -> None:
        containers = tuple(region.mid for region, _ in self._open)
        self.violations.append(Violation(name=name, containers=containers))

    def _text(self, text: str, context: _Context) -> None:
        # Text under an element other than head or title is reported with
        # that element.
        if (
            context.in_head
            and context.parent in ("head", "title")
            and not _is_blank(text)
        ):
            self._violation("#text-in-head")
        if context.rendered:
            self._emit("text", text)

    def _emit(self, kind: str, value: str) -> None:
        self.items.append((kind, value))
        if kind != "text" or _TEXT_WHITESPACE.sub("", _CONTROLS.sub("", value)):
            self._seen_content = True
            outermost = self._open[0][0].mid if self._open else None
            self.content_items[outermost] = self.content_items.get(outermost, 0) + 1

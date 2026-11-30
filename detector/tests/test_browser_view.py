"""What a browser shows, not only what the checker reads: charsets and tokens."""

from __future__ import annotations

import base64
import html
import json
from email import message_from_bytes
from email import policy as email_policy
from email.message import EmailMessage
from pathlib import Path

import pytest
import webencodings
from helpers import GOLDEN_KID, golden_jwks, golden_public_key, golden_token
from webencodings.labels import LABELS as WHATWG_LABELS

from ai_disclosure_verify import MARKER_ATTR, Verdict, cli
from ai_disclosure_verify import detect as detect_module
from ai_disclosure_verify.canonical import (
    CANONICALISATION,
    CONTENT_ATTR,
    attribute_allowed,
    canonical_as,
    content_charsets,
    digest_of_canonical,
    label_encoding,
    scan_html,
)
from ai_disclosure_verify.detect import (
    MessageDecodeError,
    detect_file,
    detect_html,
    detect_message,
)

KEYS = {GOLDEN_KID: golden_public_key()}
MID = "0" * 31 + "7"

# ISO-2022-JP escapes in attributes the digest ignores: the checker reads
# "We do not approve", a browser honouring the charset decodes everything
# between the escapes as kanji, "not" with it.
HIDDEN_NOT = 'We do <span lang="\x1b$B">not</span><span lang="\x1b(B"> approve</span>'


def _signed(content: str) -> tuple[str, str]:
    """A container around ``content`` and a hidden block holding its signed token."""
    container = f'<div {CONTENT_ATTR}="{MID}">{content}</div>'
    scan = scan_html(container)
    digest = digest_of_canonical(
        canonical_as(scan.regions[MID].canonical, CANONICALISATION)
    )
    token = golden_token(
        {
            "spec": "complexio-ai-disclosure/1",
            "ai_generated": True,
            "generator": "Complexio Enterprise Automator",
            "on_behalf_of": "the company",
            "iat": 1794238200,
            "mid": MID,
            "canon": CANONICALISATION,
            "content_sha256": digest,
        }
    )
    block = (
        f'<div data-ai-disclosure="{token}" style="display:none" '
        'aria-hidden="true"></div>'
    )
    return container + block, token


def _with_hidden_not() -> str:
    body, _ = _signed("<p>We do not approve</p>")
    return body.replace("We do not approve", HIDDEN_NOT)


@pytest.mark.parametrize(
    "declaration",
    [
        '<meta charset="iso-2022-jp">',
        '<meta http-equiv="Content-Type" content="text/html; charset=ISO-2022-JP">',
        "<meta http-equiv=content-type content='text/html;charset=\"iso-2022-jp\"'>",
    ],
)
def test_a_body_declaring_another_charset_is_not_vouched_for(
    declaration: str,
) -> None:
    body = _signed("<p>We do not approve</p>")[0]
    document = f"<html><head>{declaration}</head><body>{body}</body></html>"

    report = detect_html(document, KEYS)

    assert report.verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT
    assert report.disallowed_markup is not None
    assert report.disallowed_markup.first.startswith("outside:meta[")


def test_an_eml_without_a_mime_charset_declaring_another_is_not_vouched_for() -> None:
    body = (
        '<html><head><meta charset="iso-2022-jp"></head>'
        f"<body>{_with_hidden_not()}</body></html>"
    )
    raw = (
        b"From: ea@example-shipping.test\r\nSubject: Laycan\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: text/html\r\n\r\n" + body.encode("ascii")
    )

    assert detect_message(raw, KEYS).verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT


@pytest.mark.parametrize(
    "declaration",
    [
        '<meta charset=" UTF-8 ">',
        '<meta charset="utf8">',
        '<meta http-equiv="content-type" content="text/html; charset=UNICODE11UTF8">',
        '<meta http-equiv="content-type" content="text/html">',
    ],
)
def test_a_utf8_declaration_keeps_the_verdict(declaration: str) -> None:
    body, _ = _signed("<p>We do not approve</p>")
    document = f"<html><head>{declaration}</head><body>{body}</body></html>"

    assert detect_html(document, KEYS).verdict is Verdict.VERIFIED


def test_a_latin1_part_decodes_as_a_browser_shows_it() -> None:
    body, _ = _signed("<p>Rates hold… for now</p>")
    raw = (
        b"From: ea@example-shipping.test\r\nSubject: Laycan\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: text/html; charset=iso-8859-1\r\n"
        b"Content-Transfer-Encoding: 8bit\r\n\r\n" + body.encode("cp1252")
    )

    assert detect_message(raw, KEYS).verdict is Verdict.VERIFIED


def test_the_five_bytes_windows_1252_leaves_undefined_read_as_c1_controls() -> None:
    body, _ = _signed("<p>a\x81b\x8dc\x8fd\x90e\x9df</p>")
    raw = (
        b"From: ea@example-shipping.test\r\nSubject: Laycan\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: text/html; charset=us-ascii\r\n"
        b"Content-Transfer-Encoding: 8bit\r\n\r\n" + body.encode("latin-1")
    )

    assert detect_message(raw, KEYS).verdict is Verdict.VERIFIED


@pytest.mark.parametrize("padding", ["　", "\xa0", "\x0c", " "])
def test_a_header_token_padded_with_other_than_ascii_whitespace_is_malformed(
    padding: str,
) -> None:
    body, token = _signed("<p>We do not approve</p>")
    message = EmailMessage()
    message["From"] = "sender@example.test"
    message["X-Complexio-AI-Disclosure"] = token
    message.set_content(body, subtype="html")
    plain = detect_message(bytes(message), KEYS)
    padded_message = EmailMessage()
    padded_message["From"] = "sender@example.test"
    padded_message["X-Complexio-AI-Disclosure"] = token + padding
    padded_message.set_content(body, subtype="html")

    report = detect_message(bytes(padded_message), KEYS)

    assert plain.verdict is Verdict.VERIFIED
    header = next(f for f in report.findings if f.carrier.value == "header")
    assert header.error is not None
    assert header.error.startswith("malformed token")


# ---------------------------------------------------------------------------
# A MIME charset is read only as a browser reads it
# ---------------------------------------------------------------------------


def _html_eml(body: bytes, content_type: bytes, encoding: bytes = b"8bit") -> bytes:
    return (
        b"From: ea@example-shipping.test\r\nSubject: Laycan\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: " + content_type + b"\r\n"
        b"Content-Transfer-Encoding: " + encoding + b"\r\n\r\n" + body
    )


def _labelled(content: str = "<p>We do not approve</p>") -> str:
    return _signed(content)[0]


def _signed_with(replacement: str) -> str:
    return _labelled().replace("We do not approve", replacement)


# Each body reads "We do not approve" through Python's codec for the label,
# and something else in a mail reader.
_PYTHON_ONLY_CHARSETS = {
    "unicode_escape": (
        'We do <a shash="\\N{"><span style="display:none" title="}">not</span></a>'
        " approve"
    ),
    "utf-7": "We do +AG4AbwB0- approve",
    "iso-2022-jp": (
        'We do <span lang="\x1b(I">not</span><span lang="\x1b(B"> approve</span>'
    ),
    "iso-2022-kr": "We do not approve",
    "shift_jis": "We do not approve",
    "iso-8859-9": "We do not approve",
    "iso-8859-11": "We do not approve",
    "windows-1250": "We do not approve",
}


@pytest.mark.parametrize(
    ("charset", "body"), _PYTHON_ONLY_CHARSETS.items(), ids=_PYTHON_ONLY_CHARSETS
)
def test_a_part_in_a_charset_other_than_utf8_or_windows_1252_is_undecodable(
    charset: str, body: str
) -> None:
    raw = _html_eml(
        _signed_with(body).encode("ascii"), b"text/html; charset=" + charset.encode()
    )

    with pytest.raises(MessageDecodeError, match="cannot decode the HTML part"):
        detect_message(raw, KEYS)


def test_the_cli_exits_2_on_a_part_in_an_unread_charset(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    eml = tmp_path / "mail.eml"
    eml.write_bytes(
        _html_eml(
            _signed_with(_PYTHON_ONLY_CHARSETS["unicode_escape"]).encode(),
            b"text/html; charset=unicode_escape",
        )
    )
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps(golden_jwks()))

    assert cli.main([str(eml), "--jwks", str(jwks)]) == cli.EXIT_ERROR
    assert "unicode_escape" in capsys.readouterr().err


@pytest.mark.parametrize(
    "content_type",
    [
        b'text/html; charset="us-ascii\xc2\xa0"',
        b'text/html; charset="\xe2\x84\xaaoi8-r"',
        b"text/html; charset*=utf-8''%C2%A0us-ascii",
        b"text/html; charset*=unicode_escape''us-ascii",
        b"text/html; charset=utf-8; charset=iso-2022-jp",
        b"text/html; charset=\x1fus-ascii",
        b'text/html; charset=""',
    ],
    ids=[
        "nbsp",
        "kelvin-sign",
        "rfc2231-nbsp",
        "rfc2231-codec",
        "two-charsets",
        "control",
        "empty",
    ],
)
def test_a_charset_parameter_readers_may_take_differently_is_undecodable(
    content_type: bytes,
) -> None:
    raw = _html_eml(_labelled().encode(), content_type)

    with pytest.raises(MessageDecodeError):
        detect_message(raw, KEYS)


@pytest.mark.parametrize(
    "content_type",
    [
        b"text/html; charset=utf-8",
        b'text/html; charset=" UTF8 "',
        b"text/html; charset*=''unicode-1-1-utf-8",
    ],
)
def test_a_utf8_part_verifies(content_type: bytes) -> None:
    raw = _html_eml(_labelled("<p>Rates hold… for now</p>").encode(), content_type)

    assert detect_message(raw, KEYS).verdict is Verdict.VERIFIED


def test_a_utf8_byte_order_mark_is_not_text() -> None:
    body = b"\xef\xbb\xbf" + _labelled("<p>Rates hold… for now</p>").encode()

    for charset in (b"utf-8", b"windows-1252"):
        raw = _html_eml(body, b"text/html; charset=" + charset)
        assert detect_message(raw, KEYS).verdict is Verdict.VERIFIED


def test_a_part_starting_with_a_utf16_byte_order_mark_is_undecodable() -> None:
    raw = _html_eml(
        base64.b64encode(b"\xff\xfe" + _labelled().encode("utf-16-le")),
        b"text/html; charset=us-ascii",
        b"base64",
    )

    with pytest.raises(MessageDecodeError, match="byte order mark"):
        detect_message(raw, KEYS)


def test_a_part_without_a_charset_reads_as_before() -> None:
    raw = _html_eml(_labelled().encode("ascii"), b"text/html")

    assert detect_message(raw, KEYS).verdict is Verdict.VERIFIED


def _decoded(body: bytes, charset: str) -> str:
    raw = _html_eml(
        base64.b64encode(body), b"text/html; charset=" + charset.encode(), b"base64"
    )
    part = message_from_bytes(raw, policy=email_policy.default)
    return detect_module._html_part_text(part)[0]


# Where WHATWG's windows-1252 index departs from Python's cp1252 codec, which
# webencodings decodes through: the five bytes the codec leaves undefined are
# the C1 controls of the same value.
_WINDOWS_1252_UNDEFINED_IN_PYTHON = (0x81, 0x8D, 0x8F, 0x90, 0x9D)


@pytest.mark.parametrize(
    "label",
    sorted(label for label, name in WHATWG_LABELS.items() if name == "windows-1252"),
)
def test_every_windows_1252_label_decodes_each_byte_as_whatwg_does(
    label: str,
) -> None:
    decoded = _decoded(bytes(range(256)), label.upper())

    expected = [
        chr(byte)
        if byte in _WINDOWS_1252_UNDEFINED_IN_PYTHON
        else webencodings.decode(bytes([byte]), "windows-1252")[0]
        for byte in range(256)
    ]
    assert list(decoded) == expected


def test_windows_1252_reads_the_undefined_bytes_as_the_whatwg_table_does() -> None:
    # The WHATWG index: 0x81, 0x8D, 0x8F, 0x90 and 0x9D map to U+0081, U+008D,
    # U+008F, U+0090 and U+009D.
    decoded = _decoded(b"\x81\x8d\x8f\x90\x9d\x80\x9f", "windows-1252")

    assert decoded == "\u0081\u008d\u008f\u0090\u009d\u20ac\u0178"


@pytest.mark.parametrize(
    "label",
    sorted(label for label, name in WHATWG_LABELS.items() if name == "utf-8"),
)
def test_every_utf8_label_decodes_as_whatwg_does(label: str) -> None:
    # Valid text, then an encoded surrogate, an overlong slash and a sequence
    # cut short: WHATWG replaces each maximal ill-formed subpart once.
    sample = "Rates hold… ¥ 😀".encode() + b"\xed\xa0\x80|\xc0\xaf|\xf0\x9f\x98A"

    decoded = _decoded(sample, label)

    assert decoded == webencodings.decode(sample, "utf-8")[0]
    assert decoded.endswith("���|��|�A")


def test_only_the_whatwg_labels_for_utf8_and_windows_1252_are_read() -> None:
    for label, name in WHATWG_LABELS.items():
        expected = name if name in ("utf-8", "windows-1252") else None
        assert label_encoding(label) == expected, label
        assert label_encoding(f" \t{label.upper()}\n\f\r") == expected, label
    # Only ASCII whitespace is trimmed, and only A-Z fold.
    assert label_encoding("\xa0utf-8") is None
    assert label_encoding("\x0butf-8") is None
    assert label_encoding("uſ-ascii") is None


# ---------------------------------------------------------------------------
# Charset declarations are read ASCII case-insensitively
# ---------------------------------------------------------------------------

# "char&#383;et" decodes to "charſet", which Unicode case folding reads as
# "charset": a checker folding that way takes UTF-8, a browser ISO-2022-JP.
_LONG_S_CONTENT = (
    '<meta http-equiv=content-type content="text/html; char&#383;et=utf-8;'
    ' charset=iso-2022-jp">'
)
_ISO_2022_JP_HIDDEN = (
    'We do <span lang="\x1b$B">not</span><span lang="\x1b(B"> approve</span>'
)


def test_a_long_s_charset_parameter_is_not_the_charset() -> None:
    assert content_charsets("text/html; charſet=utf-8; charset=iso-2022-jp") == [
        "iso-2022-jp"
    ]
    assert not attribute_allowed("meta", "content", "text/html; charſet=utf-8")


def test_a_long_s_charset_html_is_not_vouched_for() -> None:
    document = (
        f"<html><head>{_LONG_S_CONTENT}</head>"
        f"<body>{_signed_with(_ISO_2022_JP_HIDDEN)}</body></html>"
    )

    report = detect_html(document, KEYS)

    assert report.verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT
    assert "meta[content]" in {v.name for v in scan_html(document).violations}


def test_a_long_s_charset_eml_without_a_mime_charset_is_not_vouched_for() -> None:
    document = (
        f"<html><head>{_LONG_S_CONTENT}</head>"
        f"<body>{_signed_with(_ISO_2022_JP_HIDDEN)}</body></html>"
    )
    raw = _html_eml(document.encode("ascii"), b"text/html")

    report = detect_message(raw, KEYS)

    assert report.verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT
    assert "meta[content]" in {v.name for v in scan_html(document).violations}


@pytest.mark.parametrize(
    "content",
    [
        "text/html; charset=utf-8; charset=utf-8",
        "text/html; charset=utf-8; charset=iso-2022-jp",
        "text/html; charſet=x; charset=utf-8",
        "text/html; ⅽharset=utf-8",
    ],
)
def test_a_meta_content_with_two_charsets_or_a_non_ascii_name_is_a_violation(
    content: str,
) -> None:
    document = (
        f'<html><head><meta http-equiv=content-type content="{content}"></head>'
        f"<body>{_labelled()}</body></html>"
    )

    report = detect_html(document, KEYS)

    assert report.verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT
    assert report.disallowed_markup is not None
    assert report.disallowed_markup.first == "outside:meta[content]"


def test_meta_declarations_naming_different_encodings_are_a_violation() -> None:
    document = (
        '<html><head><meta charset="utf-8">'
        '<meta http-equiv=content-type content="text/html; charset=latin1">'
        f"</head><body>{_labelled()}</body></html>"
    )

    names = [v.name for v in scan_html(document).violations]

    assert names == ["meta[content]", "#conflicting-charset"]
    assert detect_html(document, KEYS).verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT


def test_meta_declarations_naming_utf8_alike_keep_the_verdict() -> None:
    document = (
        '<html><head><meta charset="utf-8">'
        '<meta http-equiv=CONTENT-TYPE content="text/html; charset=UTF8">'
        f"</head><body>{_labelled()}</body></html>"
    )

    assert detect_html(document, KEYS).verdict is Verdict.VERIFIED


# ---------------------------------------------------------------------------
# Characters that switch a stateful encoding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "replacement",
    [
        "We do \x1bnot approve",
        'We do <span lang="\x1b(I">not</span> approve',
        "We do \x0enot\x0f approve",
        'We do <span lang="\x0f">not</span> approve',
    ],
    ids=["esc-in-text", "esc-in-attribute", "so-si-in-text", "si-in-attribute"],
)
def test_a_shift_character_is_a_violation(replacement: str) -> None:
    report = detect_html(_signed_with(replacement), KEYS)

    assert report.verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT
    assert report.disallowed_markup is not None
    assert report.disallowed_markup.first == "inside:#escape-character"


def test_a_shift_character_in_an_eml_without_a_charset_is_a_violation() -> None:
    raw = _html_eml(_signed_with(_ISO_2022_JP_HIDDEN).encode("ascii"), b"text/html")

    report = detect_message(raw, KEYS)

    assert report.verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT
    assert report.disallowed_markup is not None
    assert report.disallowed_markup.first == "inside:#escape-character"


def test_a_signed_body_without_shift_characters_verifies() -> None:
    assert detect_html(_signed_with("We do not approve"), KEYS).verdict is (
        Verdict.VERIFIED
    )


def test_a_token_padded_with_unicode_whitespace_is_not_an_earlier_format_marker() -> (
    None
):
    body, token = _signed("<p>We do not approve</p>")
    legacy = html.escape(json.dumps({"ai_generated": True}), quote=True)
    document = body.replace(
        f'{MARKER_ATTR}="{token}"', f'{MARKER_ATTR}="\u3000{legacy}"'
    )

    (finding,) = detect_html(document, KEYS).findings
    assert not finding.legacy
    assert finding.error is not None
    assert finding.error.startswith("malformed token")


# ---------------------------------------------------------------------------
# The charset a browser sniffs from the bytes, character references unread
# ---------------------------------------------------------------------------

# To the parser "char&#115;et" is "charset", so the meta names UTF-8 first;
# to a browser's prescan it is not, so the meta names ISO-2022-JP.
_CHARREF_CONTENT = (
    '<meta http-equiv=content-type content="text/html; char&#115;et=utf-8;'
    ' charset=iso-2022-jp">'
)
# To the parser UTF-8; to the prescan an unknown label, so no charset at all.
_CHARREF_CHARSET = '<meta charset="utf&#45;8">'


def _page(head: str, replacement: str = "We do not approve") -> str:
    return f"<html><head>{head}</head><body>{_signed_with(replacement)}</body></html>"


def _violations(document: str, raw: bytes | None = None) -> list[str]:
    return [violation.name for violation in scan_html(document, raw).violations]


def test_a_charset_hidden_from_the_parser_is_a_prescan_violation() -> None:
    document = _page(_CHARREF_CONTENT)
    names = _violations(document, document.encode())
    raw = _html_eml(document.encode(), b"text/html")

    assert "#prescan-charset" in names
    # Each way in prescans the bytes: the prescan's violation is counted.
    for report in (
        detect_file(document.encode(), KEYS),
        detect_html(document, KEYS),
        detect_message(raw, KEYS),
    ):
        assert report.verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT
        assert report.disallowed_markup is not None
        assert report.disallowed_markup.count == len(names)


def test_the_hidden_charset_sample_that_hides_not_is_stopped() -> None:
    document = _page(_CHARREF_CONTENT, _ISO_2022_JP_HIDDEN)

    names = set(_violations(document, document.encode()))

    assert {"#prescan-charset", "#escape-character", "meta[content]"} <= names
    for report in (
        detect_file(document.encode(), KEYS),
        detect_html(document, KEYS),
        detect_message(_html_eml(document.encode(), b"text/html"), KEYS),
    ):
        assert report.verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT


def test_a_meta_value_written_with_a_character_reference_is_a_violation() -> None:
    document = _page(_CHARREF_CHARSET)

    # Neither the parser's rules nor the prescan see anything amiss here.
    assert _violations(document, document.encode()) == ["meta[charset]"]
    assert detect_file(document.encode(), KEYS).verdict is (
        Verdict.VERIFIED_WITH_UNMARKED_CONTENT
    )
    raw = _html_eml(document.encode(), b"text/html")
    assert detect_message(raw, KEYS).verdict is Verdict.VERIFIED_WITH_UNMARKED_CONTENT


def test_a_character_reference_in_a_meta_past_the_prescan_is_a_violation() -> None:
    document = _page("<title></title>" + " " * 1100 + _CHARREF_CHARSET)

    assert "meta[charset]" in _violations(document)


@pytest.mark.parametrize(
    "data",
    [
        b'<meta charset="utf-8">',
        b'\xef\xbb\xbf<meta charset="utf-8">',
        b"\xef\xbb\xbf",
    ],
    ids=["meta", "bom-and-meta", "bom"],
)
def test_a_utf8_file_verifies(data: bytes) -> None:
    page = data + _labelled().encode()

    assert detect_file(page, KEYS).verdict is Verdict.VERIFIED


def test_a_utf16_byte_order_mark_is_a_prescan_violation() -> None:
    document = _labelled()

    names = _violations(document, b"\xff\xfe" + document.encode("utf-16-le"))

    assert names == ["#prescan-charset"]


def test_a_part_with_a_mime_charset_is_not_prescanned() -> None:
    page = _page('<meta charset="iso-2022-jp">').encode()
    with_charset = message_from_bytes(
        _html_eml(page, b"text/html; charset=utf-8"), policy=email_policy.default
    )
    without = message_from_bytes(
        _html_eml(page, b"text/html"), policy=email_policy.default
    )

    assert detect_module._html_part_text(with_charset)[1] is None
    assert detect_module._html_part_text(without)[1] == page


def test_a_utf16_byte_order_mark_beats_a_utf8_mime_charset() -> None:
    body = b"\xff\xfe" + _labelled().encode("utf-16-le")
    raw = _html_eml(base64.b64encode(body), b"text/html; charset=utf-8", b"base64")

    with pytest.raises(MessageDecodeError, match="byte order mark"):
        detect_message(raw, KEYS)


def test_a_utf8_byte_order_mark_beats_a_latin1_mime_charset() -> None:
    body = b"\xef\xbb\xbf" + _labelled("<p>Rates hold… for now</p>").encode()

    raw = _html_eml(body, b"text/html; charset=iso-8859-1")

    assert detect_message(raw, KEYS).verdict is Verdict.VERIFIED

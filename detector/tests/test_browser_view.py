"""What a browser shows, not only what the checker reads: charsets and tokens."""

from __future__ import annotations

from email.message import EmailMessage

import pytest
from helpers import GOLDEN_KID, golden_public_key, golden_token

from ai_disclosure_verify import Verdict
from ai_disclosure_verify.canonical import (
    CANONICALISATION,
    CONTENT_ATTR,
    canonical_as,
    digest_of_canonical,
    scan_html,
)
from ai_disclosure_verify.detect import detect_html, detect_message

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
    body = _with_hidden_not()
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

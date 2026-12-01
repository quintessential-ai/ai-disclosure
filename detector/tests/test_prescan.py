"""The encoding a browser sniffs from a document's bytes, before parsing."""

from __future__ import annotations

import pytest
from html5lib._inputstream import EncodingParser

from ai_disclosure_verify.prescan import (
    content_charset,
    meta_attributes,
    sniffed_encoding,
)

# Where html5lib's prescan reads as WHATWG's does.
_AGREEING = [
    (b'<meta charset="iso-2022-jp">', "iso-2022-jp"),
    (
        b'<meta http-equiv="Content-Type" content="text/html; charset=shift_jis">',
        "shift_jis",
    ),
    (b'<meta content="text/html; charset=koi8-r">', None),
    (b"<!-- <meta charset=big5> --><meta charset=euc-kr>", "euc-kr"),
    (b'<p title="<meta charset=big5>"><meta charset=gbk>', "gbk"),
    (b'<meta charset="utf&#45;8">', None),
    (
        (
            b'<meta http-equiv=content-type content="text/html; char&#115;et=utf-8;'
            b' charset=iso-2022-jp">'
        ),
        "iso-2022-jp",
    ),
    (b" " * 1024 + b"<meta charset=big5>", None),
    (b"<META CHARSET=UTF-8>", "utf-8"),
    (b'<meta x=">" charset=big5>', "big5"),
]


@pytest.mark.parametrize(("data", "expected"), _AGREEING)
def test_the_prescan_reads_as_html5lib_does(data, expected):
    found = EncodingParser(data[:1024]).getEncoding()

    assert (found.name if found is not None else None) == expected
    assert sniffed_encoding(data) == expected


# Where html5lib departs from WHATWG's prescan; the reading here is WHATWG's.
@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"<meta/charset=iso-2022-jp>", "iso-2022-jp"),
        (
            (
                b"<meta http-equiv=content-type"
                b' content="text/html; charsetx; charset=euc-jp">'
            ),
            "euc-jp",
        ),
        (b"<meta charset=utf-16le>", "utf-8"),
        (b"<meta charset=x-user-defined>", "windows-1252"),
        # A charset that names no encoding is failure, not null: a later
        # content and a duplicate charset are not read.
        (
            (
                b'<meta charset=bogus content="text/html; charset=big5"'
                b" http-equiv=content-type>"
            ),
            None,
        ),
        (b"<meta charset=bogus charset=big5>", None),
    ],
)
def test_the_prescan_reads_as_whatwg_does(data, expected):
    assert sniffed_encoding(data) == expected


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"\xef\xbb\xbf<meta charset=big5>", "utf-8"),
        (b"\xff\xfe<\x00p\x00>\x00", "utf-16le"),
        (b"\xfe\xff\x00<\x00p\x00>", "utf-16be"),
        (b"<\x00?\x00x\x00m\x00l\x00", "utf-16le"),
        (b'<?xml version="1.0" encoding="iso-2022-jp"?><p>x</p>', "iso-2022-jp"),
        (b'<?xml version="1.0" encoding="utf-16"?><p>x</p>', "utf-8"),
        (b'<?xml encoding = "euc kr"?>', None),
        (b'<p>x</p><?xml encoding="big5"?>', None),
        (b"<p>plain</p>", None),
    ],
)
def test_a_byte_order_mark_and_an_xml_declaration_decide_too(data, expected):
    assert sniffed_encoding(data) == expected


def test_meta_attributes_are_read_as_written():
    text = "<meta CHARSET=\"UTF&#45;8\" content='a' x = y z>"

    assert list(meta_attributes(text)) == [
        [("charset", "utf&#45;8"), ("content", "a"), ("x", "y"), ("z", "")]
    ]


@pytest.mark.parametrize(
    ("value", "label"),
    [
        ("text/html; charset=big5", "big5"),
        ("text/html;charset = 'euc-kr' ", "euc-kr"),
        ("charsetx; charset=gbk;x", "gbk"),
        ('charset="unterminated', None),
        ("charset=", None),
        ("text/html", None),
    ],
)
def test_the_content_charset_is_extracted_as_html_does(value, label):
    assert content_charset(value) == label


_BIG5 = b"<meta charset=big5>"


@pytest.mark.parametrize(
    ("start", "expected"),
    [(1024 - len(_BIG5), "big5"), (1024, None)],
    ids=["ends-at-byte-1024", "starts-at-byte-1025"],
)
def test_the_prescan_reads_the_first_1024_bytes_only(
    start: int, expected: str | None
) -> None:
    data = b" " * start + _BIG5

    assert sniffed_encoding(data) == expected


# A tag the bytes end inside: the prescan runs out of bytes and gives up.
@pytest.mark.parametrize(
    "data",
    [
        b"<meta charset=big5",
        b"<meta charset=big5 ",
        b'<meta charset="big5"',
        b"<meta charset=big5 /",
        b'<meta http-equiv=content-type content="text/html; charset=big5"',
    ],
)
def test_a_meta_cut_off_at_the_end_of_the_input_declares_nothing(data: bytes) -> None:
    assert sniffed_encoding(data) is None
    assert sniffed_encoding(data + b">") == "big5"


@pytest.mark.parametrize(
    "data", [b'<meta charset="big5', b"<p title=x<meta charset=big5>", b"<p title=x"]
)
def test_a_tag_cut_off_before_a_meta_closes_declares_nothing(data: bytes) -> None:
    assert sniffed_encoding(data) is None


def test_a_meta_cut_off_by_the_1024_byte_window_declares_nothing() -> None:
    data = b" " * (1024 - len(b"<meta charset=big5")) + b"<meta charset=big5>"

    assert sniffed_encoding(data) is None
    assert sniffed_encoding(data[1:]) == "big5"


def test_an_xml_declaration_still_decides_when_a_meta_is_cut_off() -> None:
    data = b'<?xml version="1.0" encoding="euc-kr"?><meta charset=big5'

    assert sniffed_encoding(data) == "euc-kr"

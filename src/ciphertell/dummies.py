"""Makes small, valid files with made-up content, for decoys, the lab and the tests."""

from __future__ import annotations

import csv
import gzip
import io
import json
import random
import struct
import zipfile
import zlib
from collections.abc import Callable
from xml.sax.saxutils import escape

WORD_LIST = """
account address agreement annual answer april area balance before board budget building calendar
change client committee contract copy cost customer date delivery department detail document
employee estimate expense figure final form group history house index invoice issue january letter
list manager market meeting minutes month note number office order owner page paper payment people
plan policy price product project proposal quarter question receipt record report result review
room sales schedule section service site staff summary supplier table task team total training
travel update value vendor visit week work year
"""
WORDS = WORD_LIST.split()
FIXED_DATE = (2026, 1, 5, 9, 0, 0)
CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Default Extension="rels" '
    'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Override PartName="/{part}" ContentType="application/vnd.openxmlformats-officedocument.'
    '{kind}.main+xml"/></Types>'
)
RELATIONS = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/{kind}" Target="{target}"/></Relationships>'
)
WORD_SPACE = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
SHEET_SPACE = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
RELATION_SPACE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def sentence(rng: random.Random) -> str:
    """Return a made-up sentence."""
    return " ".join(rng.choices(WORDS, k=rng.randint(6, 16))).capitalize() + "."


def paragraphs(rng: random.Random, count: int) -> list[str]:
    """Return made-up paragraphs."""
    return [" ".join(sentence(rng) for _ in range(rng.randint(3, 7))) for _ in range(count)]


def _zip(parts: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in parts.items():
            archive.writestr(zipfile.ZipInfo(name, FIXED_DATE), content, zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def make_docx(rng: random.Random, lines: list[str] | None = None) -> bytes:
    """Make a small Word document."""
    body = "".join(
        f"<w:p><w:r><w:t>{escape(line)}</w:t></w:r></w:p>"
        for line in lines or paragraphs(rng, rng.randint(20, 80))
    )
    return _zip(
        {
            "[Content_Types].xml": CONTENT_TYPES.format(
                part="word/document.xml", kind="wordprocessingml.document"
            ),
            "_rels/.rels": RELATIONS.format(kind="officeDocument", target="word/document.xml"),
            "word/document.xml": f'<?xml version="1.0" encoding="UTF-8"?><w:document '
            f'xmlns:w="{WORD_SPACE}"><w:body>{body}</w:body></w:document>',
        }
    )


def make_xlsx(rng: random.Random) -> bytes:
    """Make a small Excel workbook."""
    rows = "".join(
        f'<row r="{row}">'
        + "".join(
            f'<c r="{column}{row}"><v>{rng.uniform(1, 90000):.2f}</v></c>' for column in "ABCDEFGH"
        )
        + "</row>"
        for row in range(1, rng.randint(60, 300))
    )
    start = '<?xml version="1.0" encoding="UTF-8"?>'
    return _zip(
        {
            "[Content_Types].xml": CONTENT_TYPES.format(
                part="xl/workbook.xml", kind="spreadsheetml.sheet"
            ),
            "_rels/.rels": RELATIONS.format(kind="officeDocument", target="xl/workbook.xml"),
            "xl/_rels/workbook.xml.rels": RELATIONS.format(
                kind="worksheet", target="worksheets/sheet1.xml"
            ),
            "xl/workbook.xml": f'{start}<workbook xmlns="{SHEET_SPACE}" xmlns:r="{RELATION_SPACE}">'
            '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
            "xl/worksheets/sheet1.xml": f'{start}<worksheet xmlns="{SHEET_SPACE}">'
            f"<sheetData>{rows}</sheetData></worksheet>",
        }
    )


def make_pdf(rng: random.Random) -> bytes:
    """Make a small PDF with one page of compressed text."""
    lines = [sentence(rng)[:90] for _ in range(rng.randint(40, 55))]
    text = "BT /F1 9 Tf 50 800 Td 14 TL " + " ".join(f"({line}) Tj T*" for line in lines) + " ET"
    content = zlib.compress(text.encode("latin-1"))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(content)
        + content
        + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    output, offsets = bytearray(b"%PDF-1.4\n"), []
    for number, item in enumerate(objects, start=1):
        offsets.append(len(output))
        output += b"%d 0 obj\n" % number + item + b"\nendobj\n"
    index = len(output)
    output += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    output += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    output += b"trailer\n<< /Size %d /Root 1 0 R >>\n" % (len(objects) + 1)
    return bytes(output + b"startxref\n%d\n%%%%EOF\n" % index)


def make_png(rng: random.Random) -> bytes:
    """Make a small PNG picture with soft noise."""
    width, height = rng.randint(80, 200), rng.randint(60, 150)
    rows = bytearray()
    for line in range(height):
        rows.append(0)
        for column in range(width):
            rows += bytes(
                ((line + column) % 200 + rng.randrange(8), column % 256, (line * 2) % 256)
            )

    def chunk(name: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
        )

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(bytes(rows)))
        + chunk(b"IEND", b"")
    )


def make_text(rng: random.Random) -> bytes:
    """Make a plain text file."""
    return "\n\n".join(paragraphs(rng, rng.randint(10, 60))).encode()


def make_csv(rng: random.Random) -> bytes:
    """Make a table as CSV."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["id", "item", "month", "amount"])
    for number in range(rng.randint(100, 900)):
        writer.writerow(
            [1000 + number, rng.choice(WORDS), rng.randint(1, 12), f"{rng.uniform(5, 9000):.2f}"]
        )
    return buffer.getvalue().encode()


def make_json(rng: random.Random) -> bytes:
    """Make a JSON file."""
    items = [
        {"name": rng.choice(WORDS), "count": rng.randint(1, 500), "note": sentence(rng)}
        for _ in range(rng.randint(30, 200))
    ]
    return json.dumps(items, indent=2).encode()


def make_gzip(rng: random.Random) -> bytes:
    """Make a compressed text file."""
    return gzip.compress(make_text(rng), mtime=0)


MAKERS: dict[str, Callable[[random.Random], bytes]] = {
    "docx": make_docx,
    "xlsx": make_xlsx,
    "pdf": make_pdf,
    "png": make_png,
    "txt": make_text,
    "csv": make_csv,
    "json": make_json,
    "gz": make_gzip,
}

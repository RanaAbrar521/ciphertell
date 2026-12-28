"""Checks whether a file still works as the format it claims to be.

Encrypted data and compressed data look equally random, so randomness alone cannot tell a photo
from a damaged photo. A real photo, however, still follows the rules of its format. Each checker
here reads only the parts of a file that prove or disprove that.
"""

from __future__ import annotations

import binascii
import bz2
import io
import lzma
import re
import struct
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePath
from typing import BinaryIO

import numpy as np

from ciphertell import media

MEGABYTE = 1024 * 1024
UNPACK_LIMIT = 16 * MEGABYTE
UNPACK_MEMORY = 256 * MEGABYTE
CHUNK = 64 * 1024


class Health(StrEnum):
    """Result of a format check."""

    VALID = "valid"
    BROKEN = "broken"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class FormatCheck:
    """What a file claims to be, and whether that is true."""

    kind: str
    health: Health
    detail: str
    header_missing: bool = False
    password_protected: bool = False


@dataclass(frozen=True)
class FileSample:
    """The bytes of a file that the checks may use.

    ``data`` is the whole file when ``complete`` is true and only its beginning otherwise.
    ``stream`` gives access to the whole file, because a ZIP file keeps its index at the end.
    """

    name: str
    data: bytes
    size: int
    stream: BinaryIO

    @property
    def complete(self) -> bool:
        """Whether ``data`` holds the whole file."""
        return len(self.data) == self.size

    @classmethod
    def from_bytes(cls, name: str, data: bytes) -> FileSample:
        """Make a sample from bytes in memory."""
        return cls(name=name, data=data, size=len(data), stream=io.BytesIO(data))


MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"BZh", "bzip2"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"!BDN", "outlook"),
    (b"MZ", "program"),
    (b"\x7fELF", "program"),
    (b"RIFF", "riff"),
    (b"RIFX", "sound"),
    (b"RF64", "sound"),
    (b"FORM", "sound"),
    (b"ID3", "mp3"),
    (b"BM", "bmp"),
    (b"II*\x00", "tiff"),
    (b"MM\x00*", "tiff"),
    (b"\x30\x82", "certificate"),
    (b"\xff\xfb", "mp3"),
    (b"\xff\xfa", "mp3"),
    (b"\xff\xf3", "mp3"),
    (b"\xff\xf2", "mp3"),
    (b"fLaC", "flac"),
    (b"OggS", "ogg"),
    (b"\x1a\x45\xdf\xa3", "matroska"),
    (b"\x30\x26\xb2\x75\x8e\x66\xcf\x11", "windows-media"),
    (b"FLV\x01", "flash"),
    (b"FWS", "flash"),
    (b"CWS", "flash"),
    (b"ZWS", "flash"),
    (b"\x28\xb5\x2f\xfd", "zstandard"),
    (b"\xed\xab\xee\xdb", "rpm"),
    (b"MSCF", "cabinet"),
    (b"wOF2", "font"),
    (b"wOFF", "font"),
    (b"\x97JB2\r\n\x1a\n", "jbig2"),
)


def _names(text: str) -> frozenset[str]:
    return frozenset(text.split())


BINARY_EXTENSIONS: dict[str, frozenset[str]] = {
    "zip": _names("docx xlsx pptx docm xlsm pptm zip jar odt ods odp epub apk"),
    "jpeg": _names("jpg jpeg jpe"),
    "png": _names("png"),
    "gif": _names("gif"),
    "pdf": _names("pdf"),
    "gzip": _names("gz tgz"),
    "bzip2": _names("bz2 tbz"),
    "7z": _names("7z"),
    "ole": _names("doc xls ppt msg pps"),
    "rar": _names("rar"),
    "xz": _names("xz"),
    "sqlite": _names("sqlite sqlite3"),
    "outlook": _names("pst ost"),
    "program": _names("exe dll"),
    "riff": _names("wav avi webp"),
    "mp4": _names("mp4 m4a mov m4v heic"),
    "bmp": _names("bmp"),
    "mp3": _names("mp3"),
    "flac": _names("flac"),
    "ogg": _names("ogg oga ogv opus"),
    "matroska": _names("mkv webm mka"),
    "windows-media": _names("wma wmv asf"),
    "flash": _names("swf flv"),
    "zstandard": _names("zst"),
    "rpm": _names("rpm"),
    "cabinet": _names("cab"),
    "font": _names("woff woff2"),
    "tiff": _names("tif tiff"),
}
# Healthy files of these formats look random, and there is no check for what is inside.
COMPRESSED_KINDS = _names(
    "rar flac ogg matroska windows-media flash zstandard rpm cabinet font jbig2"
)
TEXT_EXTENSIONS = _names(
    "txt text csv tsv json xml html htm log md ini cfg conf yaml yml toml py js ts css java c h "
    "cpp cs go rs rb php sql sh bat ps1 rtf tex eml svg b64 asc pem sha256 md5 ps f f90"
)
# Text files with these names always contain these characters.
TEXT_SIGNS = dict.fromkeys(_names("html htm xml svg"), b"<") | {"rtf": b"{\\rtf"}
# Many real files with these names hold another format. An old ".doc" can be RTF or plain text.
LOOSE_EXTENSIONS = BINARY_EXTENSIONS["ole"]
EXTENSION_KIND = {
    ext: kind for kind, names in BINARY_EXTENSIONS.items() for ext in names
} | dict.fromkeys(TEXT_EXTENSIONS, "text")


def expected_kind(name: str) -> tuple[str | None, str | None]:
    """Return the kind that a file name promises, and an unknown extension that was added to it.

    ``report.docx.locked`` gives ``("zip", "locked")``.
    """
    suffixes = [part.lower().lstrip(".") for part in PurePath(name).suffixes]
    if not suffixes:
        return None, None
    if suffixes[-1] in EXTENSION_KIND:
        return EXTENSION_KIND[suffixes[-1]], None
    if len(suffixes) > 1 and suffixes[-2] in EXTENSION_KIND:
        return EXTENSION_KIND[suffixes[-2]], suffixes[-1]
    return None, None


def detect_kind(head: bytes) -> str | None:
    """Return the format that the first bytes of a file show, or ``None``."""
    for magic, kind in MAGIC:
        if head.startswith(magic):
            return kind
    if b"%PDF-" in head[:1024]:
        return "pdf"
    if head[4:8] in {b"ftyp", b"moov", b"mdat", b"wide", b"free"}:
        return "mp4"
    return None


def check_format(sample: FileSample) -> FormatCheck:
    """Check a file against the rules of its own format."""
    promised, _ = expected_kind(sample.name)
    if sample.size == 0:
        return FormatCheck(promised or "empty", Health.UNKNOWN, "The file is empty.")
    actual = detect_kind(sample.data[:2048])
    if actual is None:
        return _check_without_magic(sample)
    checker = CHECKERS.get(actual)
    if checker is None:
        return FormatCheck(actual, Health.UNKNOWN, f"Starts like a {actual} file.")
    return checker(sample)


def _check_without_magic(sample: FileSample) -> FormatCheck:
    """Check a file whose first bytes belong to no known format, so it should be text."""
    promised, added = expected_kind(sample.name)
    suffix = PurePath(sample.name).suffix.lower().lstrip(".")
    text = check_text(sample)
    readable = text.health is Health.VALID and (added or suffix in LOOSE_EXTENSIONS)
    if promised and promised != "text" and not readable:
        detail = f"The name says {promised.upper()}, but the first bytes do not fit."
        return FormatCheck(promised, Health.BROKEN, detail, header_missing=True)
    if promised is None and text.health is Health.BROKEN:
        return FormatCheck("unknown", Health.UNKNOWN, "No known format.")
    sign = TEXT_SIGNS.get(suffix)
    if text.health is Health.VALID and sign and sign not in sample.data:
        detail = f"Readable text, but without the {sign.decode()} that every {suffix} file has."
        return FormatCheck("text", Health.BROKEN, detail)
    return text


# ---------------------------------------------------------------------------------------------
# Text

TEXT_BLOCK = 1024
CONTROL_LIMIT = 0.015
HIGH_LIMIT = 0.08


def damaged_text_share(data: bytes) -> float:
    """Return the share of 1 KB blocks that cannot be text.

    Random bytes hold about 10% control characters and 50% bytes above 127. Real text in any
    one-byte or UTF-8 encoding has almost no control characters.
    """
    usable = np.frombuffer(data, dtype=np.uint8)
    if usable.size == 0:
        return 0.0
    blocks = max(1, usable.size // TEXT_BLOCK)
    edges = np.linspace(0, usable.size, blocks + 1).astype(int)[:-1]
    control = (usable < 32) & ((usable < 8) | (usable > 13)) & (usable != 27)
    sizes = np.diff(np.append(edges, usable.size))
    control_share = np.add.reduceat(control.astype(np.int64), edges) / sizes
    high_share = np.add.reduceat((usable > 127).astype(np.int64), edges) / sizes
    return float(np.mean((control_share > CONTROL_LIMIT) & (high_share > HIGH_LIMIT)))


def check_text(sample: FileSample) -> FormatCheck:
    """Check that a file is readable text."""
    data = sample.data
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            data[: len(data) // 2 * 2].decode("utf-16")
        except UnicodeDecodeError as error:
            if error.start < len(data) - 4:
                return FormatCheck("text", Health.BROKEN, "The UTF-16 text stops being readable.")
        return FormatCheck("text", Health.VALID, "Readable UTF-16 text.")
    share = damaged_text_share(data)
    if share > 0:
        detail = f"{share:.0%} of the text is not readable as text."
        return FormatCheck("text", Health.BROKEN, detail)
    return FormatCheck("text", Health.VALID, "Readable text.")


# ---------------------------------------------------------------------------------------------
# Archives and Office files


def check_zip(sample: FileSample) -> FormatCheck:
    """Check the index of a ZIP or Office file and the checksums of its members."""
    try:
        with zipfile.ZipFile(sample.stream) as archive:
            members = archive.infolist()
            protected = any(member.flag_bits & 1 for member in members)
            budget = UNPACK_LIMIT
            for member in members:
                if budget <= 0 or member.flag_bits & 1 or member.is_dir():
                    continue
                with archive.open(member) as content:
                    while budget > 0 and (part := content.read(CHUNK)):
                        budget -= len(part)
    except NotImplementedError:
        return FormatCheck("zip", Health.UNKNOWN, "Uses a ZIP feature that cannot be checked.")
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError, struct.error) as error:
        return FormatCheck("zip", Health.BROKEN, f"The archive cannot be unpacked ({error}).")
    if protected:
        detail = "A password-protected archive with a readable index."
        return FormatCheck("zip", Health.VALID, detail, password_protected=True)
    return FormatCheck("zip", Health.VALID, f"The archive opens and holds {len(members)} parts.")


def _check_stream(sample: FileSample, kind: str, unpack: Callable[[bytes], bool]) -> FormatCheck:
    try:
        finished = unpack(sample.data)
    except (zlib.error, lzma.LZMAError, OSError, ValueError) as error:
        return FormatCheck(kind, Health.BROKEN, f"The compressed data is damaged ({error}).")
    if sample.complete and not finished:
        return FormatCheck(kind, Health.BROKEN, "The compressed data ends too early.")
    return FormatCheck(kind, Health.VALID, "The compressed data unpacks without errors.")


def check_gzip(sample: FileSample) -> FormatCheck:
    """Unpack a gzip file, which includes its checksum."""

    def unpack(data: bytes) -> bool:
        engine = zlib.decompressobj(wbits=31)
        produced = 0
        while data and not engine.eof:
            produced += len(engine.decompress(data, CHUNK * 16))
            data = engine.unconsumed_tail
            if produced > UNPACK_LIMIT:
                return True
        return engine.eof

    return _check_stream(sample, "gzip", unpack)


def check_bzip2(sample: FileSample) -> FormatCheck:
    """Unpack a bzip2 file, which includes its checksums."""

    def unpack(data: bytes) -> bool:
        engine = bz2.BZ2Decompressor()
        produced = len(engine.decompress(data, UNPACK_LIMIT))
        return engine.eof or produced >= UNPACK_LIMIT

    return _check_stream(sample, "bzip2", unpack)


def check_xz(sample: FileSample) -> FormatCheck:
    """Unpack an xz file, which includes its checksums."""

    def unpack(data: bytes) -> bool:
        engine = lzma.LZMADecompressor(memlimit=UNPACK_MEMORY)
        produced = len(engine.decompress(data, UNPACK_LIMIT))
        return engine.eof or produced >= UNPACK_LIMIT

    return _check_stream(sample, "xz", unpack)


def check_7z(sample: FileSample) -> FormatCheck:
    """Check the start header of a 7z file and that its end is where it should be."""
    head = sample.data[:32]
    if len(head) < 32 or binascii.crc32(head[12:32]) != struct.unpack_from("<I", head, 8)[0]:
        return FormatCheck("7z", Health.BROKEN, "The start of the archive is damaged.")
    offset, length, checksum = struct.unpack_from("<QQI", head, 12)
    sample.stream.seek(32 + offset if offset < sample.size else sample.size)
    index = sample.stream.read(min(length, UNPACK_LIMIT))
    if len(index) != length or binascii.crc32(index) != checksum:
        return FormatCheck("7z", Health.BROKEN, "The index of the archive is damaged.")
    return FormatCheck("7z", Health.VALID, "The archive index is readable.")


# ---------------------------------------------------------------------------------------------
# Pictures

JPEG_AFTER_FF = np.zeros(256, dtype=bool)
JPEG_AFTER_FF[[0x00, 0xFF, 0xC4, 0xCC, 0xDA, 0xD9, 0xDB, 0xDC, 0xDD, 0xFE]] = True
JPEG_AFTER_FF[0xD0:0xD8] = True
JPEG_AFTER_FF[0xE0:0xF0] = True
JPEG_BAD_LIMIT = 2


def check_jpeg(sample: FileSample) -> FormatCheck:
    """Follow the segments of a JPEG and check the markers in its picture data.

    In JPEG picture data the byte FF may be followed only by a few values. Random bytes break
    this rule hundreds of times in each 64 KB.
    """
    data, position = sample.data, 2
    while position + 4 <= len(data):
        if data[position] != 0xFF:
            return FormatCheck("jpeg", Health.BROKEN, "The picture header is damaged.")
        marker = data[position + 1]
        if marker == 0xFF:
            position += 1
            continue
        length = struct.unpack_from(">H", data, position + 2)[0]
        position += 2 + length
        if marker == 0xDA:
            return _check_jpeg_scan(data, position)
    return FormatCheck("jpeg", Health.BROKEN, "The picture ends before its image data.")


def _check_jpeg_scan(data: bytes, start: int) -> FormatCheck:
    scan = np.frombuffer(data, dtype=np.uint8)[start:]
    marks = np.flatnonzero(scan[:-1] == 0xFF)
    after = scan[marks + 1]
    ends = np.flatnonzero(after == 0xD9)
    if ends.size:
        after = after[: ends[0]]
    bad = int(np.count_nonzero(~JPEG_AFTER_FF[after]))
    if bad > JPEG_BAD_LIMIT:
        detail = f"{bad} places in the picture data break the JPEG rules."
        return FormatCheck("jpeg", Health.BROKEN, detail)
    return FormatCheck("jpeg", Health.VALID, "The picture data follows the JPEG rules.")


def check_png(sample: FileSample) -> FormatCheck:
    """Check the checksum of every part of a PNG picture."""
    data, position = sample.data, 8
    while position + 12 <= len(data):
        length = struct.unpack_from(">I", data, position)[0]
        end = position + 8 + length
        if end + 4 > len(data):
            break
        if binascii.crc32(data[position + 4 : end]) != struct.unpack_from(">I", data, end)[0]:
            return FormatCheck("png", Health.BROKEN, "A checksum inside the picture is wrong.")
        if data[position + 4 : position + 8] == b"IEND":
            return FormatCheck("png", Health.VALID, "All checksums inside the picture are right.")
        position = end + 4
    if sample.complete:
        return FormatCheck("png", Health.BROKEN, "The picture ends too early.")
    return FormatCheck("png", Health.VALID, "The first part of the picture is intact.")


def check_gif(sample: FileSample) -> FormatCheck:
    """Follow the block chain of a GIF picture to its end mark."""
    data = sample.data
    if len(data) < 13:
        return FormatCheck("gif", Health.BROKEN, "The picture ends too early.")
    position = 13 + _color_table(data[10])
    while position < len(data):
        block = data[position]
        if block == 0x3B:
            return FormatCheck("gif", Health.VALID, "The picture is complete.")
        if block == 0x21:
            position += 2
        elif block == 0x2C and position + 10 < len(data):
            position += 11 + _color_table(data[position + 9])
        else:
            return FormatCheck("gif", Health.BROKEN, "The chain of picture blocks is broken.")
        while position < len(data) and data[position]:
            position += data[position] + 1
        position += 1
    if sample.complete:
        return FormatCheck("gif", Health.BROKEN, "The picture ends too early.")
    return FormatCheck("gif", Health.VALID, "The first part of the picture is intact.")


def _color_table(flags: int) -> int:
    return 3 * 2 ** ((flags & 7) + 1) if flags & 0x80 else 0


# ---------------------------------------------------------------------------------------------
# Documents

PDF_STREAM = re.compile(rb"(?<!end)stream\r?\n")
PDF_MAX_STREAMS = 48


def check_pdf(sample: FileSample) -> FormatCheck:
    """Unpack compressed parts of a PDF, spread over the whole file."""
    data = sample.data
    if sample.complete and b"startxref" not in data[-4096:]:
        return FormatCheck("pdf", Health.BROKEN, "The index at the end of the PDF is missing.")
    if b"/Encrypt" in data[-4096:] or b"/Encrypt" in data[:4096]:
        detail = "A PDF with its own password protection."
        return FormatCheck("pdf", Health.VALID, detail, password_protected=True)
    parts = [
        (match.end(), settings)
        for match in PDF_STREAM.finditer(data)
        if b"/FlateDecode" in (settings := _pdf_settings(data, match.start()))
    ]
    chosen = parts[:: max(1, len(parts) // PDF_MAX_STREAMS)]
    bad = sum(not _unpacks(data, start, settings) for start, settings in chosen)
    if bad:
        detail = f"{bad} of {len(chosen)} checked parts of the PDF cannot be unpacked."
        return FormatCheck("pdf", Health.BROKEN, detail)
    if not chosen:
        return FormatCheck("pdf", Health.UNKNOWN, "The PDF has no parts that can be checked.")
    return FormatCheck("pdf", Health.VALID, f"All {len(chosen)} checked parts unpack.")


def _pdf_settings(data: bytes, stream_start: int) -> bytes:
    """Return the dictionary in front of a PDF stream."""
    return data[max(0, stream_start - 400) : stream_start].rpartition(b"obj")[2]


def _unpacks(data: bytes, start: int, settings: bytes) -> bool:
    end = data.find(b"endstream", start)
    if end < 0:
        end = min(len(data), start + CHUNK)
    if b"/ASCII85Decode" in settings or b"/ASCIIHexDecode" in settings:
        return data[start:end].isascii()
    engine = zlib.decompressobj()
    try:
        engine.decompress(data[start:end], UNPACK_LIMIT)
    except zlib.error:
        return False
    return True


OLE_SPECIAL = 0xFFFFFFFA
OLE_ENTRY_SIZE = 128
OLE_TYPE_OFFSET = 66
OLE_ROOT_TYPE = 5


def check_ole(sample: FileSample) -> FormatCheck:
    """Check the tables of an old Office file (.doc, .xls, .ppt).

    The file is a small file system. Every entry of its allocation table must point to a sector
    that exists.
    """
    data = sample.data
    if len(data) < 512:
        return FormatCheck("ole", Health.BROKEN, "The document ends too early.")
    shift = struct.unpack_from("<H", data, 30)[0]
    if shift not in (9, 12):
        return FormatCheck("ole", Health.BROKEN, "The document header is damaged.")
    sector = 1 << shift
    total = sample.size // sector + 1
    directory = struct.unpack_from("<I", data, 48)[0]
    tables = [n for n in struct.unpack_from("<109I", data, 76) if n < OLE_SPECIAL]
    for number in tables:
        raw = data[(number + 1) * sector : (number + 2) * sector]
        entries = np.frombuffer(raw[: len(raw) // 4 * 4], dtype="<u4")
        if number > total or np.any((entries < OLE_SPECIAL) & (entries > total)):
            return FormatCheck("ole", Health.BROKEN, "The table of contents points nowhere.")
    root = data[(directory + 1) * sector : (directory + 1) * sector + 128]
    if len(root) == OLE_ENTRY_SIZE and root[OLE_TYPE_OFFSET] != OLE_ROOT_TYPE:
        return FormatCheck("ole", Health.BROKEN, "The main folder of the document is damaged.")
    return FormatCheck("ole", Health.VALID, "The tables of the document are intact.")


def check_mp4(sample: FileSample) -> FormatCheck:
    """Follow the boxes of an MP4 family file and check pieces of its video."""
    boxes = media.mp4_boxes(sample.stream, sample.size)
    if boxes is None:
        return FormatCheck("mp4", Health.BROKEN, "The chain of media boxes is broken.")
    broken, checked = media.broken_mp4_pieces(sample.stream, sample.size, boxes)
    if broken:
        detail = f"{broken} of {checked} checked pieces of the video are damaged."
        return FormatCheck("mp4", Health.BROKEN, detail)
    detail = f"The media boxes and {checked} checked pieces of the video are intact."
    return FormatCheck("mp4", Health.VALID, detail)


def check_riff(sample: FileSample) -> FormatCheck:
    """Follow the chunks of an AVI, WAV or WebP file."""
    broken, detail = media.check_riff(sample.stream, sample.size)
    return FormatCheck("riff", Health.BROKEN if broken else Health.VALID, detail)


def check_mp3(sample: FileSample) -> FormatCheck:
    """Follow the sound frames of an MP3 file."""
    lost = media.lost_sound(sample.data)
    if lost > media.LOST_LIMIT:
        detail = f"The chain of sound frames is broken in {lost:.0%} of the file."
        return FormatCheck("mp3", Health.BROKEN, detail)
    return FormatCheck("mp3", Health.VALID, "The chain of sound frames is intact.")


CHECKERS: dict[str, Callable[[FileSample], FormatCheck]] = {
    "zip": check_zip,
    "gzip": check_gzip,
    "bzip2": check_bzip2,
    "7z": check_7z,
    "jpeg": check_jpeg,
    "png": check_png,
    "gif": check_gif,
    "pdf": check_pdf,
    "ole": check_ole,
    "mp4": check_mp4,
    "riff": check_riff,
    "mp3": check_mp3,
    "xz": check_xz,
}

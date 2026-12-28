"""Every format check must accept a healthy file and notice real damage."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import random
import struct
import zipfile
import zlib
from collections.abc import Callable

import numpy as np
import pytest
from PIL import Image

from ciphertell.content import inspect_bytes
from ciphertell.formats import (
    FileSample,
    FormatCheck,
    Health,
    check_format,
    detect_kind,
    expected_kind,
)
from ciphertell.model import judge

Make = Callable[..., bytes]


def check(name: str, data: bytes) -> FormatCheck:
    return check_format(FileSample.from_bytes(name, data))


def noise(length: int, seed: int = 0) -> bytes:
    return np.random.default_rng(seed).bytes(length)


def picture(kind: str) -> bytes:
    pixels = np.random.default_rng(1).integers(0, 255, (120, 160, 3), dtype=np.uint8)
    buffer = io.BytesIO()
    Image.fromarray(pixels).save(buffer, kind)
    return buffer.getvalue()


def ole_document() -> bytes:
    """Build the smallest OLE file: a header, one allocation table and one directory."""
    header = bytearray(512)
    header[:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<H", header, 30, 9)
    struct.pack_into("<I", header, 48, 1)
    struct.pack_into("<109I", header, 76, 0, *[0xFFFFFFFF] * 108)
    table = struct.pack("<128I", 0xFFFFFFFD, 0xFFFFFFFE, *[0xFFFFFFFF] * 126)
    directory = bytearray(512)
    directory[66] = 5
    return bytes(header) + table + bytes(directory) + bytes(1024)


def seven_zip() -> bytes:
    packed, index = noise(500), b"\x01\x04\x06\x00\x01"
    start = struct.pack("<QQI", len(packed), len(index), zlib.crc32(index))
    return (
        b"7z\xbc\xaf\x27\x1c\x00\x04"
        + struct.pack("<I", zlib.crc32(start))
        + start
        + packed
        + index
    )


def box(name: bytes, body: bytes) -> bytes:
    return struct.pack(">I4s", len(body) + 8, name) + body


def video(codec: bytes = b"avc1", *, pieces: int = 40, long_offsets: bool = False) -> bytes:
    """Build an MP4 file whose index comes first, with pieces that start with their length."""
    piece = struct.pack(">I", 200) + b"\x65" + bytes(199)

    def index(first: int) -> bytes:
        letter, name = ("Q", b"co64") if long_offsets else ("I", b"stco")
        places = [first + number * len(piece) for number in range(pieces)]
        table = box(name, struct.pack(f">II{pieces}{letter}", 0, pieces, *places))
        codecs = box(b"stsd", struct.pack(">II", 0, 1) + struct.pack(">I4s", 16, codec) + bytes(8))
        return box(b"moov", box(b"trak", box(b"mdia", box(b"minf", box(b"stbl", codecs + table)))))

    head = box(b"ftyp", b"isom" + bytes(8))
    return head + index(len(head) + len(index(0)) + 8) + box(b"mdat", piece * pieces)


def riff(form: bytes, *chunks: bytes) -> bytes:
    body = form + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def chunk(name: bytes, body: bytes) -> bytes:
    return name + struct.pack("<I", len(body)) + body + bytes(len(body) % 2)


def film(frames: int = 60) -> bytes:
    pictures = b"".join(chunk(b"00dc", noise(701, number)) for number in range(frames))
    return riff(b"AVI ", chunk(b"LIST", b"hdrl" + bytes(200)), chunk(b"LIST", b"movi" + pictures))


def sound(kind: int = 1) -> bytes:
    wave = (np.sin(np.arange(20_000) / 9) * 9000).astype("<i2").tobytes()
    settings = struct.pack("<HHIIHH", kind, 1, 44100, 88200, 2, 16)
    return riff(b"WAVE", chunk(b"fmt ", settings), chunk(b"data", wave))


def song(header: bytes = b"\xff\xfb\x90\x00", length: int = 417, tag: bytes = b"") -> bytes:
    """Build MP3 frames of a fixed length. The sound inside is random, as in a real file."""
    frames = [header + noise(length - 4, n).replace(b"\xff", b"\x00") for n in range(80)]
    return tag + b"".join(frames)


HEALTHY = {
    "a.jpg": picture("JPEG"),
    "a.png": picture("PNG"),
    "a.gif": picture("GIF"),
    "a.gz": gzip.compress(noise(9000)),
    "a.bz2": bz2.compress(noise(9000)),
    "a.7z": seven_zip(),
    "a.doc": ole_document(),
    "a.mp4": video(),
    "a.avi": film(),
    "a.wav": sound(),
    "a.mp3": song(),
    "a.xz": lzma.compress(noise(9000)),
}


@pytest.mark.parametrize("name", HEALTHY)
def test_healthy_files_are_valid(name: str) -> None:
    result = check(name, HEALTHY[name])
    assert result.health is Health.VALID, result.detail


@pytest.mark.parametrize("kind", ["docx", "xlsx", "pdf", "png", "txt", "csv", "json", "gz"])
def test_dummy_files_are_valid(kind: str, make: Make) -> None:
    result = check(f"a.{kind}", make(kind))
    assert result.health is Health.VALID, result.detail


@pytest.mark.parametrize("name", HEALTHY)
def test_random_bytes_after_the_header_break_the_format(name: str) -> None:
    data = HEALTHY[name]
    kept = 40 if name == "a.doc" else 150
    damaged = data[:kept] + noise(len(data) - kept)
    assert check(name, damaged).health is Health.BROKEN


@pytest.mark.parametrize("name", HEALTHY)
def test_random_bytes_from_the_start_miss_the_header(name: str) -> None:
    result = check(name, noise(len(HEALTHY[name])))
    assert result.health is Health.BROKEN
    assert result.header_missing


@pytest.mark.parametrize("kind", ["gif", "png", "gz", "bz2", "xz", "7z", "doc", "jpg"])
def test_files_that_end_too_early_are_broken(kind: str) -> None:
    assert check(f"a.{kind}", HEALTHY[f"a.{kind}"][:12]).health is Health.BROKEN


def test_one_changed_byte_in_an_office_file_is_found(make: Make) -> None:
    data = bytearray(make("docx"))
    data[len(data) // 2] ^= 0xFF
    assert check("a.docx", bytes(data)).health is Health.BROKEN


def test_password_protected_files_are_healthy(make: Make) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("secret.txt", noise(4000))
    raw = bytearray(buffer.getvalue())
    raw[6] |= 1
    raw[raw.rfind(b"PK\x01\x02") + 8] |= 1
    archive_check = check("a.zip", bytes(raw))
    assert archive_check.health is Health.VALID
    assert archive_check.password_protected

    pdf = make("pdf").replace(b"/Root 1 0 R", b"/Root 1 0 R /Encrypt 9 0 R")
    assert check("a.pdf", pdf).password_protected


def test_unknown_zip_method_is_not_called_broken() -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("a.txt", "hello")
    raw = bytearray(buffer.getvalue())
    raw[8] = 97
    raw[raw.rfind(b"PK\x01\x02") + 10] = 97
    assert check("a.zip", bytes(raw)).health is Health.UNKNOWN


def test_pdf_needs_its_index_and_readable_parts(make: Make) -> None:
    data = make("pdf")
    assert check("a.pdf", data[:-60]).health is Health.BROKEN
    start = data.index(b"stream\n") + 7
    damaged = data[:start] + noise(300) + data[start + 300 :]
    assert "cannot be unpacked" in check("a.pdf", damaged).detail


def test_pdf_with_text_filters() -> None:
    settings = b"1 0 obj << /Filter [/ASCII85Decode /FlateDecode] >>\nstream\n"
    end = b"\nendstream endobj\nstartxref\n0\n%%EOF"
    assert check("a.pdf", b"%PDF-1.4\n" + settings + b"abcde" * 50 + end).health is Health.VALID
    assert check("a.pdf", b"%PDF-1.4\n" + settings + noise(250) + end).health is Health.BROKEN
    assert check("a.pdf", b"%PDF-1.4\nplain" + end).health is Health.UNKNOWN


def test_ole_tables_must_point_inside_the_file() -> None:
    data = bytearray(ole_document())
    struct.pack_into("<I", data, 512 + 40, 5000)
    assert "points nowhere" in check("a.xls", bytes(data)).detail
    data = bytearray(ole_document())
    data[512 * 2 + 66] = 9
    assert "main folder" in check("a.ppt", bytes(data)).detail


@pytest.mark.parametrize("long_offsets", [False, True])
def test_damaged_pieces_of_a_video_are_found(*, long_offsets: bool) -> None:
    data = video(long_offsets=long_offsets)
    start = data.index(b"mdat") + 4
    damaged = data[:start] + noise(len(data) - start)
    assert check("a.mp4", data).health is Health.VALID
    result = check("a.mp4", damaged)
    assert result.health is Health.BROKEN
    assert "pieces of the video" in result.detail


def test_video_pieces_are_only_checked_for_known_codecs() -> None:
    result = check("a.mov", video(b"mp4v"))
    assert result.health is Health.VALID
    assert "0 checked pieces" in result.detail


def test_box_chain_with_long_and_open_lengths() -> None:
    long_box = struct.pack(">I4sQ", 1, b"free", 24) + bytes(8)
    open_box = struct.pack(">I4s", 0, b"mdat") + bytes(40)
    data = box(b"ftyp", b"isom" + bytes(8)) + long_box + open_box
    assert check("a.mp4", data).health is Health.VALID


@pytest.mark.parametrize(
    ("header", "length"),
    [
        (b"\xff\xfb\x90\x00", 417),  # version 1, layer 3, 128 kbit/s, 44.1 kHz
        (b"\xff\xf3\x40\x00", 104),  # version 2, layer 3, 32 kbit/s, 22.05 kHz
        (b"\xff\xfd\x80\x00", 417),  # version 1, layer 2, 128 kbit/s, 44.1 kHz
        (b"\xff\xff\x40\x00", 136),  # version 1, layer 1, 128 kbit/s, 44.1 kHz
    ],
)
def test_frame_length_of_each_kind_of_mp3(header: bytes, length: int) -> None:
    tag = b"ID3\x04\x00\x00\x00\x00\x01\x00" + bytes(128)
    result = check("a.mp3", song(header, length, tag))
    assert result.health is Health.VALID, result.detail


def test_tags_at_the_end_of_a_song_are_fine() -> None:
    assert check("a.mp3", song() + b"TAG" + bytes(125)).health is Health.VALID
    assert check("a.mp3", b"ID3\x04" + bytes(6)).health is Health.BROKEN


def test_thin_damage_in_media_files(damage: Make) -> None:
    for name in ("a.mp3", "a.avi"):
        damaged = HEALTHY[name][:2000] + damage(HEALTHY[name][2000:], "thin-stripes")
        assert check(name, damaged).health is Health.BROKEN


def test_only_plain_sound_must_not_be_noise() -> None:
    noisy = riff(
        b"WAVE",
        chunk(b"fmt ", struct.pack("<HHIIHH", 85, 1, 44100, 16000, 1, 0)),
        chunk(b"data", noise(50_000)),
    )
    assert check("a.wav", noisy).health is Health.VALID
    assert check("a.webp", riff(b"WEBP", chunk(b"VP8 ", noise(5000)))).health is Health.VALID


@pytest.mark.parametrize("name", sorted(HEALTHY))
def test_no_file_can_crash_the_check(name: str) -> None:
    """Attackers choose the content, so any bytes must give an answer and never an error."""
    chance = random.Random(name)
    for _ in range(150):
        data = bytearray(HEALTHY[name])
        for _ in range(chance.choice([1, 3, 20])):
            place = chance.randrange(chance.choice([16, 200, len(data)]))
            match chance.randrange(3):
                case 0:
                    data[place : place + 4] = chance.choice([b"\xff" * 4, bytes(4), b"\0\0\0\1"])
                case 1:
                    data[place : place + chance.randrange(60)] = b""
                case 2:
                    data[place:place] = chance.randbytes(chance.randrange(40))
        verdict = judge(inspect_bytes(name, bytes(data)))
        assert 0 <= verdict.probability <= 1


def test_text_checks() -> None:
    assert check("a.txt", "Grüße aus Köln, žluťoučký kůň".encode() * 20).health is Health.VALID
    assert check("a.txt", "Grüße".encode("latin-1") * 50).health is Health.VALID
    assert check("a.txt", "hello".encode("utf-16") * 40).health is Health.VALID
    assert check("a.txt", b"\xff\xfe" + b"\x00\xd8" * 400).health is Health.BROKEN
    text = b"normal words in a row " * 400
    assert check("a.txt", text[:4000] + noise(1024) + text).health is Health.BROKEN


@pytest.mark.parametrize("name", ["a.html", "a.xml", "a.rtf"])
def test_markup_needs_its_signs(name: str) -> None:
    good = {"a.html": b"<p>hello</p>", "a.xml": b"<a/>", "a.rtf": b"{\\rtf1 hello}"}[name]
    assert check(name, good * 30).health is Health.VALID
    assert check(name, b"QUJDREVGR0hJSktM" * 30).health is Health.BROKEN


def test_old_word_names_may_hold_text() -> None:
    assert check("a.doc", b"{\\rtf1 plain words}" * 20).health is Health.VALID
    assert check("a.docx", b"plain words " * 20).health is Health.BROKEN


def test_empty_and_unknown_files() -> None:
    assert check("a.txt", b"").health is Health.UNKNOWN
    assert check("a.xyz", noise(500)).health is Health.UNKNOWN
    assert check("a.exe", b"MZ" + noise(500)).health is Health.UNKNOWN


@pytest.mark.parametrize(
    ("name", "answer"),
    [
        ("report.docx", ("zip", None)),
        ("report.docx.locked", ("zip", "locked")),
        ("REPORT.PDF", ("pdf", None)),
        ("archive.tar.gz", ("gzip", None)),
        ("notes.old", (None, None)),
        ("README", (None, None)),
    ],
)
def test_expected_kind(name: str, answer: tuple[str | None, str | None]) -> None:
    assert expected_kind(name) == answer


def test_detect_kind_allows_junk_before_a_pdf() -> None:
    assert detect_kind(b"\n\n%PDF-1.7") == "pdf"
    assert detect_kind(b"plain text") is None


def test_large_files_are_checked_by_their_start(make: Make) -> None:
    data = HEALTHY["a.png"]
    sample = FileSample("a.png", data[:5000], len(data), io.BytesIO(data))
    assert check_format(sample).health is Health.VALID
    data = HEALTHY["a.gif"]
    sample = FileSample("a.gif", data[:5000], len(data), io.BytesIO(data))
    assert check_format(sample).health is Health.VALID


def test_unpacking_stops_at_a_limit() -> None:
    bomb = gzip.compress(bytes(40 * 1024 * 1024))
    assert check("a.gz", bomb).health is Health.VALID
    assert check("a.bz2", bz2.compress(bytes(40 * 1024 * 1024))).health is Health.VALID

"""The measurements, the damage methods and the model."""

from __future__ import annotations

import base64
import json
import math
from collections.abc import Callable
from pathlib import Path

import numpy as np
import pytest

from ciphertell.content import (
    FEATURES,
    MAX_READ,
    find_hidden_content,
    inspect_bytes,
    inspect_file,
    lacks_order,
)
from ciphertell.damage import METHODS
from ciphertell.model import default_model, judge, load_model
from ciphertell.randomness import whole_file_entropy

Make = Callable[..., bytes]
KINDS = ["docx", "xlsx", "pdf", "png", "txt", "csv", "json", "gz"]
TEXT = b"The quick brown fox jumps over the lazy dog and runs away again. " * 200


def noise(length: int) -> bytes:
    return np.random.default_rng(0).bytes(length)


def test_entropy_of_known_data() -> None:
    assert whole_file_entropy(bytes(1000)) == 0
    assert whole_file_entropy(bytes(range(256)) * 4) == pytest.approx(8)
    assert whole_file_entropy(b"ab" * 100) == pytest.approx(1)


@pytest.mark.parametrize("kind", KINDS)
def test_healthy_files_look_healthy(kind: str, make: Make) -> None:
    for seed in range(4):
        verdict = judge(inspect_bytes(f"a.{kind}", make(kind, seed)))
        assert not verdict.unreadable, verdict.report


@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize("kind", KINDS)
def test_damaged_files_look_damaged(kind: str, method: str, make: Make, damage: Make) -> None:
    verdict = judge(inspect_bytes(f"a.{kind}", damage(make(kind), method)))
    assert verdict.unreadable, verdict.report


@pytest.mark.parametrize("method", METHODS)
def test_damage_depends_only_on_the_seed(method: str, damage: Make) -> None:
    assert damage(TEXT, method, 1) == damage(TEXT, method, 1)
    assert damage(TEXT, method, 1) != damage(TEXT, method, 2)
    assert damage(TEXT, method, 1) != TEXT


def test_entropy_alone_would_be_wrong_in_both_directions(make: Make, damage: Make) -> None:
    photo, hidden = make("png"), damage(TEXT, "base64")
    assert whole_file_entropy(photo) > whole_file_entropy(hidden)
    assert not judge(inspect_bytes("a.png", photo)).unreadable
    assert judge(inspect_bytes("a.txt", hidden)).unreadable


@pytest.mark.parametrize(
    ("name", "encode"),
    [
        ("hex", lambda data: data.hex().encode()),
        ("Base32", base64.b32encode),
        ("Base64", base64.b64encode),
        ("Base64", base64.urlsafe_b64encode),
        ("ASCII85", base64.a85encode),
        ("ASCII85", lambda data: base64.a85encode(data, adobe=True)),
        ("URL encoding", lambda data: "".join(f"%{byte:02x}" for byte in data).encode()),
    ],
)
def test_random_bytes_are_found_in_each_encoding(
    name: str, encode: Callable[[bytes], bytes]
) -> None:
    hidden = find_hidden_content(encode(noise(6000)))
    assert hidden is not None
    assert (hidden.encoding, hidden.random, hidden.kind) == (name, True, None)


def test_an_encoded_normal_file_is_healthy(make: Make) -> None:
    lines = base64.encodebytes(make("png"))
    for data in (lines, b"begin-base64 600 photo.png\n" + lines + b"====\n"):
        hidden = find_hidden_content(data)
        assert hidden is not None
        assert hidden.kind == "png"
        assert not judge(inspect_bytes("photo.png.b64", data)).unreadable


def test_compressed_formats_without_a_check_stay_calm(damage: Make) -> None:
    data = b"fLaC" + noise(50_000)
    assert not judge(inspect_bytes("song.flac", data)).unreadable
    assert judge(inspect_bytes("song.flac", damage(data))).unreadable


def test_normal_text_hides_nothing() -> None:
    assert find_hidden_content(TEXT) is None
    assert find_hidden_content(b"short") is None
    assert find_hidden_content(noise(4000)) is None


def test_order_of_letters() -> None:
    shuffled = np.random.default_rng(0).permutation(np.frombuffer(TEXT, np.uint8)).tobytes()
    assert not lacks_order(TEXT)
    assert lacks_order(shuffled)
    assert not lacks_order(b"a" * 5000)
    assert not lacks_order(b"too short")


def test_large_files_are_read_in_part(tmp_path: Path) -> None:
    path = tmp_path / "large.txt"
    path.write_bytes(TEXT * (MAX_READ // len(TEXT) + 20))
    report = inspect_file(path)
    assert report.size == path.stat().st_size > MAX_READ
    assert len(report.block_entropy) == MAX_READ // 4096
    assert not judge(report).unreadable


def test_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "empty.txt"
    path.write_bytes(b"")
    verdict = judge(inspect_file(path))
    assert verdict.report.entropy == 0
    assert not verdict.unreadable


def test_reasons_add_up_to_the_answer(make: Make, damage: Make) -> None:
    model = default_model()
    report = inspect_bytes("a.docx", damage(make("docx")))
    logit = model.intercept + sum(reason.push for reason in model.reasons(report.features))
    probability = model.probability(report.features)
    assert math.log(probability / (1 - probability)) == pytest.approx(logit)
    assert judge(report).ratio == pytest.approx(math.exp(logit))


def test_model_must_fit_the_measurements(tmp_path: Path) -> None:
    path = tmp_path / "model.json"
    path.write_text(json.dumps({"intercept": 0, "weights": {"other": 1}}))
    with pytest.raises(ValueError, match="does not fit"):
        load_model(path)
    path.write_text(json.dumps({"intercept": 0, "weights": dict.fromkeys(FEATURES, 0)}))
    assert load_model(path).probability(dict.fromkeys(FEATURES, 1.0)) == 0.5

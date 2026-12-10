"""Tests for core.integrity and core.validation."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from core.integrity import build_evidence, compute_sha256, verify_sha256
from core.validation import (
    InputValidationError,
    sanitize_filename,
    validate_int_range,
    validate_ip,
    validate_log_path,
    validate_upload,
)


def test_sha256_matches_hashlib(tmp_path: Path) -> None:
    data = b"Dec 10 06:55:46 LabSZ sshd[1]: test\n" * 5000  # > several blocks
    path = tmp_path / "a.log"
    path.write_bytes(data)
    assert compute_sha256(path) == hashlib.sha256(data).hexdigest()
    assert compute_sha256(path, chunk_size=7) == hashlib.sha256(data).hexdigest()


def test_sha256_known_vector(tmp_path: Path) -> None:
    path = tmp_path / "abc.txt"
    path.write_bytes(b"abc")
    assert compute_sha256(path) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_sha256_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "empty.log"
    path.write_bytes(b"")
    assert compute_sha256(path) == hashlib.sha256(b"").hexdigest()


def test_invalid_chunk_size(tmp_path: Path) -> None:
    path = tmp_path / "x.log"
    path.write_bytes(b"x")
    with pytest.raises(ValueError):
        compute_sha256(path, chunk_size=0)


def test_verify(tmp_path: Path) -> None:
    path = tmp_path / "v.log"
    path.write_bytes(b"evidence")
    digest = hashlib.sha256(b"evidence").hexdigest()
    assert verify_sha256(path, digest.upper())
    assert not verify_sha256(path, "0" * 64)
    with pytest.raises(ValueError):
        verify_sha256(path, "not-a-hash")


def test_evidence_metadata(tmp_path: Path) -> None:
    path = tmp_path / "ev.log"
    path.write_bytes(b"x" * 2048)
    evidence = build_evidence(path, {"threshold": 5})
    data = evidence.to_dict()
    assert data["file_name"] == "ev.log"  # name only, never the full local path
    assert data["file_size_bytes"] == 2048
    assert data["file_size"] == "2.00 KiB"
    assert data["configuration"] == {"threshold": 5}
    assert len(data["sha256"]) == 64
    assert str(tmp_path) not in str(data)


def test_size_human_bytes(tmp_path: Path) -> None:
    path = tmp_path / "s.log"
    path.write_bytes(b"12345")
    assert build_evidence(path).size_human == "5 B"


def test_validate_log_path(tmp_path: Path) -> None:
    good = tmp_path / "auth.log"
    good.write_text("x")
    assert validate_log_path(good) == good.resolve()
    rotated = tmp_path / "auth.log.1"
    rotated.write_text("x")
    assert validate_log_path(rotated)
    noext = tmp_path / "secure"
    noext.write_text("x")
    assert validate_log_path(noext)


@pytest.mark.parametrize("name", ["evil.exe", "data.csv"])
def test_validate_log_path_rejects_types(tmp_path: Path, name: str) -> None:
    path = tmp_path / name
    path.write_text("x")
    with pytest.raises(InputValidationError):
        validate_log_path(path)


def test_validate_log_path_rejects_missing_dir_empty_and_large(tmp_path: Path) -> None:
    with pytest.raises(InputValidationError):
        validate_log_path(tmp_path / "nope.log")
    with pytest.raises(InputValidationError):
        validate_log_path(tmp_path)
    with pytest.raises(InputValidationError):
        validate_log_path("")
    big = tmp_path / "big.log"
    big.write_bytes(b"x" * 100)
    with pytest.raises(InputValidationError):
        validate_log_path(big, max_bytes=10)


def test_sanitize_filename() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\win.ini") == "win.ini"
    assert sanitize_filename("my log (1).log") == "my_log_1_.log"
    assert sanitize_filename("...") == "upload.log"


def test_validate_upload() -> None:
    assert validate_upload("auth.log", 10) == "auth.log"
    for name, size in [("x.exe", 10), ("x.log", 0), ("x.txt", 10**10)]:
        with pytest.raises(InputValidationError):
            validate_upload(name, size)


def test_validate_ip_and_ranges() -> None:
    assert validate_ip(" 192.0.2.1 ") == "192.0.2.1"
    with pytest.raises(InputValidationError):
        validate_ip("999.1.1.1")
    assert validate_int_range("n", 5, 1, 10) == 5
    for value in (0, 11, True, "5"):
        with pytest.raises(InputValidationError):
            validate_int_range("n", value, 1, 10)

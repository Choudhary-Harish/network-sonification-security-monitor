from pathlib import Path

import pytest

from app.capture.capture_manager import (
    list_captures,
    resolve_capture,
)


def test_list_captures_returns_supported_files(tmp_path):
    (tmp_path / "first.pcap").write_bytes(b"abc")
    (tmp_path / "second.pcapng").write_bytes(b"12345")
    (tmp_path / "third.cap").write_bytes(b"x")
    (tmp_path / "notes.txt").write_text("ignore me")

    captures = list_captures(tmp_path)

    names = {capture["name"] for capture in captures}

    assert names == {
        "first.pcap",
        "second.pcapng",
        "third.cap",
    }


def test_list_captures_sorts_newest_first(tmp_path):
    older = tmp_path / "older.pcap"
    newer = tmp_path / "newer.pcap"

    older.write_bytes(b"old")
    newer.write_bytes(b"new")

    import os

    os.utime(older, (1000, 1000))
    os.utime(newer, (2000, 2000))

    captures = list_captures(tmp_path)

    assert captures[0]["name"] == "newer.pcap"
    assert captures[1]["name"] == "older.pcap"


def test_list_captures_includes_file_metadata(tmp_path):
    path = tmp_path / "sample.pcap"
    path.write_bytes(b"123456")

    captures = list_captures(tmp_path)

    assert len(captures) == 1
    assert captures[0]["size_bytes"] == 6
    assert captures[0]["size_mb"] == 0
    assert captures[0]["extension"] == ".pcap"
    assert Path(captures[0]["path"]) == path.resolve()
    assert captures[0]["modified"]


def test_list_captures_returns_empty_for_missing_directory(tmp_path):
    assert list_captures(tmp_path / "missing") == []


def test_resolve_capture_returns_existing_capture(tmp_path):
    path = tmp_path / "sample.pcap"
    path.write_bytes(b"capture")

    assert resolve_capture("sample.pcap", tmp_path) == path.resolve()


@pytest.mark.parametrize(
    "filename",
    [
        "../outside.pcap",
        "/tmp/outside.pcap",
        "",
    ],
)
def test_resolve_capture_rejects_unsafe_paths(tmp_path, filename):
    with pytest.raises(ValueError):
        resolve_capture(filename, tmp_path)


def test_resolve_capture_rejects_unsupported_extension(tmp_path):
    (tmp_path / "notes.txt").write_text("not a capture")

    with pytest.raises(ValueError):
        resolve_capture("notes.txt", tmp_path)


def test_resolve_capture_rejects_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        resolve_capture("missing.pcap", tmp_path)

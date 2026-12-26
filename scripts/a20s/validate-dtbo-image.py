#!/usr/bin/env python3
"""Validate the pinned TeamWin Samsung Galaxy A20s MTP-S3 DTBO image."""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

DT_TABLE_MAGIC = 0xD7B7AB1E
FDT_MAGIC = 0xD00DFEED
EXPECTED_BOARD_ID = (8, 0)
SOURCE_COMMIT = "3fb638c52fd52ade6f5b5a474fb44ae505e57340"
SOURCE_BLOB = "4665fb3e563de46d62f3e77ebb4654301ceaf3ec"


def parse_fdt(blob: bytes) -> dict[str, object]:
    if len(blob) < 40:
        raise ValueError("DTBO payload is shorter than an FDT header")
    (magic, total, off_struct, off_strings, off_reserve, version,
     last_compatible, _boot_cpu, size_strings, size_struct) = struct.unpack_from(">10I", blob)
    if magic != FDT_MAGIC or total != len(blob):
        raise ValueError("DTBO entry is not one exact, complete FDT blob")
    if version < 16 or last_compatible > version:
        raise ValueError("unsupported DTBO FDT version")
    if (off_struct < 40 or off_strings < 40 or off_reserve < 40
            or off_struct + size_struct > total
            or off_strings + size_strings > total
            or off_reserve + 16 > total):
        raise ValueError("DTBO FDT sections exceed the blob")

    structure = blob[off_struct:off_struct + size_struct]
    strings = blob[off_strings:off_strings + size_strings]
    pos = 0
    depth = -1
    model = None
    board_id = None
    symbols_seen = False
    saw_end = False
    while pos + 4 <= len(structure):
        token = struct.unpack_from(">I", structure, pos)[0]
        pos += 4
        if token == 1:
            end = structure.find(b"\x00", pos)
            if end < 0:
                raise ValueError("malformed DTBO node name")
            node = structure[pos:end].decode("ascii", "replace")
            pos = (end + 4) & ~3
            depth += 1
            if depth == 1 and node == "__symbols__":
                symbols_seen = True
        elif token == 2:
            if depth < 0:
                raise ValueError("DTBO has an unmatched FDT_END_NODE")
            depth -= 1
        elif token == 3:
            if depth < 0 or pos + 8 > len(structure):
                raise ValueError("truncated or misplaced DTBO property")
            length, name_offset = struct.unpack_from(">II", structure, pos)
            pos += 8
            if pos + length > len(structure) or name_offset >= len(strings):
                raise ValueError("DTBO property exceeds its section")
            name_end = strings.find(b"\x00", name_offset)
            if name_end < 0:
                raise ValueError("unterminated DTBO property name")
            name = strings[name_offset:name_end]
            value = structure[pos:pos + length]
            if depth == 0 and name == b"model":
                model = value.rstrip(b"\x00").decode("ascii", "replace")
            elif depth == 0 and name == b"qcom,board-id":
                if length != 8:
                    raise ValueError("qcom,board-id must contain two cells")
                board_id = struct.unpack(">II", value)
            pos = (pos + length + 3) & ~3
        elif token == 4:
            continue
        elif token == 9:
            if depth != -1:
                raise ValueError("DTBO FDT ended before all nodes were closed")
            saw_end = True
            break
        else:
            raise ValueError(f"unknown DTBO FDT token {token}")

    if not saw_end:
        raise ValueError("DTBO FDT is missing FDT_END")
    if board_id != EXPECTED_BOARD_ID:
        raise ValueError(f"DTBO must identify MTP board-id <8 0>, got {board_id!r}")
    if not model or "SDM450" not in model or "PMI632" not in model or "MTP S3" not in model:
        raise ValueError(f"unexpected A20s DTBO model: {model!r}")
    if not symbols_seen:
        raise ValueError("DTBO is missing the __symbols__ overlay node")
    return {
        "model": model,
        "qcom_board_id": list(board_id),
        "symbols_node_present": True,
        "fdt_bytes": total,
    }


def validate_dtbo_image(data: bytes) -> dict[str, object]:
    if len(data) < 64:
        raise ValueError("DTBO image is shorter than its table header and entry")
    (magic, total_size, header_size, entry_size, entry_count,
     entries_offset, page_size, version) = struct.unpack_from(">8I", data)
    if magic != DT_TABLE_MAGIC:
        raise ValueError("invalid Android DT table magic")
    if total_size != len(data):
        raise ValueError("DT table total_size does not match file length")
    if (header_size != 32 or entry_size != 32 or entry_count != 1
            or entries_offset != 32 or page_size != 2048 or version != 0):
        raise ValueError("unexpected A20s DT table layout")
    (dt_size, dt_offset, entry_id, entry_rev, *custom) = struct.unpack_from(
        ">8I", data, entries_offset
    )
    if dt_offset < header_size + entry_size or dt_offset + dt_size != total_size:
        raise ValueError("DT table entry bounds are inconsistent")
    fdt_info = parse_fdt(data[dt_offset:dt_offset + dt_size])
    return {
        "format": "Android DT table v0",
        "partition": "dtbo",
        "entry_count": entry_count,
        "entry_id": entry_id,
        "entry_revision": entry_rev,
        "page_size": page_size,
        **fdt_info,
        "source": "TeamWin/android_device_samsung_a20s",
        "source_commit": SOURCE_COMMIT,
        "source_git_blob": SOURCE_BLOB,
        "device_boot_verified": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--info", type=Path)
    args = parser.parse_args()
    try:
        info = validate_dtbo_image(args.image.read_bytes())
        if args.info:
            args.info.parent.mkdir(parents=True, exist_ok=True)
            args.info.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"DTBO validation failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

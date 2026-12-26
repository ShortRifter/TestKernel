#!/usr/bin/env python3
"""Regression tests for the pinned A20s DTBO image validator."""
import importlib.util
import struct
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("validate-dtbo-image.py")
SPEC = importlib.util.spec_from_file_location("validate_dtbo_image", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load validate-dtbo-image.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def make_fdt(board_id=(8, 0), model=b"Qualcomm Technologies, Inc. SDM450 + PMI632 MTP S3\x00", symbols=True):
    strings = b"model\x00qcom,board-id\x00symbol\x00"
    structure = bytearray(struct.pack(">I", 1) + b"\x00\x00\x00\x00")
    structure += struct.pack(">III", 3, len(model), 0) + model
    structure += bytes((-len(model)) % 4)
    board = struct.pack(">II", *board_id)
    structure += struct.pack(">III", 3, len(board), len(b"model\x00")) + board
    if symbols:
        name = b"__symbols__\x00"
        structure += struct.pack(">I", 1) + name + bytes((-len(name)) % 4)
        symbol_value = b"/soc\x00"
        structure += struct.pack(">III", 3, len(symbol_value), len(b"model\x00qcom,board-id\x00"))
        structure += symbol_value + bytes((-len(symbol_value)) % 4)
        structure += struct.pack(">I", 2)
    structure += struct.pack(">II", 2, 9)
    off_struct = 56
    off_strings = off_struct + len(structure)
    total = off_strings + len(strings)
    header = struct.pack(">10I", 0xD00DFEED, total, off_struct,
                         off_strings, 40, 17, 16, 0,
                         len(strings), len(structure))
    return header + bytes(16) + bytes(structure) + strings


def make_image(board_id=(8, 0), model=b"Qualcomm Technologies, Inc. SDM450 + PMI632 MTP S3\x00", symbols=True):
    fdt = make_fdt(board_id, model, symbols)
    offset = 64
    header = struct.pack(">8I", 0xD7B7AB1E, offset + len(fdt),
                         32, 32, 1, 32, 2048, 0)
    entry = struct.pack(">8I", len(fdt), offset, 0, 0, 0, 0, 0, 0)
    return header + entry + fdt


class DTBOTests(unittest.TestCase):
    def test_accepts_a20s_mtp_s3_dtbo(self):
        info = MODULE.validate_dtbo_image(make_image())
        self.assertEqual(info["qcom_board_id"], [8, 0])
        self.assertEqual(info["entry_count"], 1)

    def test_rejects_wrong_board_id(self):
        with self.assertRaisesRegex(ValueError, "board-id"):
            MODULE.validate_dtbo_image(make_image((0, 0)))

    def test_rejects_missing_symbols_node(self):
        with self.assertRaisesRegex(ValueError, "symbols"):
            MODULE.validate_dtbo_image(make_image(symbols=False))

    def test_rejects_wrong_model(self):
        with self.assertRaisesRegex(ValueError, "unexpected A20s DTBO model"):
            MODULE.validate_dtbo_image(make_image(model=b"generic Qualcomm reference board\x00"))

    def test_rejects_truncated_table(self):
        with self.assertRaisesRegex(ValueError, "total_size"):
            MODULE.validate_dtbo_image(make_image()[:-1])


if __name__ == "__main__":
    unittest.main(verbosity=2)

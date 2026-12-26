#!/usr/bin/env python3
"""Host-side regression tests for make-boot-image.py."""

import gzip
import importlib.util
import struct
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("make-boot-image.py")
SPEC = importlib.util.spec_from_file_location("make_boot_image", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load make-boot-image.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def make_test_dtb(compatible=b"qcom,sdm450\x00"):
    strings = b"compatible\x00"
    structure = (
        struct.pack(">I", 1) + b"\x00\x00\x00\x00"
        + struct.pack(">III", 3, len(compatible), 0) + compatible
        + bytes((-len(compatible)) % 4)
        + struct.pack(">II", 2, 9)
    )
    off_struct = 56
    off_strings = off_struct + len(structure)
    total = off_strings + len(strings)
    header = struct.pack(">10I", 0xD00DFEED, total, off_struct,
                         off_strings, 40, 17, 16, 0,
                         len(strings), len(structure))
    return header + bytes(16) + structure + strings


def make_test_kernel(compatible=b"qcom,sdm450\x00"):
    return gzip.compress(b"synthetic A20s kernel\n" * 1024, mtime=0) + make_test_dtb(compatible)

class BootImageTests(unittest.TestCase):
    def test_creates_full_size_boot_image_and_validates_every_section(self):
        kernel = make_test_kernel()
        image = MODULE.build_boot_image(kernel)
        info = MODULE.verify_boot_image(image, kernel)
        self.assertEqual(len(image), 64 * 1024 * 1024)
        self.assertEqual(info["format"], "Android boot image v1")
        self.assertEqual(info["partition"], "boot")
        self.assertEqual(info["ramdisk_size_bytes"], 0)
        self.assertEqual(info["board"], "SRPSF13B002")
        self.assertEqual(MODULE.BOOT_BASE + MODULE.RAMDISK_OFFSET, 0x82000000)
        self.assertEqual(info["dtb_compatible"], "qcom,sdm450")

    def test_rejects_non_sdm450_base_dtb(self):
        kernel = gzip.compress(b"kernel", mtime=0) + make_test_dtb(b"qcom,sdm632\x00")
        with self.assertRaisesRegex(ValueError, "not Qualcomm SDM450"):
            MODULE.build_boot_image(kernel)

    def test_rejects_kernel_without_appended_dtb(self):
        with self.assertRaisesRegex(ValueError, "no appended FDT"):
            MODULE.build_boot_image(gzip.compress(b"kernel", mtime=0))

    def test_rejects_second_appended_dtb(self):
        kernel = gzip.compress(b"kernel", mtime=0) + make_test_dtb() + make_test_dtb()
        with self.assertRaisesRegex(ValueError, "exactly one complete FDT"):
            MODULE.build_boot_image(kernel)

    def test_rejects_wrong_board_id(self):
        kernel = gzip.compress(b"kernel", mtime=0) + make_test_dtb(board_id=(0, 0))
        with self.assertRaisesRegex(ValueError, "qcom,board-id"):
            MODULE.build_boot_image(kernel)

    def test_rejects_missing_empty_symbols_node(self):
        kernel = gzip.compress(b"kernel", mtime=0) + make_test_dtb(symbols=False)
        with self.assertRaisesRegex(ValueError, "empty root __symbols__"):
            MODULE.build_boot_image(kernel)

    def test_rejects_trailing_data_after_dtb(self):
        kernel = gzip.compress(b"kernel", mtime=0) + make_test_dtb() + b"\x00"
        with self.assertRaisesRegex(ValueError, "exactly one complete FDT"):
            MODULE.build_boot_image(kernel)

    def test_rejects_non_gzip_payload(self):
        with self.assertRaisesRegex(ValueError, "not gzip-based"):
            MODULE.build_boot_image(b"not-a-kernel")

    def test_rejects_empty_payload(self):
        with self.assertRaisesRegex(ValueError, "empty"):
            MODULE.build_boot_image(b"")

    def test_rejects_corrupted_embedded_payload(self):
        kernel = make_test_kernel()
        image = bytearray(MODULE.build_boot_image(kernel))
        image[MODULE.PAGE_SIZE + 2] ^= 0xFF
        with self.assertRaisesRegex(ValueError, "does not match"):
            MODULE.verify_boot_image(bytes(image), kernel)

    def test_rejects_corrupted_samsung_footer(self):
        kernel = make_test_kernel()
        image = bytearray(MODULE.build_boot_image(kernel))
        image[-MODULE.AVB_FOOTER_SIZE] = 0
        with self.assertRaisesRegex(ValueError, "missing AVBf"):
            MODULE.verify_boot_image(bytes(image), kernel)


if __name__ == "__main__":
    unittest.main(verbosity=2)

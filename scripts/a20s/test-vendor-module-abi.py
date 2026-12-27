#!/usr/bin/env python3
"""Regression tests for the vendor-module ABI auditor's fail-closed behavior."""
import importlib.util
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = pathlib.Path(__file__).with_name("check-vendor-module-abi.py")
SPEC = importlib.util.spec_from_file_location("vendor_abi_audit", SCRIPT)
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class VendorAbiAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.modules = root / "modules"
        self.modules.mkdir()
        (self.modules / "good.ko").write_bytes(b"not a real module; subprocess is mocked")
        self.symvers = root / "Module.symvers"
        self.symvers.write_text("0x1234 kernel_symbol\n")
        self.release = root / "kernel.release"
        self.release.write_text("4.9.test\n")
        self.load_list = root / "modules.load"
        self.load_list.write_text("good.ko\n")
        self.output = root / "report.json"

    def tearDown(self):
        self.tmp.cleanup()

    def run_audit(self, modinfo=None, modversions=None):
        def fake_run(args, **kwargs):
            if args[0] == "modinfo":
                return modinfo or subprocess.CompletedProcess(args, 0,
                    "4.9.test SMP mod_unload aarch64", "")
            return modversions or subprocess.CompletedProcess(args, 0,
                "0x1234 kernel_symbol\n0x5678 vendor_symbol\n", "")
        argv = ["audit", "--symvers", str(self.symvers),
                "--kernel-release", str(self.release),
                "--modules", str(self.modules),
                "--load-list", str(self.load_list),
                "--output", str(self.output)]
        with patch.object(AUDIT.sys, "argv", argv), patch.object(AUDIT.subprocess, "run", fake_run):
            return AUDIT.main()

    def test_matching_module_passes(self):
        self.assertEqual(self.run_audit(), 0)

    def test_missing_module_fails(self):
        self.load_list.write_text("missing.ko\n")
        self.assertEqual(self.run_audit(), 1)

    def test_modinfo_failure_fails(self):
        result = subprocess.CompletedProcess(["modinfo"], 1, "", "bad module")
        self.assertEqual(self.run_audit(modinfo=result), 1)

    def test_modversions_failure_fails(self):
        result = subprocess.CompletedProcess(["modprobe"], 1, "", "cannot inspect")
        self.assertEqual(self.run_audit(modversions=result), 1)

    def test_vermagic_mismatch_fails(self):
        result = subprocess.CompletedProcess(["modinfo"], 0,
            "4.9.wrong SMP mod_unload aarch64", "")
        self.assertEqual(self.run_audit(modinfo=result), 1)

    def test_kernel_symbol_crc_mismatch_fails(self):
        result = subprocess.CompletedProcess(["modprobe"], 0,
            "0x9999 kernel_symbol\n", "")
        self.assertEqual(self.run_audit(modversions=result), 1)

    def test_unknown_vendor_symbol_is_reported_but_not_failed(self):
        self.assertEqual(self.run_audit(), 0)
        report = self.output.read_text()
        self.assertIn("vendor_symbol", report)


if __name__ == "__main__":
    unittest.main()

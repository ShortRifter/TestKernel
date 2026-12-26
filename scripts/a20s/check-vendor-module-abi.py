#!/usr/bin/env python3
"""Audit vendor kernel modules against the kernel build's ABI.

This is deliberately diagnostic: symbols absent from Module.symvers may be
provided by another vendor module, so they are reported separately rather
than misclassified as missing kernel exports.
"""
import argparse
import json
import pathlib
import re
import subprocess
import sys


def command(args):
    return subprocess.run(args, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=False)


def read_symvers(path):
    symbols = {}
    for line in pathlib.Path(path).read_text().splitlines():
        fields = line.split()
        if len(fields) >= 2:
            symbols[fields[1]] = fields[0].lower()
    return symbols


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--symvers", required=True)
    parser.add_argument("--kernel-release", required=True)
    parser.add_argument("--modules", required=True)
    parser.add_argument("--load-list", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    kernel_release = pathlib.Path(args.kernel_release).read_text().strip()
    kernel_symbols = read_symvers(args.symvers)
    module_dir = pathlib.Path(args.modules)
    modules = [line.strip() for line in pathlib.Path(args.load_list).read_text().splitlines()
               if line.strip() and not line.lstrip().startswith("#")]
    report = {
        "kernel_release": kernel_release,
        "modules_checked": 0,
        "modules": [],
        "summary": {
            "vermagic_mismatches": 0,
            "kernel_symbol_crc_mismatches": 0,
            "symbols_not_in_kernel_symvers": 0,
        },
    }

    for name in modules:
        path = module_dir / name
        item = {"module": name, "exists": path.is_file()}
        if not path.is_file():
            item["error"] = "listed module file is missing"
            report["modules"].append(item)
            continue

        vermagic = command(["modinfo", "-F", "vermagic", str(path)])
        if vermagic.returncode:
            item["error"] = "modinfo failed: " + vermagic.stderr.strip()
            report["modules"].append(item)
            continue
        value = vermagic.stdout.strip()
        item["vermagic"] = value
        item["vermagic_release"] = value.split()[0] if value else ""
        item["vermagic_match"] = item["vermagic_release"] == kernel_release
        if not item["vermagic_match"]:
            report["summary"]["vermagic_mismatches"] += 1

        versions = command(["modprobe", "--dump-modversions", str(path)])
        if versions.returncode:
            item["error"] = "modprobe --dump-modversions failed: " + versions.stderr.strip()
            report["modules"].append(item)
            continue

        checked = []
        mismatches = []
        external = []
        for line in versions.stdout.splitlines():
            match = re.match(r"\s*(0x[0-9a-fA-F]+)\s+(\S+)", line)
            if not match:
                continue
            crc, symbol = match.group(1).lower(), match.group(2)
            expected = kernel_symbols.get(symbol)
            if expected is None:
                external.append(symbol)
            else:
                checked.append(symbol)
                if crc != expected:
                    mismatches.append({"symbol": symbol, "module_crc": crc,
                                       "kernel_crc": expected})

        item["kernel_symbols_checked"] = len(checked)
        item["kernel_crc_mismatches"] = mismatches
        item["symbols_not_in_kernel_symvers"] = external
        report["summary"]["kernel_symbol_crc_mismatches"] += len(mismatches)
        report["summary"]["symbols_not_in_kernel_symvers"] += len(external)
        report["modules_checked"] += 1
        report["modules"].append(item)

    pathlib.Path(args.output).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report["summary"], sort_keys=True))
    print("Detailed vendor module ABI report:", args.output)
    # Diagnostic only: the report must be reviewed before declaring audio
    # or other vendor modules compatible. It does not silently block builds.
    return 0


if __name__ == "__main__":
    sys.exit(main())

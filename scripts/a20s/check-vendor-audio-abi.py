#!/usr/bin/env python3
"""Compare Samsung A20s vendor audio module symbol CRCs with a built kernel.

Linux 4.9 arm64 modversions stores each __versions entry as:
    unsigned long crc; char name[56];
for a 64-byte record. The vendor modules must match the kernel's
Module.symvers CRCs or the kernel rejects them during module loading.
"""

from __future__ import annotations

import argparse
import pathlib
import struct
import sys


ELF_MAGIC = b"\x7fELF"
MODVERSION_RECORD_SIZE = 64


def read_sections(path: pathlib.Path) -> dict[str, bytes]:
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        raise ValueError(f"{path}: not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise ValueError(f"{path}: expected ELF64 little-endian module")

    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    shnum = struct.unpack_from("<H", data, 0x3C)[0]
    shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    if shentsize < 64 or shstrndx >= shnum:
        raise ValueError(f"{path}: invalid ELF section table")

    def section_header(index: int) -> tuple[int, int, int, int]:
        off = shoff + index * shentsize
        if off + 64 > len(data):
            raise ValueError(f"{path}: truncated section header")
        return (
            struct.unpack_from("<I", data, off)[0],
            struct.unpack_from("<I", data, off + 4)[0],
            struct.unpack_from("<Q", data, off + 24)[0],
            struct.unpack_from("<Q", data, off + 32)[0],
        )

    _, _, names_off, names_size = section_header(shstrndx)
    names = data[names_off : names_off + names_size]
    if len(names) != names_size:
        raise ValueError(f"{path}: truncated section-name table")

    sections: dict[str, bytes] = {}
    for index in range(shnum):
        name_off, section_type, offset, size = section_header(index)
        if name_off >= len(names):
            continue
        end = names.find(b"\0", name_off)
        if end < 0:
            continue
        name = names[name_off:end].decode("ascii", "replace")
        if not name:
            continue
        # SHT_NOBITS sections (notably .bss) occupy memory but have no
        # corresponding bytes in the module file.
        if section_type == 8:
            payload = b""
        else:
            payload = data[offset : offset + size]
            if len(payload) != size:
                raise ValueError(f"{path}: truncated section {name}")
        sections[name] = payload
    return sections


def parse_versions(path: pathlib.Path, sections: dict[str, bytes]) -> dict[str, int]:
    payload = sections.get("__versions")
    if payload is None:
        raise ValueError(f"{path}: missing __versions (CONFIG_MODVERSIONS mismatch?)")
    if len(payload) % MODVERSION_RECORD_SIZE:
        raise ValueError(
            f"{path}: __versions size {len(payload)} is not a multiple of "
            f"{MODVERSION_RECORD_SIZE}"
        )

    result: dict[str, int] = {}
    for offset in range(0, len(payload), MODVERSION_RECORD_SIZE):
        crc = struct.unpack_from("<Q", payload, offset)[0]
        raw_name = payload[offset + 8 : offset + MODVERSION_RECORD_SIZE]
        name = raw_name.split(b"\0", 1)[0].decode("ascii", "replace")
        if not name:
            continue
        if crc > 0xFFFFFFFF:
            raise ValueError(f"{path}: invalid CRC width for symbol {name}: {crc:#x}")
        result[name] = crc
    if "module_layout" not in result:
        raise ValueError(f"{path}: module_layout CRC is missing")
    return result


def parse_exports(sections: dict[str, bytes]) -> set[str]:
    payload = sections.get("__ksymtab_strings", b"")
    return {
        item.decode("ascii", "replace")
        for item in payload.split(b"\0")
        if item
    }


def parse_vermagic(path: pathlib.Path, sections: dict[str, bytes]) -> str:
    payload = sections.get(".modinfo", b"")
    for item in payload.split(b"\0"):
        if item.startswith(b"vermagic="):
            return item[len(b"vermagic=") :].decode("ascii", "replace")
    raise ValueError(f"{path}: missing vermagic in .modinfo")


def parse_symvers(path: pathlib.Path) -> dict[str, int]:
    result: dict[str, int] = {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        fields = line.split()
        if len(fields) < 2:
            continue
        try:
            crc = int(fields[0], 16) & 0xFFFFFFFF
        except ValueError:
            raise ValueError(f"{path}:{number}: invalid CRC {fields[0]!r}")
        symbol = fields[1]
        previous = result.get(symbol)
        if previous is not None and previous != crc:
            raise ValueError(f"{path}:{number}: conflicting CRCs for {symbol}")
        result[symbol] = crc
    if not result:
        raise ValueError(f"{path}: no exported symbols found")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module_symvers", type=pathlib.Path)
    parser.add_argument("modules_dir", type=pathlib.Path)
    parser.add_argument("kernel_release", type=pathlib.Path)
    parser.add_argument("--report", type=pathlib.Path)
    args = parser.parse_args()

    kernel_symbols = parse_symvers(args.module_symvers)
    release = args.kernel_release.read_text().strip()
    all_modules = sorted(module for module in args.modules_dir.glob("*.ko") if module.is_file())
    modules = [module for module in all_modules if module.name.startswith("audio_")]
    if not modules:
        raise ValueError(f"no audio_*.ko modules found in {args.modules_dir}")

    # Audio may import symbols from another vendor module. Collect exports
    # from the whole vendor module directory, but CRC-audit the audio stack.
    parsed: dict[pathlib.Path, tuple[str, dict[str, int], set[str]]] = {}
    vendor_exports: set[str] = set()
    for module in all_modules:
        sections = read_sections(module)
        vendor_exports.update(parse_exports(sections))
        if module not in modules:
            continue
        vermagic = parse_vermagic(module, sections)
        if vermagic.split()[0] != release:
            raise ValueError(
                f"{module.name}: vermagic release {vermagic.split()[0]!r} "
                f"does not match kernel {release!r}"
            )
        if "modversions" not in vermagic.split():
            raise ValueError(f"{module.name}: vermagic does not enable modversions")
        versions = parse_versions(module, sections)
        parsed[module] = (vermagic, versions, parse_exports(sections))

    mismatches: list[str] = []
    missing: list[str] = []
    checked = 0
    vendor_refs = 0
    report: list[str] = [
        f"Kernel release: {release}",
        f"Kernel exported symbols in Module.symvers: {len(kernel_symbols)}",
        f"Vendor audio modules: {len(modules)}",
        "",
    ]

    for module, (vermagic, versions, _) in parsed.items():
        module_checked = 0
        module_vendor = 0
        for symbol, module_crc in versions.items():
            kernel_crc = kernel_symbols.get(symbol)
            if kernel_crc is not None:
                checked += 1
                module_checked += 1
                if module_crc != kernel_crc:
                    mismatches.append(
                        f"{module.name}: {symbol}: module={module_crc:#010x} "
                        f"kernel={kernel_crc:#010x}"
                    )
            elif symbol in vendor_exports:
                vendor_refs += 1
                module_vendor += 1
            else:
                missing.append(f"{module.name}: {symbol} is not exported by kernel or vendor modules")
        report.append(
            f"{module.name}: {len(versions)} versioned imports; "
            f"{module_checked} kernel CRCs checked; {module_vendor} vendor-module imports"
        )

    report.extend(
        [
            "",
            f"Kernel symbol CRCs checked: {checked}",
            f"Vendor-module imports resolved by sibling modules: {vendor_refs}",
            f"CRC mismatches: {len(mismatches)}",
            f"Unresolved symbols: {len(missing)}",
        ]
    )
    if mismatches:
        report.extend(["", "CRC mismatches:", *mismatches])
    if missing:
        report.extend(["", "Unresolved symbols:", *missing])

    output = "\n".join(report) + "\n"
    print(output, end="")
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(output)

    return 1 if mismatches or missing else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, struct.error) as error:
        print(f"audio ABI audit: {error}", file=sys.stderr)
        raise SystemExit(2)

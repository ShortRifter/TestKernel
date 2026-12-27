# A20s EROFS and experimental EL0 ISA emulation

The GSI profile builds three separate compatibility pieces. They are not
interchangeable and none of the emulators advertises CPU feature bits.

## EROFS (native filesystem support)

EROFS is **not emulated**. This tree contains an in-kernel EROFS 1.0
backport, wired through `fs/Kconfig` and `fs/Makefile`. The GSI profile
builds it in with xattrs, SELinux security labels, POSIX ACLs and LZ4
compression. `CONFIG_EROFS_FS_CLUSTER_PAGE_LIMIT=8` permits output
clusters up to eight 4 KiB pages.

This is a legacy EROFS implementation, not the current upstream filesystem
driver. It supports 4 KiB physical blocks and the LZ4 decompressor present in
this tree; it does not imply support for every newer EROFS incompat feature,
compression algorithm, or image layout. In particular, do not assume LZMA or
Zstandard-compressed EROFS images are supported. A successful kernel build
only proves the driver links; mount and read tests against the exact Android
`system.img` / `vendor.img` are still required.

## MOPS

The normal GSI profile leaves `CONFIG_ARM64_MOPS_EMULATION` unset. For a
separate experimental build, enable the Kconfig option and pass
`a20s.mops=1` on the kernel command line. The handler is runtime-disabled by
default; do not enable it for daily use until real EL0 fault/restart tests pass.

The implemented subset handles ordinary CPYFP/CPYFM/CPYFE, CPYP/CPYM/CPYE
and SETP/SETM/SETE sequences (option B): 108 non-MTE encodings across the
copy, move and fill families. CPYP selects reverse copying for overlapping
ranges where the destination is higher than the source. Each later trap
performs at most one page of checked user accesses and preserves progress on
faults. Non-temporal hints do not alter cache policy. TBI0-tagged user
pointers are compared by canonical address while their tags are retained in
registers.

SETG/MTE, complete architectural restart/single-step behavior, and
hardware-delivered EL0 fault/restart behavior are not certified. The kernel
does not advertise `HWCAP2_MOPS`.

## SVE/SVE2

The normal GSI profile leaves `CONFIG_ARM64_SVE_EMULATION` unset. For a
separate experimental build, enable the Kconfig option and pass
`a20s.sve=1` on the kernel command line. The handler is runtime-disabled by
default; do not enable it for daily use until real EL0 and FPSIMD context tests pass.
The kernel still advertises no SVE/SVE2 HWCAP bits, and unsupported SVE
instructions continue to raise SIGILL.

The implementation is a fixed 128-bit subset backed by existing FPSIMD
register state. It handles selected unpredicated SVE operations (including
RDVL/ADDVL/ADDPL, basic integer lane arithmetic, DUP, INDEX, REV, CNT/INC,
and whole-vector loads/stores) plus selected SVE2 operations (EOR3, BCAX and
BSL). It is not full SVE or SVE2: predicate registers, FFR, predicated
operations, predicated memory, scalable vector lengths, the SVE signal/ptrace
ABI and streaming mode are not implemented. Unsupported instructions still
raise SIGILL. The kernel does not advertise SVE or SVE2 HWCAP bits.

## SME

SME is **not implemented** in this kernel. There is no SME instruction
emulator, streaming-mode state, ZA matrix storage, context-switch handling,
or SME signal/ptrace ABI. A flag alone cannot provide this: Linux tracks
streaming mode, ZA state and streaming vector length per thread. Do not add
`HWCAP2_SME` or claim SME support. The A20s Cortex-A53-class CPU implements
Armv8-A; it does not supply native SVE/SME hardware.

## Regression and verification

Run the host-side emulator regression suite with:

```sh
bash scripts/a20s/test-mops-emu.sh
```

The test compiles the real handlers against mocked kernel interfaces and
covers the encoded instruction subsets, arithmetic, overlap, pointer tags,
fault/retry paths and mode guards. It is not a substitute for a kernel build,
real EL0 undefined-instruction delivery, filesystem mount/read testing, or
physical-device validation.

The exact implementation scope is intentionally narrower than the
architectural feature names. Do not infer Android compatibility for arbitrary
SVE/SME/MOPS binaries from these tests.

#!/usr/bin/env python3
"""Report configured A20s kernel capabilities without implying runtime certification."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = Path(sys.argv[1]).read_text()


def source(path):
    return (ROOT / path).read_text(errors="replace")


def enabled(symbol):
    return bool(re.search(r"^CONFIG_" + re.escape(symbol) + r"=y$", CONFIG, re.M))


def config_int(symbol, default=0):
    match = re.search(r"^CONFIG_" + re.escape(symbol) + r"=(\d+)$", CONFIG, re.M)
    return int(match.group(1)) if match else default


bpf = source("include/uapi/linux/bpf.h")
binder = source("include/uapi/linux/android/binder.h")
version = source("Makefile")
kernel_version = ".".join(
    re.search(r"^" + key + r"\s*=\s*(\d+)", version, re.M).group(1)
    for key in ("VERSION", "PATCHLEVEL", "SUBLEVEL")
)

bpf_symbols = [
    "BPF_MAP_TYPE_HASH", "BPF_MAP_TYPE_ARRAY", "BPF_MAP_TYPE_LRU_HASH",
    "BPF_MAP_TYPE_RINGBUF", "BPF_MAP_TYPE_SK_STORAGE", "BPF_OBJ_GET_INFO_BY_FD",
    "BPF_BTF_LOAD", "BPF_LINK_CREATE", "BPF_MAP_FREEZE",
    "BPF_PROG_TYPE_CGROUP_SKB", "BPF_PROG_TYPE_SCHED_CLS",
    "BPF_PROG_TYPE_CGROUP_SOCK_ADDR", "BPF_PROG_TYPE_KPROBE",
    "BPF_PROG_TYPE_TRACEPOINT", "BPF_PROG_TYPE_RAW_TRACEPOINT",
    "BPF_MAP_TYPE_XSKMAP", "BPF_MAP_TYPE_REUSEPORT_SOCKARRAY",
]
binder_symbols = [
    "BINDER_SET_CONTEXT_MGR_EXT", "BINDER_GET_NODE_INFO_FOR_REF",
    "BINDER_ENABLE_ONEWAY_SPAM_DETECTION", "BINDER_FREEZE",
    "BINDER_GET_FROZEN_INFO", "BR_ONEWAY_SPAM_SUSPECT",
]
config_symbols = [
    "BPF", "BPF_SYSCALL", "BPF_JIT", "CGROUP_BPF", "BPF_EVENTS",
    "KPROBES", "KPROBE_EVENT", "TRACEPOINTS", "PERF_EVENTS",
    "XDP_SOCKETS", "LWTUNNEL_BPF", "BPF_STREAM_PARSER", "NET_SOCK_MSG",
    "CGROUP_PIDS", "PSI", "ASHMEM", "ANDROID_BINDER_IPC", "COMPAT",
    "MEMCG", "SECCOMP_FILTER", "EXT4_FS", "EXT4_FS_SECURITY",
    "F2FS_FS", "F2FS_FS_XATTR", "F2FS_FS_POSIX_ACL", "F2FS_FS_SECURITY",
    "F2FS_FS_ENCRYPTION", "EROFS_FS", "EROFS_FS_XATTR",
    "EROFS_FS_POSIX_ACL", "EROFS_FS_SECURITY", "EROFS_FS_ZIP",
    "COMPAT_BINFMT_ELF", "ARM64_LEGACY_ISA_EMULATION", "ARM64_MOPS_EMULATION",
    "ARM64_SVE_EMULATION", "FS_ENCRYPTION", "DM_CRYPT", "ION_MSM",
    "SYNC_FILE", "USB_CONFIGFS_F_FS", "USB_CONFIGFS_F_MTP",
    "USB_CONFIGFS_F_PTP",
]

report = {
    "kernel_version": kernel_version,
    "config": {symbol: enabled(symbol) for symbol in config_symbols},
    "filesystem_support": {
        "erofs": enabled("EROFS_FS"),
        "erofs_xattr": enabled("EROFS_FS_XATTR"),
        "erofs_posix_acl": enabled("EROFS_FS_POSIX_ACL"),
        "erofs_security_labels": enabled("EROFS_FS_SECURITY"),
        "erofs_lz4_compression": enabled("EROFS_FS_ZIP"),
        "erofs_cluster_page_limit": config_int("EROFS_FS_CLUSTER_PAGE_LIMIT"),
        "erofs_scope": (
            "Legacy EROFS 1.0 implementation: 4 KiB physical blocks and LZ4. "
            "This does not imply support for every newer EROFS incompat feature "
            "or compression algorithm."
        ),
        "f2fs": enabled("F2FS_FS"),
        "f2fs_xattr": enabled("F2FS_FS_XATTR"),
        "f2fs_posix_acl": enabled("F2FS_FS_POSIX_ACL"),
        "f2fs_security_labels": enabled("F2FS_FS_SECURITY"),
        "f2fs_encryption": enabled("F2FS_FS_ENCRYPTION"),
    },
    "isa_emulation": {
        "legacy_lse_rcpc_subset": enabled("ARM64_LEGACY_ISA_EMULATION"),
        "mops": {
            "compiled": enabled("ARM64_MOPS_EMULATION"),
            "runtime_default_enabled": enabled("ARM64_MOPS_EMULATION"),
            "disable_parameter": "a20s.mops=0",
            "non_mte_encodings_in_host_suite": 108,
            "hwcap_advertised": False,
            "scope": "Experimental EL0 CPY/CPYF/SET subset; not hardware MOPS.",
        },
        "sve_sve2": {
            "compiled": enabled("ARM64_SVE_EMULATION"),
            "runtime_default_enabled": enabled("ARM64_SVE_EMULATION"),
            "disable_parameter": "a20s.sve=0",
            "fixed_vector_length_bits": 128,
            "hwcap_advertised": False,
            "scope": (
                "Experimental unpredicated SVE/SVE2 subset backed by FPSIMD; "
                "no predicates, FFR, scalable vector lengths, or SVE signal/"
                "ptrace ABI. Unsupported instructions still SIGILL."
            ),
        },
        "sme": {
            "implemented": False,
            "hwcap_advertised": False,
            "reason": (
                "No SME instruction emulator or streaming/ZA task state, "
                "context-switch, signal, or ptrace implementation exists in "
                "this Linux 4.9 tree."
            ),
        },
        "hwcap_spoofed": False,
    },
    "bpf_uapi_tokens": {
        symbol: bool(re.search(r"\b" + symbol + r"\b", bpf))
        for symbol in bpf_symbols
    },
    "binder_uapi_tokens": {
        symbol: bool(re.search(r"\b" + symbol + r"\b", binder))
        for symbol in binder_symbols
    },
    "android_visible_release": (
        re.search(r'^CONFIG_A20S_ANDROID_510_UTS_RELEASE="(.*)"$', CONFIG, re.M).group(1)
        if enabled("A20S_ANDROID_510_UTS_COMPAT")
        else "6.1.57-a20s-compat" if enabled("A20S_ANDROID_61_UTS_COMPAT")
        else "native"
    ),
    "modern_syscall_table_tokens": {
        name: bool(re.search(
            r"^#define __NR_" + name + r"\s+\d+",
            source("include/uapi/asm-generic/unistd.h"),
            re.M,
        ))
        for name in (
            "pidfd_open", "pidfd_send_signal", "close_range", "epoll_pwait2",
            "process_mrelease", "memfd_secret", "io_uring_setup",
            "io_uring_enter", "io_uring_register",
        )
    },
    "runtime_tested": False,
    "android17_boot_verified": False,
    "note": (
        "This report reflects source and resolved configuration only. Header "
        "token presence does not prove syscall, filesystem, HAL, or userspace "
        "behavior. Host emulator tests do not certify EL0 trap/restart behavior."
    ),
}
Path(sys.argv[2]).write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report, indent=2))

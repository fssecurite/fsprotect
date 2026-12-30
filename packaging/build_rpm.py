#!/usr/bin/env python3
"""Minimal pure-Python RPM v4 binary package builder (zero external deps)."""

import argparse
import gzip
import hashlib
import os
import stat
import struct
import time

# RPM header data types
RPM_INT16_TYPE = 3
RPM_INT32_TYPE = 4
RPM_STRING_TYPE = 6
RPM_BIN_TYPE = 7
RPM_STRING_ARRAY_TYPE = 8
RPM_I18NSTRING_TYPE = 9

# RPM region tags
RPMTAG_HEADERSIGNATURES = 62
RPMTAG_HEADERIMMUTABLE = 63

# Signature tags
RPMSIGTAG_SIZE = 1000
RPMSIGTAG_MD5 = 1004
RPMSIGTAG_PAYLOADSIZE = 1007
RPMSIGTAG_SHA256 = 273

# Main header tags
RPMTAG_HEADERI18NTABLE = 100
RPMTAG_NAME = 1000
RPMTAG_VERSION = 1001
RPMTAG_RELEASE = 1002
RPMTAG_SUMMARY = 1004
RPMTAG_DESCRIPTION = 1005
RPMTAG_BUILDTIME = 1006
RPMTAG_SIZE = 1009
RPMTAG_LICENSE = 1014
RPMTAG_GROUP = 1016
RPMTAG_OS = 1021
RPMTAG_ARCH = 1022
RPMTAG_PREIN = 1023
RPMTAG_POSTIN = 1024
RPMTAG_PREUN = 1025
RPMTAG_POSTUN = 1026
RPMTAG_FILESIZES = 1028
RPMTAG_FILEMODES = 1030
RPMTAG_FILERDEVS = 1033
RPMTAG_FILEMTIMES = 1034
RPMTAG_FILEDIGESTS = 1035
RPMTAG_FILELINKTOS = 1036
RPMTAG_FILEFLAGS = 1037
RPMTAG_FILEUSERNAME = 1039
RPMTAG_FILEGROUPNAME = 1040
RPMTAG_SOURCERPM = 1044
RPMTAG_PROVIDENAME = 1047
RPMTAG_REQUIREFLAGS = 1048
RPMTAG_REQUIRENAME = 1049
RPMTAG_REQUIREVERSION = 1050
RPMTAG_PREINPROG = 1085
RPMTAG_POSTINPROG = 1086
RPMTAG_PREUNPROG = 1087
RPMTAG_POSTUNPROG = 1088
RPMTAG_FILEDEVICES = 1095
RPMTAG_FILEINODES = 1096
RPMTAG_FILELANGS = 1097
RPMTAG_PROVIDEFLAGS = 1112
RPMTAG_PROVIDEVERSION = 1113
RPMTAG_DIRINDEXES = 1116
RPMTAG_BASENAMES = 1117
RPMTAG_DIRNAMES = 1118
RPMTAG_PAYLOADFORMAT = 1124
RPMTAG_PAYLOADCOMPRESSOR = 1125
RPMTAG_PAYLOADFLAGS = 1126
RPMTAG_PLATFORM = 1132
RPMTAG_FILECOLORS = 1140
RPMTAG_FILEDIGESTALGO = 5011
RPMTAG_ENCODING = 5062

# RPM file flags
RPMFILE_CONFIG = 1 << 0
RPMFILE_DOC = 1 << 1
RPMFILE_NOREPLACE = 1 << 4

# RPM sense flags
RPMSENSE_EQUAL = 1 << 3
RPMSENSE_LESS = 1 << 1
RPMSENSE_RPMLIB = (1 << 24) | (1 << 1) | (1 << 3)  # RPMLIB | LESS | EQUAL

PGP_HASH_SHA256 = 8

ARCH_NUMS = {
    "x86_64": 1,
    "aarch64": 19,
}


def align_store(buf: bytearray, alignment: int) -> None:
    rem = len(buf) % alignment
    if rem:
        buf.extend(b"\x00" * (alignment - rem))


def build_header(entries: list[tuple[int, int, object]], region_tag: int, pad_8: bool = False) -> bytes:
    """Serialize an RPM header with an immutable region trailer."""
    # Sort tags ascending as required by RPM header specification.
    sorted_entries = sorted(entries, key=lambda e: e[0])
    index = bytearray()
    store = bytearray()
    encoded = []

    for tag, typ, val in sorted_entries:
        if typ == RPM_INT16_TYPE:
            align_store(store, 2)
            off = len(store)
            for item in val:
                store.extend(struct.pack(">H", item))
            cnt = len(val)
        elif typ == RPM_INT32_TYPE:
            align_store(store, 4)
            off = len(store)
            for item in val:
                store.extend(struct.pack(">I", item))
            cnt = len(val)
        elif typ in (RPM_STRING_TYPE, RPM_I18NSTRING_TYPE):
            off = len(store)
            store.extend(val.encode("utf-8") + b"\x00")
            cnt = 1
        elif typ == RPM_STRING_ARRAY_TYPE:
            off = len(store)
            for s in val:
                store.extend(s.encode("utf-8") + b"\x00")
            cnt = len(val)
        elif typ == RPM_BIN_TYPE:
            off = len(store)
            store.extend(val)
            cnt = len(val)
        else:
            raise ValueError(f"unsupported RPM header type {typ}")
        encoded.append((tag, typ, off, cnt))

    # Region trailer sits at the end of the store.
    total_index_entries = len(encoded) + 1
    trailer_offset = len(store)
    trailer = struct.pack(">iiii", region_tag, RPM_BIN_TYPE, -(total_index_entries * 16), 16)
    store.extend(trailer)

    # Region tag entry comes first in the index table.
    index.extend(struct.pack(">IIII", region_tag, RPM_BIN_TYPE, trailer_offset, 16))
    for tag, typ, off, cnt in encoded:
        index.extend(struct.pack(">IIII", tag, typ, off, cnt))

    header = struct.pack(">BBBBIII", 0x8E, 0xAD, 0xE8, 0x01, 0, total_index_entries, len(store))
    out = bytearray(header)
    out.extend(index)
    out.extend(store)
    if pad_8:
        align_store(out, 8)
    return bytes(out)


def build_cpio_newc(items: list[dict]) -> bytes:
    """Build an SVR4 newc (070701) CPIO archive."""
    out = bytearray()
    for idx, item in enumerate(items, start=1):
        name_bytes = ("." + item["path"]).encode("utf-8") + b"\x00"
        data = item["data"]
        header = (
            f"070701"
            f"{idx:08x}"
            f"{item['mode']:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{item['nlink']:08x}"
            f"{item['mtime']:08x}"
            f"{len(data):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_bytes):08x}"
            f"{0:08x}"
        ).encode("ascii")
        out.extend(header)
        out.extend(name_bytes)
        align_store(out, 4)
        out.extend(data)
        align_store(out, 4)

    trailer_name = b"TRAILER!!!\x00"
    trailer = (
        f"070701"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}{0:08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}"
        f"{len(trailer_name):08x}{0:08x}"
    ).encode("ascii")
    out.extend(trailer)
    out.extend(trailer_name)
    align_store(out, 4)
    return bytes(out)


def build_lead(name: str, version: str, release: str, arch: str) -> bytes:
    magic = b"\xed\xab\xee\xdb"
    major, minor = 3, 0
    pkg_type = 0  # binary
    archnum = ARCH_NUMS.get(arch, 1)
    nevra = f"{name}-{version}-{release}".encode("ascii")[:65]
    nevra = nevra.ljust(66, b"\x00")
    osnum = 1  # Linux
    sigtype = 5  # RPMSIGTYPE_HEADERSIG
    reserved = b"\x00" * 16
    return magic + struct.pack(">BBHH", major, minor, pkg_type, archnum) + nevra + struct.pack(">HH", osnum, sigtype) + reserved


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--name", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--release", required=True)
    p.add_argument("--arch", required=True)
    p.add_argument("--summary", required=True)
    p.add_argument("--description", required=True)
    p.add_argument("--license", default="GPL-2.0-only")
    p.add_argument("--root", required=True, help="staging directory containing files to package")
    p.add_argument("--prein", required=True)
    p.add_argument("--postin", required=True)
    p.add_argument("--preun", required=True)
    p.add_argument("--postun", required=True)
    p.add_argument("--output", required=True)
    args = p.parse_args()

    now = int(time.time())
    items = []

    # Collect explicit package entries from staging root.
    for dirpath, dirnames, filenames in os.walk(args.root):
        dirnames.sort()
        filenames.sort()
        rel_dir = os.path.relpath(dirpath, args.root)
        if rel_dir == ".":
            continue
        pkg_dir = "/" + rel_dir.replace(os.sep, "/")
        # Include /etc/fsprotect and /var/log/fsprotect as package-owned directories.
        if pkg_dir in ("/etc/fsprotect", "/var/log/fsprotect"):
            items.append({
                "path": pkg_dir,
                "mode": stat.S_IFDIR | 0o700,
                "nlink": 2,
                "mtime": now,
                "data": b"",
                "flags": 0,
                "color": 0,
                "is_dir": True,
            })
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, args.root).replace(os.sep, "/")
            pkg_path = "/" + rel
            st = os.stat(full)
            with open(full, "rb") as f:
                data = f.read()
            flags = 0
            color = 0
            if pkg_path == "/etc/logrotate.d/fsprotect":
                flags = RPMFILE_CONFIG | RPMFILE_NOREPLACE
            elif pkg_path.startswith("/usr/share/doc/"):
                flags = RPMFILE_DOC
            elif pkg_path == "/usr/bin/fsprotect":
                color = 2  # ELF64
            items.append({
                "path": pkg_path,
                "mode": stat.S_IFREG | stat.S_IMODE(st.st_mode),
                "nlink": 1,
                "mtime": now,
                "data": data,
                "flags": flags,
                "color": color,
                "is_dir": False,
            })

    items.sort(key=lambda x: x["path"])

    dirnames_list = []
    dir_to_idx = {}
    dir_indexes = []
    basenames = []
    file_sizes = []
    file_modes = []
    file_rdevs = []
    file_mtimes = []
    file_digests = []
    file_linktos = []
    file_flags = []
    file_users = []
    file_groups = []
    file_devices = []
    file_inodes = []
    file_langs = []
    file_colors = []
    total_size = 0

    for idx, item in enumerate(items, start=1):
        d = os.path.dirname(item["path"])
        if not d.endswith("/"):
            d += "/"
        b = os.path.basename(item["path"])
        if d not in dir_to_idx:
            dir_to_idx[d] = len(dirnames_list)
            dirnames_list.append(d)
        dir_indexes.append(dir_to_idx[d])
        basenames.append(b)
        file_sizes.append(len(item["data"]))
        total_size += len(item["data"])
        file_modes.append(item["mode"])
        file_rdevs.append(0)
        file_mtimes.append(item["mtime"])
        file_digests.append("" if item["is_dir"] else hashlib.sha256(item["data"]).hexdigest())
        file_linktos.append("")
        file_flags.append(item["flags"])
        file_users.append("root")
        file_groups.append("root")
        file_devices.append(1)
        file_inodes.append(idx)
        file_langs.append("")
        file_colors.append(item["color"])

    with open(args.prein, "r", encoding="utf-8") as f:
        prein_script = f.read()
    with open(args.postin, "r", encoding="utf-8") as f:
        postin_script = f.read()
    with open(args.preun, "r", encoding="utf-8") as f:
        preun_script = f.read()
    with open(args.postun, "r", encoding="utf-8") as f:
        postun_script = f.read()

    cpio_raw = build_cpio_newc(items)
    payload_gz = gzip.compress(cpio_raw, compresslevel=9, mtime=0)

    req_names = [
        "rpmlib(CompressedFileNames)",
        "rpmlib(FileDigests)",
        "rpmlib(PayloadFilesHavePrefix)",
    ]
    req_versions = ["3.0.4-1", "4.6.0-1", "4.0-1"]
    req_flags = [RPMSENSE_RPMLIB, RPMSENSE_RPMLIB, RPMSENSE_RPMLIB]

    main_entries = [
        (RPMTAG_HEADERI18NTABLE, RPM_STRING_ARRAY_TYPE, ["C"]),
        (RPMTAG_NAME, RPM_STRING_TYPE, args.name),
        (RPMTAG_VERSION, RPM_STRING_TYPE, args.version),
        (RPMTAG_RELEASE, RPM_STRING_TYPE, args.release),
        (RPMTAG_SUMMARY, RPM_I18NSTRING_TYPE, args.summary),
        (RPMTAG_DESCRIPTION, RPM_I18NSTRING_TYPE, args.description),
        (RPMTAG_BUILDTIME, RPM_INT32_TYPE, [now]),
        (RPMTAG_SIZE, RPM_INT32_TYPE, [total_size]),
        (RPMTAG_LICENSE, RPM_STRING_TYPE, args.license),
        (RPMTAG_GROUP, RPM_I18NSTRING_TYPE, "Applications/System"),
        (RPMTAG_OS, RPM_STRING_TYPE, "linux"),
        (RPMTAG_ARCH, RPM_STRING_TYPE, args.arch),
        (RPMTAG_PREIN, RPM_STRING_TYPE, prein_script),
        (RPMTAG_POSTIN, RPM_STRING_TYPE, postin_script),
        (RPMTAG_PREUN, RPM_STRING_TYPE, preun_script),
        (RPMTAG_POSTUN, RPM_STRING_TYPE, postun_script),
        (RPMTAG_FILESIZES, RPM_INT32_TYPE, file_sizes),
        (RPMTAG_FILEMODES, RPM_INT16_TYPE, file_modes),
        (RPMTAG_FILERDEVS, RPM_INT16_TYPE, file_rdevs),
        (RPMTAG_FILEMTIMES, RPM_INT32_TYPE, file_mtimes),
        (RPMTAG_FILEDIGESTS, RPM_STRING_ARRAY_TYPE, file_digests),
        (RPMTAG_FILELINKTOS, RPM_STRING_ARRAY_TYPE, file_linktos),
        (RPMTAG_FILEFLAGS, RPM_INT32_TYPE, file_flags),
        (RPMTAG_FILEUSERNAME, RPM_STRING_ARRAY_TYPE, file_users),
        (RPMTAG_FILEGROUPNAME, RPM_STRING_ARRAY_TYPE, file_groups),
        (RPMTAG_SOURCERPM, RPM_STRING_TYPE, f"{args.name}-{args.version}-{args.release}.src.rpm"),
        (RPMTAG_PROVIDENAME, RPM_STRING_ARRAY_TYPE, [args.name]),
        (RPMTAG_REQUIREFLAGS, RPM_INT32_TYPE, req_flags),
        (RPMTAG_REQUIRENAME, RPM_STRING_ARRAY_TYPE, req_names),
        (RPMTAG_REQUIREVERSION, RPM_STRING_ARRAY_TYPE, req_versions),
        (RPMTAG_PREINPROG, RPM_STRING_TYPE, "/bin/sh"),
        (RPMTAG_POSTINPROG, RPM_STRING_TYPE, "/bin/sh"),
        (RPMTAG_PREUNPROG, RPM_STRING_TYPE, "/bin/sh"),
        (RPMTAG_POSTUNPROG, RPM_STRING_TYPE, "/bin/sh"),
        (RPMTAG_FILEDEVICES, RPM_INT32_TYPE, file_devices),
        (RPMTAG_FILEINODES, RPM_INT32_TYPE, file_inodes),
        (RPMTAG_FILELANGS, RPM_STRING_ARRAY_TYPE, file_langs),
        (RPMTAG_PROVIDEFLAGS, RPM_INT32_TYPE, [RPMSENSE_EQUAL]),
        (RPMTAG_PROVIDEVERSION, RPM_STRING_ARRAY_TYPE, [f"{args.version}-{args.release}"]),
        (RPMTAG_DIRINDEXES, RPM_INT32_TYPE, dir_indexes),
        (RPMTAG_BASENAMES, RPM_STRING_ARRAY_TYPE, basenames),
        (RPMTAG_DIRNAMES, RPM_STRING_ARRAY_TYPE, dirnames_list),
        (RPMTAG_PAYLOADFORMAT, RPM_STRING_TYPE, "cpio"),
        (RPMTAG_PAYLOADCOMPRESSOR, RPM_STRING_TYPE, "gzip"),
        (RPMTAG_PAYLOADFLAGS, RPM_STRING_TYPE, "9"),
        (RPMTAG_PLATFORM, RPM_STRING_TYPE, f"{args.arch}-pc-linux-gnu"),
        (RPMTAG_FILECOLORS, RPM_INT32_TYPE, file_colors),
        (RPMTAG_FILEDIGESTALGO, RPM_INT32_TYPE, [PGP_HASH_SHA256]),
        (RPMTAG_ENCODING, RPM_STRING_TYPE, "utf-8"),
    ]

    main_hdr = build_header(main_entries, RPMTAG_HEADERIMMUTABLE, pad_8=False)

    sig_entries = [
        (RPMSIGTAG_SHA256, RPM_STRING_TYPE, hashlib.sha256(main_hdr).hexdigest()),
        (RPMSIGTAG_SIZE, RPM_INT32_TYPE, [len(main_hdr) + len(payload_gz)]),
        (RPMSIGTAG_MD5, RPM_BIN_TYPE, hashlib.md5(main_hdr + payload_gz).digest()),
        (RPMSIGTAG_PAYLOADSIZE, RPM_INT32_TYPE, [len(cpio_raw)]),
    ]
    sig_hdr = build_header(sig_entries, RPMTAG_HEADERSIGNATURES, pad_8=True)
    lead = build_lead(args.name, args.version, args.release, args.arch)

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "wb") as f:
        f.write(lead)
        f.write(sig_hdr)
        f.write(main_hdr)
        f.write(payload_gz)

    print(f"Built RPM: {args.output} ({os.path.getsize(args.output)} bytes)")


if __name__ == "__main__":
    main()

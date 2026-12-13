#!/usr/bin/env python3
"""Package the built plugin library as one importable Reckless bundle (a ZIP archive).

The compatibility block is read from the Qt metadata record embedded in the library
bytes, then checked against the Qt version and plugin IID CMake built against.
"""

import argparse
import json
import os
from pathlib import Path
import re
import struct
import tempfile
import zipfile


FORMAT_VERSION = 1
METADATA_FIELDS = ("id", "name", "version", "description", "author", "capabilities")
MAGIC = b"QTMETADATA !"
NOTE_NAME = b"qt-project!\0"
NOTE_TYPE = 0x74510001
IID_KEY = 2
MAX_CBOR_DEPTH = 32
# Same timestamp for every entry so identical inputs give identical bundles.
ZIP_TIME = (1980, 1, 1, 0, 0, 0)

ELF_MACHINES = {3: "x86", 62: "x86_64", 183: "aarch64"}
PE_MACHINES = {0x14C: "x86", 0x8664: "x86_64", 0xAA64: "aarch64"}
MACHO_CPUS = {0x01000007: "x86_64", 0x0100000C: "aarch64"}


def fail(message):
    raise SystemExit(f"bundle: {message}")


def valid_name(name):
    """Same rule as Reckless for a plugin id or a catalog locale."""
    return not name.startswith(".") and re.fullmatch(r"[A-Za-z0-9._-]+", name) is not None


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate metadata key {key!r}")
        result[key] = value
    return result


def read_metadata(path, version):
    metadata = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    if not isinstance(metadata, dict) or set(metadata) != set(METADATA_FIELDS):
        fail(f"{path} must contain exactly: {', '.join(METADATA_FIELDS)}")
    for field in METADATA_FIELDS[:-1]:
        value = metadata[field]
        if not isinstance(value, str) or not value or value != value.strip():
            fail(f"metadata {field} must be a non-empty trimmed string")
    if not valid_name(metadata["id"]):
        fail(f"invalid plugin id {metadata['id']!r}")
    if metadata["version"] != version:
        fail(f"metadata version {metadata['version']} differs from project version {version}")
    capabilities = metadata["capabilities"]
    if not isinstance(capabilities, list) or not all(
        isinstance(capability, str) and capability for capability in capabilities
    ) or len(set(capabilities)) != len(capabilities):
        fail("capabilities must be distinct non-empty strings")
    return metadata


def read_translations(paths):
    """Catalog bytes by archive path, sorted by file name."""
    catalogs = {}
    for path in sorted(paths, key=lambda path: path.name):
        match = re.fullmatch(r"reckless_(.+)\.lang", path.name)
        if not match or not valid_name(match[1]):
            fail(f"translation {path} is not named reckless_<locale>.lang")
        name = f"i18n/{path.name}"
        if name in catalogs:
            fail(f"duplicate translation {path.name}")
        data = path.read_bytes()
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            fail(f"translation {path} is not UTF-8 text")
        catalogs[name] = data
    return catalogs


def cbor_item(data, offset, depth):
    """Decode one CBOR item; maps reject duplicate keys. Returns (value, next offset)."""
    if depth > MAX_CBOR_DEPTH:
        fail("Qt metadata CBOR nesting too deep")
    if offset >= len(data):
        fail("truncated Qt metadata CBOR")
    major, info = data[offset] >> 5, data[offset] & 0x1F
    offset += 1
    if info < 24:
        argument = info
    elif info <= 27:
        width = 1 << (info - 24)
        if offset + width > len(data):
            fail("truncated Qt metadata CBOR")
        argument = int.from_bytes(data[offset:offset + width], "big")
        offset += width
    elif info == 31 and major in (2, 3, 4, 5):
        argument = None
    else:
        fail("malformed Qt metadata CBOR")
    if major in (0, 1):
        return (argument if major == 0 else -1 - argument), offset
    if major in (2, 3):
        if argument is None:
            chunks = []
            while data[offset:offset + 1] != b"\xff":
                if offset >= len(data) or data[offset] >> 5 != major:
                    fail("malformed Qt metadata CBOR string")
                chunk, offset = cbor_item(data, offset, depth + 1)
                chunks.append(chunk)
            value = (b"" if major == 2 else "").join(chunks)
            return value, offset + 1
        if offset + argument > len(data):
            fail("truncated Qt metadata CBOR string")
        raw = data[offset:offset + argument]
        return (raw if major == 2 else raw.decode("utf-8")), offset + argument
    if major in (4, 5):
        values = {} if major == 5 else []
        while (data[offset:offset + 1] != b"\xff" if argument is None
               else len(values) < argument):
            value, offset = cbor_item(data, offset, depth + 1)
            if major == 4:
                values.append(value)
                continue
            if not isinstance(value, (int, str)) or value in values:
                fail("invalid or duplicate Qt metadata CBOR key")
            values[value], offset = cbor_item(data, offset, depth + 1)
        return values, offset + (1 if argument is None else 0)
    if major == 6:
        return cbor_item(data, offset, depth + 1)
    return argument, offset


def read_record(data):
    """One Qt metadata record: the 4-byte header, then the CBOR root map."""
    if len(data) < 4:
        fail("truncated Qt metadata header")
    root, end = cbor_item(data, 4, 0)
    if not isinstance(root, dict) or not isinstance(root.get(IID_KEY), str):
        fail("Qt metadata has no plugin IID")
    return {"header": data[:4], "iid": root[IID_KEY]}, end


def read_notes(data, alignment):
    if alignment not in (4, 8):
        fail("invalid Qt ELF note alignment")
    records, offset = [], 0
    while offset < len(data) and any(data[offset:]):
        name_size, desc_size, note_type = struct.unpack_from("<III", data, offset)
        desc_start = (offset + 12 + name_size + alignment - 1) & ~(alignment - 1)
        name = data[offset + 12:offset + 12 + name_size]
        descriptor = data[desc_start:desc_start + desc_size]
        if name != NOTE_NAME or note_type != NOTE_TYPE or len(descriptor) != desc_size:
            fail("unexpected note in the Qt metadata section")
        record, end = read_record(descriptor)
        if end != desc_size:
            fail("Qt metadata note descriptor size mismatch")
        records.append(record)
        offset = (desc_start + desc_size + alignment - 1) & ~(alignment - 1)
    return records


def read_marked(data):
    records, offset = [], 0
    while offset < len(data) and any(data[offset:]):
        if not data.startswith(MAGIC, offset):
            fail("malformed Qt metadata section marker")
        record, end = read_record(data[offset + len(MAGIC):])
        records.append(record)
        offset += len(MAGIC) + end
        while offset < len(data) and data[offset] == 0:
            offset += 1
    return records


def elf_records(data):
    if data[4] not in (1, 2) or data[5] != 1:
        fail("only little-endian ELF libraries are supported")
    wide = data[4] == 2
    machine = struct.unpack_from("<H", data, 18)[0]
    if wide:
        shoff, = struct.unpack_from("<Q", data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    else:
        shoff, = struct.unpack_from("<I", data, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2E)

    def section(index):
        base = shoff + index * shentsize
        if wide:
            name, _, _, _, offset, size, _, _, alignment = struct.unpack_from(
                "<IIQQQQIIQ", data, base)
        else:
            name, _, _, _, offset, size, _, _, alignment = struct.unpack_from(
                "<IIIIIIIII", data, base)
        return name, data[offset:offset + size], alignment

    names = section(shstrndx)[1]
    records = []
    for index in range(shnum):
        name_offset, contents, alignment = section(index)
        # Qt 6.3+ stores ELF plugin metadata as a note, not a marked section.
        if names[name_offset:names.index(b"\0", name_offset)] == b".note.qt.metadata":
            records += read_notes(contents, alignment)
    return "linux", ELF_MACHINES.get(machine), records


def pe_records(data):
    pe, = struct.unpack_from("<I", data, 0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        fail("malformed PE library")
    machine, count, _, symbols, symbol_count, optional_size = struct.unpack_from(
        "<HHIIIH", data, pe + 4)
    strings = symbols + 18 * symbol_count
    records = []
    for index in range(count):
        base = pe + 24 + optional_size + 40 * index
        raw_name = data[base:base + 8].rstrip(b"\0")
        virtual_size, _, raw_size, raw_offset = struct.unpack_from("<IIII", data, base + 8)
        if raw_name.startswith(b"/") and symbols:
            start = strings + int(raw_name[1:])
            raw_name = data[start:data.index(b"\0", start)]
        if raw_name in (b".qtmetadata", b".qtmetad"):
            records += read_marked(data[raw_offset:raw_offset + min(virtual_size, raw_size)])
    return "windows", PE_MACHINES.get(machine), records


def macho_records(data):
    cpu, _, _, command_count = struct.unpack_from("<IIII", data, 4)
    records, offset = [], 32
    for _ in range(command_count):
        command, size = struct.unpack_from("<II", data, offset)
        if command == 0x19:  # LC_SEGMENT_64
            section_count, = struct.unpack_from("<I", data, offset + 64)
            for index in range(section_count):
                base = offset + 72 + 80 * index
                name = data[base:base + 16].rstrip(b"\0")
                segment = data[base + 16:base + 32].rstrip(b"\0")
                section_size, section_offset = struct.unpack_from("<QI", data, base + 40)
                if (name, segment) == (b"qtmetadata", b"__TEXT"):
                    records += read_marked(data[section_offset:section_offset + section_size])
        offset += size
    return "macos", MACHO_CPUS.get(cpu), records


def compatibility(library, iid, qt_version, target_os):
    data = library.read_bytes()
    if data.startswith(b"\x7fELF"):
        found_os, arch, records = elf_records(data)
    elif data.startswith(b"MZ"):
        found_os, arch, records = pe_records(data)
    elif data.startswith(b"\xcf\xfa\xed\xfe"):
        found_os, arch, records = macho_records(data)
    else:
        fail("unsupported library format; only thin 64-bit Mach-O is supported on macOS")
    if found_os != target_os or arch is None:
        fail(f"library is {found_os}/{arch}, expected a supported {target_os} architecture")
    if len(records) != 1:
        fail(f"expected one Qt metadata record, found {len(records)}")
    record = records[0]
    version, qt_major, qt_minor, requirements = record["header"]
    if version != 1:
        fail(f"unsupported Qt metadata version {version}")
    if f"{qt_major}.{qt_minor}" != qt_version:
        fail(f"library declares Qt {qt_major}.{qt_minor}, CMake found Qt {qt_version}")
    if record["iid"] != iid:
        fail(f"library declares IID {record['iid']}, the SDK declares {iid}")
    return {
        "iid": iid,
        "target_os": target_os,
        "target_arch": arch,
        "qt_major": qt_major,
        "qt_minor": qt_minor,
        "arch_requirements": requirements,
    }


def entry(name):
    info = zipfile.ZipInfo(name, ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--iid", required=True)
    parser.add_argument("--qt-version", required=True)
    parser.add_argument("--target-os", choices=("linux", "windows", "macos"), required=True)
    parser.add_argument("--translation", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    metadata = read_metadata(args.metadata, args.version)
    catalogs = read_translations(args.translation)
    library_name = args.library.name
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", library_name):
        fail(f"invalid library file name {library_name!r}")
    manifest = {
        "format_version": FORMAT_VERSION,
        **{field: metadata[field] for field in METADATA_FIELDS},
        "entry": {
            "kind": "native",
            "library": f"payload/{library_name}",
            "compatibility": compatibility(
                args.library, args.iid, args.qt_version, args.target_os),
        },
        "translations": list(catalogs),
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=args.output.parent, prefix=".bundle-")
    try:
        with os.fdopen(descriptor, "wb") as stream, zipfile.ZipFile(stream, "w") as bundle:
            bundle.writestr(entry("manifest.json"), json.dumps(manifest, indent=2) + "\n")
            bundle.writestr(entry(f"payload/{library_name}"), args.library.read_bytes())
            for name, data in catalogs.items():
                bundle.writestr(entry(name), data)
        # mkstemp creates the file private; a bundle is meant to be shared.
        os.chmod(temporary, 0o644)
        os.replace(temporary, args.output)
    except BaseException:
        os.unlink(temporary)
        raise
    print(f"bundle: {args.output} ({json.dumps(manifest['entry']['compatibility'])})")


if __name__ == "__main__":
    main()

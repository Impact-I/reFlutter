#!/usr/bin/env python3

import os
import shutil
import sys
from urllib.request import urlopen, urlretrieve
from os.path import join
import zipfile
import string
import re

OLD_SOCKET_PATCH_LAST_VERSION = 58

SHOREBIRD_ARTIFACT_URL = (
    "https://storage.googleapis.com/download.shorebird.dev/flutter_infra_release"
    "/flutter/{engine}/{artifact}/artifacts.zip"
)
# arm64: bti c ; mov w0, #1 ; ret  - makes boringssl's certificate-chain
# verification succeed unconditionally (traffic interception without
# touching the app's snapshot format). Leading bti c is a HINT-space NOP
# on pre-ARMv8.5 CPUs and a valid indirect-call landing pad on BTI CPUs.
VERIFY_BYPASS_ARM64 = bytes.fromhex("5f2403d5" "20008052" "c0035fd6")
# arm32 (thumb): movs r0, #1 ; bx lr
VERIFY_BYPASS_ARM32 = bytes.fromhex("0120" "7047")
# x86-64: mov eax, 1 ; ret
VERIFY_BYPASS_X64 = bytes.fromhex("b8010000" "00c3")


def patch_engine_verify(data: bytes) -> bytes:
    """Return a copy of an engine ELF with boringssl's
    ssl_crypto_x509_session_verify_cert_chain patched to return true.

    Walks the ELF in pure Python (no external tooling): program headers map
    symbol addresses to file offsets, the symbol table provides the address.
    Afterwards everything after the last PT_LOAD is dropped and the section
    table is zeroed - Android's linker only reads program headers, so this
    strips Shorebird's ~150MB of shipped symbols safely. 32- and 64-bit
    ELFs are both handled."""
    import struct

    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    is64 = data[4] == 2
    endian = "<" if data[5] == 1 else ">"
    entry = 24 if is64 else 16  # Elf_Sym size

    def u16(off):
        return struct.unpack_from(endian + "H", data, off)[0]

    def u32(off):
        return struct.unpack_from(endian + "I", data, off)[0]

    def u64(off):
        return struct.unpack_from(endian + "Q", data, off)[0]

    # e_machine selects the ISA of the bytes we write below - bitness alone
    # is not enough (an x86_64 ELF is also 64-bit but needs x86 code)
    bypass = {
        183: VERIFY_BYPASS_ARM64,  # EM_AARCH64
        40: VERIFY_BYPASS_ARM32,  # EM_ARM (thumb)
        62: VERIFY_BYPASS_X64,  # EM_X86_64
    }.get(u16(0x12))
    if bypass is None:
        raise ValueError(
            "unsupported engine architecture (e_machine=%d) - no verify-cert bypass for it" % u16(0x12)
        )

    if is64:
        e_phoff, e_shoff = u64(0x20), u64(0x28)
        e_phentsize, e_phnum = u16(0x36), u16(0x38)
        e_shentsize, e_shnum, e_shstrndx = u16(0x3A), u16(0x3C), u16(0x3E)
        ph_vaddr, ph_off, ph_filesz = 16, 8, 32
        sh_name, sh_type, sh_off, sh_size = 0, 4, 24, 32
    else:
        e_phoff, e_shoff = u32(0x1C), u32(0x20)
        e_phentsize, e_phnum = u16(0x2A), u16(0x2C)
        e_shentsize, e_shnum, e_shstrndx = u16(0x2E), u16(0x30), u16(0x32)
        ph_vaddr, ph_off, ph_filesz = 8, 4, 16
        sh_name, sh_type, sh_off, sh_size = 0, 4, 16, 20

    read_addr = (lambda off: u64(off)) if is64 else (lambda off: u32(off))

    segments = []
    for i in range(e_phnum):
        b = e_phoff + i * e_phentsize
        if u32(b) == 1:  # PT_LOAD
            segments.append((read_addr(b + ph_vaddr), read_addr(b + ph_off), read_addr(b + ph_filesz)))

    def vaddr_to_off(v):
        for vaddr, offset, filesz in segments:
            if vaddr <= v < vaddr + filesz:
                return offset + (v - vaddr)
        raise ValueError("symbol address is not backed by a PT_LOAD segment")

    sections = []
    for i in range(e_shnum):
        b = e_shoff + i * e_shentsize
        sections.append((u32(b + sh_name), u32(b + sh_type), read_addr(b + sh_off), read_addr(b + sh_size)))
    if not sections or e_shstrndx >= len(sections):
        raise ValueError(
            "engine ELF carries no symbol table - pattern-based patching not implemented"
        )
    shstr_off = sections[e_shstrndx][2]
    symtab = strtab = symtab_size = None
    for name_idx, sh_type, off, size in sections:
        end = data.index(b"\0", shstr_off + name_idx)
        name = data[shstr_off + name_idx : end].decode()
        if name == ".symtab" and sh_type == 2:
            symtab, symtab_size = off, size
        elif name == ".strtab" and sh_type == 3:
            strtab = off
    if symtab is None or strtab is None:
        raise ValueError(
            "engine ELF carries no symbol table - pattern-based patching not implemented"
        )

    target = b"ssl_crypto_x509_session_verify_cert_chain"
    out = bytearray(data)
    for i in range(symtab_size // entry):
        b = symtab + i * entry
        st_name = u32(b)
        if not st_name:
            continue
        name_end = data.index(b"\0", strtab + st_name)
        if target in data[strtab + st_name : name_end]:
            # Elf64_Sym: st_name@0, st_info@4, st_other@5, st_shndx@6, st_value@8
            # Elf32_Sym: st_name@0, st_value@4, st_size@8   (different order!)
            st_value = read_addr(b + 8) if is64 else read_addr(b + 4)
            off = vaddr_to_off(st_value & ~1)  # thumb bit
            out[off : off + len(bypass)] = bypass
            # drop everything past the last PT_LOAD and void the section table
            tail = max(offset + filesz for _, offset, filesz in segments)
            if is64:
                struct.pack_into(endian + "Q", out, 0x28, 0)  # e_shoff
                struct.pack_into(endian + "H", out, 0x3C, 0)  # e_shnum
            else:
                struct.pack_into(endian + "I", out, 0x20, 0)  # e_shoff
                struct.pack_into(endian + "H", out, 0x30, 0)  # e_shnum
            return bytes(out[:tail])
    raise ValueError("verify_cert_chain symbol not found in engine")


def _macho_symbols_and_segments(data: bytes):
    """-> (segments, (symoff, nsyms, stroff)) of a thin arm64 Mach-O."""
    import struct

    if struct.unpack_from("<I", data, 0)[0] != 0xFEEDFACF:
        raise ValueError("expected an arm64 Mach-O slice")
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    segments = []
    symtab = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                "<QQQQ", data, off + 24
            )
            if filesize:
                segments.append((vmaddr, vmsize, fileoff))
        elif cmd == 0x2:  # LC_SYMTAB
            symtab = struct.unpack_from("<IIII", data, off + 8)
        off += cmdsize
    return segments, symtab


def _macho_symbol_value(symtab_owner: bytes, target: bytes):
    """Address of the first symbol whose name contains `target`."""
    import struct

    segments, symtab = _macho_symbols_and_segments(symtab_owner)
    if symtab is None:
        return None
    symoff, nsyms, stroff, _strsize = symtab
    for i in range(nsyms):
        b = symoff + i * 16  # nlist_64
        n_strx = struct.unpack_from("<I", symtab_owner, b)[0]
        if not n_strx:
            continue
        n_type = symtab_owner[b + 4]
        n_value = struct.unpack_from("<Q", symtab_owner, b + 8)[0]
        if n_value == 0 or not (n_type & 0xE):  # skip undefined/external-only
            continue
        name_end = symtab_owner.index(b"\0", stroff + n_strx)
        if target in symtab_owner[stroff + n_strx : name_end]:
            return n_value
    return None


def patch_engine_verify_macho(data: bytes, dsym: bytes = None) -> bytes:
    """Mach-O arm64 twin of patch_engine_verify, for iOS Flutter frameworks.

    Walks LC_SEGMENT_64 (vmaddr -> fileoff) and patches boringssl's
    certificate-chain verification to return true. The symbol address comes
    from the framework's own LC_SYMTAB when present; Shorebird strips local
    symbols from shipped frameworks, but their dSYM for the same build
    carries the exact addresses, so `dsym` (the DWARF binary inside
    Flutter.framework.dSYM) is used as the symbol source. Fat binaries are
    handled by patching every arm64 slice."""
    import struct

    def patch_thin(slice_data: bytes) -> bytes:
        segments, symtab = _macho_symbols_and_segments(slice_data)

        def vaddr_to_off(v):
            for vmaddr, vmsize, fileoff in segments:
                if vmaddr <= v < vmaddr + vmsize:
                    return fileoff + (v - vmaddr)
            raise ValueError("symbol address outside all segments")

        target = b"ssl_crypto_x509_session_verify_cert_chain"
        n_value = None
        if symtab is not None:
            n_value = _macho_symbol_value(slice_data, target)
        if n_value is None and dsym is not None:
            # locate the arm64 slice inside a fat dSYM if needed
            source = dsym
            if struct.unpack_from(">I", dsym, 0)[0] == 0xCAFEBABE:
                nfat = struct.unpack_from(">I", dsym, 4)[0]
                for i in range(nfat):
                    b = 8 + i * 20
                    cputype, _, offset, size, _ = struct.unpack_from(">IIIII", dsym, b)
                    if cputype == 0x0100000C:
                        source = dsym[offset : offset + size]
                        break
            n_value = _macho_symbol_value(source, target)
        if n_value is None:
            raise ValueError(
                "verify_cert_chain symbol not found in framework or dSYM"
            )
        off = vaddr_to_off(n_value)
        out = bytearray(slice_data)
        out[off : off + len(VERIFY_BYPASS_ARM64)] = VERIFY_BYPASS_ARM64
        return bytes(out)

    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be == 0xCAFEBABE:  # fat binary - patch each arm64 slice
        nfat = struct.unpack_from(">I", data, 4)[0]
        out = bytearray(data)
        for i in range(nfat):
            b = 8 + i * 20  # fat_arch
            cputype, _, offset, size, _ = struct.unpack_from(">IIIII", data, b)
            if cputype == 0x0100000C:  # CPU_TYPE_ARM64
                out[offset : offset + size] = patch_thin(data[offset : offset + size])
        return bytes(out)
    return patch_thin(data)


def _urlopen_with_retry(url: str, attempts: int = 3, timeout: int = 60) -> bytes:
    """Download URL bytes with retries on transient stream drops (e.g. GCS IncompleteRead)."""
    import time
    from http.client import IncompleteRead
    from urllib.error import HTTPError, URLError

    last_err = None
    for attempt in range(1, attempts + 1):
        try:
            with urlopen(url, timeout=timeout) as resp:
                data = resp.read()
                expected = resp.headers.get("Content-Length")
                if expected is not None and len(data) != int(expected):
                    raise IncompleteRead(data, int(expected) - len(data))
                return data
        except HTTPError as err:
            if err.code in (400, 401, 403, 404, 410):
                raise
            last_err = err
        except (IncompleteRead, URLError, TimeoutError, OSError) as err:
            last_err = err
        if attempt < attempts:
            time.sleep(min(2 * attempt, 10))
    raise last_err


def fetch_shorebird_engine(engine_commit: str, dest_path: str, arch: str):
    """Download Shorebird's own engine artifact for this revision, patch its
    certificate verification, and write it to dest_path. Using their binary
    sidesteps their private Dart fork entirely - their engine loads their
    snapshot format, we only defang TLS validation."""
    import io

    artifacts = {
        "arm64": "android-arm64-release",
        "arm": "android-arm-release",
        "x64": "android-x64-release",
        "ios": "ios-release",
    }
    url = SHOREBIRD_ARTIFACT_URL.format(
        engine=engine_commit, artifact=artifacts[arch]
    )
    raw = _urlopen_with_retry(url)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        if arch == "ios":
            # the artifact is an xcframework: ios-arm64 (device) and
            # ios-arm64_x86_64-simulator slices; prefer the device slice
            device_members = [
                n
                for n in names
                if n.endswith("Flutter.framework/Flutter")
                and "simulator" not in n
            ]
            if not device_members:
                device_members = [n for n in names if n.endswith("Flutter.framework/Flutter")]
            if not device_members:
                raise ValueError("no Flutter.framework binary in iOS artifact")
            engine = archive.read(device_members[0])

            # shipped iOS frameworks are stripped of local symbols; the dSYM
            # of the same build carries the exact addresses. The bucket serves
            # two naming schemes across eras - try modern first, then legacy.
            dsym = None
            for dsym_name in ("Flutter.framework.dSYM.zip", "Flutter.dSYM.zip"):
                dsym_url = url.replace("artifacts.zip", dsym_name)
                try:
                    dsym_raw = _urlopen_with_retry(dsym_url)
                    with zipfile.ZipFile(io.BytesIO(dsym_raw)) as dzip:
                        dwarf = next(
                            n
                            for n in dzip.namelist()
                            if n.endswith("Resources/DWARF/Flutter")
                        )
                        dsym = dzip.read(dwarf)
                    break
                except Exception:
                    continue
            if dsym is None:
                print("[!] Shorebird dSYM unavailable for this engine revision")
            patched = patch_engine_verify_macho(engine, dsym)
            with open(dest_path, "wb") as f:
                f.write(patched)
            return dest_path
        if "flutter.jar" in names:
            # android artifacts nest the engine inside the embedding jar
            with zipfile.ZipFile(io.BytesIO(archive.read("flutter.jar"))) as jar:
                member = next(n for n in jar.namelist() if n.endswith("libflutter.so"))
                engine = jar.read(member)
        else:
            member = next(n for n in names if n.endswith("libflutter.so"))
            engine = archive.read(member)
    try:
        patched = patch_engine_verify(engine)
    except ValueError as err:
        if "no symbol table" not in str(err):
            raise
        # Older Shorebird Android artifacts ship stripped libflutter.so inside
        # flutter.jar, while the sibling symbols.zip carries the unstripped ELF.
        # patch_engine_verify() strips trailing symbol sections after patching.
        sym_url = url.replace("artifacts.zip", "symbols.zip")
        sym_raw = _urlopen_with_retry(sym_url)
        with zipfile.ZipFile(io.BytesIO(sym_raw)) as szip:
            member = next(n for n in szip.namelist() if n.endswith("libflutter.so"))
            engine = szip.read(member)
        patched = patch_engine_verify(engine)
    with open(dest_path, "wb") as f:
        f.write(patched)
    return dest_path


def replace_file_text(fname, textOrig, textReplace):
    if fname[:15] == "src/third_party":  # fix for new flutter source path
        if not os.path.exists(fname):
            new_third_party_path = "src/flutter/" + "/".join(fname.split("/")[1:])
            if os.path.exists(new_third_party_path):
                fname = new_third_party_path
            else:
                # https://github.com/flutter/flutter/tree/master/engine
                fname = "engine/src/flutter/" + "/".join(fname.split("/")[1:])
    try:
        with open(fname, "r") as file:
            filedata = file.read()
            filedata = filedata.replace(textOrig, textReplace)
        with open(fname, "w") as file:
            file.write(filedata)
    except (IOError, OSError):
        pass


def macho_is_encrypted(path: str) -> bool:
    """Return True if a thin or fat Mach-O carries LC_ENCRYPTION_INFO[_64] with cryptid != 0."""
    import struct

    def _slice_encrypted(data: bytes) -> bool:
        if len(data) < 32:
            return False
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic == 0xFEEDFACF:  # MH_MAGIC_64
            ncmds = struct.unpack_from("<I", data, 16)[0]
            off = 32
        elif magic == 0xFEEDFACE:  # MH_MAGIC
            ncmds = struct.unpack_from("<I", data, 16)[0]
            off = 28
        else:
            return False
        for _ in range(ncmds):
            if off + 8 > len(data):
                break
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmdsize < 8 or off + cmdsize > len(data):
                break
            if cmd in (0x21, 0x2C) and off + 20 <= len(data):
                cryptid = struct.unpack_from("<I", data, off + 16)[0]
                if cryptid != 0:
                    return True
            off += cmdsize
        return False

    try:
        with open(path, "rb") as f:
            head = f.read(65536)
    except OSError:
        return False
    if len(head) < 8:
        return False
    magic_be = struct.unpack_from(">I", head, 0)[0]
    if magic_be == 0xCAFEBABE:  # FAT_MAGIC
        nfat = struct.unpack_from(">I", head, 4)[0]
        try:
            with open(path, "rb") as f:
                for i in range(nfat):
                    b = 8 + i * 20
                    if b + 20 > len(head):
                        break
                    _, _, offset, size, _ = struct.unpack_from(">IIIII", head, b)
                    f.seek(offset)
                    if _slice_encrypted(f.read(min(size, 65536))):
                        return True
        except OSError:
            return False
        return False
    return _slice_encrypted(head)


def repack_archive(
    src_path: str,
    dst_path: str,
    replacements: dict,
    remove_prefixes: tuple = (),
    zip_stored: bool = False,
):
    """Repack an IPA/APK directly from src_path into dst_path, preserving every
    unmodified ZipInfo verbatim (Unix 0755 permissions, zip symlinks 0120777,
    compression types, timestamps) while swapping only `replacements`."""
    written = set()
    with zipfile.ZipFile(src_path, "r") as zin, zipfile.ZipFile(
        dst_path, "w", zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            name = info.filename
            if any(name.startswith(pref) for pref in remove_prefixes):
                continue
            if name in replacements:
                local_path = replacements[name]
                with open(local_path, "rb") as f:
                    data = f.read()
                new_info = zipfile.ZipInfo(name, date_time=info.date_time)
                new_info.create_system = info.create_system
                new_info.external_attr = info.external_attr
                new_info.extra = info.extra
                if name.endswith("Flutter.framework/Flutter"):
                    # Guarantee executable bits (0755) on the swapped iOS framework binary
                    new_info.create_system = 3
                    new_info.external_attr = (new_info.external_attr & 0xFFFF) | (
                        0o100755 << 16
                    )
                if (name.endswith(".so") and zip_stored) or name.endswith(
                    "resources.arsc"
                ):
                    compress = zipfile.ZIP_STORED
                else:
                    compress = info.compress_type
                zout.writestr(new_info, data, compress_type=compress)
                written.add(name)
            else:
                zout.writestr(info, zin.read(name), compress_type=info.compress_type)
        for name, local_path in replacements.items():
            if name in written:
                continue
            with open(local_path, "rb") as f:
                data = f.read()
            new_info = zipfile.ZipInfo(name)
            if name.endswith("Flutter.framework/Flutter"):
                new_info.create_system = 3
                new_info.external_attr = 0o100755 << 16
            compress = (
                zipfile.ZIP_STORED
                if (name.endswith(".so") and zip_stored)
                or name.endswith("resources.arsc")
                else zipfile.ZIP_DEFLATED
            )
            zout.writestr(new_info, data, compress_type=compress)


def zip_dir(path: str, ziph: zipfile.ZipFile, zip_stored: bool):
    for root, _, files in os.walk(path):
        for file in files:
            if type(file) is str:
                if (
                    file.endswith(".so")
                    and zip_stored
                    or file.endswith("resources.arsc")
                ):
                    ziph.write(
                        os.path.join(root, file),
                        os.path.relpath(
                            os.path.join(root.replace("release/", ""), file),
                            os.path.join(path, ".."),
                        ),
                        zipfile.ZIP_STORED,
                    )
                else:
                    ziph.write(
                        os.path.join(root, file),
                        os.path.relpath(
                            os.path.join(root.replace("release/", ""), file),
                            os.path.join(path, ".."),
                        ),
                        zipfile.ZIP_DEFLATED,
                    )
            else:
                ziph.write(
                    os.path.join(root, file),
                    os.path.relpath(
                        os.path.join(root.replace("release/", ""), file),
                        os.path.join(path, ".."),
                    ),
                    zipfile.ZIP_DEFLATED,
                )


def check_libapp_hash(libapp_hash: str, shorebird_hint: bool = False):
    """Resolve a snapshot hash against the engine CSVs.

    Returns (version_index, engine_commit, is_shorebird). A hash found only
    in enginehash_sb.csv identifies a Shorebird-built app even when the
    shorebird.yaml marker is absent (plain fork builds do not ship it)."""
    if libapp_hash == "":
        print(
            "\nIs this really a Flutter app? \nThere was no libapp.so (Android) or App (iOS) found in the package.\n\n Make sure there is arm64-v8a/libapp.so or App.framework/App file in the package. If flutter library name differs you need to rename it properly before patching.\n"
        )
        sys.exit(1)
    order = (
        ("enginehash_sb.csv", "enginehash.csv", "enginehash_profile.csv")
        if shorebird_hint
        else ("enginehash.csv", "enginehash_profile.csv", "enginehash_sb.csv")
    )
    for csv_name in order:
        try:
            resp = (
                urlopen(
                    "https://raw.githubusercontent.com/Impact-I/reFlutter/main/"
                    + csv_name
                )
                .read()
                .decode("utf-8")
            )
        except Exception:
            continue
        if libapp_hash not in resp:
            continue
        resp = resp.splitlines()
        _index = 0
        for _ in resp:
            _index += 1
            if libapp_hash in _:
                break
        engine_commit = resp[_index - 1].split(",")[1]
        is_sb = csv_name == "enginehash_sb.csv"
        if is_sb:
            print("[*] Shorebird engine identified (enginehash_sb.csv)")
        return len(resp) + 1 - _index, engine_commit, is_sb

    shutil.rmtree("libappTmp", ignore_errors=True)
    shutil.rmtree("release", ignore_errors=True)
    print(
        "\n Engine SnapshotHash: "
        + libapp_hash
        + "\n\n This engine is currently not supported.\n Most likely this flutter application uses the Debug version engine which you need to build manually using Docker at the moment,\n or a Shorebird engine newer than our collected list (run scripts/gen_enginehash.py --shorebird to refresh).\n More details: https://github.com/Impact-I/reFlutter\n"
    )
    sys.exit(1)


# Byte-level form of the scan elff() used to run char-by-char: find runs of
# printable ASCII >= 32 bytes, return the first 32-char lowercase-hex string
# inside one (the engine's expected snapshot hash). Same first-match
# semantics, but a regex over bytes instead of a Python loop over millions of
# decoded characters.
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\t\n\r\x0b\x0c]{32,}")
_SNAPSHOT_HASH = re.compile(rb"[a-f\d]{32}")


def _known_snapshot_hashes():
    """Snapshot hashes from any enginehash CSV already on disk (no network).

    Used only as a PREFERENCE when several 32-hex candidates are present -
    a machine without local CSVs simply skips that tier.
    """
    hashes = set()
    for csv_name in ("enginehash.csv", "enginehash_sb.csv", "enginehash_profile.csv"):
        try:
            with open(csv_name, "r", errors="replace") as f:
                for line in f:
                    parts = line.split(",")
                    if len(parts) >= 3:
                        h = parts[2].strip().lower()
                        if _SNAPSHOT_HASH.fullmatch(h.encode("ascii", "ignore")):
                            hashes.add(h)
        except (OSError, UnicodeEncodeError):
            continue
    return hashes


def elff(fname: str) -> str:
    """Return the engine snapshot hash embedded in the binary.

    Binary read + contiguous printable runs: segments separated by binary
    bytes can never concatenate into a fake hash (the old text-mode reader
    did exactly that - PR #387's diagnosis). Within a genuinely contiguous
    run several 32-hex candidates can still appear (padding bytes that
    happen to be printable, e.g. '15050505050505050505050505050505'), so:
    prefer a candidate known to our CSVs, then a high-entropy one, then the
    first - #387's tiering, adapted to the contiguous-run scanner.
    """
    candidates = []
    seen = set()
    with open(fname, "rb") as f:
        for run in _PRINTABLE_RUN.finditer(f.read()):
            for m in _SNAPSHOT_HASH.finditer(run.group()):
                s = m.group().decode("ascii")
                if s not in seen:
                    seen.add(s)
                    candidates.append(s)
    if not candidates:
        return ""
    known = _known_snapshot_hashes()
    for s in candidates:
        if s in known:
            return s
    for s in candidates:
        if len(set(s)) >= 8:
            return s
    return candidates[0]


def not_except(filename: str):
    try:
        os.remove(filename)
    except Exception:
        pass


def convert_ip_fix(IPBurp: str):
    intoct = list(IPBurp.split("."))
    finallistIP = list(IPBurp.split("."))
    intoct.sort(key=lambda s: len(s))
    intoct.reverse()
    for i in intoct:
        if (
            len(i) != 3 and int(i) > 7 and int(i) > 63 and len(".".join(intoct)) < 15
        ):  # 64-99
            intoct[intoct.index(i)] = str(oct(int(i))).replace("o", "")
        elif len(i) != 3 and 7 < int(i) < 64 and len(".".join(intoct)) < 15:  # 8-63
            intoct[intoct.index(i)] = str(oct(int(i))).replace("o", "")
        elif len(i) < 3 and int(i) < 8 and len(".".join(intoct)) < 15:  # 0-7
            intoct[intoct.index(i)] = intoct[intoct.index(i)].zfill(3)
    for i in intoct:
        if i.startswith("0"):
            if len(i) != 3 and int(i, 8) > 7 and len(".".join(intoct)) > 15:  # 8-63
                intoct[intoct.index(i)] = str(int(i, 8)).replace("o", "")
            elif len(i) < 3 and int(i) < 8 and len(".".join(intoct)) < 15:  # 0-7
                intoct[intoct.index(i)] = intoct[intoct.index(i)].zfill(3)
        elif (
            len(i) == 3 and int(i) > 7 and int(i) > 99 and len(".".join(intoct)) > 15
        ):  # 64-99
            intoct[intoct.index(i)] = str(oct(int(i))).replace("o", "")
    for i in intoct:
        nn = intoct.index(i)
        if i.startswith("0"):
            if len(i) > 2 and int(i) > 7 and len(".".join(intoct)) > 15:  # 8-63
                intoct[nn] = str(int(i, 8)).replace("o", "")
        elif (
            len(i) != 3 and int(i) > 7 and int(i) > 63 and len(".".join(intoct)) < 15
        ):  # 0-7
            intoct[nn] = str(oct(int(i))).replace("o", "")
    for i in intoct:
        if len(i) < 3 and int(i) < 8 and len(".".join(intoct)) < 15:
            intoct[intoct.index(i)] = str(int(i)).zfill(2)
    for f in finallistIP:
        for i in intoct:
            if i.startswith("0"):
                if f == str(int(i, 8)):
                    mi = finallistIP.index(f)
                    finallistIP[mi] = i.replace("o", "")
                    if len(".".join(finallistIP)) > 15:
                        finallistIP[mi] = str(int(i, 8)).replace("o", "")
    if len(".".join(finallistIP)) < 15:
        for f in finallistIP:
            if len(f) < 3 and int(f) < 8:
                finallistIP[finallistIP.index(f)] = str(int(f)).zfill(2)
    return ".".join(finallistIP)


def input_burp_ip() -> str:
    while True:
        burp_ip = input("\nExample: (192.168.1.154) etc.\nPlease enter your BurpSuite IP: ")
        if re.fullmatch(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", burp_ip) and all(
            0 <= int(octet) <= 255 for octet in burp_ip.split(".")
        ):
            break
        print("Invalid IP Address")
    return convert_ip_fix(burp_ip)


def replace_flutter_lib(
    libapp_hash: str,
    libapp_arm64: tuple,
    libapp_arm: tuple,
    libapp_x64: tuple,
    libapp_x86: tuple,
    libapp_ios: tuple,
    zip_stored: bool,
    patch_dump: bool,
    no_interact: bool = False,
    shorebird: bool = False,
    source_archive: str | None = None,
):
    flutter_version_index, engine_commit, shorebird = check_libapp_hash(
        libapp_hash, shorebird
    )

    burp_ip = None
    if (
        not shorebird
        and flutter_version_index is not None
        and flutter_version_index <= OLD_SOCKET_PATCH_LAST_VERSION
    ):
        if no_interact:
            # must be exactly 15 chars like the hardcoded placeholder in the
            # engine binary - convert_ip_fix guarantees that ("127.000.000.001")
            burp_ip = convert_ip_fix("127.0.0.1")
        else:
            burp_ip = input_burp_ip()
    get_network_lib(
        libapp_arm64,
        libapp_arm,
        libapp_x64,
        libapp_x86,
        libapp_ios,
        patch_dump,
        burp_ip,
        shorebird,
        engine_commit,
    )
    if (
        not os.path.exists("libflutter_arm64.so")
        and not os.path.exists("libflutter_arm.so")
        and not os.path.exists("libflutter_x64.so")
        and not os.path.exists("libflutter_x86.so")
        and not os.path.exists("Flutter")
    ):
        # Every engine variant download failed - without this check the app
        # would be re-zipped silently with its ORIGINAL (unpatched) engine.
        shutil.rmtree("libappTmp", ignore_errors=True)
        shutil.rmtree("release", ignore_errors=True)
        print(
            "\n SnapshotHash: "
            + libapp_hash
            + "\n\n Could not download any patched engine library for this version.\n"
            " The release assets may be missing or not yet uploaded for this engine"
            " (android-"
            + ("v3-" if patch_dump else "v2-")
            + libapp_hash
            + ").\n"
        )
        sys.exit(1)
    if (
        os.path.exists("libflutter_arm64.so")
        or os.path.exists("libflutter_arm.so")
        or os.path.exists("libflutter_x64.so")
        or os.path.exists("libflutter_x86.so")
        or os.path.exists("Flutter")
    ):
        missing_variants = [
            name
            for name, tup, lib in (
                ("ios", libapp_ios, "Flutter"),
                ("arm64", libapp_arm64, "libflutter_arm64.so"),
                ("arm", libapp_arm, "libflutter_arm.so"),
                ("x64", libapp_x64, "libflutter_x64.so"),
                ("x86", libapp_x86, "libflutter_x86.so"),
            )
            if len(tup[1]) != 0 and not os.path.exists(lib)
        ]
        if missing_variants:
            print(
                "\n[!] WARNING: no patched engine downloaded for: "
                + ", ".join(missing_variants)
                + " - those variants keep the ORIGINAL engine in the repacked package.\n"
            )
        if source_archive and os.path.exists(source_archive):
            replacements = {}
            remove_prefixes = []
            if len(libapp_ios[1]) != 0 and os.path.exists("Flutter"):
                flutter_target = (
                    libapp_ios[0]
                    .replace("App.framework/App", "Flutter.framework/Flutter")
                    .replace(
                        "FlutterApp.framework/FlutterApp", "Flutter.framework/Flutter"
                    )
                )
                replacements[flutter_target] = "Flutter"
                if flutter_target.endswith("/Flutter"):
                    remove_prefixes.append(
                        flutter_target[: -len("Flutter")] + "_CodeSignature/"
                    )
            for tup, lib in (
                (libapp_arm64, "libflutter_arm64.so"),
                (libapp_arm, "libflutter_arm.so"),
                (libapp_x64, "libflutter_x64.so"),
                (libapp_x86, "libflutter_x86.so"),
            ):
                if len(tup[1]) != 0 and os.path.exists(lib):
                    replacements[tup[0].replace("libapp.so", "libflutter.so")] = lib
            repack_archive(
                source_archive,
                "release.RE.zip",
                replacements,
                tuple(remove_prefixes),
                zip_stored,
            )
            for lib in (
                "Flutter",
                "libflutter_arm64.so",
                "libflutter_arm.so",
                "libflutter_x64.so",
                "libflutter_x86.so",
            ):
                not_except(lib)
        else:
            try:
                shutil.move(
                    "Flutter",
                    join(
                        "release",
                        libapp_ios[0]
                        .replace("App.framework/App", "Flutter.framework/Flutter")
                        .replace(
                            "FlutterApp.framework/FlutterApp", "Flutter.framework/Flutter"
                        ),
                    ),
                )
            except Exception:
                pass
            try:
                shutil.move(
                    "libflutter_arm64.so",
                    join("release", libapp_arm64[0].replace("libapp.so", "libflutter.so")),
                )
            except Exception:
                pass
            try:
                shutil.move(
                    "libflutter_arm.so",
                    join("release", libapp_arm[0].replace("libapp.so", "libflutter.so")),
                )
            except Exception:
                pass
            try:
                shutil.move(
                    "libflutter_x64.so",
                    join("release", libapp_x64[0].replace("libapp.so", "libflutter.so")),
                )
            except Exception:
                pass
            try:
                shutil.move(
                    "libflutter_x86.so",
                    join("release", libapp_x86[0].replace("libapp.so", "libflutter.so")),
                )
            except Exception:
                pass

            zipf = zipfile.ZipFile("release.RE.zip", "w", zipfile.ZIP_DEFLATED)
            zip_dir("release/", zipf, zip_stored)
            zipf.close()
        shutil.rmtree("libappTmp", ignore_errors=True)
        shutil.rmtree("release", ignore_errors=True)
        print("\nSnapshotHash: " + libapp_hash)
        if len(libapp_ios[1]) != 0:
            shutil.move("release.RE.zip", "release.RE.ipa")
            print("The resulting ipa file: ./release.RE.ipa")
            ios_sign_note = (
                "Please sign ALL embedded frameworks (Flutter.framework and App.framework) "
                "with the same identity before signing the .app bundle\n"
                "(note: 'codesign --deep' does not sign iOS Frameworks/ — sign each "
                "Payload/*.app/Frameworks/*.framework explicitly, or use Sideloadly/AltStore)."
            )
            if (
                shorebird
                or (
                    flutter_version_index is not None
                    and flutter_version_index > OLD_SOCKET_PATCH_LAST_VERSION
                )
            ):
                print(
                    ios_sign_note
                    + "\n\nConfigure Potatso (iOS) to use your Burp Suite proxy server.\n"
                )
            else:
                print(
                    ios_sign_note
                    + "\n\nConfigure Burp Suite proxy server to listen on *:8083\nProxy Tab -> Options -> Proxy Listeners -> Edit -> Binding Tab\n\nThen enable invisible proxying in Request Handling Tab\nSupport Invisible Proxying -> true\n"
                )
        else:
            shutil.move("release.RE.zip", "release.RE.apk")
            print("The resulting apk file: ./release.RE.apk")
            if patch_dump:
                # drop a ready-to-run hook script next to the output
                try:
                    frida_src = os.path.join(os.path.dirname(__file__), "frida.js")
                    if os.path.exists(frida_src) and not os.path.exists("frida.js"):
                        shutil.copyfile(frida_src, "frida.js")
                        print(
                            "frida.js written here - after running the app, fill "
                            "DUMP_OFFSET from dump.dart and: frida -U -f <package> -l frida.js"
                        )
                except Exception:
                    pass
            if (
                shorebird
                or (
                    flutter_version_index is not None
                    and flutter_version_index > OLD_SOCKET_PATCH_LAST_VERSION
                )
            ):
                print(
                    "Please sign, align & install the apk file.\n\nConfigure TunProxy (Android) to use your Burp Suite proxy server.\n"
                )
            else:
                print(
                    "Please sign, align & install the apk file\n\nConfigure Burp Suite proxy server to listen on *:8083\nProxy Tab -> Options -> Proxy Listeners -> Edit -> Binding Tab\n\nThen enable invisible proxying in Request Handling Tab\nSupport Invisible Proxying -> true\n"
                )
        sys.exit()


def get_network_lib(
    libapp_arm64: tuple,
    libapp_arm: tuple,
    libapp_x64: tuple,
    libapp_x86: tuple,
    libapp_ios: tuple,
    patch_dump: bool,
    burp_ip: str | None,
    shorebird: bool = False,
    engine_commit: str = "",
):
    if shorebird:
        # Shorebird apps cannot use vanilla-built engines (their snapshot format
        # needs their private Dart fork's loader). Prefer our pre-patched
        # GitHub Release assets (*-v2-sb-<hash>) when available; otherwise fall
        # back to downloading and patching Shorebird's own official artifact on
        # the fly from their public bucket.
        if patch_dump:
            print(
                "\n[!] Dump mode (-p) is not available for Shorebird apps via engine "
                "repack - their private Dart fork's snapshots cannot run in a "
                "patched engine.\n"
                "    Dump these at runtime instead, on the ORIGINAL (unrepacked) "
                "app:\n"
                "      frida -D <device> -f <package> -l scripts/frida-dump.js\n"
                "    (see the 'Shorebird builds' README section). Continuing with "
                "the traffic-interception repack.\n"
            )
        for tup, lib, arch in (
            (libapp_arm64, "libflutter_arm64.so", "arm64"),
            (libapp_arm, "libflutter_arm.so", "arm"),
            (libapp_x64, "libflutter_x64.so", "x64"),
        ):
            if len(tup[1]) != 0:
                gh_url = (
                    "https://github.com/Impact-I/reFlutter/releases/download/android-v2-sb-"
                    + tup[1]
                    + "/"
                    + lib
                )
                try:
                    urlretrieve(gh_url, lib)
                    print("[*] Shorebird: downloaded pre-patched engine (" + arch + ")")
                    continue
                except Exception:
                    not_except(lib)
                try:
                    print("[*] Shorebird: fetching + patching engine (" + arch + ") ...")
                    fetch_shorebird_engine(engine_commit, lib, arch)
                except Exception as error:
                    print(
                        "[!] Shorebird engine patching failed for "
                        + arch
                        + ": "
                        + repr(error)
                    )
        if len(libapp_ios[1]) != 0:
            gh_url = (
                "https://github.com/Impact-I/reFlutter/releases/download/ios-v2-sb-"
                + libapp_ios[1]
                + "/Flutter"
            )
            try:
                urlretrieve(gh_url, "Flutter")
                print("[*] Shorebird: downloaded pre-patched engine (iOS)")
            except Exception:
                not_except("Flutter")
                try:
                    print("[*] Shorebird: fetching + patching engine (iOS) ...")
                    fetch_shorebird_engine(engine_commit, "Flutter", "ios")
                except Exception as error:
                    print(
                        "[!] Shorebird iOS engine patching failed: " + repr(error)
                    )
        return

    verUrl = "v3-" if patch_dump else "v2-"
    if len(libapp_ios[1]) != 0:
        try:
            urlretrieve(
                "https://github.com/Impact-I/reFlutter/releases/download/ios-"
                + verUrl
                + libapp_ios[1]
                + "/Flutter",
                "Flutter",
            )
        except Exception:
            libapp_ios = "", ""
            not_except("Flutter")
    if len(libapp_arm64[1]) != 0:
        try:
            urlretrieve(
                "https://github.com/Impact-I/reFlutter/releases/download/android-"
                + verUrl
                + libapp_arm64[1]
                + "/libflutter_arm64.so",
                "libflutter_arm64.so",
            )
        except Exception:
            libapp_arm64 = "", ""
            not_except("libflutter_arm64.so")
    if len(libapp_arm[1]) != 0:
        try:
            urlretrieve(
                "https://github.com/Impact-I/reFlutter/releases/download/android-"
                + verUrl
                + libapp_arm[1]
                + "/libflutter_arm.so",
                "libflutter_arm.so",
            )
        except Exception:
            libapp_arm = "", ""
            not_except("libflutter_arm.so")
    if len(libapp_x64[1]) != 0:
        try:
            urlretrieve(
                "https://github.com/Impact-I/reFlutter/releases/download/android-"
                + verUrl
                + libapp_x64[1]
                + "/libflutter_x64.so",
                "libflutter_x64.so",
            )
        except Exception:
            libapp_x64 = "", ""
            not_except("libflutter_x64.so")
    if len(libapp_x86[1]) != 0:
        try:
            urlretrieve(
                "https://github.com/Impact-I/reFlutter/releases/download/android-"
                + verUrl
                + libapp_x86[1]
                + "/libflutter_x86.so",
                "libflutter_x86.so",
            )
        except Exception:
            libapp_x86 = "", ""
            not_except("libflutter_x86.so")

    if burp_ip is not None:
        patch_library(
            libapp_arm64, libapp_arm, libapp_x64, libapp_x86, libapp_ios, burp_ip
        )


def patch_library(
    libapp_arm64: tuple,
    libapp_arm: tuple,
    libapp_x64: tuple,
    libapp_x86: tuple,
    libapp_ios: tuple,
    burp_ip: str,
):
    if burp_ip is not None and len(burp_ip) != 15:
        # the placeholder "192.168.133.104" in the engine binary is exactly 15
        # bytes; a different-length replacement would shift every byte after it
        # and corrupt the library
        print(
            "\n[!] Internal error: proxy IP '{}' is {} bytes, need exactly 15.\n".format(
                burp_ip, len(burp_ip)
            )
        )
        sys.exit(1)
    if len(libapp_ios[1]) != 0:
        buffer = (
            open("Flutter", "rb")
            .read()
            .replace(b"192.168.133.104", burp_ip.encode("ascii"))
        )
        open("Flutter", "wb").write(buffer)
    if len(libapp_arm64[1]) != 0:
        buffer = (
            open("libflutter_arm64.so", "rb")
            .read()
            .replace(b"192.168.133.104", burp_ip.encode("ascii"))
        )
        open("libflutter_arm64.so", "wb").write(buffer)
    if len(libapp_arm[1]) != 0:
        buffer = (
            open("libflutter_arm.so", "rb")
            .read()
            .replace(b"192.168.133.104", burp_ip.encode("ascii"))
        )
        open("libflutter_arm.so", "wb").write(buffer)
    if len(libapp_x64[1]) != 0:
        buffer = (
            open("libflutter_x64.so", "rb")
            .read()
            .replace(b"192.168.133.104", burp_ip.encode("ascii"))
        )
        open("libflutter_x64.so", "wb").write(buffer)
    if len(libapp_x86[1]) != 0:
        buffer = (
            open("libflutter_x86.so", "rb")
            .read()
            .replace(b"192.168.133.104", burp_ip.encode("ascii"))
        )
        open("libflutter_x86.so", "wb").write(buffer)


def patch_source(libapp_hash: str, ver: int, patch_dump: bool, dart_version: str = ""):
    # Dart-version gating replaces the row-index heuristic where the data
    # exists: engines on Dart >= 3.1 use the modern patch branches (JSONL
    # dump, new BUILD.gn layout). Rows without a Dart_Version column keep
    # the ver-index behavior unchanged.
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", dart_version or "")
    if m and tuple(int(p) for p in m.groups()) >= (3, 1, 0):
        ver = max(ver, 55)
    try:
        os.makedirs(os.path.join(os.environ["HOME"], "Documents"))
    except Exception:
        pass
    try:
        os.makedirs("Documents")
    except Exception:
        pass
    replace_file_text(
        "DEPS",
        "'src/third_party/dart/third_party/pkg/stagehand':\n   Var('dart_git') + '/stagehand.git@e64ac90cac508981011299c4ceb819149e71f1bd',",
        "",
    )
    replace_file_text(
        "DEPS",
        "'src/third_party/dart/third_party/pkg/stagehand':\n   Var('dart_git') + '/stagehand.git' + '@' + Var('dart_stagehand_tag'),",
        "",
    )
    replace_file_text(
        "DEPS",
        "'src/third_party/dart/third_party/pkg/tflite_native':\n   Var('dart_git') + '/tflite_native.git' + '@' + Var('dart_tflite_native_rev'),",
        "",
    )
    replace_file_text(
        "src/third_party/dart/DEPS",
        'Var("dart_root") + "/third_party/pkg/tflite_native":\n      Var("dart_git") + "tflite_native.git" + "@" + Var("tflite_native_rev"),',
        "",
    )
    replace_file_text(
        "DEPS",
        'Var("dart_root") + "/third_party/pkg/tflite_native":\n      Var("dart_git") + "tflite_native.git" + "@" + Var("tflite_native_rev"),',
        "",
    )
    # pre-merge DEPS (<= 3.27 era): flutter.googlesource.com's tinygltf mirror
    # lost this commit (404, verified) - the upstream github repo still has it.
    # Applied to both candidate DEPS paths: "." at the engine repo root, and
    # src/flutter/DEPS when running from a pre-merge gclient root.
    for _deps in ("DEPS", "src/flutter/DEPS"):
        replace_file_text(
            _deps,
            "Var('flutter_git') + '/third_party/tinygltf.git' + '@' + '9bb5806df4055ac973b970ba5b3e27ce27d98148',",
            "'https://github.com/syoyo/tinygltf.git' + '@' + '9bb5806df4055ac973b970ba5b3e27ce27d98148',",
        )
        # 3.24-era libcxx headers break against the macOS 26/27 SDK's math.h
        # (::isnan/isinf as unresolved using_if_exists) - the 3.47.5-era libcxx
        # compiles the same sources fine on this SDK (proven by our modern
        # builds), so roll the pair forward for pre-merge host builds
        replace_file_text(
            _deps,
            "Var('llvm_git') + '/llvm-project/libcxx' + '@' + '44079a4cc04cdeffb9cfe8067bfb3c276fb2bab0',",
            "Var('llvm_git') + '/llvm-project/libcxx' + '@' + 'bd557f6f764d1e40b62528a13b124ce740624f8f',",
        )
        # Post-merge early monorepo (e.g. 3.29.x) pins the same old libcxxabi
        # under 'engine/src/flutter/third_party/...'; keep llvm_libc under the
        # matching prefix before falling back to the pre-merge 'src/flutter/...'
        # path used by <= 3.27 engines.
        replace_file_text(
            _deps,
            "'engine/src/flutter/third_party/libcxxabi':\n   Var('llvm_git') + '/llvm-project/libcxxabi' + '@' + '2ce528fb5e0f92e57c97ec3ff53b75359d33af12',",
            "'engine/src/flutter/third_party/libcxxabi':\n   Var('llvm_git') + '/llvm-project/libcxxabi' + '@' + 'a4dda1589d37a7e4b4f7a81ebad01b1083f2e726',\n  'engine/src/flutter/third_party/llvm_libc':\n   Var('llvm_git') + '/llvm-project/libc' + '@' + '5af39a19a1ad51ce93972cdab206dcd3ff9b6afa',",
        )
        replace_file_text(
            _deps,
            "Var('llvm_git') + '/llvm-project/libcxxabi' + '@' + '2ce528fb5e0f92e57c97ec3ff53b75359d33af12',",
            "Var('llvm_git') + '/llvm-project/libcxxabi' + '@' + 'a4dda1589d37a7e4b4f7a81ebad01b1083f2e726',\n  'src/flutter/third_party/llvm_libc':\n  Var('llvm_git') + '/llvm-project/libc' + '@' + '5af39a19a1ad51ce93972cdab206dcd3ff9b6afa',",
        )
    # the dep roll alone is half a roll: the 3.24-era build integration still
    # lists src/debug.cpp (removed upstream) and its __config_site lacks the
    # hardening define the rolled headers require. Overlay the 3.32-era
    # build file + config wherever the OLD build file is still present -
    # gating on the file's own content self-corrects in any tree state
    # (cached syncs may carry the rolled DEPS but the stale BUILD.gn).
    _patch_dir = os.path.join(os.path.dirname(__file__), "patches")
    with open(os.path.join(_patch_dir, "libcxx_build.gn"), "r") as _f:
        _libcxx_build = _f.read()
    with open(os.path.join(_patch_dir, "libcxx_config_site"), "r") as _f:
        _libcxx_cfg = _f.read()
    with open(os.path.join(_patch_dir, "libcxx_assertion_handler"), "r") as _f:
        _libcxx_assert = _f.read()
    with open(os.path.join(_patch_dir, "llvm_libc_build.gn"), "r") as _f:
        _llvm_libc_build = _f.read()
    for _base in ("src/flutter/", "engine/src/flutter/", ""):
        _lp = _base + "build/secondary/flutter/third_party/libcxx"
        try:
            with open(_lp + "/BUILD.gn", "r") as _f:
                _old_build = _f.read()
        except OSError:
            continue
        # '"src/debug.cpp"' = the pristine 3.24-era file; a reflutter marker
        # comment = one of OUR overlays (any version) carried forward in a
        # reused working tree. Modern trees match neither and stay untouched.
        if (
            '"src/debug.cpp"' in _old_build
            or "reflutter-libcxx-overlay" in _old_build
            or "llvm_libc dropped" in _old_build
        ):
            # converge EACH file independently: a reused tree can carry an
            # up-to-date BUILD.gn while missing a file added by a newer
            # overlay version
            for _path, _content in (
                (_lp + "/BUILD.gn", _libcxx_build),
                (_lp + "/config/__config_site", _libcxx_cfg),
                (_lp + "/config/__assertion_handler", _libcxx_assert),
                (
                    _base + "build/secondary/flutter/third_party/llvm_libc/BUILD.gn",
                    _llvm_libc_build,
                ),
            ):
                try:
                    with open(_path, "r") as _f:
                        _cur = _f.read()
                except OSError:
                    os.makedirs(os.path.dirname(_path), exist_ok=True)
                    _cur = None
                if _cur != _content:
                    with open(_path, "w") as _f:
                        _f.write(_content)
                    print("[*] libcxx roll updated " + _path)

    # the rolled libcxx's clamp_to_integral.h uses the INFINITY macro,
    # which SDK 26/27's math.h does not expose under -std=c++20 for this
    # TU chain - the float builtin is the semantically identical spelling
    for _f in (
        "src/flutter/third_party/libcxx/include/__random/clamp_to_integral.h",
        "engine/src/flutter/third_party/libcxx/include/__random/clamp_to_integral.h",
    ):
        replace_file_text(_f, ", INFINITY))", ", __builtin_inff()))")

    # old tonic relies on SDK headers transitively declaring malloc - SDK 27
    # stopped doing that in this TU; add the include it always needed
    # (anchor spans into the file's own next line - idempotent, see below)
    for _f in (
        "src/flutter/third_party/tonic/filesystem/filesystem/file.cc",
        "engine/src/flutter/third_party/tonic/filesystem/filesystem/file.cc",
    ):
        replace_file_text(
            _f,
            '#include <fcntl.h>\n#include <sys/stat.h>\n\n#include <climits>',
            '#include <fcntl.h>\n#include <sys/stat.h>\n#include <stdlib.h>\n\n#include <climits>',
        )

    # SDK 27 annotates the os_log/os_signpost APIs with the
    # stack_protector_ignore attribute, unknown to this era's pinned clang
    # (-Werror kills any TU touching them: dart timeline, engine ObjC++).
    # A global empty predefine neutralizes the token everywhere, in every
    # language, immune to include ordering (supersedes the earlier
    # per-file #define in timeline_macos.cc).
    for _f in (
        "src/build/config/compiler/BUILD.gn",
        "engine/src/build/config/compiler/BUILD.gn",
    ):
        replace_file_text(
            _f,
            # anchor spans into the file's own next line so the replacement
            # no longer matches the anchor (idempotent across re-patches)
            'config("compiler") {\n  cflags = []\n  cflags_c = []',
            'config("compiler") {\n  cflags = []\n'
            '  cflags += [ "-Dstack_protector_ignore=" ]\n  cflags_c = []',
        )
    for _f in (
        "src/flutter/third_party/dart/runtime/vm/timeline_macos.cc",
        "engine/src/flutter/third_party/dart/runtime/vm/timeline_macos.cc",
    ):
        # undo the per-file define now that the global predefine covers it
        replace_file_text(
            _f,
            '#include "vm/log.h"\n#include "vm/timeline.h"\n\n#define stack_protector_ignore',
            '#include "vm/log.h"\n#include "vm/timeline.h"',
        )

    # the rolled libcxx ships fewer transitive includes than the 3.24-era
    # engine sources expect (std::shared_ptr used via fwd-decls only, etc.).
    # A global -include <memory> was tried and REJECTED: libcxx's own
    # memory.cpp then redefines what <memory> already defined inline (the
    # force-include precedes the building-library guard macros) - so these
    # stay per-file.
    for _f in (
        "src/flutter/impeller/typographer/rectangle_packer.cc",
        "engine/src/flutter/impeller/typographer/rectangle_packer.cc",
    ):
        # anchors span into the file's own next line so the replacement no
        # longer matches the anchor (idempotent across re-patches - the
        # pre-merge layout never resets the solution repo between variants)
        replace_file_text(
            _f,
            '#include "impeller/typographer/rectangle_packer.h"\n\n#include <algorithm>',
            '#include "impeller/typographer/rectangle_packer.h"\n\n#include <memory>\n#include <algorithm>',
        )
    for _f in (
        "src/flutter/flow/paint_region.h",
        "engine/src/flutter/flow/paint_region.h",
    ):
        replace_file_text(
            _f,
            "#include <utility>\n#include <vector>\n#include \"flutter/fml/logging.h\"",
            "#include <utility>\n#include <vector>\n#include <memory>\n#include \"flutter/fml/logging.h\"",
        )

    if ver >= 24 and patch_dump:
        replace_file_text(
            "src/third_party/dart/runtime/vm/clustered_snapshot.cc",
            "monomorphic_entry_point + unchecked_offset",
            "previous_text_offset_",
        )
    if ver < 24 and patch_dump:
        replace_file_text(
            "src/third_party/dart/runtime/vm/clustered_snapshot.cc",
            "monomorphic_entry_point + unchecked_offset",
            "bare_offset",
        )
    if ver < 39 and patch_dump:
        replace_file_text(
            "src/third_party/dart/runtime/vm/app_snapshot.cc",
            "monomorphic_entry_point + unchecked_offset",
            "previous_text_offset_",
        )
    if ver > 38 and patch_dump:
        # NOTE: the monomorphic_unchecked_entry_point_ assignment must stay
        # stock - overwriting that live VM dispatch field with a pc_offset made
        # engines >= 3.44 jump to bogus addresses on unchecked monomorphic
        # calls (issue #385 startup crashes) and produced duplicated offsets.

        # new fix for patch dump
        replace_file_text(
            "src/third_party/dart/runtime/vm/app_snapshot.cc",
            "ASSERT(code->IsCode());",
            'ASSERT(code->IsCode());\n if (WeakSerializationReference::Unwrap(code->untag()->owner()) == static_cast<ObjectPtr>(func.ptr())) { auto& rClass = Class::Handle(func.Owner()); auto& rLib = Library::Handle(rClass.library()); auto& rlibName = String::Handle(rLib.url()); char offsetString[70]; auto const reflutter_entry = reinterpret_cast<uintptr_t>(code->untag()->entry_point_); auto const reflutter_base = reinterpret_cast<uintptr_t>(d->instructions_table().EntryPointAt(0)) - static_cast<uintptr_t>(d->instructions_table().rodata()->entries()[0].pc_offset); snprintf(offsetString, sizeof(offsetString), "0x%016" PRIxPTR, reflutter_entry - reflutter_base); JSONWriter js; js.OpenObject(); js.PrintProperty("method_name", func.UserVisibleNameCString()); js.PrintProperty("offset", offsetString); js.PrintProperty("library_url", rlibName.ToCString()); js.PrintProperty("class_name", rClass.UserVisibleNameCString()); js.PrintProperty("is_static", func.is_static() ? "true" : "false"); js.PrintProperty("parameter_count", std::to_string(func.NumParameters()).c_str()); js.CloseObject(); char* buffer = nullptr; intptr_t buffer_length = 0; js.Steal(&buffer, &buffer_length); struct stat entry_info; int exists = 0; if (stat("/data/data/", &entry_info)==0 && S_ISDIR(entry_info.st_mode)){ exists = 1; } if(exists == 1){ pid_t pid = getpid(); char path[64] = { 0 }; snprintf(path, sizeof(path), "/proc/%d/cmdline", pid); FILE *cmdline = fopen(path, "r"); if (cmdline) { char chm[264] = { 0 }; char pat[264] = { 0 }; char application_id[128] = { 0 }; size_t nread = fread(application_id, 1, sizeof(application_id) - 1, cmdline); application_id[nread] = \'\\0\'; char *colon = strchr(application_id, \':\'); if (colon) { *colon = \'\\0\'; } if (application_id[0] != \'\\0\') { snprintf(pat, sizeof(pat), "/data/data/%s/dump.dart", application_id); FILE *f = fopen(pat, "a+"); if (f) { fprintf(f, "%s\\n", buffer); fflush(f); fclose(f); snprintf(chm, sizeof(chm), "/data/data/%s", application_id); chmod(chm, S_IRWXU|S_IRWXG|S_IRWXO); chmod(pat, S_IRWXU|S_IRWXG|S_IRWXO); } } fclose(cmdline); } } if(exists == 0){ const char *home = getenv("HOME"); if (home && home[0] != \'\\0\') { char pat[264] = { 0 }; snprintf(pat, sizeof(pat), "%s/Documents/dump.dart", home); OS::PrintErr("reFlutter dump file: %s", pat); FILE *f = fopen(pat, "a+"); if (f) { fprintf(f, "%s\\n", buffer); fflush(f); fclose(f); } } } free(buffer); }\n',
        )

    if patch_dump:
        replace_file_text(
            "src/third_party/dart/runtime/vm/dart.cc",
            "FLAG_print_class_table)",
            "true)",
        )
        replace_file_text(
            "src/third_party/dart/runtime/vm/dart_api_impl.cc",
            "FLAG_print_class_table)",
            "true)",
        )
        replace_file_text(
            "src/third_party/dart/runtime/vm/class_table.cc",
            '#include "vm/visitor.h"',
            '#include "vm/visitor.h"\n#include <sys/stat.h>',
        )
        replace_file_text(
            "src/third_party/dart/runtime/vm/app_snapshot.cc",
            '#include "vm/version.h"',
            '#include "vm/version.h"\n#include <sys/stat.h>\n#include <string>',
        )

    if ver > 27:
        replace_file_text(
            "src/flutter/BUILD.gn",
            '  if (is_android) {\n    public_deps +=\n        [ "//flutter/shell/platform/android:flutter_shell_native_unittests" ]\n  }',
            "",
        )
        # newer engines list the target inside a deps += [ ... ] block instead
        replace_file_text(
            "src/flutter/BUILD.gn",
            '"//flutter/shell/platform/android:flutter_shell_native_unittests",\n',
            "",
        )

    if 27 < ver < 53 and patch_dump:
        replace_file_text(
            "src/third_party/dart/runtime/vm/class_table.cc",
            "::Print() {",
            '::Print()  { OS::PrintErr("reFlutter");\n char pushArr[1600000]="";\n',
        )
        replace_file_text(
            "src/third_party/dart/runtime/vm/class_table.cc",
            'OS::PrintErr("%" Pd ": %s\\n", i, name.ToCString());',
            '\n     auto& funcs = Array::Handle(cls.functions());    if (funcs.Length()>1000) {    continue;    }	char classText[2500000]=""; 	  String& supname = String::Handle();  	  name = cls.Name();	strcat(classText,cls.ToCString());  	  Class& supcls = Class::Handle();    supcls = cls.SuperClass();  	  if (!supcls.IsNull()) {		 supname = supcls.Name();		  strcat(classText," extends ");		 strcat(classText,supname.ToCString()); 	}		  const auto& interfaces = Array::Handle(cls.interfaces());	auto& interface = Instance::Handle();		  for (intptr_t in = 0;in < interfaces.Length(); in++) {	interface^=interfaces.At(in);	if(in==0){strcat(classText," implements ");} 	  if(in>0){strcat(classText," , ");}		strcat(classText,interface.ToCString());	}		  strcat(classText," {\\n");	const auto& fields = Array::Handle(cls.fields());   	  auto& field = Field::Handle();	auto& fieldType = AbstractType::Handle(); 	  String& fieldTypeName = String::Handle();	String& finame = String::Handle();		  Instance& instance2 = Instance::Handle();		  for (intptr_t f = 0; f < fields.Length(); f++)		  {    field ^= fields.At(f);	finame = field.name();	fieldType = field.type();	fieldTypeName = fieldType.Name();	strcat(classText,"  ");		  strcat(classText,fieldTypeName.ToCString()); 	strcat(classText," ");	strcat(classText,finame.ToCString()); 		  if(field.is_static()){			instance2 ^= field.StaticValue();			strcat(classText," = ");			  strcat(classText,instance2.ToCString());			strcat(classText," ;\\n");  } 	  else {	  strcat(classText," = ");	  strcat(classText," nonstatic;\\n");  }	}  	  for (intptr_t c = 0; c < funcs.Length(); c++) {		    auto& func = Function::Handle();    func = cls.FunctionFromIndex(c);  	  String& signature = String::Handle();    signature = func.InternalSignature();auto& codee = Code::Handle(func.CurrentCode());	  	  if(!func.IsLocalFunction()) {		  strcat(classText," \\n  ");	strcat(classText,func.ToCString());	strcat(classText," ");    strcat(classText,signature.ToCString());		  strcat(classText," { \\n\\n              ");	  char append[70];	  snprintf(append, sizeof(append), " Code Offset: _kDartIsolateSnapshotInstructions + 0x%016" PRIxPTR "\\n",static_cast<uintptr_t>(codee.MonomorphicUncheckedEntryPoint()));	  strcat(classText,append);		  strcat(classText,"       \\n       }\\n");		  } else {		  auto& parf = Function::Handle();	parf=func.parent_function();		  String& signParent = String::Handle();   		  signParent = parf.InternalSignature();			  strcat(classText," \\n  ");			  strcat(classText,parf.ToCString());	strcat(classText," ");	strcat(classText,signParent.ToCString());		  strcat(classText," { \\n\\n          "); 	  char append[80];	  snprintf(append, sizeof(append), " Code Offset: _kDartIsolateSnapshotInstructions + 0x%016" PRIxPTR "\\n",static_cast<uintptr_t>(codee.MonomorphicUncheckedEntryPoint()));	  strcat(classText,append);		  strcat(classText,"       \\n       }\\n");		}	}		  	  strcat(classText," \\n      }\\n\\n");	  	  const Library& libr = Library::Handle(cls.library());if (!libr.IsNull()) {  auto& owner_class = Class::Handle(); owner_class = libr.toplevel_class();   auto& funcsTopLevel = Array::Handle(owner_class.functions());   char pushTmp[1000];   String& owner_name = String::Handle();   owner_name = libr.url();   snprintf(pushTmp, sizeof(pushTmp), "\'%s\',",owner_name.ToCString());  if (funcsTopLevel.Length()>0&&strstr(pushArr, pushTmp) == NULL) {  strcat(pushArr,pushTmp);   strcat(classText,"Library:"); strcat(classText,pushTmp); strcat(classText," {\\n");         for (intptr_t c = 0; c < funcsTopLevel.Length(); c++) {      auto& func = Function::Handle();    func = owner_class.FunctionFromIndex(c);  	  String& signature = String::Handle();    	  signature = func.InternalSignature();	  auto& codee = Code::Handle(func.CurrentCode());	   if(!func.IsLocalFunction()) {		  strcat(classText," \\n  ");	strcat(classText,func.ToCString());	strcat(classText," ");    strcat(classText,signature.ToCString());		  strcat(classText," { \\n\\n              ");	  char append[70];	  snprintf(append, sizeof(append), " Code Offset: _kDartIsolateSnapshotInstructions + 0x%016" PRIxPTR "\\n",static_cast<uintptr_t>(codee.MonomorphicUncheckedEntryPoint()));	  strcat(classText,append);		  strcat(classText,"       \\n       }\\n");		  } else {		  auto& parf = Function::Handle();	parf=func.parent_function();		  String& signParent = String::Handle();   		  signParent = parf.InternalSignature();			  strcat(classText," \\n  ");			  strcat(classText,parf.ToCString());	strcat(classText," ");	strcat(classText,signParent.ToCString());		  strcat(classText," { \\n\\n          "); 	  char append[80];	  snprintf(append, sizeof(append), " Code Offset: _kDartIsolateSnapshotInstructions + 0x%016" PRIxPTR "\\n",static_cast<uintptr_t>(codee.MonomorphicUncheckedEntryPoint()));	  strcat(classText,append);		  strcat(classText,"       \\n       }\\n");		}	  }             strcat(classText," \\n      }\\n\\n");}}	  struct stat entry_info;	  int exists = 0;	  if (stat("/data/data/", &entry_info)==0 && S_ISDIR(entry_info.st_mode)){		  exists=1;	  }	  	  	  if(exists==1){		  pid_t pid = getpid();		  char path[64] = { 0 };		  snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);		  		  FILE *cmdline = fopen(path, "r");		  if (cmdline) {			  	    char chm[264] = { 0 };		char pat[264] = { 0 };        char application_id[64] = { 0 };		        fread(application_id, sizeof(application_id), 1, cmdline);		snprintf(pat, sizeof(pat), "/data/data/%s/dump.dart", application_id);		        do { FILE *f = fopen(pat, "a+");   fprintf(f, "%s",classText);   fflush(f);   fclose(f);   snprintf(chm, sizeof(chm), "/data/data/%s",application_id);  chmod(chm, S_IRWXU|S_IRWXG|S_IRWXO);  chmod(pat, S_IRWXU|S_IRWXG|S_IRWXO);	  } while (0);        fclose(cmdline);    }	  }	  	  	  	  	  	  	  	  	  	  	  	  	  if(exists==0){			  	   		char pat[264] = { 0 };		snprintf(pat, sizeof(pat), "%s/Documents/dump.dart", getenv("HOME"));   OS::PrintErr("reFlutter dump file: %s",pat);     do { FILE *f = fopen(pat, "a+");   fprintf(f, "%s",classText);   fflush(f);   fclose(f);   	  } while (0);         	  }',
        )
    elif ver < 28 and patch_dump:
        replace_file_text(
            "src/third_party/dart/runtime/vm/class_table.cc",
            "::Print() {",
            '::Print()  { OS::PrintErr("reFlutter");\n char pushArr[1600000]="";\n',
        )
        replace_file_text(
            "src/third_party/dart/runtime/vm/class_table.cc",
            'OS::PrintErr("%" Pd ": %s\\n", i, name.ToCString());',
            '\n      auto& funcs = Array::Handle(cls.functions());    if (funcs.Length()>1000) {    continue;    }	char classText[2500000]=""; 	  String& supname = String::Handle();  	  name = cls.Name();	strcat(classText,cls.ToCString());  	  Class& supcls = Class::Handle();    supcls = cls.SuperClass();  	  if (!supcls.IsNull()) {		 supname = supcls.Name();		  strcat(classText," extends ");		 strcat(classText,supname.ToCString()); 	}		  const auto& interfaces = Array::Handle(cls.interfaces());	auto& interface = Instance::Handle();		  for (intptr_t in = 0;in < interfaces.Length(); in++) {	interface^=interfaces.At(in);	if(in==0){strcat(classText," implements ");} 	  if(in>0){strcat(classText," , ");}		strcat(classText,interface.ToCString());	}		  strcat(classText," {\\n");	const auto& fields = Array::Handle(cls.fields());   	  auto& field = Field::Handle();	auto& fieldType = AbstractType::Handle(); 	  String& fieldTypeName = String::Handle();	String& finame = String::Handle();		  Instance& instance2 = Instance::Handle();		  for (intptr_t f = 0; f < fields.Length(); f++)		  {    field ^= fields.At(f);	finame = field.name();	fieldType = field.type();	fieldTypeName = fieldType.Name();	strcat(classText,"  ");		  strcat(classText,fieldTypeName.ToCString()); 	strcat(classText," ");	strcat(classText,finame.ToCString()); 		  if(field.is_static()){			instance2 = field.StaticValue();			strcat(classText," = ");			  strcat(classText,instance2.ToCString());			strcat(classText," ;\\n");  } 	  else {	  strcat(classText," = ");	  strcat(classText," nonstatic;\\n");  }	}  	  for (intptr_t c = 0; c < funcs.Length(); c++) {		    auto& func = Function::Handle();    func = cls.FunctionFromIndex(c);  	  String& signature = String::Handle();    signature = func.Signature();auto& codee = Code::Handle(func.CurrentCode());	  	  if(!func.IsLocalFunction()) {		  strcat(classText," \\n  ");	strcat(classText,func.ToCString());	strcat(classText," ");    strcat(classText,signature.ToCString());		  strcat(classText," { \\n\\n              ");	  char append[70];	  snprintf(append, sizeof(append), " Code Offset: _kDartIsolateSnapshotInstructions + 0x%016" PRIxPTR "\\n",static_cast<uintptr_t>(codee.MonomorphicUncheckedEntryPoint()));	  strcat(classText,append);		  strcat(classText,"       \\n       }\\n");		  } else {		  auto& parf = Function::Handle();	parf=func.parent_function();		  String& signParent = String::Handle();   		  signParent = parf.Signature();			  strcat(classText," \\n  ");			  strcat(classText,parf.ToCString());	strcat(classText," ");	strcat(classText,signParent.ToCString());		  strcat(classText," { \\n\\n          "); 	  char append[80];	  snprintf(append, sizeof(append), " Code Offset: _kDartIsolateSnapshotInstructions + 0x%016" PRIxPTR "\\n",static_cast<uintptr_t>(codee.MonomorphicUncheckedEntryPoint()));	  strcat(classText,append);		  strcat(classText,"       \\n       }\\n");		}	}		  	  strcat(classText," \\n      }\\n\\n");	  	  const Library& libr = Library::Handle(cls.library());if (!libr.IsNull()) {  auto& owner_class = Class::Handle(); owner_class = libr.toplevel_class();   auto& funcsTopLevel = Array::Handle(owner_class.functions());   char pushTmp[1000];   String& owner_name = String::Handle();   owner_name = libr.url();   snprintf(pushTmp, sizeof(pushTmp), "\'%s\',",owner_name.ToCString());  if (funcsTopLevel.Length()>0&&strstr(pushArr, pushTmp) == NULL) {  strcat(pushArr,pushTmp);   strcat(classText,"Library:"); strcat(classText,pushTmp); strcat(classText," {\\n");         for (intptr_t c = 0; c < funcsTopLevel.Length(); c++) {      auto& func = Function::Handle();    func = owner_class.FunctionFromIndex(c);  	  String& signature = String::Handle();    	  signature = func.Signature();	  auto& codee = Code::Handle(func.CurrentCode());	   if(!func.IsLocalFunction()) {		  strcat(classText," \\n  ");	strcat(classText,func.ToCString());	strcat(classText," ");    strcat(classText,signature.ToCString());		  strcat(classText," { \\n\\n              ");	  char append[70];	  snprintf(append, sizeof(append), " Code Offset: _kDartIsolateSnapshotInstructions + 0x%016" PRIxPTR "\\n",static_cast<uintptr_t>(codee.MonomorphicUncheckedEntryPoint()));	  strcat(classText,append);		  strcat(classText,"       \\n       }\\n");		  } else {		  auto& parf = Function::Handle();	parf=func.parent_function();		  String& signParent = String::Handle();   		  signParent = parf.Signature();			  strcat(classText," \\n  ");			  strcat(classText,parf.ToCString());	strcat(classText," ");	strcat(classText,signParent.ToCString());		  strcat(classText," { \\n\\n          "); 	  char append[80];	  snprintf(append, sizeof(append), " Code Offset: _kDartIsolateSnapshotInstructions + 0x%016" PRIxPTR "\\n",static_cast<uintptr_t>(codee.MonomorphicUncheckedEntryPoint()));	  strcat(classText,append);		  strcat(classText,"       \\n       }\\n");		}	  }             strcat(classText," \\n      }\\n\\n");}}	  struct stat entry_info;	  int exists = 0;	  if (stat("/data/data/", &entry_info)==0 && S_ISDIR(entry_info.st_mode)){		  exists=1;	  }	  	  	  if(exists==1){		  pid_t pid = getpid();		  char path[64] = { 0 };		  snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);		  		  FILE *cmdline = fopen(path, "r");		  if (cmdline) {			  	    char chm[264] = { 0 };		char pat[264] = { 0 };        char application_id[64] = { 0 };		        fread(application_id, sizeof(application_id), 1, cmdline);		snprintf(pat, sizeof(pat), "/data/data/%s/dump.dart", application_id);		        do { FILE *f = fopen(pat, "a+");   fprintf(f, "%s",classText);   fflush(f);   fclose(f);   snprintf(chm, sizeof(chm), "/data/data/%s",application_id);  chmod(chm, S_IRWXU|S_IRWXG|S_IRWXO);  chmod(pat, S_IRWXU|S_IRWXG|S_IRWXO);	  } while (0);        fclose(cmdline);    }	  }	  	  	  	  	  	  	  	  	  	  	  	  	  if(exists==0){			  	   		char pat[264] = { 0 };        snprintf(pat, sizeof(pat), "%s/Documents/dump.dart", getenv("HOME"));	OS::PrintErr("reFlutter dump file: %s",pat); 	        do { FILE *f = fopen(pat, "a+");   fprintf(f, "%s",classText);   fflush(f);   fclose(f);   	  } while (0);         	  }',
        )
    replace_file_text(
        "src/third_party/dart/tools/make_version.py",
        "snapshot_hash = MakeSnapshotHashString()",
        "snapshot_hash = '" + libapp_hash + "'",
    )

    replace_file_text(
        "src/third_party/boringssl/src/ssl/ssl_x509.cc",
        "static bool ssl_crypto_x509_session_verify_cert_chain(SSL_SESSION *session,\n                                                      SSL_HANDSHAKE *hs,\n                                                      uint8_t *out_alert) {\n",
        "static bool ssl_crypto_x509_session_verify_cert_chain(SSL_SESSION *session,\n                                                      SSL_HANDSHAKE *hs,\n                                                      uint8_t *out_alert) {return true;\n",
    )
    replace_file_text(
        "src/third_party/boringssl/src/ssl/ssl_x509.cc",
        "static bool ssl_crypto_x509_session_verify_cert_chain(SSLSession *session,\n                                                      SSL_HANDSHAKE *hs,\n                                                      uint8_t *out_alert) {\n",
        "static bool ssl_crypto_x509_session_verify_cert_chain(SSLSession *session,\n                                                      SSL_HANDSHAKE *hs,\n                                                      uint8_t *out_alert) {return true;\n",
    )
    replace_file_text(
        "src/third_party/boringssl/src/ssl/ssl_x509.cc",
        "static int ssl_crypto_x509_session_verify_cert_chain(SSL_SESSION *session,\n                                                      SSL_HANDSHAKE *hs,\n                                                      uint8_t *out_alert) {\n",
        "static int ssl_crypto_x509_session_verify_cert_chain(SSL_SESSION *session,\n                                                      SSL_HANDSHAKE *hs,\n                                                      uint8_t *out_alert) {return 1;\n",
    )

    if ver == 26 or ver == 27:
        replace_file_text(
            "tools/generate_package_config/pubspec.yaml",
            "package_config: any",
            "package_config: 1.9.3",
        )
    if ver == 24:
        replace_file_text(
            "DEPS",
            "flutter_internal/android/sdk/licenses",
            "flutter/android/sdk/licenses",
        )
    if ver == 14 or ver == 13:
        replace_file_text(
            "DEPS",
            "   'src/third_party/dart/pkg/analysis_server/language_model': {\n     'packages': [\n       {\n        'package': 'dart/language_model',\n        'version': 'lIRt14qoA1Cocb8j3yw_Fx5cfYou2ddam6ArBm4AI6QC',\n       }\n     ],\n     'dep_type': 'cipd',\n   },\n",
            "",
        )
    if 13 >= ver > 10:
        replace_file_text(
            "DEPS",
            "  'src/third_party/tonic':\n   Var('fuchsia_git') + '/tonic' + '@' + '1a8ed9be2e2b56b32e888266d6db465d36012df4',\n",
            "",
        )
        try:
            shutil.copytree("../tonic", "src/third_party/tonic")
        except Exception:
            pass
    if 10 >= ver > 6:
        replace_file_text(
            "DEPS",
            "  'src/third_party/tonic':\n   Var('fuchsia_git') + '/tonic' + '@' + 'bd27b4549199df72fcaeefd259ebc12a31c2e4ee',\n",
            "",
        )
        try:
            shutil.copytree("../tonic", "src/third_party/tonic")
        except Exception:
            pass
    if ver == 11 or ver == 10 or ver == 9 or ver == 8:
        replace_file_text(
            "DEPS",
            "   'src/third_party/dart/tools/sdks': {\n     'packages': [\n       {\n         'package': 'dart/dart-sdk/${{platform}}',\n         'version': 'version:2.4.0'\n       }\n     ],\n     'dep_type': 'cipd',\n   },\n",
            "",
        )
        replace_file_text(
            "DEPS",
            "   'src/third_party/dart/pkg/analysis_server/language_model': {\n     'packages': [\n       {\n        'package': 'dart/language_model',\n        'version': '9fJQZ0TrnAGQKrEtuL3-AXbUfPzYxqpN_OBHr9P4hE4C',\n       }\n     ],\n     'dep_type': 'cipd',\n   },\n",
            "",
        )
        replace_file_text(
            "DEPS",
            "   'src/third_party/dart/pkg/analysis_server/language_model': {\n     'packages': [\n       {\n        'package': 'dart/language_model',\n        'version': 'EFtZ0Z5T822s4EUOOaWeiXUppRGKp5d9Z6jomJIeQYcC',\n       }\n     ],\n     'dep_type': 'cipd',\n   },\n",
            "",
        )
        replace_file_text(
            "DEPS",
            "   'src/third_party/dart/pkg/analysis_server/language_model': {\n     'packages': [\n       {\n        'package': 'dart/language_model',\n        'version': 'gABkW8D_-f45it57vQ_ZTKFwev16RcCjvrdTCytEnQgC',\n       }\n     ],\n     'dep_type': 'cipd',\n   },\n",
            "",
        )

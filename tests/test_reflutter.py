import importlib.util
import io
import os
import shutil
import struct
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import reflutter
from reflutter import utils


def _load_script(name):
    path = os.path.join(REPO_ROOT, "scripts", name)
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_minimal_elf64(e_machine: int, sym_name: bytes, code_len: int = 32) -> tuple[bytes, int]:
    """Build a minimal valid 64-bit ELF with one PT_LOAD segment, .symtab, .strtab, .shstrtab."""
    ehdr_size = 64
    phdr_size = 56
    code_off = 0x100
    vaddr = 0x10000
    sym_vaddr = vaddr + 0x10
    sym_file_off = code_off + 0x10

    code_blob = b"\x90" * code_len
    strtab = b"\x00" + sym_name + b"\x00"
    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"

    # Elf64_Sym: st_name(I), st_info(B), st_other(B), st_shndx(H), st_value(Q), st_size(Q)
    sym_null = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
    sym_entry = struct.pack("<IBBHQQ", 1, 0x02, 0, 1, sym_vaddr, code_len)
    symtab = sym_null + sym_entry

    symtab_off = code_off + len(code_blob)
    strtab_off = symtab_off + len(symtab)
    shstrtab_off = strtab_off + len(strtab)
    shoff = shstrtab_off + len(shstrtab)

    ehdr = bytearray(ehdr_size)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1
    struct.pack_into("<HHI", ehdr, 0x10, 3, e_machine, 1)
    struct.pack_into("<QQQ", ehdr, 0x18, 0, ehdr_size, shoff)
    struct.pack_into("<HHHHHH", ehdr, 0x34, ehdr_size, phdr_size, 1, 64, 5, 4)

    # PT_LOAD covering code_blob
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        code_off,
        vaddr,
        vaddr,
        len(code_blob),
        len(code_blob),
        0x1000,
    )

    # 5 section headers: null, .text, .symtab, .strtab, .shstrtab
    def shdr(name_off, sh_type, addr, off, size):
        return struct.pack("<IIQQQQIIQQ", name_off, sh_type, 0, addr, off, size, 0, 0, 1, 0)

    shdrs = (
        shdr(0, 0, 0, 0, 0)
        + shdr(1, 1, vaddr, code_off, len(code_blob))
        + shdr(7, 2, 0, symtab_off, len(symtab))
        + shdr(15, 3, 0, strtab_off, len(strtab))
        + shdr(23, 3, 0, shstrtab_off, len(shstrtab))
    )

    buf = bytearray(shoff + len(shdrs))
    buf[0:ehdr_size] = ehdr
    buf[ehdr_size : ehdr_size + phdr_size] = phdr
    buf[code_off : code_off + len(code_blob)] = code_blob
    buf[symtab_off : symtab_off + len(symtab)] = symtab
    buf[strtab_off : strtab_off + len(strtab)] = strtab
    buf[shstrtab_off : shstrtab_off + len(shstrtab)] = shstrtab
    buf[shoff : shoff + len(shdrs)] = shdrs
    return bytes(buf), sym_file_off


def _make_minimal_elf32_arm(sym_name: bytes) -> tuple[bytes, int]:
    """Build a minimal 32-bit ARM ELF with thumb bit set on st_value."""
    ehdr_size = 52
    phdr_size = 32
    code_off = 0x100
    vaddr = 0x10000
    sym_vaddr = vaddr + 0x10
    sym_file_off = code_off + 0x10

    code_blob = b"\x00" * 32
    strtab = b"\x00" + sym_name + b"\x00"
    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"

    # Elf32_Sym: st_name(I), st_value(I), st_size(I), st_info(B), st_other(B), st_shndx(H)
    sym_null = struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0)
    sym_entry = struct.pack("<IIIBBH", 1, sym_vaddr | 1, 16, 0x02, 0, 1)  # thumb bit!
    symtab = sym_null + sym_entry

    symtab_off = code_off + len(code_blob)
    strtab_off = symtab_off + len(symtab)
    shstrtab_off = strtab_off + len(strtab)
    shoff = shstrtab_off + len(shstrtab)

    ehdr = bytearray(ehdr_size)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 1  # ELFCLASS32
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1
    struct.pack_into("<HHI", ehdr, 0x10, 3, 40, 1)  # EM_ARM
    struct.pack_into("<III", ehdr, 0x18, 0, ehdr_size, shoff)
    struct.pack_into("<HHHHHH", ehdr, 0x28, ehdr_size, phdr_size, 1, 40, 5, 4)

    phdr = struct.pack("<IIIIIIII", 1, code_off, vaddr, vaddr, len(code_blob), len(code_blob), 5, 0x1000)

    def shdr(name_off, sh_type, addr, off, size):
        return struct.pack("<IIIIIIIIII", name_off, sh_type, 0, addr, off, size, 0, 0, 1, 0)

    shdrs = (
        shdr(0, 0, 0, 0, 0)
        + shdr(1, 1, vaddr, code_off, len(code_blob))
        + shdr(7, 2, 0, symtab_off, len(symtab))
        + shdr(15, 3, 0, strtab_off, len(strtab))
        + shdr(23, 3, 0, shstrtab_off, len(shstrtab))
    )

    buf = bytearray(shoff + len(shdrs))
    buf[0:ehdr_size] = ehdr
    buf[ehdr_size : ehdr_size + phdr_size] = phdr
    buf[code_off : code_off + len(code_blob)] = code_blob
    buf[symtab_off : symtab_off + len(symtab)] = symtab
    buf[strtab_off : strtab_off + len(strtab)] = strtab
    buf[shstrtab_off : shstrtab_off + len(shstrtab)] = shstrtab
    buf[shoff : shoff + len(shdrs)] = shdrs
    return bytes(buf), sym_file_off


def _make_minimal_macho_arm64(sym_name: bytes) -> tuple[bytes, int]:
    """Build a minimal thin arm64 Mach-O with LC_SEGMENT_64 and LC_SYMTAB."""
    code_off = 0x100
    vmaddr = 0x100000
    sym_vaddr = vmaddr + 0x10
    sym_file_off = code_off + 0x10
    code_blob = b"\x00" * 64

    strtab = b"\x00" + sym_name + b"\x00"
    symtab_off = code_off + len(code_blob)
    # nlist_64: n_strx(I), n_type(B), n_sect(B), n_desc(H), n_value(Q)
    nlist = struct.pack("<IBBHQ", 1, 0x0E, 1, 0, sym_vaddr)
    stroff = symtab_off + len(nlist)

    seg_cmd = struct.pack(
        "<II16sQQQQIIII",
        0x19,  # LC_SEGMENT_64
        72,
        b"__TEXT".ljust(16, b"\x00"),
        vmaddr,
        len(code_blob),
        code_off,
        len(code_blob),
        5,
        5,
        0,
        0,
    )
    sym_cmd = struct.pack("<IIIIII", 0x2, 24, symtab_off, 1, stroff, len(strtab))
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 2, len(seg_cmd) + len(sym_cmd), 0, 0)

    buf = bytearray(stroff + len(strtab))
    buf[0 : len(hdr)] = hdr
    buf[len(hdr) : len(hdr) + len(seg_cmd)] = seg_cmd
    buf[len(hdr) + len(seg_cmd) : len(hdr) + len(seg_cmd) + len(sym_cmd)] = sym_cmd
    buf[code_off : code_off + len(code_blob)] = code_blob
    buf[symtab_off : symtab_off + len(nlist)] = nlist
    buf[stroff : stroff + len(strtab)] = strtab
    return bytes(buf), sym_file_off


class TestReflutterCore(unittest.TestCase):
    def test_f1_cli_no_interact_sets_global(self):
        orig = (reflutter.patch_dump, reflutter.build_engine, reflutter.no_interact)
        try:
            reflutter.no_interact = False
            reflutter.patch_dump = False
            reflutter.build_engine = False
            observed = {}

            def fake_patch(target):
                observed["no_interact"] = reflutter.no_interact
                observed["target"] = target

            with mock.patch.object(sys, "argv", ["reflutter", "-n", "sample.apk"]):
                with mock.patch.object(reflutter, "_patch_file", side_effect=fake_patch):
                    reflutter.main()

            self.assertTrue(observed.get("no_interact"))
            self.assertEqual(observed.get("target"), "sample.apk")
        finally:
            reflutter.patch_dump, reflutter.build_engine, reflutter.no_interact = orig

    def test_f2_x86_repack_replaces_libflutter_not_libapp(self):
        tmp = tempfile.mkdtemp(prefix="rf_f2_")
        cwd = os.getcwd()
        try:
            os.chdir(tmp)
            os.makedirs("release/lib/x86", exist_ok=True)
            with open("release/lib/x86/libapp.so", "wb") as f:
                f.write(b"ORIGINAL_LIBAPP")
            with open("release/lib/x86/libflutter.so", "wb") as f:
                f.write(b"ORIGINAL_LIBFLUTTER")

            def fake_get_lib(*args, **kwargs):
                with open("libflutter_x86.so", "wb") as f:
                    f.write(b"PATCHED_LIBFLUTTER_X86")

            h = "6b959e9909a17b8e29b0663a6d99e646"
            with mock.patch.object(utils, "check_libapp_hash", return_value=(100, "deadbeef", False)):
                with mock.patch.object(utils, "get_network_lib", side_effect=fake_get_lib):
                    with self.assertRaises(SystemExit):
                        utils.replace_flutter_lib(
                            h, ("", ""), ("", ""), ("", ""), ("lib/x86/libapp.so", h), ("", ""),
                            zip_stored=False, patch_dump=False, no_interact=True, shorebird=False,
                        )

            with zipfile.ZipFile("release.RE.apk", "r") as z:
                self.assertEqual(z.read("lib/x86/libapp.so"), b"ORIGINAL_LIBAPP")
                self.assertEqual(z.read("lib/x86/libflutter.so"), b"PATCHED_LIBFLUTTER_X86")
        finally:
            os.chdir(cwd)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_f3_fallback_glob_strips_release_prefix_and_keeps_all_arches(self):
        tmp = tempfile.mkdtemp(prefix="rf_f3_")
        cwd = os.getcwd()
        try:
            os.chdir(tmp)
            h = "6b959e9909a17b8e29b0663a6d99e646"
            apk_path = os.path.join(tmp, "custom.apk")
            with zipfile.ZipFile(apk_path, "w") as z:
                # Non-standard directory names that trigger the fallback glob path
                z.writestr("custom/arm64/libapp.so", b"\x00" + h.encode() + b"\x00")
                z.writestr("custom/armeabi/libapp.so", b"\x00" + h.encode() + b"\x00")

            captured = {}

            def fake_replace(libapp_hash, arm64, arm, x64, x86, ios, *rest, **kwargs):
                captured["hash"] = libapp_hash
                captured["arm64"] = arm64
                captured["arm"] = arm

            with mock.patch.object(utils, "replace_flutter_lib", side_effect=fake_replace):
                reflutter._patch_file(apk_path)

            self.assertEqual(captured["hash"], h)
            self.assertEqual(captured["arm64"], ("custom/arm64/libapp.so", h))
            self.assertEqual(captured["arm"], ("custom/armeabi/libapp.so", h))
        finally:
            os.chdir(cwd)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_f4_patch_source_hardened_dump_and_boringssl_idempotent(self):
        tmp = tempfile.mkdtemp(prefix="rf_f4_")
        cwd = os.getcwd()
        try:
            os.chdir(tmp)
            os.makedirs("src/third_party/dart/runtime/vm", exist_ok=True)
            os.makedirs("src/third_party/dart/tools", exist_ok=True)
            os.makedirs("src/third_party/boringssl/src/ssl", exist_ok=True)

            with open("src/third_party/dart/tools/make_version.py", "w") as f:
                f.write("snapshot_hash = MakeSnapshotHashString()\n")
            with open("src/third_party/dart/runtime/vm/app_snapshot.cc", "w") as f:
                f.write('#include "vm/version.h"\nvoid f() {\n  ASSERT(code->IsCode());\n}\n')
            with open("src/third_party/dart/runtime/vm/dart.cc", "w") as f:
                f.write("if (FLAG_print_class_table) {}\n")
            with open("src/third_party/boringssl/src/ssl/ssl_x509.cc", "w") as f:
                f.write(
                    "static bool ssl_crypto_x509_session_verify_cert_chain(SSLSession *session,\n"
                    "                                                      SSL_HANDSHAKE *hs,\n"
                    "                                                      uint8_t *out_alert) {\n"
                    "  return false;\n}\n"
                )

            h = "6b959e9909a17b8e29b0663a6d99e646"
            utils.patch_source(h, 691, True, "3.14.3")
            # Re-run boringssl patch to verify idempotency
            utils.patch_source(h, 691, False, "3.14.3")

            ssl_txt = open("src/third_party/boringssl/src/ssl/ssl_x509.cc").read()
            self.assertEqual(ssl_txt.count("out_alert) {return true;"), 1)

            app_txt = open("src/third_party/dart/runtime/vm/app_snapshot.cc").read()
            self.assertIn("if (f)", app_txt)
            self.assertIn("strchr(application_id, ':')", app_txt)
            self.assertIn("free(buffer);", app_txt)
            self.assertIn('const char *home = getenv("HOME");', app_txt)
            self.assertIn("reFlutter dump file: %s", app_txt)
            self.assertIn("reflutter_entry - reflutter_base", app_txt)
        finally:
            os.chdir(cwd)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_libcxx_roll_uses_monorepo_prefix_for_post_merge_deps(self):
        tmp = tempfile.mkdtemp(prefix="rf_deps_")
        cwd = os.getcwd()
        try:
            os.chdir(tmp)
            with open("DEPS", "w") as f:
                f.write(
                    "  'engine/src/flutter/third_party/libcxxabi':\n"
                    "   Var('llvm_git') + '/llvm-project/libcxxabi' + '@' + '2ce528fb5e0f92e57c97ec3ff53b75359d33af12',\n"
                )
            utils.patch_source("d91c0e6f35f0eb2e44124e8f42aa44a7", 550, False, "")
            deps = open("DEPS").read()
            self.assertIn("'engine/src/flutter/third_party/llvm_libc':", deps)
            self.assertNotIn("'src/flutter/third_party/llvm_libc':", deps)
        finally:
            os.chdir(cwd)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_issue388_ipa_repack_preserves_exec_bits_symlinks_and_strips_stale_flutter_sig(self):
        tmp = tempfile.mkdtemp(prefix="rf_ipa_")
        cwd = os.getcwd()
        try:
            os.chdir(tmp)
            h = "97ff04a728735e6b6b098bdf983faaba"
            src_ipa = os.path.join(tmp, "orig.ipa")
            with zipfile.ZipFile(src_ipa, "w", zipfile.ZIP_DEFLATED) as z:
                def add_exec(name, data):
                    zi = zipfile.ZipInfo(name)
                    zi.create_system = 3
                    zi.external_attr = 0o100755 << 16
                    z.writestr(zi, data)

                add_exec("Payload/Runner.app/Runner", b"RUNNER_BIN")
                add_exec("Payload/Runner.app/Frameworks/App.framework/App", b"\x00" + h.encode() + b"\x00")
                add_exec("Payload/Runner.app/Frameworks/Flutter.framework/Flutter", b"OLD_FLUTTER")
                z.writestr("Payload/Runner.app/Frameworks/Flutter.framework/_CodeSignature/CodeResources", b"STALE")
                z.writestr("Payload/Runner.app/Frameworks/App.framework/_CodeSignature/CodeResources", b"APP_SIG")

                # Add a symlink inside an embedded framework (0120777)
                sym = zipfile.ZipInfo("Payload/Runner.app/Frameworks/Foo.framework/Versions/Current")
                sym.create_system = 3
                sym.external_attr = 0o120777 << 16
                z.writestr(sym, b"A")

            def fake_get_lib(*args, **kwargs):
                with open("Flutter", "wb") as f:
                    f.write(b"NEW_PATCHED_FLUTTER")

            with mock.patch.object(utils, "check_libapp_hash", return_value=(100, "03531656", False)):
                with mock.patch.object(utils, "get_network_lib", side_effect=fake_get_lib):
                    with self.assertRaises(SystemExit):
                        reflutter._patch_file(src_ipa)

            with zipfile.ZipFile("release.RE.ipa", "r") as z:
                names = set(z.namelist())
                self.assertEqual(z.read("Payload/Runner.app/Frameworks/Flutter.framework/Flutter"), b"NEW_PATCHED_FLUTTER")
                self.assertEqual(z.read("Payload/Runner.app/Runner"), b"RUNNER_BIN")
                # Stale Flutter _CodeSignature must be stripped; App _CodeSignature preserved
                self.assertNotIn("Payload/Runner.app/Frameworks/Flutter.framework/_CodeSignature/CodeResources", names)
                self.assertIn("Payload/Runner.app/Frameworks/App.framework/_CodeSignature/CodeResources", names)
                # Executable bits (0755) preserved on Runner, App, and swapped Flutter
                for exe in (
                    "Payload/Runner.app/Runner",
                    "Payload/Runner.app/Frameworks/App.framework/App",
                    "Payload/Runner.app/Frameworks/Flutter.framework/Flutter",
                ):
                    mode = (z.getinfo(exe).external_attr >> 16) & 0o777
                    self.assertEqual(mode, 0o755, f"{exe} lost 0755 permissions: {oct(mode)}")
                # Symlink mode (0120777) preserved verbatim
                sym_mode = (z.getinfo("Payload/Runner.app/Frameworks/Foo.framework/Versions/Current").external_attr >> 16)
                self.assertEqual(sym_mode & 0o170000, 0o120000)
        finally:
            os.chdir(cwd)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_issue388_macho_is_encrypted_detection(self):
        tmp = tempfile.mkdtemp(prefix="rf_drm_")
        try:
            def write_macho(name, cryptid):
                # Minimal MH_MAGIC_64 header + 1 LC_ENCRYPTION_INFO_64 load command
                cmd = struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x1000, cryptid, 0)
                hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 1, len(cmd), 0, 0)
                p = os.path.join(tmp, name)
                with open(p, "wb") as f:
                    f.write(hdr + cmd)
                return p

            enc_p = write_macho("App_enc", 1)
            dec_p = write_macho("App_dec", 0)
            self.assertTrue(utils.macho_is_encrypted(enc_p))
            self.assertFalse(utils.macho_is_encrypted(dec_p))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_f7_check_libapp_hash_includes_profile_csv(self):
        profile_hash = "aaaaaaaaaaaaaaaa1111111111111111"
        responses = {
            "enginehash.csv": b"version,Engine_commit,Snapshot_Hash,Dart_Version\n",
            "enginehash_profile.csv": (
                f"version,Engine_commit,Snapshot_Hash,Dart_Version\n"
                f"3.50.3,95122026668d749d712dbdb069255e7385e5029f,{profile_hash},3.14.3\n"
            ).encode(),
            "enginehash_sb.csv": b"version,Engine_commit,Snapshot_Hash,Dart_Version\n",
        }

        def fake_urlopen(url):
            name = url.rsplit("/", 1)[-1]
            return io.BytesIO(responses[name])

        with mock.patch.object(utils, "urlopen", side_effect=fake_urlopen):
            idx, commit, is_sb = utils.check_libapp_hash(profile_hash, shorebird_hint=False)

        self.assertEqual(commit, "95122026668d749d712dbdb069255e7385e5029f")
        self.assertFalse(is_sb)
        self.assertGreaterEqual(idx, 1)

    def test_binary_patchers_elf_and_macho_bti(self):
        sym = b"_ZN4bsslL41ssl_crypto_x509_session_verify_cert_chainEPNS_10SSLSessionEPNS_13SSL_HANDSHAKEEPh"

        elf64_arm64, off64 = _make_minimal_elf64(183, sym)
        patched64 = utils.patch_engine_verify(elf64_arm64)
        self.assertEqual(
            patched64[off64 : off64 + len(utils.VERIFY_BYPASS_ARM64)],
            utils.VERIFY_BYPASS_ARM64,
        )
        self.assertEqual(len(utils.VERIFY_BYPASS_ARM64), 12)
        self.assertEqual(utils.VERIFY_BYPASS_ARM64[:4], bytes.fromhex("5f2403d5"))

        elf64_x64, offx64 = _make_minimal_elf64(62, sym)
        patched_x64 = utils.patch_engine_verify(elf64_x64)
        self.assertEqual(
            patched_x64[offx64 : offx64 + len(utils.VERIFY_BYPASS_X64)],
            utils.VERIFY_BYPASS_X64,
        )

        elf32_arm, off32 = _make_minimal_elf32_arm(sym)
        patched32 = utils.patch_engine_verify(elf32_arm)
        self.assertEqual(
            patched32[off32 : off32 + len(utils.VERIFY_BYPASS_ARM32)],
            utils.VERIFY_BYPASS_ARM32,
        )

        macho, moff = _make_minimal_macho_arm64(sym)
        patched_macho = utils.patch_engine_verify_macho(macho)
        self.assertEqual(
            patched_macho[moff : moff + len(utils.VERIFY_BYPASS_ARM64)],
            utils.VERIFY_BYPASS_ARM64,
        )

    def test_elff_and_convert_ip_fix(self):
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.5", "192.168.133.104", "172.16.254.1"):
            fixed = utils.convert_ip_fix(ip)
            self.assertEqual(len(fixed), 15, f"IP {ip} -> {fixed!r} not 15 bytes")

        tmp = tempfile.mkdtemp(prefix="rf_elff_")
        try:
            p = os.path.join(tmp, "libapp.so")
            # Low-entropy padding followed by real high-entropy hash separated by NUL bytes
            real_hash = "6b959e9909a17b8e29b0663a6d99e646"
            with open(p, "wb") as f:
                f.write(b"\x0015050505050505050505050505050505\x00" + real_hash.encode() + b"\x00")
            self.assertEqual(utils.elff(p), real_hash)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_dump2disasm_preserves_duplicate_offsets_and_concatenated_jsonl(self):
        d2d = _load_script("dump2disasm.py")
        tmp = tempfile.mkdtemp(prefix="rf_d2d_")
        try:
            dump_file = os.path.join(tmp, "dump.dart")
            with open(dump_file, "w") as f:
                f.write(
                    '{"method_name":"a","offset":"0x1000","library_url":"package:x/a.dart","class_name":"A"}'
                    '{"method_name":"b","offset":"0x1000","library_url":"package:x/b.dart","class_name":"B"}\n'
                    'not json at all\n'
                )
            with mock.patch.object(sys, "argv", ["dump2disasm.py", dump_file]):
                d2d.main()
            ida_src = open(os.path.join(tmp, "dump_ida.py")).read()
            self.assertIn("symbols = [", ida_src)
            self.assertIn("(0x1000, 'A$a_a')", ida_src)
            self.assertIn("(0x1000, 'B$b_b')", ida_src)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_get_flutter_engine_extracts_unique_candidates(self):
        gfe = _load_script("get_flutter_engine.py")
        tmp = tempfile.mkdtemp(prefix="rf_gfe_")
        try:
            p = os.path.join(tmp, "libflutter.so")
            c = "95122026668d749d712dbdb069255e7385e5029f"
            with open(p, "wb") as f:
                f.write(b"\x00" + c.encode() + b"\x00" + c.encode() + b"\x00" + b"0" * 40 + b"\x00")
            self.assertEqual(gfe.extract_candidates(p), [c])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_fetch_shorebird_engine_android_symbols_fallback(self):
        """Stripped Android artifacts.zip falls back to sibling symbols.zip."""
        sym = b"_ZN4bsslL41ssl_crypto_x509_session_verify_cert_chainEPNS_10SSLSessionEPNS_13SSL_HANDSHAKEEPh"
        unstripped_elf, off64 = _make_minimal_elf64(183, sym)
        # Strip the ELF cleanly by running patch_engine_verify on a copy (zeros shoff/shnum)
        stripped_elf = utils.patch_engine_verify(unstripped_elf)
        self.assertRaises(ValueError, utils.patch_engine_verify, stripped_elf)

        jar_buf = io.BytesIO()
        with zipfile.ZipFile(jar_buf, "w") as jar:
            jar.writestr("lib/arm64-v8a/libflutter.so", stripped_elf)
        art_buf = io.BytesIO()
        with zipfile.ZipFile(art_buf, "w") as az:
            az.writestr("flutter.jar", jar_buf.getvalue())
        sym_buf = io.BytesIO()
        with zipfile.ZipFile(sym_buf, "w") as sz:
            sz.writestr("libflutter.so", unstripped_elf)

        seen_urls = []

        def fake_fetch(url, **_kwargs):
            seen_urls.append(url)
            if url.endswith("artifacts.zip"):
                return art_buf.getvalue()
            if url.endswith("symbols.zip"):
                return sym_buf.getvalue()
            raise AssertionError(f"unexpected URL {url}")

        tmp = tempfile.mkdtemp(prefix="rf_sb_sym_")
        try:
            dest = os.path.join(tmp, "libflutter_arm64.so")
            with mock.patch.object(utils, "_urlopen_with_retry", side_effect=fake_fetch):
                utils.fetch_shorebird_engine("deadbeef" * 5, dest, "arm64")
            self.assertEqual(len(seen_urls), 2)
            self.assertTrue(seen_urls[0].endswith("artifacts.zip"))
            self.assertTrue(seen_urls[1].endswith("symbols.zip"))
            with open(dest, "rb") as f:
                out = f.read()
            self.assertEqual(
                out[off64 : off64 + len(utils.VERIFY_BYPASS_ARM64)],
                utils.VERIFY_BYPASS_ARM64,
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

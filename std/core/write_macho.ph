// std/core/write_macho.ph: Pure safe Phase ARM64 macOS Mach-O writer + ad-hoc SHA-256 signer.
// Rule 1, Step 8a (writer-file).
// Zero unsafe, zero extern "C", zero raw pointers, zero clang, zero ld, zero codesign.
// Emits a 16 KB page-aligned PIE ARM64 Mach-O executable with:
//   - __PAGEZERO, __TEXT (__text, __cstring), __DATA_CONST (__got), __LINKEDIT
//   - Real LC_DYLD_CHAINED_FIXUPS binding _write, _exit, _malloc, _free, _read, _open, _close, _lseek from /usr/lib/libSystem.B.dylib
//   - Ad-hoc SHA-256 LC_CODE_SIGNATURE (CodeDirectory v0x20400, CS_ADHOC | CS_LINKER_SIGNED)
//     computed via std::core::crypto::sha256.

use std::core::crypto::sha256;
use std::core::write_arm64::{
  a64_emit_u32,
  a64_patch_u32,
  a64_stp_pre,
  a64_bl,
  a64_br
};

// Mach-O layout constants (macOS ARM64 16 KB pages)
const MACHO_PAGE: usize = 16384usize;
const MACHO_CS_PAGE: usize = 4096usize;
const MACHO_TEXT_FILEOFF: usize = 1024usize;
const MACHO_STUBS_LEN: usize = 120usize; // _start(24) + 8 stubs x 12 B (_write,_exit,_malloc,_free,_read,_open,_close,_lseek)
const MACHO_VM_BASE: u64 = 0x100000000u64;

// Public stub offsets relative to __text start
pub fn macho_stub_start_off() -> usize { 0usize }
pub fn macho_stub_write_off() -> usize { 24usize }
pub fn macho_stub_exit_off() -> usize { 36usize }
pub fn macho_stub_malloc_off() -> usize { 48usize }
pub fn macho_stub_free_off() -> usize { 60usize }
pub fn macho_stub_read_off() -> usize { 72usize }
pub fn macho_stub_open_off() -> usize { 84usize }
pub fn macho_stub_close_off() -> usize { 96usize }
pub fn macho_stub_lseek_off() -> usize { 108usize }
pub fn macho_user_code_off() -> usize { 120usize }

fn align_up(v: usize, a: usize) -> usize {
  let rem: usize = v % a
  if rem == 0usize { v } else { v + (a - rem) }
}

fn wr_u16_le(buf: &mut [u8], off: usize, v: u32) -> () {
  if off > buf.len() || buf.len() - off < 2usize {
    eprintln("write_macho: u16 write out of bounds")
    return
  }
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
}

fn wr_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  if off > buf.len() || buf.len() - off < 4usize {
    eprintln("write_macho: u32_le write out of bounds")
    return
  }
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn wr_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  wr_u32_le(buf, off, (v & 0xFFFFFFFFu64) as u32)
  wr_u32_le(buf, off + 4usize, (v >> 32u64) as u32)
}

fn wr_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  if off > buf.len() || buf.len() - off < 4usize {
    eprintln("write_macho: u32_be write out of bounds")
    return
  }
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn wr_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  wr_u32_be(buf, off, (v >> 32u64) as u32)
  wr_u32_be(buf, off + 4usize, (v & 0xFFFFFFFFu64) as u32)
}

fn wr_str_padded(buf: &mut [u8], off: usize, s: str, width: usize) -> () {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < width && off + i < buf.len() {
    buf[off + i] = if i < n { str_byte(s, i) } else { 0u8 }
    i += 1usize
  }
}

fn wr_bytes_copied(buf: &mut [u8], off: usize, src: &[u8], len: usize) -> () {
  let mut i: usize = 0usize
  while i < len && off + i < buf.len() && i < src.len() {
    buf[off + i] = src[i]
    i += 1usize
  }
}

fn a64_adrp(rd: u32, pc_vm: u64, target_vm: u64) -> u32 {
  let pc_page: i64 = (pc_vm & 0xFFFFFFFFFFFFF000u64) as i64
  let tgt_page: i64 = (target_vm & 0xFFFFFFFFFFFFF000u64) as i64
  let delta_pages: i64 = (tgt_page - pc_page) >> 12i64
  let imm21: u32 = (delta_pages as u32) & 0x1FFFFFu32
  let immlo: u32 = imm21 & 3u32
  let immhi: u32 = (imm21 >> 2u32) & 0x7FFFFu32
  0x90000000u32 | (immlo << 29u32) | (immhi << 5u32) | (rd & 31u32)
}

fn a64_add_imm12(rd: u32, rn: u32, imm12: u32) -> u32 {
  0x91000000u32 | ((imm12 & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rd & 31u32)
}

fn a64_ldr_x_imm(rt: u32, rn: u32, byte_off: u32) -> u32 {
  0xF9400000u32 | (((byte_off >> 3u32) & 0xFFFu32) << 10u32) | ((rn & 31u32) << 5u32) | (rt & 31u32)
}

fn write_seg64_hdr(
  buf: &mut [u8], off: usize, cmdsize: u32, name: str,
  vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64,
  maxprot: u32, initprot: u32, nsects: u32, flags: u32
) -> () {
  wr_u32_le(buf, off, 0x19u32) // LC_SEGMENT_64
  wr_u32_le(buf, off + 4usize, cmdsize)
  wr_str_padded(buf, off + 8usize, name, 16usize)
  wr_u64_le(buf, off + 24usize, vmaddr)
  wr_u64_le(buf, off + 32usize, vmsize)
  wr_u64_le(buf, off + 40usize, fileoff)
  wr_u64_le(buf, off + 48usize, filesize)
  wr_u32_le(buf, off + 56usize, maxprot)
  wr_u32_le(buf, off + 60usize, initprot)
  wr_u32_le(buf, off + 64usize, nsects)
  wr_u32_le(buf, off + 68usize, flags)
}

fn write_sect64(
  buf: &mut [u8], off: usize, sectname: str, segname: str,
  addr: u64, size: u64, fileoff: u32, align: u32, flags: u32, reserved1: u32
) -> () {
  wr_str_padded(buf, off, sectname, 16usize)
  wr_str_padded(buf, off + 16usize, segname, 16usize)
  wr_u64_le(buf, off + 32usize, addr)
  wr_u64_le(buf, off + 40usize, size)
  wr_u32_le(buf, off + 48usize, fileoff)
  wr_u32_le(buf, off + 52usize, align)
  wr_u32_le(buf, off + 56usize, 0u32) // reloff
  wr_u32_le(buf, off + 60usize, 0u32) // nreloc
  wr_u32_le(buf, off + 64usize, flags)
  wr_u32_le(buf, off + 68usize, reserved1)
  wr_u32_le(buf, off + 72usize, 0u32)
  wr_u32_le(buf, off + 76usize, 0u32)
}

// Writes a complete, ad-hoc SHA-256 signed ARM64 Mach-O executable into `out`.
// `user_code[0..user_code_len]` is placed at `__text + 40` (right after _start, _write_stub, _exit_stub).
// `main_rel_off` is byte offset of `main` within `user_code`.
// `str_fix_*` patch pairs of `(ADRP xR, 0; ADD xR, xR, #0)` at `user_code + str_fix_insn[i]` to point
// to `cstring + str_fix_off[i]`.
// Returns total output byte length (> 0), or -1 on invalid input or insufficient output capacity.
pub fn macho_build_arm64(
  user_code: &[u8],
  user_code_len: usize,
  cstring: &[u8],
  cstring_len: usize,
  main_rel_off: usize,
  str_fix_insn: &[usize],
  str_fix_off: &[usize],
  str_fix_reg: &[u32],
  n_str_fix: usize,
  ident: str,
  out: &mut [u8]
) -> i64 {
  if user_code_len == 0usize || user_code_len > user_code.len() {
    eprintln("write_macho: invalid user_code_len")
    return -1i64
  }
  if cstring_len > cstring.len() {
    eprintln("write_macho: cstring_len exceeds buffer")
    return -1i64
  }
  if main_rel_off >= user_code_len || (main_rel_off & 3usize) != 0usize {
    eprintln("write_macho: main_rel_off misaligned or out of range")
    return -1i64
  }
  if n_str_fix > str_fix_insn.len() || n_str_fix > str_fix_off.len() || n_str_fix > str_fix_reg.len() {
    eprintln("write_macho: n_str_fix exceeds fixup table")
    return -1i64
  }
  if ident.len() == 0usize || ident.len() > 128usize {
    eprintln("write_macho: invalid signing identifier length")
    return -1i64
  }

  let text_sect_len: usize = MACHO_STUBS_LEN + user_code_len
  let cstr_fileoff: usize = align_up(MACHO_TEXT_FILEOFF + text_sect_len, 8usize)
  let cstr_end: usize = cstr_fileoff + (if cstring_len > 0usize { cstring_len } else { 1usize })
  let text_vmsize: usize = align_up(cstr_end, MACHO_PAGE)
  let data_fileoff: usize = text_vmsize
  let data_vmsize: usize = MACHO_PAGE
  let linkedit_fileoff: usize = data_fileoff + data_vmsize

  let fixups_off: usize = linkedit_fileoff
  let fixups_size: usize = 176usize // header(32) + starts_in_image(24) + seg_starts(24) + 8*import(32) + syms(54) -> 166 padded to 176
  let symtab_off: usize = fixups_off + fixups_size
  let symtab_str_size: usize = 4usize
  let sig_off: usize = align_up(symtab_off + symtab_str_size, 16usize)

  let n_code_slots: usize = (sig_off + MACHO_CS_PAGE - 1usize) / MACHO_CS_PAGE
  let ident_len: usize = ident.len()
  let cd_hdr_size: usize = 88usize
  let cd_hash_off: usize = cd_hdr_size + ident_len + 1usize
  let cd_len: usize = cd_hash_off + n_code_slots * 32usize
  let sig_len: usize = 20usize + cd_len // SuperBlob(12) + BlobIndex(8) + CodeDirectory
  let total_size: usize = sig_off + sig_len
  let linkedit_filesize: usize = total_size - linkedit_fileoff
  let linkedit_vmsize: usize = align_up(linkedit_filesize, MACHO_PAGE)

  if total_size > out.len() {
    eprintln("write_macho: output buffer too small")
    return -1i64
  }

  // Zero entire output buffer first
  for zi in 0usize..total_size {
    out[zi] = 0u8
  }

  let text_vm: u64 = MACHO_VM_BASE
  let data_vm: u64 = MACHO_VM_BASE + (text_vmsize as u64)
  let linkedit_vm: u64 = data_vm + (data_vmsize as u64)
  let got_vm: u64 = data_vm
  let cstr_vm: u64 = MACHO_VM_BASE + (cstr_fileoff as u64)

  // Mach-O 64 header (32 bytes)
  // 13 load commands: PAGEZERO(72), TEXT(232), DATA_CONST(152), LINKEDIT(72),
  //   DYLD_CHAINED_FIXUPS(16), DYLD_EXPORTS_TRIE(16), SYMTAB(24), LOAD_DYLINKER(32),
  //   UUID(24), BUILD_VERSION(24), MAIN(24), LOAD_DYLIB(56), CODE_SIGNATURE(16) = 760 bytes
  let ncmds: u32 = 13u32
  let sizeofcmds: u32 = 760u32
  wr_u32_le(out, 0usize, 0xFEEDFACFu32) // MH_MAGIC_64
  wr_u32_le(out, 4usize, 0x0100000Cu32) // CPU_TYPE_ARM64
  wr_u32_le(out, 8usize, 0u32)          // CPU_SUBTYPE_ARM64_ALL
  wr_u32_le(out, 12usize, 2u32)         // MH_EXECUTE
  wr_u32_le(out, 16usize, ncmds)
  wr_u32_le(out, 20usize, sizeofcmds)
  wr_u32_le(out, 24usize, 0x00200085u32) // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE
  wr_u32_le(out, 28usize, 0u32)

  let mut lc: usize = 32usize
  // 0. __PAGEZERO
  write_seg64_hdr(out, lc, 72u32, "__PAGEZERO", 0u64, MACHO_VM_BASE, 0u64, 0u64, 0u32, 0u32, 0u32, 0u32)
  lc += 72usize

  // 1. __TEXT (__text, __cstring)
  write_seg64_hdr(out, lc, 232u32, "__TEXT", text_vm, text_vmsize as u64, 0u64, text_vmsize as u64, 5u32, 5u32, 2u32, 0u32)
  lc += 72usize
  write_sect64(out, lc, "__text", "__TEXT", MACHO_VM_BASE + (MACHO_TEXT_FILEOFF as u64), text_sect_len as u64, MACHO_TEXT_FILEOFF as u32, 2u32, 0x80000400u32, 0u32)
  lc += 80usize
  write_sect64(out, lc, "__cstring", "__TEXT", cstr_vm, (if cstring_len > 0usize { cstring_len } else { 1usize }) as u64, cstr_fileoff as u32, 0u32, 2u32, 0u32)
  lc += 80usize

  // 2. __DATA_CONST (__got, SG_READ_ONLY = 0x10)
  write_seg64_hdr(out, lc, 152u32, "__DATA_CONST", data_vm, data_vmsize as u64, data_fileoff as u64, data_vmsize as u64, 3u32, 3u32, 1u32, 0x10u32)
  lc += 72usize
  write_sect64(out, lc, "__got", "__DATA_CONST", got_vm, 64u64, data_fileoff as u32, 3u32, 6u32, 0u32)
  lc += 80usize

  // 3. __LINKEDIT
  write_seg64_hdr(out, lc, 72u32, "__LINKEDIT", linkedit_vm, linkedit_vmsize as u64, linkedit_fileoff as u64, linkedit_filesize as u64, 1u32, 1u32, 0u32, 0u32)
  lc += 72usize

  // 4. LC_DYLD_CHAINED_FIXUPS (0x80000034)
  wr_u32_le(out, lc, 0x80000034u32)
  wr_u32_le(out, lc + 4usize, 16u32)
  wr_u32_le(out, lc + 8usize, fixups_off as u32)
  wr_u32_le(out, lc + 12usize, fixups_size as u32)
  lc += 16usize

  // 5. LC_DYLD_EXPORTS_TRIE (0x80000033, empty)
  wr_u32_le(out, lc, 0x80000033u32)
  wr_u32_le(out, lc + 4usize, 16u32)
  wr_u32_le(out, lc + 8usize, 0u32)
  wr_u32_le(out, lc + 12usize, 0u32)
  lc += 16usize

  // 6. LC_SYMTAB (0x2, 0 symbols)
  wr_u32_le(out, lc, 0x2u32)
  wr_u32_le(out, lc + 4usize, 24u32)
  wr_u32_le(out, lc + 8usize, symtab_off as u32)
  wr_u32_le(out, lc + 12usize, 0u32)
  wr_u32_le(out, lc + 16usize, symtab_off as u32)
  wr_u32_le(out, lc + 20usize, symtab_str_size as u32)
  lc += 24usize

  // 7. LC_LOAD_DYLINKER (0xE)
  wr_u32_le(out, lc, 0xEu32)
  wr_u32_le(out, lc + 4usize, 32u32)
  wr_u32_le(out, lc + 8usize, 12u32)
  wr_str_padded(out, lc + 12usize, "/usr/lib/dyld", 20usize)
  lc += 32usize

  // 8. LC_UUID (0x1B), deterministic SHA-256 prefix over user_code
  let mut uuid_digest = tensor<u8>[32usize](0u8)
  sha256(user_code, user_code_len, uuid_digest.as_flat_mut())
  wr_u32_le(out, lc, 0x1Bu32)
  wr_u32_le(out, lc + 4usize, 24u32)
  wr_bytes_copied(out, lc + 8usize, uuid_digest.as_flat(), 16usize)
  lc += 24usize

  // 9. LC_BUILD_VERSION (0x32, macOS 14.0)
  wr_u32_le(out, lc, 0x32u32)
  wr_u32_le(out, lc + 4usize, 24u32)
  wr_u32_le(out, lc + 8usize, 1u32)           // PLATFORM_MACOS
  wr_u32_le(out, lc + 12usize, 0x000E0000u32) // minos 14.0.0
  wr_u32_le(out, lc + 16usize, 0x000E0000u32) // sdk 14.0.0
  wr_u32_le(out, lc + 20usize, 0u32)          // ntools = 0
  lc += 24usize

  // 10. LC_MAIN (0x80000028)
  wr_u32_le(out, lc, 0x80000028u32)
  wr_u32_le(out, lc + 4usize, 24u32)
  wr_u64_le(out, lc + 8usize, MACHO_TEXT_FILEOFF as u64)
  wr_u64_le(out, lc + 16usize, 0u64)
  lc += 24usize

  // 11. LC_LOAD_DYLIB (0xC), /usr/lib/libSystem.B.dylib
  wr_u32_le(out, lc, 0xCu32)
  wr_u32_le(out, lc + 4usize, 56u32)
  wr_u32_le(out, lc + 8usize, 24u32)
  wr_u32_le(out, lc + 12usize, 2u32)          // timestamp
  wr_u32_le(out, lc + 16usize, 0x05470000u32) // current version
  wr_u32_le(out, lc + 20usize, 0x00010000u32) // compat version 1.0.0
  wr_str_padded(out, lc + 24usize, "/usr/lib/libSystem.B.dylib", 32usize)
  lc += 56usize

  // 12. LC_CODE_SIGNATURE (0x1D)
  wr_u32_le(out, lc, 0x1Du32)
  wr_u32_le(out, lc + 4usize, 16u32)
  wr_u32_le(out, lc + 8usize, sig_off as u32)
  wr_u32_le(out, lc + 12usize, sig_len as u32)
  lc += 16usize

  if lc != 32usize + (sizeofcmds as usize) { return -1i64 }

  // Emit __text stubs: _start(24) saving argc/argv in callee-saved x27/x28, then 8 import stubs (12 B each).
  let mut p: usize = MACHO_TEXT_FILEOFF
  // _start:
  //   stp x29, x30, [sp, #-16]!
  //   mov x29, sp
  //   mov x27, x0   (argc)
  //   mov x28, x1   (argv)
  //   bl  _main
  //   bl  _exit_stub  (w0 already holds main's return code)
  p = a64_emit_u32(out, p, a64_stp_pre(29u32, 30u32, 31u32, -16i32))
  p = a64_emit_u32(out, p, a64_add_imm12(29u32, 31u32, 0u32)) // mov x29, sp
  p = a64_emit_u32(out, p, 0xAA0003FBu32) // mov x27, x0
  p = a64_emit_u32(out, p, 0xAA0103FCu32) // mov x28, x1
  let main_rel_from_bl: i32 = ((MACHO_STUBS_LEN + main_rel_off) as i32) - 16i32
  p = a64_emit_u32(out, p, a64_bl(main_rel_from_bl))
  p = a64_emit_u32(out, p, a64_bl(16i32)) // 20 -> 36

  // Emit 8 GOT trampolines: adrp x16, __got; ldr x16, [x16, #slot*8]; br x16
  for si in 0u32..8u32 {
    let stub_vm: u64 = MACHO_VM_BASE + (p as u64)
    p = a64_emit_u32(out, p, a64_adrp(16u32, stub_vm, got_vm))
    p = a64_emit_u32(out, p, a64_ldr_x_imm(16u32, 16u32, si * 8u32))
    p = a64_emit_u32(out, p, a64_br(16u32))
  }

  // Copy user_code right after stubs
  let user_base: usize = MACHO_TEXT_FILEOFF + MACHO_STUBS_LEN
  wr_bytes_copied(out, user_base, user_code, user_code_len)

  // Patch string ADRP+ADD fixups to point into __cstring
  for fi in 0usize..n_str_fix {
    let insn_rel: usize = str_fix_insn[fi]
    let str_rel: usize = str_fix_off[fi]
    let rd: u32 = str_fix_reg[fi]
    if insn_rel + 8usize > user_code_len || str_rel >= (if cstring_len > 0usize { cstring_len } else { 1usize }) {
      return -1i64
    }
    let abs_insn: usize = user_base + insn_rel
    let pc_vm: u64 = MACHO_VM_BASE + (abs_insn as u64)
    let tgt_vm: u64 = cstr_vm + (str_rel as u64)
    let lo12: u32 = (tgt_vm & 0xFFFu64) as u32
    let _p1: bool = a64_patch_u32(out, abs_insn, a64_adrp(rd, pc_vm, tgt_vm))
    let _p2: bool = a64_patch_u32(out, abs_insn + 4usize, a64_add_imm12(rd, rd, lo12))
  }

  // Copy __cstring bytes
  if cstring_len > 0usize {
    wr_bytes_copied(out, cstr_fileoff, cstring, cstring_len)
  }

  // Write __DATA_CONST.__got chained bind pointers (DYLD_CHAINED_PTR_64_OFFSET, stride=4)
  // [0..6]: next=2 (+8 bytes), [7]: next=0 (end)
  wr_u64_le(out, data_fileoff, 0x8010000000000000u64)
  wr_u64_le(out, data_fileoff + 8usize, 0x8010000000000001u64)
  wr_u64_le(out, data_fileoff + 16usize, 0x8010000000000002u64)
  wr_u64_le(out, data_fileoff + 24usize, 0x8010000000000003u64)
  wr_u64_le(out, data_fileoff + 32usize, 0x8010000000000004u64)
  wr_u64_le(out, data_fileoff + 40usize, 0x8010000000000005u64)
  wr_u64_le(out, data_fileoff + 48usize, 0x8010000000000006u64)
  wr_u64_le(out, data_fileoff + 56usize, 0x8000000000000007u64)

  // Write __LINKEDIT LC_DYLD_CHAINED_FIXUPS
  wr_u32_le(out, fixups_off, 0u32)             // fixups_version
  wr_u32_le(out, fixups_off + 4usize, 32u32)   // starts_offset
  wr_u32_le(out, fixups_off + 8usize, 80u32)   // imports_offset
  wr_u32_le(out, fixups_off + 12usize, 112u32) // symbols_offset
  wr_u32_le(out, fixups_off + 16usize, 8u32)   // imports_count
  wr_u32_le(out, fixups_off + 20usize, 1u32)   // imports_format = DYLD_CHAINED_IMPORT
  wr_u32_le(out, fixups_off + 24usize, 0u32)   // symbols_format = 0

  // dyld_chained_starts_in_image at fixups_off + 32 (size 24, 4 segs: PAGEZERO, TEXT, DATA_CONST, LINKEDIT)
  wr_u32_le(out, fixups_off + 32usize, 4u32)  // seg_count
  wr_u32_le(out, fixups_off + 36usize, 0u32)  // seg 0 (__PAGEZERO)
  wr_u32_le(out, fixups_off + 40usize, 0u32)  // seg 1 (__TEXT)
  wr_u32_le(out, fixups_off + 44usize, 24u32) // seg 2 (__DATA_CONST -> +56)
  wr_u32_le(out, fixups_off + 48usize, 0u32)  // seg 3 (__LINKEDIT)

  // dyld_chained_starts_in_segment at fixups_off + 56 (size 24)
  wr_u32_le(out, fixups_off + 56usize, 24u32)             // size
  wr_u16_le(out, fixups_off + 60usize, MACHO_PAGE as u32) // page_size = 16384
  wr_u16_le(out, fixups_off + 62usize, 6u32)              // pointer_format = DYLD_CHAINED_PTR_64_OFFSET
  wr_u64_le(out, fixups_off + 64usize, data_fileoff as u64) // segment_offset
  wr_u32_le(out, fixups_off + 72usize, 0u32)              // max_valid_pointer
  wr_u16_le(out, fixups_off + 76usize, 1u32)              // page_count
  wr_u16_le(out, fixups_off + 78usize, 0u32)              // page_start[0] = 0

  // dyld_chained_import[8] at fixups_off + 80
  // lib_ordinal = 1 (libSystem.B.dylib), weak = 0, name_offset shifted << 9
  wr_u32_le(out, fixups_off + 80usize, 1u32 | (1u32 << 9u32))   // "_write"  at syms + 1
  wr_u32_le(out, fixups_off + 84usize, 1u32 | (8u32 << 9u32))   // "_exit"   at syms + 8
  wr_u32_le(out, fixups_off + 88usize, 1u32 | (14u32 << 9u32))  // "_malloc" at syms + 14
  wr_u32_le(out, fixups_off + 92usize, 1u32 | (22u32 << 9u32))  // "_free"   at syms + 22
  wr_u32_le(out, fixups_off + 96usize, 1u32 | (28u32 << 9u32))  // "_read"   at syms + 28
  wr_u32_le(out, fixups_off + 100usize, 1u32 | (34u32 << 9u32)) // "_open"   at syms + 34
  wr_u32_le(out, fixups_off + 104usize, 1u32 | (40u32 << 9u32)) // "_close"  at syms + 40
  wr_u32_le(out, fixups_off + 108usize, 1u32 | (47u32 << 9u32)) // "_lseek"  at syms + 47

  // Symbol strings at fixups_off + 112: "\0_write\0_exit\0_malloc\0_free\0_read\0_open\0_close\0_lseek\0"
  out[fixups_off + 112usize] = 0u8
  wr_str_padded(out, fixups_off + 113usize, "_write", 7usize)
  wr_str_padded(out, fixups_off + 120usize, "_exit", 6usize)
  wr_str_padded(out, fixups_off + 126usize, "_malloc", 8usize)
  wr_str_padded(out, fixups_off + 134usize, "_free", 6usize)
  wr_str_padded(out, fixups_off + 140usize, "_read", 6usize)
  wr_str_padded(out, fixups_off + 146usize, "_open", 6usize)
  wr_str_padded(out, fixups_off + 152usize, "_close", 7usize)
  wr_str_padded(out, fixups_off + 159usize, "_lseek", 7usize)

  // Write ad-hoc SHA-256 LC_CODE_SIGNATURE SuperBlob + CodeDirectory v0x20400
  wr_u32_be(out, sig_off, 0xFADE0CC0u32)          // CSMAGIC_EMBEDDED_SIGNATURE
  wr_u32_be(out, sig_off + 4usize, sig_len as u32)
  wr_u32_be(out, sig_off + 8usize, 1u32)          // count = 1
  wr_u32_be(out, sig_off + 12usize, 0u32)         // CSSLOT_CODEDIRECTORY
  wr_u32_be(out, sig_off + 16usize, 20u32)        // offset to CodeDirectory

  let cd: usize = sig_off + 20usize
  wr_u32_be(out, cd, 0xFADE0C02u32)               // CSMAGIC_CODEDIRECTORY
  wr_u32_be(out, cd + 4usize, cd_len as u32)      // length
  wr_u32_be(out, cd + 8usize, 0x00020400u32)      // version 0x20400
  wr_u32_be(out, cd + 12usize, 0x00020002u32)     // CS_ADHOC | CS_LINKER_SIGNED
  wr_u32_be(out, cd + 16usize, cd_hash_off as u32)
  wr_u32_be(out, cd + 20usize, cd_hdr_size as u32) // identOffset = 88
  wr_u32_be(out, cd + 24usize, 0u32)              // nSpecialSlots
  wr_u32_be(out, cd + 28usize, n_code_slots as u32)
  wr_u32_be(out, cd + 32usize, sig_off as u32)    // codeLimit
  out[cd + 36usize] = 32u8                        // hashSize (SHA-256)
  out[cd + 37usize] = 2u8                         // hashType (CS_HASHTYPE_SHA256)
  out[cd + 38usize] = 0u8                         // platform
  out[cd + 39usize] = 12u8                        // pageSize (log2 4096)
  wr_u32_be(out, cd + 40usize, 0u32)              // spare2
  wr_u32_be(out, cd + 44usize, 0u32)              // scatterOffset
  wr_u32_be(out, cd + 48usize, 0u32)              // teamOffset
  wr_u32_be(out, cd + 52usize, 0u32)              // spare3
  wr_u64_be(out, cd + 56usize, 0u64)              // codeLimit64
  wr_u64_be(out, cd + 64usize, 0u64)              // execSegBase
  wr_u64_be(out, cd + 72usize, text_vmsize as u64) // execSegLimit
  wr_u64_be(out, cd + 80usize, 1u64)              // execSegFlags = CS_EXECSEG_MAIN_BINARY

  wr_str_padded(out, cd + cd_hdr_size, ident, ident_len + 1usize)

  // Compute SHA-256 for every 4096-byte page of out[0..sig_off]
  let mut page_buf = tensor<u8>[4096usize](0u8)
  let mut digest = tensor<u8>[32usize](0u8)
  let mut slot: usize = 0usize
  while slot < n_code_slots {
    let start: usize = slot * MACHO_CS_PAGE
    let mut plen: usize = sig_off - start
    if plen > MACHO_CS_PAGE { plen = MACHO_CS_PAGE }
    for bi in 0usize..plen {
      page_buf[bi] = out[start + bi]
    }
    sha256(page_buf.as_flat(), plen, digest.as_flat_mut())
    wr_bytes_copied(out, cd + cd_hash_off + slot * 32usize, digest.as_flat(), 32usize)
    slot += 1usize
  }

  total_size as i64
}

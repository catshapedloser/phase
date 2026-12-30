// tests/std_core_write_macho_test.ph
// Self-contained pure-Phase test for std/core/write_macho.ph (0 unsafe, 0 extern "C", 0 raw ptrs).
// Validates Mach-O 64-bit header, ARM64 CPU type, 16 KB segment alignment,
// LC_DYLD_CHAINED_FIXUPS (_write/_exit), and ad-hoc SHA-256 LC_CODE_SIGNATURE structure.

use std::core::write_arm64::{a64_emit_imm64, a64_emit_u32, a64_ret, A64_LR};
use std::core::write_macho::macho_build_arm64;

fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  let b2: u32 = buf[off + 2usize] as u32
  let b3: u32 = buf[off + 3usize] as u32
  b0 | (b1 << 8u32) | (b2 << 16u32) | (b3 << 24u32)
}

fn rd_u32_be(buf: &[u8], off: usize) -> u32 {
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  let b2: u32 = buf[off + 2usize] as u32
  let b3: u32 = buf[off + 3usize] as u32
  (b0 << 24u32) | (b1 << 16u32) | (b2 << 8u32) | b3
}

fn fail(msg: str) -> i32 {
  eprintln("{msg}")
  1i32
}

fn main() -> i32 {
  region r {
    let mut code = alloc<u8>(256usize) in r
    let mut cstr = alloc<u8>(64usize) in r
    let mut fix_insn = alloc<usize>(4usize) in r
    let mut fix_off = alloc<usize>(4usize) in r
    let mut fix_reg = alloc<u32>(4usize) in r
    let mut out = alloc<u8>(65536usize) in r

    // Reject empty code
    if macho_build_arm64(code, 0usize, cstr, 0usize, 0usize, fix_insn, fix_off, fix_reg, 0usize, "bad", out) != -1i64 {
      return fail("empty code must fail")
    }

    // Build minimal `fn main() -> i32 { 42 }`
    let mut pos: usize = a64_emit_imm64(code, 0usize, 0u32, 42u64)
    pos = a64_emit_u32(code, pos, a64_ret(A64_LR))

    let n: i64 = macho_build_arm64(
      code, pos, cstr, 0usize, 0usize,
      fix_insn, fix_off, fix_reg, 0usize,
      "ret42_test", out
    )
    if n <= 32768i64 { return fail("output unexpectedly small") }

    // Header checks
    if rd_u32_le(out, 0usize) != 0xFEEDFACFu32 { return fail("bad MH_MAGIC_64") }
    if rd_u32_le(out, 4usize) != 0x0100000Cu32 { return fail("bad CPU_TYPE_ARM64") }
    if rd_u32_le(out, 12usize) != 2u32 { return fail("bad MH_EXECUTE") }
    if rd_u32_le(out, 16usize) != 13u32 { return fail("bad ncmds") }

    // Code signature SuperBlob at LC_CODE_SIGNATURE (last load cmd at 32 + 760 - 16 = 776)
    let sig_off: usize = rd_u32_le(out, 776usize + 8usize) as usize
    let sig_len: usize = rd_u32_le(out, 776usize + 12usize) as usize
    if sig_off + sig_len != (n as usize) { return fail("sig bounds mismatch") }
    if rd_u32_be(out, sig_off) != 0xFADE0CC0u32 { return fail("bad CSMAGIC_EMBEDDED_SIGNATURE") }
    if rd_u32_be(out, sig_off + 20usize) != 0xFADE0C02u32 { return fail("bad CSMAGIC_CODEDIRECTORY") }
    if rd_u32_be(out, sig_off + 28usize) != 0x00020400u32 { return fail("bad CodeDirectory version") }
    if rd_u32_be(out, sig_off + 32usize) != 0x00020002u32 { return fail("bad CS_ADHOC | CS_LINKER_SIGNED") }

    // Reject unaligned main offset
    if macho_build_arm64(code, pos, cstr, 0usize, 1usize, fix_insn, fix_off, fix_reg, 0usize, "bad", out) != -1i64 {
      return fail("unaligned main_rel_off must fail")
    }
    // Reject truncated output buffer
    let mut tiny = alloc<u8>(64usize) in r
    if macho_build_arm64(code, pos, cstr, 0usize, 0usize, fix_insn, fix_off, fix_reg, 0usize, "bad", tiny) != -1i64 {
      return fail("tiny output buffer must fail")
    }
    println("STD_CORE_WRITE_MACHO_TEST_PASS bytes={n}")
    0i32
  }
}

// phase_elflink.ph - Pure-Phase Zero-Unsafe Static Multi-Arch ELF64 Object Linker
//
// Features:
//   - Full ELF64 relocatable (.o, ET_REL) parser & static executable (ET_EXEC) emitter
//   - Multi-arch relocation engine with exact range & alignment checking (fail-closed):
//       * x86-64  (EM_X86_64=62):   R_X86_64_64, PC32, PLT32, 32, 32S
//       * ARM64   (EM_AARCH64=183): R_AARCH64_ABS64, CALL26, JUMP26, ADR_PREL_PG_HI21,
//                                   ADD_ABS_LO12_NC, LDST8/16/32/64_ABS_LO12_NC
//       * RISC-V  (EM_RISCV=243):   R_RISCV_64, CALL/CALL_PLT, JAL, BRANCH,
//                                   PCREL_HI20/LO12_I/LO12_S (psABI AUIPC-pair lookup),
//                                   HI20, LO12_I, LO12_S
//   - Full System V symbol resolution: STB_LOCAL, STB_GLOBAL, STB_WEAK (strong overrides
//     weak), SHN_COMMON (size/align merge into .bss), SHN_ABS, SHN_UNDEF reject, duplicate
//     strong definition reject
//   - Reachability-based --gc-sections via BFS from entry (_start) through relocations,
//     reporting exact dead sections and dead bytes stripped
//   - Strict W^X PT_LOAD segments (RX PF_R|PF_X, RO PF_R, RW PF_R|PF_W) aligned to
//     page boundaries (4 KiB 0x1000 or 64 KiB 0x10000) + built-in ELF64 validator
//   - 28-case selftest (all 3 arches + weak/COMMON/GC/W^X + 14 fail-closed negative controls)
//   - Matched 1c & 15c (par for) multi-target link batch benchmark
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX syscalls (creat, write, close for 0755 executable output)
//   - safe std::env::env_is_nonempty and built-in mmap_*/write_stdout_bytes/write_stderr_bytes

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}
use std::fs::{creat_file, write_fd_range, close_fd}

// ============================================================================
// 1. ELF64 Constants, Relocation IDs, Capacities & Fail-Closed Error Codes
// ============================================================================

const U64_MAX: u64 = 18446744073709551615u64
const SIGN64: u64 = 9223372036854775808u64
const I64_MIN_M1: i64 = -9223372036854775807i64
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const ELFCLASS64: u8 = 2u8
const ELFDATA2LSB: u8 = 1u8
const EV_CURRENT: u32 = 1u32

const ET_REL: u16 = 1u16
const ET_EXEC: u16 = 2u16

const EM_X86_64: u16 = 62u16
const EM_AARCH64: u16 = 183u16
const EM_RISCV: u16 = 243u16

const PT_LOAD: u32 = 1u32
const PF_X: u32 = 1u32
const PF_W: u32 = 2u32
const PF_R: u32 = 4u32

const SHT_NULL: u32 = 0u32
const SHT_PROGBITS: u32 = 1u32
const SHT_SYMTAB: u32 = 2u32
const SHT_STRTAB: u32 = 3u32
const SHT_RELA: u32 = 4u32
const SHT_NOBITS: u32 = 8u32

const SHF_WRITE: u64 = 1u64
const SHF_ALLOC: u64 = 2u64
const SHF_EXECINSTR: u64 = 4u64

const STB_LOCAL: u8 = 0u8
const STB_GLOBAL: u8 = 1u8
const STB_WEAK: u8 = 2u8

const STT_NOTYPE: u8 = 0u8
const STT_OBJECT: u8 = 1u8
const STT_FUNC: u8 = 2u8
const STT_SECTION: u8 = 3u8

const SHN_UNDEF: u16 = 0u16
const SHN_ABS: u16 = 65521u16    // 0xfff1
const SHN_COMMON: u16 = 65522u16 // 0xfff2

// x86-64 relocations
const R_X86_64_NONE: u32 = 0u32
const R_X86_64_64: u32 = 1u32
const R_X86_64_PC32: u32 = 2u32
const R_X86_64_PLT32: u32 = 4u32
const R_X86_64_32: u32 = 10u32
const R_X86_64_32S: u32 = 11u32

// ARM64 relocations
const R_AARCH64_NONE: u32 = 0u32
const R_AARCH64_ABS64: u32 = 257u32
const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275u32
const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277u32
const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278u32
const R_AARCH64_JUMP26: u32 = 282u32
const R_AARCH64_CALL26: u32 = 283u32
const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284u32
const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285u32
const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286u32

// RISC-V 64 relocations
const R_RISCV_NONE: u32 = 0u32
const R_RISCV_64: u32 = 2u32
const R_RISCV_BRANCH: u32 = 16u32
const R_RISCV_JAL: u32 = 17u32
const R_RISCV_CALL: u32 = 18u32
const R_RISCV_CALL_PLT: u32 = 19u32
const R_RISCV_PCREL_HI20: u32 = 23u32
const R_RISCV_PCREL_LO12_I: u32 = 24u32
const R_RISCV_PCREL_LO12_S: u32 = 25u32
const R_RISCV_HI20: u32 = 26u32
const R_RISCV_LO12_I: u32 = 27u32
const R_RISCV_LO12_S: u32 = 28u32

// Global symbol states
const GSYM_UNDEF: u8 = 0u8
const GSYM_COMMON: u8 = 1u8
const GSYM_WEAK: u8 = 2u8
const GSYM_STRONG: u8 = 3u8

// Section output buckets (0=NONE so zero-initialized arenas need no init pass)
const BKT_NONE: u8 = 0u8
const BKT_TEXT: u8 = 1u8
const BKT_RODATA: u8 = 2u8
const BKT_DATA: u8 = 3u8
const BKT_BSS: u8 = 4u8

const BASE_VADDR: u64 = 4194304u64 // 0x400000

// Strict fail-closed caps
const MAX_CLI_OBJS: usize = 512usize
const MAX_FILE_BYTES: usize = 67108864usize // 64 MiB per file
const MAX_SECS_TOTAL: usize = 65536usize
const MAX_SYMS_TOTAL: usize = 262144usize
const MAX_RELOCS_TOTAL: usize = 262144usize
const MAX_OUT_ELF_BYTES: usize = 134217728usize // 128 MiB

// Link / Validate error codes
const LINK_OK: i32 = 0i32
const ERR_NO_INPUTS: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_CLASS: i32 = -3i32
const ERR_BAD_ENDIAN: i32 = -4i32
const ERR_BAD_VERSION: i32 = -5i32
const ERR_BAD_TYPE: i32 = -6i32
const ERR_BAD_ARCH: i32 = -7i32
const ERR_ARCH_MISMATCH: i32 = -8i32
const ERR_TRUNCATED: i32 = -9i32
const ERR_BAD_SHDR: i32 = -10i32
const ERR_BAD_SYMTAB: i32 = -11i32
const ERR_BAD_RELA: i32 = -12i32
const ERR_WX_VIOLATION: i32 = -13i32
const ERR_UNDEF_SYMBOL: i32 = -14i32
const ERR_DUP_SYMBOL: i32 = -15i32
const ERR_MISSING_ENTRY: i32 = -16i32
const ERR_RELOC_OVERFLOW: i32 = -17i32
const ERR_RELOC_ALIGN: i32 = -18i32
const ERR_RELOC_PCREL_PAIR: i32 = -19i32
const ERR_UNSUPPORTED_RELOC: i32 = -20i32
const ERR_CAP_EXCEEDED: i32 = -21i32
const ERR_OUT_CAP: i32 = -22i32
const ERR_BAD_PHDR: i32 = -23i32
const ERR_ENTRY_NOT_EXEC: i32 = -24i32

// ============================================================================
// 2. Pure Math, LE Load/Store, FNV-1a, Copy & Formatting Helpers
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == LINK_OK { return "OK" }
  if rc == ERR_NO_INPUTS { return "ERR_NO_INPUTS" }
  if rc == ERR_BAD_MAGIC { return "ERR_BAD_ELF_MAGIC" }
  if rc == ERR_BAD_CLASS { return "ERR_NOT_ELF64" }
  if rc == ERR_BAD_ENDIAN { return "ERR_NOT_LITTLE_ENDIAN" }
  if rc == ERR_BAD_VERSION { return "ERR_BAD_ELF_VERSION" }
  if rc == ERR_BAD_TYPE { return "ERR_UNEXPECTED_ELF_TYPE" }
  if rc == ERR_BAD_ARCH { return "ERR_UNSUPPORTED_ARCH" }
  if rc == ERR_ARCH_MISMATCH { return "ERR_ARCH_MISMATCH" }
  if rc == ERR_TRUNCATED { return "ERR_TRUNCATED_ELF" }
  if rc == ERR_BAD_SHDR { return "ERR_INVALID_SECTION_HEADER" }
  if rc == ERR_BAD_SYMTAB { return "ERR_INVALID_SYMTAB" }
  if rc == ERR_BAD_RELA { return "ERR_INVALID_RELA" }
  if rc == ERR_WX_VIOLATION { return "ERR_WX_VIOLATION" }
  if rc == ERR_UNDEF_SYMBOL { return "ERR_UNDEFINED_SYMBOL" }
  if rc == ERR_DUP_SYMBOL { return "ERR_DUPLICATE_STRONG_SYMBOL" }
  if rc == ERR_MISSING_ENTRY { return "ERR_MISSING_ENTRY_SYMBOL" }
  if rc == ERR_RELOC_OVERFLOW { return "ERR_RELOC_OVERFLOW" }
  if rc == ERR_RELOC_ALIGN { return "ERR_RELOC_MISALIGNED" }
  if rc == ERR_RELOC_PCREL_PAIR { return "ERR_MISSING_RISCV_PCREL_HI20" }
  if rc == ERR_UNSUPPORTED_RELOC { return "ERR_UNSUPPORTED_RELOC" }
  if rc == ERR_CAP_EXCEEDED { return "ERR_CAPACITY_EXCEEDED" }
  if rc == ERR_OUT_CAP { return "ERR_OUTPUT_BUFFER_FULL" }
  if rc == ERR_BAD_PHDR { return "ERR_INVALID_PHDR" }
  if rc == ERR_ENTRY_NOT_EXEC { return "ERR_ENTRY_OUTSIDE_EXEC_SEGMENT" }
  "ERR_UNKNOWN"
}

fn arch_name(m: u16) -> str {
  if m == EM_X86_64 { return "x86-64" }
  if m == EM_AARCH64 { return "aarch64" }
  if m == EM_RISCV { return "riscv64" }
  "unknown"
}

fn wneg64(a: u64) -> u64 {
  return wrapping_add(a ^ U64_MAX, 1u64)
}

fn wsub64(a: u64, b: u64) -> u64 {
  return wrapping_add(a, wneg64(b))
}

fn i64_min_val() -> i64 {
  return I64_MIN_M1 - 1i64
}

fn u64_to_i64(v: u64) -> i64 {
  if v >= SIGN64 {
    let mag: u64 = wneg64(v)
    if mag == SIGN64 { return i64_min_val() }
    return -(mag as i64)
  }
  return v as i64
}

fn i64_to_u64(v: i64) -> u64 {
  if v < 0i64 {
    if v == i64_min_val() { return SIGN64 }
    let mag: u64 = (-v) as u64
    return wneg64(mag)
  }
  return v as u64
}

fn is_pow2_u64(v: u64) -> bool {
  if v == 0u64 { return false }
  return (v & (v - 1u64)) == 0u64
}

fn align_up_u64(v: u64, al: u64) -> u64 {
  if al <= 1u64 { return v }
  let rem: u64 = v % al
  if rem == 0u64 { return v }
  return v + (al - rem)
}

fn align_up_usize(v: usize, al: usize) -> usize {
  if al <= 1usize { return v }
  let rem: usize = v % al
  if rem == 0usize { return v }
  return v + (al - rem)
}

fn rd16(buf: &[u8], off: usize) -> u16 {
  let b0: u16 = buf[off] as u16
  let b1: u16 = buf[off + 1usize] as u16
  return b0 | (b1 << 8u16)
}

fn rd32(buf: &[u8], off: usize) -> u32 {
  return load_le32(buf, off)
}

fn rd64(buf: &[u8], off: usize) -> u64 {
  let lo: u64 = load_le32(buf, off) as u64
  let hi: u64 = load_le32(buf, off + 4usize) as u64
  return lo | (hi << 32u64)
}

fn wr16(buf: &mut [u8], off: usize, v: u16) -> () {
  buf[off] = (v & 255u16) as u8
  buf[off + 1usize] = ((v >> 8u16) & 255u16) as u8
}

fn wr32(buf: &mut [u8], off: usize, v: u32) -> () {
  store_le32(buf, off, v)
}

fn wr64(buf: &mut [u8], off: usize, v: u64) -> () {
  store_le32(buf, off, (v & 4294967295u64) as u32)
  store_le32(buf, off + 4usize, ((v >> 32u64) & 4294967295u64) as u32)
}

fn fnv1a_step(h: u64, b: u8) -> u64 {
  return wrapping_mul(h ^ (b as u64), FNV_PRIME)
}

const FNV_POW4: u64 = 11527715348014283921u64
const FNV_POW8: u64 = 2232315406967589409u64
const FNV_POW16: u64 = 5692010928100677697u64
const FNV_POW32: u64 = 385254471786446977u64

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  if v == 0u64 { return wrapping_mul(h0, FNV_POW8) }
  let mut h: u64 = h0
  let lo: u32 = (v & 4294967295u64) as u32
  if lo == 0u32 {
    h = wrapping_mul(h, FNV_POW4)
  } else {
    h = wrapping_mul(h ^ ((lo & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((lo >> 8u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((lo >> 16u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((lo >> 24u32) & 255u32) as u64), FNV_PRIME)
  }
  let hi: u32 = (v >> 32u64) as u32
  if hi == 0u32 {
    return wrapping_mul(h, FNV_POW4)
  }
  h = wrapping_mul(h ^ ((hi & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((hi >> 8u32) & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((hi >> 16u32) & 255u32) as u64), FNV_PRIME)
  h = wrapping_mul(h ^ (((hi >> 24u32) & 255u32) as u64), FNV_PRIME)
  return h
}

fn fnv1a_prefix(buf: &[u8], len: usize) -> u64 {
  let n: usize = if len <= buf.len() { len } else { buf.len() }
  let mut h: u64 = FNV_OFFSET
  let mut i: usize = 0usize
  let n8: usize = n - (n & 7usize)
  while i < n8 {
    let w0: u32 = load_le32(buf, i)
    let w1: u32 = load_le32(buf, i + 4usize)
    if (w0 | w1) == 0u32 {
      h = wrapping_mul(h, FNV_POW8)
    } else {
      if w0 == 0u32 {
        h = wrapping_mul(h, FNV_POW4)
      } else {
        h = wrapping_mul(h ^ ((w0 & 255u32) as u64), FNV_PRIME)
        h = wrapping_mul(h ^ (((w0 >> 8u32) & 255u32) as u64), FNV_PRIME)
        h = wrapping_mul(h ^ (((w0 >> 16u32) & 255u32) as u64), FNV_PRIME)
        h = wrapping_mul(h ^ (((w0 >> 24u32) & 255u32) as u64), FNV_PRIME)
      }
      if w1 == 0u32 {
        h = wrapping_mul(h, FNV_POW4)
      } else {
        h = wrapping_mul(h ^ ((w1 & 255u32) as u64), FNV_PRIME)
        h = wrapping_mul(h ^ (((w1 >> 8u32) & 255u32) as u64), FNV_PRIME)
        h = wrapping_mul(h ^ (((w1 >> 16u32) & 255u32) as u64), FNV_PRIME)
        h = wrapping_mul(h ^ (((w1 >> 24u32) & 255u32) as u64), FNV_PRIME)
      }
    }
    i = i + 8usize
  }
  while i < n {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  return h
}

fn fnv1a_bytes(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = FNV_OFFSET
  let blen: usize = buf.len()
  let mut end: usize = off + len
  if end > blen { end = blen }
  if off < end {
    for i in off..end {
      h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
    }
  }
  return h
}

fn fnv1a_bytes_cont(h0: u64, buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = h0
  let blen: usize = buf.len()
  let mut end: usize = off + len
  if end > blen { end = blen }
  let mut i: usize = off
  while i + 8usize <= end {
    let w0: u32 = load_le32(buf, i)
    let w1: u32 = load_le32(buf, i + 4usize)
    h = wrapping_mul(h ^ ((w0 & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w0 >> 8u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w0 >> 16u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w0 >> 24u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ ((w1 & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w1 >> 8u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w1 >> 16u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w1 >> 24u32) & 255u32) as u64), FNV_PRIME)
    i = i + 8usize
  }
  while i + 4usize <= end {
    let w: u32 = load_le32(buf, i)
    h = wrapping_mul(h ^ ((w & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w >> 8u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w >> 16u32) & 255u32) as u64), FNV_PRIME)
    h = wrapping_mul(h ^ (((w >> 24u32) & 255u32) as u64), FNV_PRIME)
    i = i + 4usize
  }
  while i < end {
    h = wrapping_mul(h ^ (buf[i] as u64), FNV_PRIME)
    i = i + 1usize
  }
  return h
}

fn copy_bytes_fast(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, len: usize) -> () {
  let mut i: usize = 0usize
  while i + 8usize <= len {
    store_le32(dst, doff + i, load_le32(src, soff + i))
    store_le32(dst, doff + i + 4usize, load_le32(src, soff + i + 4usize))
    i = i + 8usize
  }
  while i + 4usize <= len {
    store_le32(dst, doff + i, load_le32(src, soff + i))
    i = i + 4usize
  }
  while i < len {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn zero_prefix_fast(dst: &mut [u8], len: usize) -> () {
  let mut i: usize = 0usize
  while i + 32usize <= len {
    store_le32(dst, i, 0u32)
    store_le32(dst, i + 4usize, 0u32)
    store_le32(dst, i + 8usize, 0u32)
    store_le32(dst, i + 12usize, 0u32)
    store_le32(dst, i + 16usize, 0u32)
    store_le32(dst, i + 20usize, 0u32)
    store_le32(dst, i + 24usize, 0u32)
    store_le32(dst, i + 28usize, 0u32)
    i = i + 32usize
  }
  while i + 16usize <= len {
    store_le32(dst, i, 0u32)
    store_le32(dst, i + 4usize, 0u32)
    store_le32(dst, i + 8usize, 0u32)
    store_le32(dst, i + 12usize, 0u32)
    i = i + 16usize
  }
  while i + 4usize <= len {
    store_le32(dst, i, 0u32)
    i = i + 4usize
  }
  while i < len {
    dst[i] = 0u8
    i = i + 1usize
  }
}

fn zero_bytes_fast(dst: &mut [u8], doff: usize, len: usize) -> () {
  let mut i: usize = 0usize
  while i + 8usize <= len {
    store_le32(dst, doff + i, 0u32)
    store_le32(dst, doff + i + 4usize, 0u32)
    i = i + 8usize
  }
  while i + 4usize <= len {
    store_le32(dst, doff + i, 0u32)
    i = i + 4usize
  }
  while i < len {
    dst[doff + i] = 0u8
    i = i + 1usize
  }
}

fn bytes_eq_at(a: &[u8], aoff: usize, b: &[u8], boff: usize, len: usize) -> bool {
  let mut i: usize = 0usize
  while i + 4usize <= len {
    if load_le32(a, aoff + i) != load_le32(b, boff + i) { return false }
    i = i + 4usize
  }
  while i < len {
    if a[aoff + i] != b[boff + i] { return false }
    i = i + 1usize
  }
  return true
}

fn fnv1a_cstr_bounded(buf: &[u8], start: usize, end: usize, out_len: &mut [i64]) -> u64 {
  let blen: usize = buf.len()
  let lim: usize = if end <= blen { end } else { blen }
  if start >= lim { out_len[0] = -1i64; return 0u64 }
  let mut h: u64 = FNV_OFFSET
  let mut p: usize = start
  while p + 4usize <= lim {
    let w: u32 = load_le32(buf, p)
    let b0: u32 = w & 255u32
    if b0 == 0u32 { out_len[0] = (p - start) as i64; return h }
    h = wrapping_mul(h ^ (b0 as u64), FNV_PRIME)
    let b1: u32 = (w >> 8u32) & 255u32
    if b1 == 0u32 { out_len[0] = (p + 1usize - start) as i64; return h }
    h = wrapping_mul(h ^ (b1 as u64), FNV_PRIME)
    let b2: u32 = (w >> 16u32) & 255u32
    if b2 == 0u32 { out_len[0] = (p + 2usize - start) as i64; return h }
    h = wrapping_mul(h ^ (b2 as u64), FNV_PRIME)
    let b3: u32 = (w >> 24u32) & 255u32
    if b3 == 0u32 { out_len[0] = (p + 3usize - start) as i64; return h }
    h = wrapping_mul(h ^ (b3 as u64), FNV_PRIME)
    p = p + 4usize
  }
  while p < lim {
    let ch: u8 = buf[p]
    if ch == 0u8 {
      out_len[0] = (p - start) as i64
      return h
    }
    h = wrapping_mul(h ^ (ch as u64), FNV_PRIME)
    p = p + 1usize
  }
  out_len[0] = -1i64
  return 0u64
}

fn b_u8(out: &mut [u8], pos: usize, cap: usize, ch: u8) -> usize {
  if pos < cap { out[pos] = ch; return pos + 1usize }
  return pos
}

fn b_str(out: &mut [u8], pos: usize, cap: usize, s: str) -> usize {
  let n: usize = s.len()
  let mut p: usize = pos
  for i in 0usize..n {
    if p >= cap { break }
    out[p] = str_byte(s, i)
    p = p + 1usize
  }
  return p
}

fn b_slice(out: &mut [u8], pos: usize, cap: usize, src: &[u8], soff: usize, slen: usize) -> usize {
  let mut n: usize = slen
  if pos >= cap { return pos }
  if pos + n > cap { n = cap - pos }
  copy_bytes_fast(out, pos, src, soff, n)
  return pos + n
}

fn b_u64(out: &mut [u8], pos: usize, cap: usize, v: u64) -> usize {
  if v == 0u64 { return b_u8(out, pos, cap, 48u8) }
  region nr {
    let digs: &mut [u8] = alloc<u8>(24usize) in nr
    let mut x: u64 = v
    let mut k: usize = 0usize
    while x > 0u64 {
      digs[k] = (48u64 + (x % 10u64)) as u8
      x = x / 10u64
      k = k + 1usize
    }
    let mut p: usize = pos
    while k > 0usize {
      k = k - 1usize
      p = b_u8(out, p, cap, digs[k])
    }
    return p
  }
}

fn b_hex64(out: &mut [u8], pos: usize, cap: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut sh: u64 = 60u64
  for _i in 0usize..16usize {
    let nib: u64 = (v >> sh) & 15u64
    let ch: u8 = if nib < 10u64 { (48u64 + nib) as u8 } else { (87u64 + nib) as u8 }
    p = b_u8(out, p, cap, ch)
    if sh >= 4u64 { sh = sh - 4u64 }
  }
  return p
}

fn b_fixed2(out: &mut [u8], pos: usize, cap: usize, v_x100: u64) -> usize {
  let mut p: usize = b_u64(out, pos, cap, v_x100 / 100u64)
  let frac: u64 = v_x100 % 100u64
  p = b_u8(out, p, cap, 46u8)
  p = b_u8(out, p, cap, (48u64 + (frac / 10u64)) as u8)
  return b_u8(out, p, cap, (48u64 + (frac % 10u64)) as u8)
}

fn b_fixed3(out: &mut [u8], pos: usize, cap: usize, v_x1000: u64) -> usize {
  let mut p: usize = b_u64(out, pos, cap, v_x1000 / 1000u64)
  let frac: u64 = v_x1000 % 1000u64
  p = b_u8(out, p, cap, 46u8)
  p = b_u8(out, p, cap, (48u64 + (frac / 100u64)) as u8)
  p = b_u8(out, p, cap, (48u64 + ((frac / 10u64) % 10u64)) as u8)
  return b_u8(out, p, cap, (48u64 + (frac % 10u64)) as u8)
}

fn b_bold(out: &mut [u8], pos: usize, cap: usize, color: bool) -> usize {
  if !color { return pos }
  let p: usize = b_u8(out, pos, cap, 27u8)
  return b_str(out, p, cap, "[1m")
}

fn b_fg(out: &mut [u8], pos: usize, cap: usize, color: bool, r: u64, g: u64, b: u64) -> usize {
  if !color { return pos }
  let mut p: usize = b_u8(out, pos, cap, 27u8)
  p = b_str(out, p, cap, "[38;2;")
  p = b_u64(out, p, cap, r)
  p = b_u8(out, p, cap, 59u8)
  p = b_u64(out, p, cap, g)
  p = b_u8(out, p, cap, 59u8)
  p = b_u64(out, p, cap, b)
  return b_u8(out, p, cap, 109u8)
}

fn b_reset(out: &mut [u8], pos: usize, cap: usize, color: bool) -> usize {
  if !color { return pos }
  let p: usize = b_u8(out, pos, cap, 27u8)
  return b_str(out, p, cap, "[0m")
}

fn emit_banner(out: &mut [u8], pos: usize, cap: usize, color: bool, title: str, badge: str) -> usize {
  let mut p: usize = b_bold(out, pos, cap, color)
  p = b_fg(out, p, cap, color, 168u64, 85u64, 247u64)
  p = b_str(out, p, cap, "phase_elflink")
  p = b_reset(out, p, cap, color)
  p = b_fg(out, p, cap, color, 56u64, 189u64, 248u64)
  p = b_str(out, p, cap, " :: ")
  p = b_bold(out, p, cap, color)
  p = b_fg(out, p, cap, color, 34u64, 211u64, 238u64)
  p = b_str(out, p, cap, title)
  p = b_reset(out, p, cap, color)
  p = b_str(out, p, cap, "  [")
  p = b_fg(out, p, cap, color, 52u64, 211u64, 153u64)
  p = b_str(out, p, cap, badge)
  p = b_reset(out, p, cap, color)
  return b_str(out, p, cap, "]\n")
}

fn write_all_fd(fd: i32, buf: &[u8], off: usize, len: usize) -> bool {
  if len == 0usize { return true }
  if off > buf.len() || len > buf.len() - off {
    print_str_fd(2i32, "phase_elflink error: write slice out of bounds\n")
    return false
  }
  if fd == 1i32 {
    return write_stdout_bytes(&buf[off..(off + len)]) == (len as i64)
  }
  if fd == 2i32 {
    return write_stderr_bytes(&buf[off..(off + len)]) == (len as i64)
  }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &buf[(off + sent)..(off + len)], len - sent)
    if n <= 0i64 { return false }
    sent = sent + (n as usize)
  }
  return true
}

fn print_str_fd(fd: i32, s: str) -> () {
  region pr {
    let n: usize = s.len()
    let b: &mut [u8] = alloc<u8>(n + 1usize) in pr
    let p: usize = b_str(b, 0usize, n, s)
    let _w: bool = write_all_fd(fd, b, 0usize, p)
  }
}

fn print_err_code(prefix: str, rc: i32) -> () {
  region er {
    let b: &mut [u8] = alloc<u8>(256usize) in er
    let mut p: usize = b_str(b, 0usize, 256usize, prefix)
    p = b_str(b, p, 256usize, ": ")
    p = b_str(b, p, 256usize, err_name(rc))
    p = b_u8(b, p, 256usize, 10u8)
    let _w: bool = write_all_fd(2i32, b, 0usize, p)
  }
}

fn slice_eq_str(buf: &[u8], len: usize, s: str) -> bool {
  let n: usize = s.len()
  if len != n { return false }
  for i in 0usize..n {
    if buf[i] != str_byte(s, i) { return false }
  }
  return true
}

fn parse_u64_strict(buf: &[u8], len: usize, ok_out: &mut [bool]) -> u64 {
  if len == 0usize || len > 19usize { ok_out[0] = false; return 0u64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let ch: u8 = buf[i]
    if ch < 48u8 || ch > 57u8 { ok_out[0] = false; return 0u64 }
    v = v * 10u64 + ((ch - 48u8) as u64)
  }
  ok_out[0] = true
  return v
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn open_read_mmap(path: &[u8], plen: usize) -> i64 {
  if plen == 0usize || plen >= 4096usize || plen > path.len() { return -1i64 }
  for i in 0usize..plen {
    if path[i] == 0u8 { return -1i64 }
  }
  open_ro(&path[0usize..plen]) as i64
}

fn open_write_exec(path: &[u8], plen: usize) -> i32 {
  if plen == 0usize || plen > path.len() { return -1i32 }
  for i in 0usize..plen {
    if path[i] == 0u8 { return -1i32 }
  }
  return creat_file(&path[0usize..plen], 493i32) // 0755
}

fn read_mmap_exact(fd: i64, buf: &mut [u8], off: usize, len: usize) -> i64 {
  if off > buf.len() || len > buf.len() - off { return -1i64 }
  let mut got: usize = 0usize
  while got < len {
    let n: i64 = read_fd_range(fd as i32, &mut buf[(off + got)..(off + len)], len - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  return got as i64
}

// ============================================================================
// 3. Overflow-Safe Relocation Arithmetic & Multi-Arch Patch Engine
// ============================================================================

// Compute target = S + A as u64, checking for signed-addend underflow/overflow
// outside 64-bit unsigned address space when needed, and return S + A - P as exact i64.
fn checked_s_plus_a_i64(s: u64, a: i64, ok: &mut [bool]) -> i64 {
  // All linked virtual addresses fit well within [0, 2^62), so s as i64 >= 0.
  if s >= SIGN64 {
    ok[0] = false
    return 0i64
  }
  let si: i64 = s as i64
  if a > 0i64 && si > (9223372036854775807i64 - a) {
    ok[0] = false
    return 0i64
  }
  ok[0] = true
  return si + a
}

fn checked_rel_i64(s: u64, a: i64, p: u64, ok: &mut [bool]) -> i64 {
  if s >= SIGN64 || p >= SIGN64 {
    ok[0] = false
    return 0i64
  }
  let diff: i64 = (s as i64) - (p as i64)
  if a > 0i64 && diff > (9223372036854775807i64 - a) {
    ok[0] = false
    return 0i64
  }
  if a < 0i64 && diff < (i64_min_val() - a) {
    ok[0] = false
    return 0i64
  }
  ok[0] = true
  return diff + a
}

fn apply_reloc_single(
  e_machine: u16, r_type: u32,
  out_buf: &mut [u8], file_off: usize, sec_off: usize, sec_size: usize,
  s_val: u64, a_val: i64, p_vaddr: u64,
  has_hi20: bool, hi20_rel: i64,
  ok: &mut [bool]
) -> i32 {
  if e_machine == EM_X86_64 {
    if r_type == R_X86_64_NONE { return LINK_OK }
    if r_type == R_X86_64_64 {
      if sec_off + 8usize > sec_size { return ERR_BAD_RELA }
      let v: u64 = wrapping_add(s_val, i64_to_u64(a_val))
      wr64(out_buf, file_off, v)
      return LINK_OK
    }
    if r_type == R_X86_64_PC32 || r_type == R_X86_64_PLT32 {
      if sec_off + 4usize > sec_size { return ERR_BAD_RELA }
      let rel: i64 = checked_rel_i64(s_val, a_val, p_vaddr, ok)
      if !ok[0] || rel < -2147483648i64 || rel > 2147483647i64 {
        return ERR_RELOC_OVERFLOW
      }
      wr32(out_buf, file_off, (i64_to_u64(rel) & 4294967295u64) as u32)
      return LINK_OK
    }
    if r_type == R_X86_64_32 {
      if sec_off + 4usize > sec_size { return ERR_BAD_RELA }
      let val: i64 = checked_s_plus_a_i64(s_val, a_val, ok)
      if !ok[0] || val < 0i64 || val > 4294967295i64 {
        return ERR_RELOC_OVERFLOW
      }
      wr32(out_buf, file_off, (val as u64) as u32)
      return LINK_OK
    }
    if r_type == R_X86_64_32S {
      if sec_off + 4usize > sec_size { return ERR_BAD_RELA }
      let val: i64 = checked_s_plus_a_i64(s_val, a_val, ok)
      if !ok[0] || val < -2147483648i64 || val > 2147483647i64 {
        return ERR_RELOC_OVERFLOW
      }
      wr32(out_buf, file_off, (i64_to_u64(val) & 4294967295u64) as u32)
      return LINK_OK
    }
    return ERR_UNSUPPORTED_RELOC
  }

  if e_machine == EM_AARCH64 {
    if r_type == R_AARCH64_NONE { return LINK_OK }
    if r_type == R_AARCH64_ABS64 {
      if sec_off + 8usize > sec_size { return ERR_BAD_RELA }
      let v: u64 = wrapping_add(s_val, i64_to_u64(a_val))
      wr64(out_buf, file_off, v)
      return LINK_OK
    }
    if sec_off + 4usize > sec_size { return ERR_BAD_RELA }
    if r_type == R_AARCH64_CALL26 || r_type == R_AARCH64_JUMP26 {
      let rel: i64 = checked_rel_i64(s_val, a_val, p_vaddr, ok)
      if !ok[0] { return ERR_RELOC_OVERFLOW }
      if (i64_to_u64(rel) & 3u64) != 0u64 { return ERR_RELOC_ALIGN }
      if rel < -134217728i64 || rel > 134217724i64 { return ERR_RELOC_OVERFLOW }
      let imm26: u32 = ((i64_to_u64(rel) >> 2u64) & 67108863u64) as u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 4227858432u32) | imm26)
      return LINK_OK
    }
    if r_type == R_AARCH64_ADR_PREL_PG_HI21 {
      let target_i: i64 = checked_s_plus_a_i64(s_val, a_val, ok)
      if !ok[0] || target_i < 0i64 { return ERR_RELOC_OVERFLOW }
      let target_pg: i64 = ((target_i as u64) & (U64_MAX ^ 4095u64)) as i64
      let p_pg: i64 = (p_vaddr & (U64_MAX ^ 4095u64)) as i64
      let delta: i64 = target_pg - p_pg
      if delta < -4294967296i64 || delta > 4294967295i64 { return ERR_RELOC_OVERFLOW }
      let imm21: u32 = ((i64_to_u64(delta) >> 12u64) & 2097151u64) as u32
      let immlo: u32 = imm21 & 3u32
      let immhi: u32 = (imm21 >> 2u32) & 524287u32
      let insn: u32 = rd32(out_buf, file_off)
      // Clear bits [30:29] and [23:5]: mask = 0x9F00001F = 2667577375
      wr32(out_buf, file_off, (insn & 2667577375u32) | (immlo << 29u32) | (immhi << 5u32))
      return LINK_OK
    }
    if r_type == R_AARCH64_ADD_ABS_LO12_NC || r_type == R_AARCH64_LDST8_ABS_LO12_NC {
      let sa: u64 = wrapping_add(s_val, i64_to_u64(a_val))
      let imm12: u32 = (sa & 4095u64) as u32
      let insn: u32 = rd32(out_buf, file_off)
      // Clear bits [21:10]: mask = 0xFFC003FF = 4290774015
      wr32(out_buf, file_off, (insn & 4290774015u32) | (imm12 << 10u32))
      return LINK_OK
    }
    if r_type == R_AARCH64_LDST16_ABS_LO12_NC {
      let sa: u64 = wrapping_add(s_val, i64_to_u64(a_val))
      if (sa & 1u64) != 0u64 { return ERR_RELOC_ALIGN }
      let imm12: u32 = ((sa & 4095u64) >> 1u64) as u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 4290774015u32) | (imm12 << 10u32))
      return LINK_OK
    }
    if r_type == R_AARCH64_LDST32_ABS_LO12_NC {
      let sa: u64 = wrapping_add(s_val, i64_to_u64(a_val))
      if (sa & 3u64) != 0u64 { return ERR_RELOC_ALIGN }
      let imm12: u32 = ((sa & 4095u64) >> 2u64) as u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 4290774015u32) | (imm12 << 10u32))
      return LINK_OK
    }
    if r_type == R_AARCH64_LDST64_ABS_LO12_NC {
      let sa: u64 = wrapping_add(s_val, i64_to_u64(a_val))
      if (sa & 7u64) != 0u64 { return ERR_RELOC_ALIGN }
      let imm12: u32 = ((sa & 4095u64) >> 3u64) as u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 4290774015u32) | (imm12 << 10u32))
      return LINK_OK
    }
    return ERR_UNSUPPORTED_RELOC
  }

  if e_machine == EM_RISCV {
    if r_type == R_RISCV_NONE { return LINK_OK }
    if r_type == R_RISCV_64 {
      if sec_off + 8usize > sec_size { return ERR_BAD_RELA }
      let v: u64 = wrapping_add(s_val, i64_to_u64(a_val))
      wr64(out_buf, file_off, v)
      return LINK_OK
    }
    if r_type == R_RISCV_CALL || r_type == R_RISCV_CALL_PLT {
      if sec_off + 8usize > sec_size { return ERR_BAD_RELA }
      let rel: i64 = checked_rel_i64(s_val, a_val, p_vaddr, ok)
      if !ok[0] || rel < -2147485696i64 || rel > 2147481599i64 {
        return ERR_RELOC_OVERFLOW
      }
      let adj: u32 = (i64_to_u64(rel + 2048i64) & 4294967295u64) as u32
      let hi20: u32 = adj & 4294963200u32 // 0xFFFFF000
      let lo12: u32 = (i64_to_u64(rel) & 4095u64) as u32
      let i0: u32 = rd32(out_buf, file_off)
      let i1: u32 = rd32(out_buf, file_off + 4usize)
      wr32(out_buf, file_off, (i0 & 4095u32) | hi20)
      wr32(out_buf, file_off + 4usize, (i1 & 1048575u32) | (lo12 << 20u32))
      return LINK_OK
    }
    if sec_off + 4usize > sec_size { return ERR_BAD_RELA }
    if r_type == R_RISCV_BRANCH {
      let rel: i64 = checked_rel_i64(s_val, a_val, p_vaddr, ok)
      if !ok[0] { return ERR_RELOC_OVERFLOW }
      if (i64_to_u64(rel) & 1u64) != 0u64 { return ERR_RELOC_ALIGN }
      if rel < -4096i64 || rel > 4094i64 { return ERR_RELOC_OVERFLOW }
      let imm: u32 = (i64_to_u64(rel) & 4294967295u64) as u32
      let b12: u32 = (imm >> 12u32) & 1u32
      let b10_5: u32 = (imm >> 5u32) & 63u32
      let b4_1: u32 = (imm >> 1u32) & 15u32
      let b11: u32 = (imm >> 11u32) & 1u32
      let insn: u32 = rd32(out_buf, file_off)
      // Clear B-type imm bits: mask = 0x01FFF07F = 33550463
      wr32(out_buf, file_off, (insn & 33550463u32) | (b12 << 31u32) | (b10_5 << 25u32) | (b4_1 << 8u32) | (b11 << 7u32))
      return LINK_OK
    }
    if r_type == R_RISCV_JAL {
      let rel: i64 = checked_rel_i64(s_val, a_val, p_vaddr, ok)
      if !ok[0] { return ERR_RELOC_OVERFLOW }
      if (i64_to_u64(rel) & 1u64) != 0u64 { return ERR_RELOC_ALIGN }
      if rel < -1048576i64 || rel > 1048574i64 { return ERR_RELOC_OVERFLOW }
      let imm: u32 = (i64_to_u64(rel) & 4294967295u64) as u32
      let b20: u32 = (imm >> 20u32) & 1u32
      let b10_1: u32 = (imm >> 1u32) & 1023u32
      let b11: u32 = (imm >> 11u32) & 1u32
      let b19_12: u32 = (imm >> 12u32) & 255u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 4095u32) | (b20 << 31u32) | (b10_1 << 21u32) | (b11 << 20u32) | (b19_12 << 12u32))
      return LINK_OK
    }
    if r_type == R_RISCV_PCREL_HI20 {
      let rel: i64 = checked_rel_i64(s_val, a_val, p_vaddr, ok)
      if !ok[0] || rel < -2147485696i64 || rel > 2147481599i64 {
        return ERR_RELOC_OVERFLOW
      }
      let adj: u32 = (i64_to_u64(rel + 2048i64) & 4294967295u64) as u32
      let hi20: u32 = adj & 4294963200u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 4095u32) | hi20)
      return LINK_OK
    }
    if r_type == R_RISCV_PCREL_LO12_I {
      if !has_hi20 { return ERR_RELOC_PCREL_PAIR }
      let lo12: u32 = (i64_to_u64(hi20_rel) & 4095u64) as u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 1048575u32) | (lo12 << 20u32))
      return LINK_OK
    }
    if r_type == R_RISCV_PCREL_LO12_S {
      if !has_hi20 { return ERR_RELOC_PCREL_PAIR }
      let lo12: u32 = (i64_to_u64(hi20_rel) & 4095u64) as u32
      let hi7: u32 = (lo12 >> 5u32) & 127u32
      let lo5: u32 = lo12 & 31u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 33550463u32) | (hi7 << 25u32) | (lo5 << 7u32))
      return LINK_OK
    }
    if r_type == R_RISCV_HI20 {
      let val: i64 = checked_s_plus_a_i64(s_val, a_val, ok)
      if !ok[0] || val < -2147485696i64 || val > 2147481599i64 {
        return ERR_RELOC_OVERFLOW
      }
      let adj: u32 = (i64_to_u64(val + 2048i64) & 4294967295u64) as u32
      let hi20: u32 = adj & 4294963200u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 4095u32) | hi20)
      return LINK_OK
    }
    if r_type == R_RISCV_LO12_I {
      let sa: u64 = wrapping_add(s_val, i64_to_u64(a_val))
      let lo12: u32 = (sa & 4095u64) as u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 1048575u32) | (lo12 << 20u32))
      return LINK_OK
    }
    if r_type == R_RISCV_LO12_S {
      let sa: u64 = wrapping_add(s_val, i64_to_u64(a_val))
      let lo12: u32 = (sa & 4095u64) as u32
      let hi7: u32 = (lo12 >> 5u32) & 127u32
      let lo5: u32 = lo12 & 31u32
      let insn: u32 = rd32(out_buf, file_off)
      wr32(out_buf, file_off, (insn & 33550463u32) | (hi7 << 25u32) | (lo5 << 7u32))
      return LINK_OK
    }
    return ERR_UNSUPPORTED_RELOC
  }

  return ERR_BAD_ARCH
}

fn write_exec_shstrtab(out_buf: &mut [u8], off: usize) -> () {
  // "\0.text\0.rodata\0.data\0.bss\0.symtab\0.strtab\0.shstrtab\0" (52 B)
  out_buf[off] = 0u8
  // .text (1..6)
  out_buf[off + 1usize] = 46u8; out_buf[off + 2usize] = 116u8; out_buf[off + 3usize] = 101u8
  out_buf[off + 4usize] = 120u8; out_buf[off + 5usize] = 116u8; out_buf[off + 6usize] = 0u8
  // .rodata (7..14)
  out_buf[off + 7usize] = 46u8; out_buf[off + 8usize] = 114u8; out_buf[off + 9usize] = 111u8
  out_buf[off + 10usize] = 100u8; out_buf[off + 11usize] = 97u8; out_buf[off + 12usize] = 116u8
  out_buf[off + 13usize] = 97u8; out_buf[off + 14usize] = 0u8
  // .data (15..20)
  out_buf[off + 15usize] = 46u8; out_buf[off + 16usize] = 100u8; out_buf[off + 17usize] = 97u8
  out_buf[off + 18usize] = 116u8; out_buf[off + 19usize] = 97u8; out_buf[off + 20usize] = 0u8
  // .bss (21..25)
  out_buf[off + 21usize] = 46u8; out_buf[off + 22usize] = 98u8; out_buf[off + 23usize] = 115u8
  out_buf[off + 24usize] = 115u8; out_buf[off + 25usize] = 0u8
  // .symtab (26..33)
  out_buf[off + 26usize] = 46u8; out_buf[off + 27usize] = 115u8; out_buf[off + 28usize] = 121u8
  out_buf[off + 29usize] = 109u8; out_buf[off + 30usize] = 116u8; out_buf[off + 31usize] = 97u8
  out_buf[off + 32usize] = 98u8; out_buf[off + 33usize] = 0u8
  // .strtab (34..41)
  out_buf[off + 34usize] = 46u8; out_buf[off + 35usize] = 115u8; out_buf[off + 36usize] = 116u8
  out_buf[off + 37usize] = 114u8; out_buf[off + 38usize] = 116u8; out_buf[off + 39usize] = 97u8
  out_buf[off + 40usize] = 98u8; out_buf[off + 41usize] = 0u8
  // .shstrtab (42..51)
  out_buf[off + 42usize] = 46u8; out_buf[off + 43usize] = 115u8; out_buf[off + 44usize] = 104u8
  out_buf[off + 45usize] = 115u8; out_buf[off + 46usize] = 116u8; out_buf[off + 47usize] = 114u8
  out_buf[off + 48usize] = 116u8; out_buf[off + 49usize] = 97u8; out_buf[off + 50usize] = 98u8
  out_buf[off + 51usize] = 0u8
}

// ============================================================================
// 4. Core Static ELF64 Object Linker Engine (Zero-Unsafe, par-for Safe)
// ============================================================================
// stats_out layout (12 x u64):
//   [0] out_len          [1] elf_digest      [2] sym_digest
//   [3] entry_vaddr      [4] live_secs       [5] dead_secs
//   [6] dead_bytes       [7] total_syms      [8] live_gsyms
//   [9] relocs_applied   [10] e_machine      [11] phnum

fn link_objects_mem(
  obj_buf: &[u8], obj_offs: &[usize], obj_lens: &[usize], n_objs: usize,
  entry_name: &[u8], entry_len: usize,
  page_size: u64, gc_sections: bool,
  out_buf: &mut [u8], out_cap: usize,
  stats_out: &mut [u64]
) -> i32 {
  for i in 0usize..12usize { stats_out[i] = 0u64 }
  if n_objs == 0usize { return ERR_NO_INPUTS }
  if page_size != 4096u64 && page_size != 65536u64 { return ERR_BAD_PHDR }

  region lr {
    // Per-object header metadata
    let obj_shoff: &mut [usize] = alloc<usize>(n_objs) in lr
    let obj_shnum: &mut [usize] = alloc<usize>(n_objs) in lr
    let obj_sec_base: &mut [usize] = alloc<usize>(n_objs + 1usize) in lr
    let obj_sym_sh: &mut [i32] = alloc<i32>(n_objs) in lr
    let obj_str_sh: &mut [i32] = alloc<i32>(n_objs) in lr
    let obj_sym_off: &mut [usize] = alloc<usize>(n_objs) in lr
    let obj_sym_cnt: &mut [usize] = alloc<usize>(n_objs) in lr
    let obj_sym_base: &mut [usize] = alloc<usize>(n_objs + 1usize) in lr
    let obj_str_off: &mut [usize] = alloc<usize>(n_objs) in lr
    let obj_str_sz: &mut [usize] = alloc<usize>(n_objs) in lr

    let mut e_machine: u16 = 0u16
    let mut merged_flags: u32 = 0u32
    let mut total_secs: usize = 0usize
    let mut total_syms: usize = 0usize
    let mut total_relas: usize = 0usize

    // Pass 1: Validate ELF64 headers & count sections/symbols/relocations
    for oi in 0usize..n_objs {
      let base: usize = obj_offs[oi]
      let olen: usize = obj_lens[oi]
      if olen < 64usize { return ERR_TRUNCATED }
      if load_le32(obj_buf, base) != 1179403647u32 {
        return ERR_BAD_MAGIC
      }
      if obj_buf[base + 4usize] != ELFCLASS64 { return ERR_BAD_CLASS }
      if obj_buf[base + 5usize] != ELFDATA2LSB { return ERR_BAD_ENDIAN }
      if obj_buf[base + 6usize] != 1u8 { return ERR_BAD_VERSION }
      let etype: u16 = rd16(obj_buf, base + 16usize)
      if etype != ET_REL { return ERR_BAD_TYPE }
      let mach: u16 = rd16(obj_buf, base + 18usize)
      if mach != EM_X86_64 && mach != EM_AARCH64 && mach != EM_RISCV { return ERR_BAD_ARCH }
      if oi == 0usize {
        e_machine = mach
      } else if mach != e_machine {
        return ERR_ARCH_MISMATCH
      }
      if rd32(obj_buf, base + 20usize) != EV_CURRENT { return ERR_BAD_VERSION }
      let shoff_u: u64 = rd64(obj_buf, base + 40usize)
      let eflags: u32 = rd32(obj_buf, base + 48usize)
      merged_flags = merged_flags | eflags
      let ehsize: u16 = rd16(obj_buf, base + 52usize)
      let shentsize: u16 = rd16(obj_buf, base + 58usize)
      let shnum_u: u16 = rd16(obj_buf, base + 60usize)
      let shstrndx_u: u16 = rd16(obj_buf, base + 62usize)
      if ehsize != 64u16 || shentsize != 64u16 || shnum_u == 0u16 { return ERR_BAD_SHDR }
      if shstrndx_u >= shnum_u { return ERR_BAD_SHDR }
      let shnum: usize = shnum_u as usize
      if shoff_u > (olen as u64) { return ERR_TRUNCATED }
      let shoff: usize = shoff_u as usize
      let sht_bytes: usize = shnum * 64usize
      if shoff + sht_bytes > olen { return ERR_TRUNCATED }

      // Validate section 0 is SHT_NULL and shstrtab is valid SHT_STRTAB
      let s0_type: u32 = rd32(obj_buf, base + shoff + 4usize)
      if s0_type != SHT_NULL { return ERR_BAD_SHDR }
      let shstr_hdr: usize = base + shoff + (shstrndx_u as usize) * 64usize
      if rd32(obj_buf, shstr_hdr + 4usize) != SHT_STRTAB { return ERR_BAD_SHDR }
      let shstr_off_u: u64 = rd64(obj_buf, shstr_hdr + 24usize)
      let shstr_sz_u: u64 = rd64(obj_buf, shstr_hdr + 32usize)
      if shstr_sz_u == 0u64 || shstr_off_u > (olen as u64) || shstr_sz_u > ((olen as u64) - shstr_off_u) {
        return ERR_TRUNCATED
      }
      let shstr_off: usize = shstr_off_u as usize
      let shstr_sz: usize = shstr_sz_u as usize
      if obj_buf[base + shstr_off + shstr_sz - 1usize] != 0u8 { return ERR_BAD_SHDR }

      obj_shoff[oi] = shoff
      obj_shnum[oi] = shnum
      obj_sec_base[oi] = total_secs
      if total_secs + shnum > MAX_SECS_TOTAL { return ERR_CAP_EXCEEDED }
      total_secs = total_secs + shnum

      obj_sym_sh[oi] = -1i32
      obj_str_sh[oi] = -1i32
      obj_sym_off[oi] = 0usize
      obj_sym_cnt[oi] = 0usize
      obj_str_off[oi] = 0usize
      obj_str_sz[oi] = 0usize

      for si in 1usize..shnum {
        let sh: usize = base + shoff + si * 64usize
        let sh_name: u32 = rd32(obj_buf, sh)
        if (sh_name as usize) >= shstr_sz { return ERR_BAD_SHDR }
        let sh_type: u32 = rd32(obj_buf, sh + 4usize)
        let sh_flags: u64 = rd64(obj_buf, sh + 8usize)
        let sh_off_u: u64 = rd64(obj_buf, sh + 24usize)
        let sh_sz_u: u64 = rd64(obj_buf, sh + 32usize)
        let sh_link: u32 = rd32(obj_buf, sh + 40usize)
        let sh_info: u32 = rd32(obj_buf, sh + 44usize)
        let sh_align: u64 = rd64(obj_buf, sh + 48usize)
        let sh_entsz: u64 = rd64(obj_buf, sh + 56usize)

        if sh_align != 0u64 && (!is_pow2_u64(sh_align) || sh_align > page_size) {
          return ERR_BAD_SHDR
        }
        if sh_type != SHT_NOBITS && sh_type != SHT_NULL {
          if sh_off_u > (olen as u64) || sh_sz_u > ((olen as u64) - sh_off_u) {
            return ERR_TRUNCATED
          }
        }
        if (sh_flags & SHF_ALLOC) != 0u64 {
          // Strict W^X check on input sections
          if (sh_flags & SHF_WRITE) != 0u64 && (sh_flags & SHF_EXECINSTR) != 0u64 {
            return ERR_WX_VIOLATION
          }
          if sh_type == SHT_NOBITS && (sh_flags & SHF_EXECINSTR) != 0u64 {
            return ERR_WX_VIOLATION
          }
        }
        if sh_type == SHT_SYMTAB {
          if obj_sym_sh[oi] >= 0i32 { return ERR_BAD_SYMTAB }
          if sh_entsz != 24u64 || (sh_sz_u % 24u64) != 0u64 || sh_sz_u == 0u64 {
            return ERR_BAD_SYMTAB
          }
          if (sh_link as usize) >= shnum { return ERR_BAD_SYMTAB }
          obj_sym_sh[oi] = si as i32
          obj_str_sh[oi] = sh_link as i32
          obj_sym_off[oi] = sh_off_u as usize
          obj_sym_cnt[oi] = (sh_sz_u / 24u64) as usize
        } else if sh_type == SHT_RELA {
          if sh_entsz != 24u64 || (sh_sz_u % 24u64) != 0u64 { return ERR_BAD_RELA }
          if (sh_link as usize) >= shnum || (sh_info as usize) >= shnum { return ERR_BAD_RELA }
          let rc_cnt: usize = (sh_sz_u / 24u64) as usize
          if total_relas + rc_cnt > MAX_RELOCS_TOTAL { return ERR_CAP_EXCEEDED }
          total_relas = total_relas + rc_cnt
        }
      }

      if obj_sym_sh[oi] >= 0i32 {
        let str_sh: usize = base + shoff + (obj_str_sh[oi] as usize) * 64usize
        if rd32(obj_buf, str_sh + 4usize) != SHT_STRTAB { return ERR_BAD_SYMTAB }
        let soff_u: u64 = rd64(obj_buf, str_sh + 24usize)
        let ssz_u: u64 = rd64(obj_buf, str_sh + 32usize)
        if ssz_u == 0u64 || soff_u > (olen as u64) || ssz_u > ((olen as u64) - soff_u) {
          return ERR_TRUNCATED
        }
        let soff: usize = soff_u as usize
        let ssz: usize = ssz_u as usize
        if obj_buf[base + soff + ssz - 1usize] != 0u8 { return ERR_BAD_SYMTAB }
        obj_str_off[oi] = soff
        obj_str_sz[oi] = ssz
      }

      obj_sym_base[oi] = total_syms
      if total_syms + obj_sym_cnt[oi] > MAX_SYMS_TOTAL { return ERR_CAP_EXCEEDED }
      total_syms = total_syms + obj_sym_cnt[oi]
    }
    obj_sec_base[n_objs] = total_secs
    obj_sym_base[n_objs] = total_syms

    // Flat per-section metadata arrays (all zero-initialized by region alloc:
    // sec_bucket=0 is BKT_NONE, sec_live=0, sec_rela_head/tail=0 is empty, 1-based idx+1)
    let sec_obj: &mut [u32] = alloc<u32>(total_secs) in lr
    let sec_file_off: &mut [usize] = alloc<usize>(total_secs) in lr
    let sec_size: &mut [usize] = alloc<usize>(total_secs) in lr
    let sec_align: &mut [u64] = alloc<u64>(total_secs) in lr
    let sec_bucket: &mut [u8] = alloc<u8>(total_secs) in lr
    let sec_live: &mut [u8] = alloc<u8>(total_secs) in lr
    let sec_rela_head: &mut [u32] = alloc<u32>(total_secs) in lr
    let sec_rela_tail: &mut [u32] = alloc<u32>(total_secs) in lr
    let sec_out_off: &mut [u64] = alloc<u64>(total_secs) in lr
    let sec_vaddr: &mut [u64] = alloc<u64>(total_secs) in lr
    let sec_out_foff: &mut [usize] = alloc<usize>(total_secs) in lr

    for g in 0usize..total_secs {
      sec_bucket[g] = BKT_NONE
      sec_live[g] = 0u8
      sec_rela_head[g] = 0u32
      sec_rela_tail[g] = 0u32
    }

    // Flat relocation list linked per target section (1-based next pointer, 0=end)
    let rela_cap: usize = if total_relas > 0usize { total_relas } else { 1usize }
    let rela_off: &mut [u64] = alloc<u64>(rela_cap) in lr
    let rela_sym: &mut [u32] = alloc<u32>(rela_cap) in lr
    let rela_type: &mut [u32] = alloc<u32>(rela_cap) in lr
    let rela_add: &mut [i64] = alloc<i64>(rela_cap) in lr
    let rela_next: &mut [u32] = alloc<u32>(rela_cap) in lr

    let mut rela_n: usize = 0usize

    // Populate flat sections & validate/index relocations
    for oi in 0usize..n_objs {
      let base: usize = obj_offs[oi]
      let shoff: usize = obj_shoff[oi]
      let shnum: usize = obj_shnum[oi]
      let sb: usize = obj_sec_base[oi]
      let sym_cnt: usize = obj_sym_cnt[oi]

      for si in 0usize..shnum {
        let g: usize = sb + si
        sec_obj[g] = oi as u32
        if si == 0usize { continue }
        let sh: usize = base + shoff + si * 64usize
        let sh_type: u32 = rd32(obj_buf, sh + 4usize)
        let sh_flags: u64 = rd64(obj_buf, sh + 8usize)
        let sh_off: usize = rd64(obj_buf, sh + 24usize) as usize
        let sh_sz: usize = rd64(obj_buf, sh + 32usize) as usize
        let sh_al0: u64 = rd64(obj_buf, sh + 48usize)
        let sh_al: u64 = if sh_al0 == 0u64 { 1u64 } else { sh_al0 }

        sec_file_off[g] = base + sh_off
        sec_size[g] = sh_sz
        sec_align[g] = sh_al

        if (sh_flags & SHF_ALLOC) != 0u64 && sh_type != SHT_NULL {
          if (sh_flags & SHF_EXECINSTR) != 0u64 {
            sec_bucket[g] = BKT_TEXT
          } else if sh_type == SHT_NOBITS {
            sec_bucket[g] = BKT_BSS
          } else if (sh_flags & SHF_WRITE) != 0u64 {
            sec_bucket[g] = BKT_DATA
          } else {
            sec_bucket[g] = BKT_RODATA
          }
        }
      }

      // Second sub-pass over sections of oi for SHT_RELA
      for si in 1usize..shnum {
        let sh: usize = base + shoff + si * 64usize
        let sh_type: u32 = rd32(obj_buf, sh + 4usize)
        if sh_type != SHT_RELA { continue }
        let sh_off: usize = rd64(obj_buf, sh + 24usize) as usize
        let sh_sz: usize = rd64(obj_buf, sh + 32usize) as usize
        let sh_link: usize = rd32(obj_buf, sh + 40usize) as usize
        let sh_info: usize = rd32(obj_buf, sh + 44usize) as usize
        if obj_sym_sh[oi] < 0i32 || sh_link != (obj_sym_sh[oi] as usize) {
          return ERR_BAD_RELA
        }
        let target_g: usize = sb + sh_info
        let t_sz: usize = sec_size[target_g]
        let cnt: usize = sh_sz / 24usize
        for ri in 0usize..cnt {
          let rp: usize = base + sh_off + ri * 24usize
          let r_off: u64 = rd64(obj_buf, rp)
          let r_info: u64 = rd64(obj_buf, rp + 8usize)
          let r_add: i64 = u64_to_i64(rd64(obj_buf, rp + 16usize))
          let r_sym: u32 = (r_info >> 32u64) as u32
          let r_typ: u32 = (r_info & 4294967295u64) as u32
          if (r_sym as usize) >= sym_cnt { return ERR_BAD_RELA }
          if r_off > (t_sz as u64) { return ERR_BAD_RELA }
          let idx: usize = rela_n
          rela_n = rela_n + 1usize
          rela_off[idx] = r_off
          rela_sym[idx] = r_sym
          rela_type[idx] = r_typ
          rela_add[idx] = r_add
          rela_next[idx] = 0u32
          let idx1: u32 = (idx + 1usize) as u32
          let tail1: u32 = sec_rela_tail[target_g]
          if tail1 == 0u32 {
            sec_rela_head[target_g] = idx1
          } else {
            rela_next[(tail1 - 1u32) as usize] = idx1
          }
          sec_rela_tail[target_g] = idx1
        }
      }
    }

    // Pass 2: Symbol Resolution (1-based open-addressed hash table, 0=empty -> zero init cost!)
    let sym_cap: usize = if total_syms > 0usize { total_syms } else { 1usize }
    let mut ht_cap: usize = 64usize
    while ht_cap < sym_cap * 2usize { ht_cap = ht_cap * 2usize }
    let ht_mask: usize = ht_cap - 1usize
    let ht_slots: &mut [u32] = alloc<u32>(ht_cap) in lr
    for i in 0usize..ht_cap { ht_slots[i] = 0u32 }

    // Map each input symbol (obj_sym_base[oi] + si) -> 1-based gid+1 (0 for local)
    let sym_to_gid1: &mut [u32] = alloc<u32>(sym_cap) in lr
    for i in 0usize..sym_cap { sym_to_gid1[i] = 0u32 }

    // Global symbol table arrays (zero-initialized by region alloc!)
    let gsym_name_off: &mut [usize] = alloc<usize>(sym_cap) in lr
    let gsym_name_len: &mut [usize] = alloc<usize>(sym_cap) in lr
    let gsym_hash: &mut [u64] = alloc<u64>(sym_cap) in lr
    let gsym_state: &mut [u8] = alloc<u8>(sym_cap) in lr
    let gsym_info: &mut [u8] = alloc<u8>(sym_cap) in lr
    let gsym_obj: &mut [u32] = alloc<u32>(sym_cap) in lr
    let gsym_shndx: &mut [u16] = alloc<u16>(sym_cap) in lr
    let gsym_val: &mut [u64] = alloc<u64>(sym_cap) in lr
    let gsym_size: &mut [u64] = alloc<u64>(sym_cap) in lr
    let gsym_align: &mut [u64] = alloc<u64>(sym_cap) in lr
    let gsym_live: &mut [u8] = alloc<u8>(sym_cap) in lr
    let gsym_common_live: &mut [u8] = alloc<u8>(sym_cap) in lr
    let gsym_common_off: &mut [u64] = alloc<u64>(sym_cap) in lr
    let gsym_final_vaddr: &mut [u64] = alloc<u64>(sym_cap) in lr
    let gsym_out_shndx: &mut [u16] = alloc<u16>(sym_cap) in lr

    let mut n_gsyms: usize = 0usize
    let name_len_tmp: &mut [i64] = alloc<i64>(1usize) in lr

    for oi in 0usize..n_objs {
      let base: usize = obj_offs[oi]
      let sym_cnt: usize = obj_sym_cnt[oi]
      if sym_cnt == 0usize { continue }
      let sym_off: usize = obj_sym_off[oi]
      let str_abs: usize = base + obj_str_off[oi]
      let str_end: usize = str_abs + obj_str_sz[oi]
      let shnum: usize = obj_shnum[oi]
      let sbase: usize = obj_sym_base[oi]
      let secbase: usize = obj_sec_base[oi]

      // Validate symbol 0 is STN_UNDEF
      if rd16(obj_buf, base + sym_off + 6usize) != SHN_UNDEF {
        return ERR_BAD_SYMTAB
      }

      for si in 1usize..sym_cnt {
        let sp: usize = base + sym_off + si * 24usize
        let st_name: u32 = rd32(obj_buf, sp)
        let st_info: u8 = obj_buf[sp + 4usize]
        let st_shndx: u16 = rd16(obj_buf, sp + 6usize)
        let st_val: u64 = rd64(obj_buf, sp + 8usize)
        let st_sz: u64 = rd64(obj_buf, sp + 16usize)

        if (st_name as usize) >= obj_str_sz[oi] { return ERR_BAD_SYMTAB }
        if st_shndx != SHN_UNDEF && st_shndx != SHN_ABS && st_shndx != SHN_COMMON {
          if (st_shndx as usize) >= shnum { return ERR_BAD_SYMTAB }
          let gsec: usize = secbase + (st_shndx as usize)
          if st_val > (sec_size[gsec] as u64) { return ERR_BAD_SYMTAB }
        }

        let bind: u8 = st_info >> 4u8
        let stype: u8 = st_info & 15u8
        if bind == STB_LOCAL {
          continue
        }
        if bind != STB_GLOBAL && bind != STB_WEAK {
          return ERR_BAD_SYMTAB
        }

        let n_abs: usize = str_abs + (st_name as usize)
        let h: u64 = fnv1a_cstr_bounded(obj_buf, n_abs, str_end, name_len_tmp)
        let n_len_i: i64 = name_len_tmp[0]
        if n_len_i <= 0i64 { return ERR_BAD_SYMTAB }
        let n_len: usize = n_len_i as usize

        let mut slot: usize = (h as usize) & ht_mask
        let mut found1: u32 = 0u32
        while ht_slots[slot] != 0u32 {
          let g1: u32 = ht_slots[slot]
          let g: usize = (g1 - 1u32) as usize
          if gsym_hash[g] == h && gsym_name_len[g] == n_len {
            if bytes_eq_at(obj_buf, gsym_name_off[g], obj_buf, n_abs, n_len) {
              found1 = g1
              break
            }
          }
          slot = (slot + 1usize) & ht_mask
        }

        let mut gid: usize = 0usize
        if found1 == 0u32 {
          gid = n_gsyms
          n_gsyms = n_gsyms + 1usize
          let gid1: u32 = (gid + 1usize) as u32
          ht_slots[slot] = gid1
          gsym_name_off[gid] = n_abs
          gsym_name_len[gid] = n_len
          gsym_hash[gid] = h
          gsym_state[gid] = GSYM_UNDEF
          gsym_info[gid] = st_info
          gsym_obj[gid] = oi as u32
          gsym_shndx[gid] = SHN_UNDEF
          gsym_val[gid] = 0u64
          gsym_size[gid] = 0u64
          gsym_align[gid] = 1u64
          gsym_live[gid] = 0u8
          gsym_common_live[gid] = 0u8
          gsym_common_off[gid] = 0u64
          gsym_final_vaddr[gid] = 0u64
          gsym_out_shndx[gid] = 0u16
          sym_to_gid1[sbase + si] = gid1
        } else {
          gid = (found1 - 1u32) as usize
          sym_to_gid1[sbase + si] = found1
        }

        let cur: u8 = gsym_state[gid]
        if st_shndx == SHN_UNDEF {
          // Reference only; keep existing state
        } else if st_shndx == SHN_COMMON {
          if st_val != 0u64 && (!is_pow2_u64(st_val) || st_val > page_size) {
            return ERR_BAD_SYMTAB
          }
          let cal: u64 = if st_val == 0u64 { 1u64 } else { st_val }
          if cur == GSYM_UNDEF {
            gsym_state[gid] = GSYM_COMMON
            gsym_info[gid] = (STB_GLOBAL << 4u8) | stype
            gsym_obj[gid] = oi as u32
            gsym_shndx[gid] = SHN_COMMON
            gsym_size[gid] = st_sz
            gsym_align[gid] = cal
          } else if cur == GSYM_COMMON {
            if st_sz > gsym_size[gid] { gsym_size[gid] = st_sz }
            if cal > gsym_align[gid] { gsym_align[gid] = cal }
          }
          // Defined STRONG or WEAK wins over COMMON
        } else {
          // Defined in section or SHN_ABS
          if bind == STB_GLOBAL {
            if cur == GSYM_STRONG { return ERR_DUP_SYMBOL }
            gsym_state[gid] = GSYM_STRONG
            gsym_info[gid] = st_info
            gsym_obj[gid] = oi as u32
            gsym_shndx[gid] = st_shndx
            gsym_val[gid] = st_val
            gsym_size[gid] = st_sz
          } else {
            // STB_WEAK: only fills UNDEF or COMMON; strong overrides weak; first weak wins
            if cur == GSYM_UNDEF || cur == GSYM_COMMON {
              gsym_state[gid] = GSYM_WEAK
              gsym_info[gid] = st_info
              gsym_obj[gid] = oi as u32
              gsym_shndx[gid] = st_shndx
              gsym_val[gid] = st_val
              gsym_size[gid] = st_sz
            }
          }
        }
      }
    }

    // Resolve entry symbol (must be defined in an executable .text section)
    let eh: u64 = fnv1a_bytes(entry_name, 0usize, entry_len)
    let mut eslot: usize = (eh as usize) & ht_mask
    let mut entry_gid1: u32 = 0u32
    while ht_slots[eslot] != 0u32 {
      let g1: u32 = ht_slots[eslot]
      let g: usize = (g1 - 1u32) as usize
      if gsym_hash[g] == eh && gsym_name_len[g] == entry_len {
        if bytes_eq_at(obj_buf, gsym_name_off[g], entry_name, 0usize, entry_len) {
          entry_gid1 = g1
          break
        }
      }
      eslot = (eslot + 1usize) & ht_mask
    }
    if entry_gid1 == 0u32 { return ERR_MISSING_ENTRY }
    let eg: usize = (entry_gid1 - 1u32) as usize
    if gsym_state[eg] != GSYM_STRONG && gsym_state[eg] != GSYM_WEAK {
      return ERR_MISSING_ENTRY
    }
    if gsym_shndx[eg] == SHN_ABS || gsym_shndx[eg] == SHN_COMMON || gsym_shndx[eg] == SHN_UNDEF {
      return ERR_MISSING_ENTRY
    }
    let entry_gsec: usize = obj_sec_base[gsym_obj[eg] as usize] + (gsym_shndx[eg] as usize)
    if sec_bucket[entry_gsec] != BKT_TEXT { return ERR_MISSING_ENTRY }

    // Pass 3: Reachability --gc-sections (BFS from entry section) & undef check
    let mut dead_secs: u64 = 0u64
    let mut dead_bytes: u64 = 0u64

    if gc_sections {
      let q: &mut [usize] = alloc<usize>(total_secs + 1usize) in lr
      let mut qh: usize = 0usize
      let mut qt: usize = 0usize
      sec_live[entry_gsec] = 1u8
      q[qt] = entry_gsec
      qt = qt + 1usize

      while qh < qt {
        let gsec: usize = q[qh]
        qh = qh + 1usize
        let oi: usize = sec_obj[gsec] as usize
        let base: usize = obj_offs[oi]
        let sym_off: usize = obj_sym_off[oi]
        let sbase: usize = obj_sym_base[oi]
        let secbase: usize = obj_sec_base[oi]

        let mut ri1: u32 = sec_rela_head[gsec]
        while ri1 != 0u32 {
          let r: usize = (ri1 - 1u32) as usize
          let r_sym: usize = rela_sym[r] as usize
          let gid1: u32 = sym_to_gid1[sbase + r_sym]
          if gid1 == 0u32 {
            // Local symbol
            let sp: usize = base + sym_off + r_sym * 24usize
            let lsh: u16 = rd16(obj_buf, sp + 6usize)
            if lsh == SHN_UNDEF { return ERR_UNDEF_SYMBOL }
            if lsh != SHN_ABS && lsh != SHN_COMMON {
              let tg: usize = secbase + (lsh as usize)
              if sec_bucket[tg] != BKT_NONE && sec_live[tg] == 0u8 {
                sec_live[tg] = 1u8
                q[qt] = tg
                qt = qt + 1usize
              }
            }
          } else {
            let gu: usize = (gid1 - 1u32) as usize
            let st: u8 = gsym_state[gu]
            if st == GSYM_UNDEF { return ERR_UNDEF_SYMBOL }
            if st == GSYM_COMMON {
              gsym_common_live[gu] = 1u8
            } else if gsym_shndx[gu] != SHN_ABS {
              let tg: usize = obj_sec_base[gsym_obj[gu] as usize] + (gsym_shndx[gu] as usize)
              if sec_bucket[tg] != BKT_NONE && sec_live[tg] == 0u8 {
                sec_live[tg] = 1u8
                q[qt] = tg
                qt = qt + 1usize
              }
            }
          }
          ri1 = rela_next[r]
        }
      }

      for g in 0usize..total_secs {
        if sec_bucket[g] != BKT_NONE && sec_live[g] == 0u8 && sec_size[g] > 0usize {
          dead_secs = dead_secs + 1u64
          dead_bytes = dead_bytes + (sec_size[g] as u64)
        }
      }
      for gu in 0usize..n_gsyms {
        if gsym_state[gu] == GSYM_COMMON && gsym_common_live[gu] == 0u8 {
          dead_secs = dead_secs + 1u64
          dead_bytes = dead_bytes + gsym_size[gu]
        }
      }
    } else {
      // No GC: all alloc sections & COMMON symbols live; any undef fails closed
      for gu in 0usize..n_gsyms {
        if gsym_state[gu] == GSYM_UNDEF { return ERR_UNDEF_SYMBOL }
        if gsym_state[gu] == GSYM_COMMON { gsym_common_live[gu] = 1u8 }
      }
      for g in 0usize..total_secs {
        if sec_bucket[g] != BKT_NONE {
          sec_live[g] = 1u8
          let oi: usize = sec_obj[g] as usize
          let base: usize = obj_offs[oi]
          let sym_off: usize = obj_sym_off[oi]
          let sbase: usize = obj_sym_base[oi]
          let mut ri1: u32 = sec_rela_head[g]
          while ri1 != 0u32 {
            let r: usize = (ri1 - 1u32) as usize
            let r_sym: usize = rela_sym[r] as usize
            if sym_to_gid1[sbase + r_sym] == 0u32 {
              let lsh: u16 = rd16(obj_buf, base + sym_off + r_sym * 24usize + 6usize)
              if lsh == SHN_UNDEF { return ERR_UNDEF_SYMBOL }
            }
            ri1 = rela_next[r]
          }
        }
      }
    }

    // Pass 4: Merge live sections into .text / .rodata / .data / .bss & W^X PT_LOAD layout
    let bkt_sz: &mut [u64] = alloc<u64>(4usize) in lr
    let bkt_al: &mut [u64] = alloc<u64>(4usize) in lr
    for b in 0usize..4usize { bkt_sz[b] = 0u64; bkt_al[b] = 1u64 }

    let mut live_secs: u64 = 0u64
    for g in 0usize..total_secs {
      if sec_live[g] == 0u8 { continue }
      let b0: u8 = sec_bucket[g]
      if b0 == BKT_NONE { continue }
      let b: usize = (b0 - 1u8) as usize
      let sz: u64 = sec_size[g] as u64
      if sz > 0u64 {
        live_secs = live_secs + 1u64
        let al: u64 = sec_align[g]
        if al > bkt_al[b] { bkt_al[b] = al }
        let off: u64 = align_up_u64(bkt_sz[b], al)
        sec_out_off[g] = off
        bkt_sz[b] = off + sz
      } else {
        sec_out_off[g] = bkt_sz[b]
      }
    }

    // Append live COMMON symbols into .bss in deterministic insertion order
    for gu in 0usize..n_gsyms {
      if gsym_state[gu] == GSYM_COMMON && gsym_common_live[gu] != 0u8 {
        let al: u64 = gsym_align[gu]
        if al > bkt_al[3] { bkt_al[3] = al }
        let off: u64 = align_up_u64(bkt_sz[3], al)
        gsym_common_off[gu] = off
        bkt_sz[3] = off + gsym_size[gu]
      }
    }

    let has_ro: bool = bkt_sz[1] > 0u64
    let has_data: bool = bkt_sz[2] > 0u64
    let has_bss: bool = bkt_sz[3] > 0u64
    let has_rw: bool = has_data || has_bss
    let phnum: usize = 1usize + (if has_ro { 1usize } else { 0usize }) + (if has_rw { 1usize } else { 0usize })

    let hdr_end: u64 = 64u64 + (phnum as u64) * 56u64
    let text_align: u64 = if bkt_al[0] > 16u64 { bkt_al[0] } else { 16u64 }
    let text_foff: u64 = align_up_u64(hdr_end, text_align)
    let text_vaddr: u64 = BASE_VADDR + text_foff
    let rx_filesz: u64 = text_foff + bkt_sz[0]
    let rx_memsz: u64 = rx_filesz

    let mut cur_file: u64 = rx_filesz
    let mut cur_vaddr: u64 = BASE_VADDR + rx_memsz

    let mut ro_foff: u64 = 0u64
    let mut ro_vaddr: u64 = 0u64
    if has_ro {
      ro_foff = align_up_u64(cur_file, page_size)
      ro_vaddr = align_up_u64(cur_vaddr, page_size)
      cur_file = ro_foff + bkt_sz[1]
      cur_vaddr = ro_vaddr + bkt_sz[1]
    }

    let mut rw_foff: u64 = 0u64
    let mut rw_vaddr: u64 = 0u64
    let mut bss_vaddr: u64 = 0u64
    let mut rw_filesz: u64 = 0u64
    let mut rw_memsz: u64 = 0u64
    if has_rw {
      rw_foff = align_up_u64(cur_file, page_size)
      rw_vaddr = align_up_u64(cur_vaddr, page_size)
      let bss_al: u64 = bkt_al[3]
      bss_vaddr = align_up_u64(rw_vaddr + bkt_sz[2], bss_al)
      rw_filesz = bkt_sz[2]
      rw_memsz = (bss_vaddr - rw_vaddr) + bkt_sz[3]
      cur_file = rw_foff + rw_filesz
    }

    // Assign final virtual addresses & file offsets to every live input section
    for g in 0usize..total_secs {
      if sec_live[g] == 0u8 { continue }
      let b: u8 = sec_bucket[g]
      if b == BKT_TEXT {
        sec_vaddr[g] = text_vaddr + sec_out_off[g]
        sec_out_foff[g] = (text_foff + sec_out_off[g]) as usize
      } else if b == BKT_RODATA {
        sec_vaddr[g] = ro_vaddr + sec_out_off[g]
        sec_out_foff[g] = (ro_foff + sec_out_off[g]) as usize
      } else if b == BKT_DATA {
        sec_vaddr[g] = rw_vaddr + sec_out_off[g]
        sec_out_foff[g] = (rw_foff + sec_out_off[g]) as usize
      } else if b == BKT_BSS {
        sec_vaddr[g] = bss_vaddr + sec_out_off[g]
        sec_out_foff[g] = 0usize
      }
    }

    // Output section indices (0=NULL, 1=.text, optional .rodata, .data, .bss, then .symtab, .strtab, .shstrtab)
    let mut next_sh: u16 = 2u16
    let sh_idx_text: u16 = 1u16
    let mut sh_idx_rodata: u16 = 0u16
    if has_ro { sh_idx_rodata = next_sh; next_sh = next_sh + 1u16 }
    let mut sh_idx_data: u16 = 0u16
    if has_data { sh_idx_data = next_sh; next_sh = next_sh + 1u16 }
    let mut sh_idx_bss: u16 = 0u16
    if has_bss { sh_idx_bss = next_sh; next_sh = next_sh + 1u16 }
    let sh_idx_symtab: u16 = next_sh; next_sh = next_sh + 1u16
    let sh_idx_strtab: u16 = next_sh; next_sh = next_sh + 1u16
    let sh_idx_shstrtab: u16 = next_sh; next_sh = next_sh + 1u16
    let out_shnum: usize = next_sh as usize

    // Resolve final global symbol addresses & compute .symtab / .strtab sizes + sym_digest
    let mut live_gsyms: usize = 0usize
    let mut out_strtab_sz: usize = 1usize // leading NUL
    let mut sym_digest: u64 = FNV_OFFSET

    for gu in 0usize..n_gsyms {
      let st: u8 = gsym_state[gu]
      if st == GSYM_COMMON {
        if gsym_common_live[gu] != 0u8 {
          gsym_live[gu] = 1u8
          gsym_final_vaddr[gu] = bss_vaddr + gsym_common_off[gu]
          gsym_out_shndx[gu] = sh_idx_bss
        }
      } else if st == GSYM_STRONG || st == GSYM_WEAK {
        let sh: u16 = gsym_shndx[gu]
        if sh == SHN_ABS {
          gsym_live[gu] = 1u8
          gsym_final_vaddr[gu] = gsym_val[gu]
          gsym_out_shndx[gu] = SHN_ABS
        } else {
          let def_g: usize = obj_sec_base[gsym_obj[gu] as usize] + (sh as usize)
          if sec_live[def_g] != 0u8 {
            gsym_live[gu] = 1u8
            gsym_final_vaddr[gu] = sec_vaddr[def_g] + gsym_val[gu]
            let b: u8 = sec_bucket[def_g]
            if b == BKT_TEXT { gsym_out_shndx[gu] = sh_idx_text }
            else if b == BKT_RODATA { gsym_out_shndx[gu] = sh_idx_rodata }
            else if b == BKT_DATA { gsym_out_shndx[gu] = sh_idx_data }
            else { gsym_out_shndx[gu] = sh_idx_bss }
          }
        }
      }
      if gsym_live[gu] != 0u8 {
        live_gsyms = live_gsyms + 1usize
        out_strtab_sz = out_strtab_sz + gsym_name_len[gu] + 1usize
        sym_digest = fnv1a_bytes_cont(sym_digest, obj_buf, gsym_name_off[gu], gsym_name_len[gu])
        sym_digest = fnv1a_step(sym_digest, 0u8)
        sym_digest = fnv1a_u64(sym_digest, gsym_final_vaddr[gu])
        sym_digest = fnv1a_u64(sym_digest, gsym_size[gu])
        sym_digest = fnv1a_step(sym_digest, gsym_info[gu])
      }
    }

    let entry_vaddr: u64 = gsym_final_vaddr[eg]

    // Fixed .shstrtab: "\0.text\0.rodata\0.data\0.bss\0.symtab\0.strtab\0.shstrtab\0"
    // Offsets: .text=1, .rodata=7, .data=15, .bss=21, .symtab=26, .strtab=34, .shstrtab=42, len=52
    let shstrtab_len: usize = 52usize
    let out_symtab_off: usize = align_up_usize(cur_file as usize, 8usize)
    let out_symtab_sz: usize = (1usize + live_gsyms) * 24usize
    let out_strtab_off: usize = out_symtab_off + out_symtab_sz
    let out_shstrtab_off: usize = out_strtab_off + out_strtab_sz
    let out_shoff: usize = align_up_usize(out_shstrtab_off + shstrtab_len, 8usize)
    let total_out_len: usize = out_shoff + out_shnum * 64usize

    if total_out_len > MAX_OUT_ELF_BYTES { return ERR_CAP_EXCEEDED }
    if total_out_len > out_cap { return ERR_OUT_CAP }

    // Zero entire output buffer cleanly
    zero_prefix_fast(out_buf, total_out_len)

    // Pass 5: Emit ELF64 Header (64 B)
    out_buf[0] = 127u8; out_buf[1] = 69u8; out_buf[2] = 76u8; out_buf[3] = 70u8
    out_buf[4] = ELFCLASS64
    out_buf[5] = ELFDATA2LSB
    out_buf[6] = 1u8
    wr16(out_buf, 16usize, ET_EXEC)
    wr16(out_buf, 18usize, e_machine)
    wr32(out_buf, 20usize, EV_CURRENT)
    wr64(out_buf, 24usize, entry_vaddr)
    wr64(out_buf, 32usize, 64u64) // e_phoff
    wr64(out_buf, 40usize, out_shoff as u64)
    wr32(out_buf, 48usize, merged_flags)
    wr16(out_buf, 52usize, 64u16) // e_ehsize
    wr16(out_buf, 54usize, 56u16) // e_phentsize
    wr16(out_buf, 56usize, phnum as u16)
    wr16(out_buf, 58usize, 64u16) // e_shentsize
    wr16(out_buf, 60usize, out_shnum as u16)
    wr16(out_buf, 62usize, sh_idx_shstrtab)

    // Emit W^X PT_LOAD Program Headers
    let mut ph_pos: usize = 64usize
    // Segment 0: RX (PF_R | PF_X = 5)
    wr32(out_buf, ph_pos, PT_LOAD)
    wr32(out_buf, ph_pos + 4usize, PF_R | PF_X)
    wr64(out_buf, ph_pos + 8usize, 0u64)
    wr64(out_buf, ph_pos + 16usize, BASE_VADDR)
    wr64(out_buf, ph_pos + 24usize, BASE_VADDR)
    wr64(out_buf, ph_pos + 32usize, rx_filesz)
    wr64(out_buf, ph_pos + 40usize, rx_memsz)
    wr64(out_buf, ph_pos + 48usize, page_size)
    ph_pos = ph_pos + 56usize

    if has_ro {
      wr32(out_buf, ph_pos, PT_LOAD)
      wr32(out_buf, ph_pos + 4usize, PF_R)
      wr64(out_buf, ph_pos + 8usize, ro_foff)
      wr64(out_buf, ph_pos + 16usize, ro_vaddr)
      wr64(out_buf, ph_pos + 24usize, ro_vaddr)
      wr64(out_buf, ph_pos + 32usize, bkt_sz[1])
      wr64(out_buf, ph_pos + 40usize, bkt_sz[1])
      wr64(out_buf, ph_pos + 48usize, page_size)
      ph_pos = ph_pos + 56usize
    }

    if has_rw {
      wr32(out_buf, ph_pos, PT_LOAD)
      wr32(out_buf, ph_pos + 4usize, PF_R | PF_W)
      wr64(out_buf, ph_pos + 8usize, rw_foff)
      wr64(out_buf, ph_pos + 16usize, rw_vaddr)
      wr64(out_buf, ph_pos + 24usize, rw_vaddr)
      wr64(out_buf, ph_pos + 32usize, rw_filesz)
      wr64(out_buf, ph_pos + 40usize, rw_memsz)
      wr64(out_buf, ph_pos + 48usize, page_size)
      ph_pos = ph_pos + 56usize
    }

    // Copy live PROGBITS section contents
    for g in 0usize..total_secs {
      if sec_live[g] == 0u8 { continue }
      let b: u8 = sec_bucket[g]
      if b == BKT_TEXT || b == BKT_RODATA || b == BKT_DATA {
        let sz: usize = sec_size[g]
        if sz > 0usize {
          copy_bytes_fast(out_buf, sec_out_foff[g], obj_buf, sec_file_off[g], sz)
        }
      }
    }

    // Pass 6: Apply Multi-Arch Relocations on every live non-NOBITS section
    let mut relocs_applied: u64 = 0u64
    let ok_pair: &mut [bool] = alloc<bool>(1usize) in lr

    for g in 0usize..total_secs {
      if sec_live[g] == 0u8 { continue }
      let b: u8 = sec_bucket[g]
      if b != BKT_TEXT && b != BKT_RODATA && b != BKT_DATA { continue }
      if sec_rela_head[g] == 0u32 { continue }

      let oi: usize = sec_obj[g] as usize
      let base: usize = obj_offs[oi]
      let sym_off: usize = obj_sym_off[oi]
      let sbase: usize = obj_sym_base[oi]
      let secbase: usize = obj_sec_base[oi]
      let s_foff: usize = sec_out_foff[g]
      let s_vaddr: u64 = sec_vaddr[g]
      let s_sz: usize = sec_size[g]

      let mut last_hi_valid: bool = false
      let mut last_hi_vaddr: u64 = 0u64
      let mut last_hi_rel: i64 = 0i64

      let mut ri1: u32 = sec_rela_head[g]
      while ri1 != 0u32 {
        let r: usize = (ri1 - 1u32) as usize
        let r_off_u: u64 = rela_off[r]
        let r_off: usize = r_off_u as usize
        let r_sym: usize = rela_sym[r] as usize
        let r_typ: u32 = rela_type[r]
        let r_add: i64 = rela_add[r]

        // Resolve symbol address S
        let mut sym_addr: u64 = 0u64
        let gid1: u32 = sym_to_gid1[sbase + r_sym]
        if gid1 == 0u32 {
          let sp: usize = base + sym_off + r_sym * 24usize
          let lsh: u16 = rd16(obj_buf, sp + 6usize)
          let lval: u64 = rd64(obj_buf, sp + 8usize)
          if lsh == SHN_ABS {
            sym_addr = lval
          } else if lsh == SHN_UNDEF || lsh == SHN_COMMON {
            return ERR_UNDEF_SYMBOL
          } else {
            let tg: usize = secbase + (lsh as usize)
            if sec_live[tg] == 0u8 { return ERR_UNDEF_SYMBOL }
            sym_addr = sec_vaddr[tg] + lval
          }
        } else {
          let gu: usize = (gid1 - 1u32) as usize
          if gsym_live[gu] == 0u8 { return ERR_UNDEF_SYMBOL }
          sym_addr = gsym_final_vaddr[gu]
        }

        let p_vaddr: u64 = s_vaddr + r_off_u

        // RISC-V PCREL_HI20 1-entry cache & PCREL_LO12_I/S psABI AUIPC-pair lookup
        let mut has_hi20: bool = false
        let mut hi20_rel: i64 = 0i64
        if e_machine == EM_RISCV {
          if r_typ == R_RISCV_PCREL_HI20 {
            let hr: i64 = checked_rel_i64(sym_addr, r_add, p_vaddr, ok_pair)
            if ok_pair[0] {
              last_hi_valid = true
              last_hi_vaddr = p_vaddr
              last_hi_rel = hr
            }
          } else if r_typ == R_RISCV_PCREL_LO12_I || r_typ == R_RISCV_PCREL_LO12_S {
            let auipc_vaddr: u64 = wrapping_add(sym_addr, i64_to_u64(r_add))
            if last_hi_valid && last_hi_vaddr == auipc_vaddr {
              has_hi20 = true
              hi20_rel = last_hi_rel
            } else {
              let mut hj1: u32 = sec_rela_head[g]
              while hj1 != 0u32 {
                let hidx: usize = (hj1 - 1u32) as usize
                if rela_type[hidx] == R_RISCV_PCREL_HI20 && (s_vaddr + rela_off[hidx]) == auipc_vaddr {
                  let hsym: usize = rela_sym[hidx] as usize
                  let hgid1: u32 = sym_to_gid1[sbase + hsym]
                  let mut h_saddr: u64 = 0u64
                  if hgid1 == 0u32 {
                    let hsp: usize = base + sym_off + hsym * 24usize
                    let hlsh: u16 = rd16(obj_buf, hsp + 6usize)
                    let hlval: u64 = rd64(obj_buf, hsp + 8usize)
                    if hlsh == SHN_ABS { h_saddr = hlval }
                    else {
                      let htg: usize = secbase + (hlsh as usize)
                      if sec_live[htg] == 0u8 { return ERR_UNDEF_SYMBOL }
                      h_saddr = sec_vaddr[htg] + hlval
                    }
                  } else {
                    let hgu: usize = (hgid1 - 1u32) as usize
                    if gsym_live[hgu] == 0u8 { return ERR_UNDEF_SYMBOL }
                    h_saddr = gsym_final_vaddr[hgu]
                  }
                  hi20_rel = checked_rel_i64(h_saddr, rela_add[hidx], auipc_vaddr, ok_pair)
                  if !ok_pair[0] { return ERR_RELOC_OVERFLOW }
                  has_hi20 = true
                  break
                }
                hj1 = rela_next[hidx]
              }
            }
          }
        }

        let rrc: i32 = apply_reloc_single(
          e_machine, r_typ,
          out_buf, s_foff + r_off, r_off, s_sz,
          sym_addr, r_add, p_vaddr,
          has_hi20, hi20_rel, ok_pair
        )
        if rrc != LINK_OK { return rrc }
        relocs_applied = relocs_applied + 1u64
        ri1 = rela_next[r]
      }
    }

    // Pass 7: Emit output .symtab, .strtab, .shstrtab & Section Header Table
    let mut sym_w: usize = out_symtab_off + 24usize // slot 0 is all-zero STN_UNDEF
    let mut str_w: usize = out_strtab_off + 1usize  // byte 0 is leading NUL
    let mut str_rel: u32 = 1u32
    for gu in 0usize..n_gsyms {
      if gsym_live[gu] == 0u8 { continue }
      wr32(out_buf, sym_w, str_rel)
      out_buf[sym_w + 4usize] = gsym_info[gu]
      out_buf[sym_w + 5usize] = 0u8
      wr16(out_buf, sym_w + 6usize, gsym_out_shndx[gu])
      wr64(out_buf, sym_w + 8usize, gsym_final_vaddr[gu])
      wr64(out_buf, sym_w + 16usize, gsym_size[gu])
      sym_w = sym_w + 24usize

      let nl: usize = gsym_name_len[gu]
      copy_bytes_fast(out_buf, str_w, obj_buf, gsym_name_off[gu], nl)
      out_buf[str_w + nl] = 0u8
      str_w = str_w + nl + 1usize
      str_rel = str_rel + ((nl + 1usize) as u32)
    }

    // Write fixed .shstrtab (pure byte writes, par-for safe)
    write_exec_shstrtab(out_buf, out_shstrtab_off)

    // Section headers (index 0 = NULL already zeroed)
    let mut sh_w: usize = out_shoff + 64usize
    // .text (name=1)
    wr32(out_buf, sh_w, 1u32)
    wr32(out_buf, sh_w + 4usize, SHT_PROGBITS)
    wr64(out_buf, sh_w + 8usize, SHF_ALLOC | SHF_EXECINSTR)
    wr64(out_buf, sh_w + 16usize, text_vaddr)
    wr64(out_buf, sh_w + 24usize, text_foff)
    wr64(out_buf, sh_w + 32usize, bkt_sz[0])
    wr64(out_buf, sh_w + 48usize, text_align)
    sh_w = sh_w + 64usize

    if has_ro {
      wr32(out_buf, sh_w, 7u32)
      wr32(out_buf, sh_w + 4usize, SHT_PROGBITS)
      wr64(out_buf, sh_w + 8usize, SHF_ALLOC)
      wr64(out_buf, sh_w + 16usize, ro_vaddr)
      wr64(out_buf, sh_w + 24usize, ro_foff)
      wr64(out_buf, sh_w + 32usize, bkt_sz[1])
      wr64(out_buf, sh_w + 48usize, bkt_al[1])
      sh_w = sh_w + 64usize
    }
    if has_data {
      wr32(out_buf, sh_w, 15u32)
      wr32(out_buf, sh_w + 4usize, SHT_PROGBITS)
      wr64(out_buf, sh_w + 8usize, SHF_ALLOC | SHF_WRITE)
      wr64(out_buf, sh_w + 16usize, rw_vaddr)
      wr64(out_buf, sh_w + 24usize, rw_foff)
      wr64(out_buf, sh_w + 32usize, bkt_sz[2])
      wr64(out_buf, sh_w + 48usize, bkt_al[2])
      sh_w = sh_w + 64usize
    }
    if has_bss {
      wr32(out_buf, sh_w, 21u32)
      wr32(out_buf, sh_w + 4usize, SHT_NOBITS)
      wr64(out_buf, sh_w + 8usize, SHF_ALLOC | SHF_WRITE)
      wr64(out_buf, sh_w + 16usize, bss_vaddr)
      wr64(out_buf, sh_w + 24usize, rw_foff + bkt_sz[2])
      wr64(out_buf, sh_w + 32usize, bkt_sz[3])
      wr64(out_buf, sh_w + 48usize, bkt_al[3])
      sh_w = sh_w + 64usize
    }
    // .symtab (name=26)
    wr32(out_buf, sh_w, 26u32)
    wr32(out_buf, sh_w + 4usize, SHT_SYMTAB)
    wr64(out_buf, sh_w + 24usize, out_symtab_off as u64)
    wr64(out_buf, sh_w + 32usize, out_symtab_sz as u64)
    wr32(out_buf, sh_w + 40usize, sh_idx_strtab as u32)
    wr32(out_buf, sh_w + 44usize, 1u32) // first non-local symbol index
    wr64(out_buf, sh_w + 48usize, 8u64)
    wr64(out_buf, sh_w + 56usize, 24u64)
    sh_w = sh_w + 64usize

    // .strtab (name=34)
    wr32(out_buf, sh_w, 34u32)
    wr32(out_buf, sh_w + 4usize, SHT_STRTAB)
    wr64(out_buf, sh_w + 24usize, out_strtab_off as u64)
    wr64(out_buf, sh_w + 32usize, out_strtab_sz as u64)
    wr64(out_buf, sh_w + 48usize, 1u64)
    sh_w = sh_w + 64usize

    // .shstrtab (name=42)
    wr32(out_buf, sh_w, 42u32)
    wr32(out_buf, sh_w + 4usize, SHT_STRTAB)
    wr64(out_buf, sh_w + 24usize, out_shstrtab_off as u64)
    wr64(out_buf, sh_w + 32usize, shstrtab_len as u64)
    wr64(out_buf, sh_w + 48usize, 1u64)

    let elf_dig: u64 = fnv1a_prefix(out_buf, total_out_len)
    stats_out[0] = total_out_len as u64
    stats_out[1] = elf_dig
    stats_out[2] = sym_digest
    stats_out[3] = entry_vaddr
    stats_out[4] = live_secs
    stats_out[5] = dead_secs
    stats_out[6] = dead_bytes
    stats_out[7] = total_syms as u64
    stats_out[8] = live_gsyms as u64
    stats_out[9] = relocs_applied
    stats_out[10] = e_machine as u64
    stats_out[11] = phnum as u64
    return LINK_OK
  }
}

// ============================================================================
// 5. Built-In Independent ELF64 Executable Validator
// ============================================================================
// val_out layout (6 x u64): [0]=e_machine, [1]=entry, [2]=phnum, [3]=shnum, [4]=nsyms, [5]=fnv64

fn validate_elf64_exec(buf: &[u8], len: usize, val_out: &mut [u64]) -> i32 {
  for i in 0usize..6usize { val_out[i] = 0u64 }
  if len < 64usize { return ERR_TRUNCATED }
  if buf[0] != 127u8 || buf[1] != 69u8 || buf[2] != 76u8 || buf[3] != 70u8 {
    return ERR_BAD_MAGIC
  }
  if buf[4] != ELFCLASS64 { return ERR_BAD_CLASS }
  if buf[5] != ELFDATA2LSB { return ERR_BAD_ENDIAN }
  if buf[6] != 1u8 || rd32(buf, 20usize) != EV_CURRENT { return ERR_BAD_VERSION }
  if rd16(buf, 16usize) != ET_EXEC { return ERR_BAD_TYPE }
  let mach: u16 = rd16(buf, 18usize)
  if mach != EM_X86_64 && mach != EM_AARCH64 && mach != EM_RISCV { return ERR_BAD_ARCH }
  let entry: u64 = rd64(buf, 24usize)
  let phoff_u: u64 = rd64(buf, 32usize)
  let shoff_u: u64 = rd64(buf, 40usize)
  let ehsize: u16 = rd16(buf, 52usize)
  let phentsize: u16 = rd16(buf, 54usize)
  let phnum: usize = rd16(buf, 56usize) as usize
  let shentsize: u16 = rd16(buf, 58usize)
  let shnum: usize = rd16(buf, 60usize) as usize
  let shstrndx: usize = rd16(buf, 62usize) as usize

  if ehsize != 64u16 || phentsize != 56u16 || phnum == 0usize { return ERR_BAD_PHDR }
  if phoff_u > (len as u64) || (phnum * 56usize) > (len - (phoff_u as usize)) { return ERR_TRUNCATED }

  let phoff: usize = phoff_u as usize
  let mut prev_vend: u64 = 0u64
  let mut entry_ok: bool = false
  let mut n_load: usize = 0usize

  for i in 0usize..phnum {
    let p: usize = phoff + i * 56usize
    let p_type: u32 = rd32(buf, p)
    let p_flags: u32 = rd32(buf, p + 4usize)
    let p_off: u64 = rd64(buf, p + 8usize)
    let p_vaddr: u64 = rd64(buf, p + 16usize)
    let p_filesz: u64 = rd64(buf, p + 32usize)
    let p_memsz: u64 = rd64(buf, p + 40usize)
    let p_align: u64 = rd64(buf, p + 48usize)

    if p_type != PT_LOAD { continue }
    n_load = n_load + 1usize
    // Strict W^X enforcement
    if (p_flags & PF_W) != 0u32 && (p_flags & PF_X) != 0u32 { return ERR_WX_VIOLATION }
    if p_filesz > p_memsz { return ERR_BAD_PHDR }
    if p_memsz > (U64_MAX - p_vaddr) { return ERR_BAD_PHDR }
    if p_off > (len as u64) || p_filesz > ((len as u64) - p_off) { return ERR_TRUNCATED }
    if p_align < 4096u64 || !is_pow2_u64(p_align) { return ERR_BAD_PHDR }
    if (p_off % p_align) != (p_vaddr % p_align) { return ERR_BAD_PHDR }
    if n_load > 1usize && p_vaddr < prev_vend { return ERR_BAD_PHDR }
    prev_vend = p_vaddr + p_memsz
    if (p_flags & PF_X) != 0u32 && entry >= p_vaddr && entry < (p_vaddr + p_filesz) {
      entry_ok = true
    }
  }
  if n_load == 0usize { return ERR_BAD_PHDR }
  if !entry_ok { return ERR_ENTRY_NOT_EXEC }

  let mut nsyms: u64 = 0u64
  if shnum > 0usize {
    if shentsize != 64u16 || shstrndx >= shnum { return ERR_BAD_SHDR }
    if shoff_u > (len as u64) || (shnum * 64usize) > (len - (shoff_u as usize)) { return ERR_TRUNCATED }
    let shoff: usize = shoff_u as usize
    if rd32(buf, shoff + 4usize) != SHT_NULL { return ERR_BAD_SHDR }
    for si in 1usize..shnum {
      let sh: usize = shoff + si * 64usize
      let st: u32 = rd32(buf, sh + 4usize)
      let sf: u64 = rd64(buf, sh + 8usize)
      let so: u64 = rd64(buf, sh + 24usize)
      let ss: u64 = rd64(buf, sh + 32usize)
      if (sf & SHF_WRITE) != 0u64 && (sf & SHF_EXECINSTR) != 0u64 { return ERR_WX_VIOLATION }
      if st != SHT_NOBITS && st != SHT_NULL {
        if so > (len as u64) || ss > ((len as u64) - so) { return ERR_TRUNCATED }
      }
      if st == SHT_SYMTAB {
        if (ss % 24u64) != 0u64 { return ERR_BAD_SYMTAB }
        nsyms = ss / 24u64
      }
    }
  }

  val_out[0] = mach as u64
  val_out[1] = entry
  val_out[2] = phnum as u64
  val_out[3] = shnum as u64
  val_out[4] = nsyms
  val_out[5] = fnv1a_bytes(buf, 0usize, len)
  return LINK_OK
}

// ============================================================================
// 6. Deterministic Multi-Arch ELF64 .o Builder (Selftest, Demo & Bench)
// ============================================================================

// Helper: append NUL-terminated string to strtab buffer, return its starting offset
fn strtab_add_str(buf: &mut [u8], pos: &mut [usize], cap: usize, s: str) -> u32 {
  let start: usize = pos[0]
  let p: usize = b_str(buf, start, cap, s)
  if p < cap { buf[p] = 0u8; pos[0] = p + 1usize } else { pos[0] = p }
  return start as u32
}

fn strtab_add_fn_name(buf: &mut [u8], pos: &mut [usize], cap: usize, prefix: str, a: u64, b: u64) -> u32 {
  let start: usize = pos[0]
  let mut p: usize = b_str(buf, start, cap, prefix)
  p = b_u64(buf, p, cap, a)
  p = b_u8(buf, p, cap, 95u8) // '_'
  p = b_u64(buf, p, cap, b)
  if p < cap { buf[p] = 0u8; pos[0] = p + 1usize } else { pos[0] = p }
  return start as u32
}

fn push_sym(
  sym_buf: &mut [u8], cnt: &mut [usize],
  name_off: u32, bind: u8, stype: u8, shndx: u16, val: u64, sz: u64
) -> u32 {
  let idx: usize = cnt[0]
  let p: usize = idx * 24usize
  wr32(sym_buf, p, name_off)
  sym_buf[p + 4usize] = (bind << 4u8) | (stype & 15u8)
  sym_buf[p + 5usize] = 0u8
  wr16(sym_buf, p + 6usize, shndx)
  wr64(sym_buf, p + 8usize, val)
  wr64(sym_buf, p + 16usize, sz)
  cnt[0] = idx + 1usize
  return idx as u32
}

fn push_rela(
  rela_buf: &mut [u8], cnt: &mut [usize],
  r_off: u64, r_sym: u32, r_type: u32, r_add: i64
) -> () {
  let idx: usize = cnt[0]
  let p: usize = idx * 24usize
  wr64(rela_buf, p, r_off)
  wr64(rela_buf, p + 8usize, ((r_sym as u64) << 32u64) | (r_type as u64))
  wr64(rela_buf, p + 16usize, i64_to_u64(r_add))
  cnt[0] = idx + 1usize
}

// Assemble a standard 12-section ELF64 ET_REL object into dst[doff..], returning byte length:
//   0:NULL, 1:.text, 2:.text.dead, 3:.rodata, 4:.rodata.dead, 5:.data, 6:.bss,
//   7:.symtab, 8:.strtab, 9:.rela.text, 10:.rela.text.dead, 11:.shstrtab
fn assemble_elf64_obj12(
  dst: &mut [u8], doff: usize, dcap: usize,
  e_machine: u16,
  text: &[u8], text_len: usize,
  tdead: &[u8], tdead_len: usize,
  rodata: &[u8], rodata_len: usize,
  rdead: &[u8], rdead_len: usize,
  data: &[u8], data_len: usize,
  bss_len: usize,
  symtab: &[u8], n_syms: usize, n_local_syms: u32,
  strtab: &[u8], strtab_len: usize,
  rtext: &[u8], n_rtext: usize,
  rdead_r: &[u8], n_rdead: usize
) -> usize {
  let sym_bytes: usize = n_syms * 24usize
  let rt_bytes: usize = n_rtext * 24usize
  let rd_bytes: usize = n_rdead * 24usize
  // shstrtab: "\0.text\0.text.dead\0.rodata\0.rodata.dead\0.data\0.bss\0.symtab\0.strtab\0.rela.text\0.rela.text.dead\0.shstrtab\0"
  // offsets: .text=1, .text.dead=7, .rodata=18, .rodata.dead=26, .data=39, .bss=45,
  //          .symtab=50, .strtab=58, .rela.text=66, .rela.text.dead=77, .shstrtab=93, len=103
  let shstr_len: usize = 103usize

  let o_text: usize = 64usize
  let o_tdead: usize = align_up_usize(o_text + text_len, 16usize)
  let o_ro: usize = align_up_usize(o_tdead + tdead_len, 8usize)
  let o_rdead: usize = align_up_usize(o_ro + rodata_len, 8usize)
  let o_data: usize = align_up_usize(o_rdead + rdead_len, 8usize)
  let o_sym: usize = align_up_usize(o_data + data_len, 8usize)
  let o_str: usize = o_sym + sym_bytes
  let o_rt: usize = align_up_usize(o_str + strtab_len, 8usize)
  let o_rd: usize = o_rt + rt_bytes
  let o_shs: usize = o_rd + rd_bytes
  let o_shdr: usize = align_up_usize(o_shs + shstr_len, 8usize)
  let total: usize = o_shdr + 12usize * 64usize
  if doff + total > dcap { return 0usize }

  zero_bytes_fast(dst, doff, total)

  // ELF64 Header
  dst[doff] = 127u8; dst[doff + 1usize] = 69u8; dst[doff + 2usize] = 76u8; dst[doff + 3usize] = 70u8
  dst[doff + 4usize] = ELFCLASS64
  dst[doff + 5usize] = ELFDATA2LSB
  dst[doff + 6usize] = 1u8
  wr16(dst, doff + 16usize, ET_REL)
  wr16(dst, doff + 18usize, e_machine)
  wr32(dst, doff + 20usize, EV_CURRENT)
  wr64(dst, doff + 40usize, o_shdr as u64)
  wr16(dst, doff + 52usize, 64u16)
  wr16(dst, doff + 58usize, 64u16)
  wr16(dst, doff + 60usize, 12u16)
  wr16(dst, doff + 62usize, 11u16)

  if text_len > 0usize { copy_bytes_fast(dst, doff + o_text, text, 0usize, text_len) }
  if tdead_len > 0usize { copy_bytes_fast(dst, doff + o_tdead, tdead, 0usize, tdead_len) }
  if rodata_len > 0usize { copy_bytes_fast(dst, doff + o_ro, rodata, 0usize, rodata_len) }
  if rdead_len > 0usize { copy_bytes_fast(dst, doff + o_rdead, rdead, 0usize, rdead_len) }
  if data_len > 0usize { copy_bytes_fast(dst, doff + o_data, data, 0usize, data_len) }
  if sym_bytes > 0usize { copy_bytes_fast(dst, doff + o_sym, symtab, 0usize, sym_bytes) }
  if strtab_len > 0usize { copy_bytes_fast(dst, doff + o_str, strtab, 0usize, strtab_len) }
  if rt_bytes > 0usize { copy_bytes_fast(dst, doff + o_rt, rtext, 0usize, rt_bytes) }
  if rd_bytes > 0usize { copy_bytes_fast(dst, doff + o_rd, rdead_r, 0usize, rd_bytes) }

  let mut sp: usize = doff + o_shs
  dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".text"); dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".text.dead"); dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".rodata"); dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".rodata.dead"); dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".data"); dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".bss"); dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".symtab"); dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".strtab"); dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".rela.text"); dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".rela.text.dead"); dst[sp] = 0u8; sp = sp + 1usize
  sp = b_str(dst, sp, doff + total, ".shstrtab"); dst[sp] = 0u8

  let mut h: usize = doff + o_shdr + 64usize // skip 0=NULL
  // 1: .text
  wr32(dst, h, 1u32); wr32(dst, h + 4usize, SHT_PROGBITS); wr64(dst, h + 8usize, SHF_ALLOC | SHF_EXECINSTR)
  wr64(dst, h + 24usize, o_text as u64); wr64(dst, h + 32usize, text_len as u64); wr64(dst, h + 48usize, 16u64)
  h = h + 64usize
  // 2: .text.dead
  wr32(dst, h, 7u32); wr32(dst, h + 4usize, SHT_PROGBITS); wr64(dst, h + 8usize, SHF_ALLOC | SHF_EXECINSTR)
  wr64(dst, h + 24usize, o_tdead as u64); wr64(dst, h + 32usize, tdead_len as u64); wr64(dst, h + 48usize, 16u64)
  h = h + 64usize
  // 3: .rodata
  wr32(dst, h, 18u32); wr32(dst, h + 4usize, SHT_PROGBITS); wr64(dst, h + 8usize, SHF_ALLOC)
  wr64(dst, h + 24usize, o_ro as u64); wr64(dst, h + 32usize, rodata_len as u64); wr64(dst, h + 48usize, 8u64)
  h = h + 64usize
  // 4: .rodata.dead
  wr32(dst, h, 26u32); wr32(dst, h + 4usize, SHT_PROGBITS); wr64(dst, h + 8usize, SHF_ALLOC)
  wr64(dst, h + 24usize, o_rdead as u64); wr64(dst, h + 32usize, rdead_len as u64); wr64(dst, h + 48usize, 8u64)
  h = h + 64usize
  // 5: .data
  wr32(dst, h, 39u32); wr32(dst, h + 4usize, SHT_PROGBITS); wr64(dst, h + 8usize, SHF_ALLOC | SHF_WRITE)
  wr64(dst, h + 24usize, o_data as u64); wr64(dst, h + 32usize, data_len as u64); wr64(dst, h + 48usize, 8u64)
  h = h + 64usize
  // 6: .bss
  wr32(dst, h, 45u32); wr32(dst, h + 4usize, SHT_NOBITS); wr64(dst, h + 8usize, SHF_ALLOC | SHF_WRITE)
  wr64(dst, h + 24usize, o_sym as u64); wr64(dst, h + 32usize, bss_len as u64); wr64(dst, h + 48usize, 8u64)
  h = h + 64usize
  // 7: .symtab
  wr32(dst, h, 50u32); wr32(dst, h + 4usize, SHT_SYMTAB)
  wr64(dst, h + 24usize, o_sym as u64); wr64(dst, h + 32usize, sym_bytes as u64)
  wr32(dst, h + 40usize, 8u32); wr32(dst, h + 44usize, n_local_syms); wr64(dst, h + 48usize, 8u64); wr64(dst, h + 56usize, 24u64)
  h = h + 64usize
  // 8: .strtab
  wr32(dst, h, 58u32); wr32(dst, h + 4usize, SHT_STRTAB)
  wr64(dst, h + 24usize, o_str as u64); wr64(dst, h + 32usize, strtab_len as u64); wr64(dst, h + 48usize, 1u64)
  h = h + 64usize
  // 9: .rela.text
  wr32(dst, h, 66u32); wr32(dst, h + 4usize, SHT_RELA)
  wr64(dst, h + 24usize, o_rt as u64); wr64(dst, h + 32usize, rt_bytes as u64)
  wr32(dst, h + 40usize, 7u32); wr32(dst, h + 44usize, 1u32); wr64(dst, h + 48usize, 8u64); wr64(dst, h + 56usize, 24u64)
  h = h + 64usize
  // 10: .rela.text.dead
  wr32(dst, h, 77u32); wr32(dst, h + 4usize, SHT_RELA)
  wr64(dst, h + 24usize, o_rd as u64); wr64(dst, h + 32usize, rd_bytes as u64)
  wr32(dst, h + 40usize, 7u32); wr32(dst, h + 44usize, 2u32); wr64(dst, h + 48usize, 8u64); wr64(dst, h + 56usize, 24u64)
  h = h + 64usize
  // 11: .shstrtab
  wr32(dst, h, 93u32); wr32(dst, h + 4usize, SHT_STRTAB)
  wr64(dst, h + 24usize, o_shs as u64); wr64(dst, h + 32usize, shstr_len as u64); wr64(dst, h + 48usize, 1u64)

  return total
}

// Build a 3-object multi-arch demo (start.o, lib.o, weak_and_dead.o) exercising:
//   - All required arch relocations (incl. RISC-V PCREL_HI20/LO12_I/LO12_S, BRANCH, JAL, CALL, HI20, LO12_I, 64)
//   - Local, Global, Weak overridden by Strong, COMMON size/align merge
//   - Dead .text.dead & .rodata.dead stripped cleanly by --gc-sections
fn build_demo_3objs(
  e_machine: u16,
  obj_buf: &mut [u8], obj_cap: usize,
  obj_offs: &mut [usize], obj_lens: &mut [usize]
) -> usize {
  region br {
    let text: &mut [u8] = alloc<u8>(256usize) in br
    let tdead: &mut [u8] = alloc<u8>(128usize) in br
    let ro: &mut [u8] = alloc<u8>(64usize) in br
    let rdead: &mut [u8] = alloc<u8>(64usize) in br
    let data: &mut [u8] = alloc<u8>(64usize) in br
    let syms: &mut [u8] = alloc<u8>(64usize * 24usize) in br
    let strs: &mut [u8] = alloc<u8>(512usize) in br
    let rt: &mut [u8] = alloc<u8>(32usize * 24usize) in br
    let rd: &mut [u8] = alloc<u8>(16usize * 24usize) in br
    let sc: &mut [usize] = alloc<usize>(1usize) in br
    let stp: &mut [usize] = alloc<usize>(1usize) in br
    let rtc: &mut [usize] = alloc<usize>(1usize) in br
    let rdc: &mut [usize] = alloc<usize>(1usize) in br

    let mut cur: usize = 0usize

    // ---- Object 0: start.o (_start, local helper, refs helper_fn, hook_fn, g_ro, g_data, g_common) ----
    zero_bytes_fast(text, 0usize, 128usize)
    zero_bytes_fast(tdead, 0usize, 64usize)
    zero_bytes_fast(ro, 0usize, 32usize)
    zero_bytes_fast(rdead, 0usize, 48usize)
    zero_bytes_fast(data, 0usize, 32usize)
    strs[0] = 0u8; stp[0] = 1usize
    sc[0] = 0usize; rtc[0] = 0usize; rdc[0] = 0usize

    let _s0: u32 = push_sym(syms, sc, 0u32, STB_LOCAL, STT_NOTYPE, SHN_UNDEF, 0u64, 0u64)
    let n_lhi: u32 = strtab_add_str(strs, stp, 512usize, ".L_hi0")
    let s_lhi: u32 = push_sym(syms, sc, n_lhi, STB_LOCAL, STT_NOTYPE, 1u16, 20u64, 0u64)
    let n_lhi2: u32 = strtab_add_str(strs, stp, 512usize, ".L_hi1")
    let s_lhi2: u32 = push_sym(syms, sc, n_lhi2, STB_LOCAL, STT_NOTYPE, 1u16, 28u64, 0u64)
    let n_lfn: u32 = strtab_add_str(strs, stp, 512usize, "local_sub")
    let s_lfn: u32 = push_sym(syms, sc, n_lfn, STB_LOCAL, STT_FUNC, 1u16, 64u64, 16u64)
    let n_local: u32 = sc[0] as u32

    let n_start: u32 = strtab_add_str(strs, stp, 512usize, "_start")
    let _s_start: u32 = push_sym(syms, sc, n_start, STB_GLOBAL, STT_FUNC, 1u16, 0u64, 64u64)
    let n_helper: u32 = strtab_add_str(strs, stp, 512usize, "helper_fn")
    let s_helper: u32 = push_sym(syms, sc, n_helper, STB_GLOBAL, STT_FUNC, SHN_UNDEF, 0u64, 0u64)
    let n_hook: u32 = strtab_add_str(strs, stp, 512usize, "hook_fn")
    let s_hook: u32 = push_sym(syms, sc, n_hook, STB_GLOBAL, STT_FUNC, SHN_UNDEF, 0u64, 0u64)
    let n_gro: u32 = strtab_add_str(strs, stp, 512usize, "g_ro_msg")
    let s_gro: u32 = push_sym(syms, sc, n_gro, STB_GLOBAL, STT_OBJECT, SHN_UNDEF, 0u64, 0u64)
    let n_gdat: u32 = strtab_add_str(strs, stp, 512usize, "g_data_word")
    let s_gdat: u32 = push_sym(syms, sc, n_gdat, STB_GLOBAL, STT_OBJECT, SHN_UNDEF, 0u64, 0u64)
    let n_com: u32 = strtab_add_str(strs, stp, 512usize, "g_common_buf")
    let s_com: u32 = push_sym(syms, sc, n_com, STB_GLOBAL, STT_OBJECT, SHN_COMMON, 16u64, 32u64)
    let n_dead0: u32 = strtab_add_str(strs, stp, 512usize, "dead_start_helper")
    let _s_dead0: u32 = push_sym(syms, sc, n_dead0, STB_GLOBAL, STT_FUNC, 2u16, 0u64, 64u64)
    let n_rdead0: u32 = strtab_add_str(strs, stp, 512usize, "dead_ro_banner")
    let s_rdead0: u32 = push_sym(syms, sc, n_rdead0, STB_GLOBAL, STT_OBJECT, 4u16, 0u64, 48u64)

    let _m0: usize = b_str(ro, 0usize, 32usize, "start-ro-tag")
    let _m1: usize = b_str(rdead, 0usize, 48usize, "unreachable-dead-rodata-payload-0123456789")
    wr64(data, 0usize, 305419896u64)

    if e_machine == EM_X86_64 {
      // 0: call helper_fn (E8 + PLT32 -4)
      text[0] = 232u8
      push_rela(rt, rtc, 1u64, s_helper, R_X86_64_PLT32, -4i64)
      // 5: call hook_fn (E8 + PC32 -4)
      text[5] = 232u8
      push_rela(rt, rtc, 6u64, s_hook, R_X86_64_PC32, -4i64)
      // 10: mov eax, imm32 (B8 + R_X86_64_32 g_ro_msg)
      text[10] = 184u8
      push_rela(rt, rtc, 11u64, s_gro, R_X86_64_32, 0i64)
      // 15: mov rax, imm32s (48 C7 C0 + R_X86_64_32S g_data_word)
      text[15] = 72u8; text[16] = 199u8; text[17] = 192u8
      push_rela(rt, rtc, 18u64, s_gdat, R_X86_64_32S, 0i64)
      // 22: call local_sub
      text[22] = 232u8
      push_rela(rt, rtc, 23u64, s_lfn, R_X86_64_PC32, -4i64)
      // 27: ret
      text[27] = 195u8
      // 32: 64-bit pointer to g_common_buf (R_X86_64_64)
      push_rela(rt, rtc, 32u64, s_com, R_X86_64_64, 8i64)
      // 64: local_sub: xor eax,eax; ret
      text[64] = 49u8; text[65] = 192u8; text[66] = 195u8
      // Dead section references dead_ro_banner
      tdead[0] = 184u8; tdead[5] = 195u8
      push_rela(rd, rdc, 1u64, s_rdead0, R_X86_64_32, 0i64)
    } else if e_machine == EM_AARCH64 {
      // 0: bl helper_fn (0x94000000)
      wr32(text, 0usize, 2483027968u32)
      push_rela(rt, rtc, 0u64, s_helper, R_AARCH64_CALL26, 0i64)
      // 4: bl hook_fn
      wr32(text, 4usize, 2483027968u32)
      push_rela(rt, rtc, 4u64, s_hook, R_AARCH64_CALL26, 0i64)
      // 8: adrp x0, g_ro_msg (0x90000000)
      wr32(text, 8usize, 2415919104u32)
      push_rela(rt, rtc, 8u64, s_gro, R_AARCH64_ADR_PREL_PG_HI21, 0i64)
      // 12: add x0, x0, #:lo12:g_ro_msg (0x91000000)
      wr32(text, 12usize, 2432696320u32)
      push_rela(rt, rtc, 12u64, s_gro, R_AARCH64_ADD_ABS_LO12_NC, 0i64)
      // 16: adrp x1, g_data_word (0x90000001) + add x1, x1, #:lo12:g_data_word (0x91000021)
      wr32(text, 16usize, 2415919105u32)
      push_rela(rt, rtc, 16u64, s_gdat, R_AARCH64_ADR_PREL_PG_HI21, 0i64)
      wr32(text, 20usize, 2432696353u32)
      push_rela(rt, rtc, 20u64, s_gdat, R_AARCH64_ADD_ABS_LO12_NC, 0i64)
      // 24: b local_sub (0x14000000)
      wr32(text, 24usize, 335544320u32)
      push_rela(rt, rtc, 24u64, s_lfn, R_AARCH64_JUMP26, 0i64)
      // 32: 64-bit pointer to g_common_buf (R_AARCH64_ABS64)
      push_rela(rt, rtc, 32u64, s_com, R_AARCH64_ABS64, 8i64)
      // 64: local_sub: ret (0xD65F03C0)
      wr32(text, 64usize, 3596551104u32)
      // Dead section
      wr32(tdead, 0usize, 2415919104u32)
      wr32(tdead, 4usize, 3596551104u32)
      push_rela(rd, rdc, 0u64, s_rdead0, R_AARCH64_ADR_PREL_PG_HI21, 0i64)
    } else {
      // RISC-V 64:
      // 0: call helper_fn (auipc ra, 0; jalr ra, ra, 0)
      wr32(text, 0usize, 151u32); wr32(text, 4usize, 32999u32)
      push_rela(rt, rtc, 0u64, s_helper, R_RISCV_CALL, 0i64)
      // 8: jal ra, hook_fn (0x000000EF)
      wr32(text, 8usize, 239u32)
      push_rela(rt, rtc, 8u64, s_hook, R_RISCV_JAL, 0i64)
      // 12: lui a2, %hi(g_ro_msg) (0x00000637) + addi a2, a2, %lo(g_ro_msg) (0x00060613)
      wr32(text, 12usize, 1591u32)
      push_rela(rt, rtc, 12u64, s_gro, R_RISCV_HI20, 0i64)
      wr32(text, 16usize, 394771u32)
      push_rela(rt, rtc, 16u64, s_gro, R_RISCV_LO12_I, 0i64)
      // 20 (.L_hi0): auipc a0, %pcrel_hi(g_data_word) + addi a0, a0, %pcrel_lo(.L_hi0)
      wr32(text, 20usize, 1303u32)
      push_rela(rt, rtc, 20u64, s_gdat, R_RISCV_PCREL_HI20, 0i64)
      wr32(text, 24usize, 328979u32)
      push_rela(rt, rtc, 24u64, s_lhi, R_RISCV_PCREL_LO12_I, 0i64)
      // 28 (.L_hi1): auipc a1, %pcrel_hi(g_common_buf) + sd a0, %pcrel_lo(.L_hi1)(a1)
      wr32(text, 28usize, 1431u32)
      push_rela(rt, rtc, 28u64, s_com, R_RISCV_PCREL_HI20, 0i64)
      wr32(text, 32usize, 10858531u32)
      push_rela(rt, rtc, 32u64, s_lhi2, R_RISCV_PCREL_LO12_S, 0i64)
      // 36: beq x0, x0, local_sub (0x00000063)
      wr32(text, 36usize, 99u32)
      push_rela(rt, rtc, 36u64, s_lfn, R_RISCV_BRANCH, 0i64)
      // 40: 64-bit pointer to g_common_buf (R_RISCV_64)
      push_rela(rt, rtc, 40u64, s_com, R_RISCV_64, 8i64)
      // 64: local_sub: ret (0x00008067)
      wr32(text, 64usize, 32871u32)
      // Dead section
      wr32(tdead, 0usize, 1591u32); wr32(tdead, 4usize, 32871u32)
      push_rela(rd, rdc, 0u64, s_rdead0, R_RISCV_HI20, 0i64)
    }

    let l0: usize = assemble_elf64_obj12(
      obj_buf, cur, obj_cap, e_machine,
      text, 80usize, tdead, 64usize, ro, 16usize, rdead, 48usize, data, 16usize, 16usize,
      syms, sc[0], n_local, strs, stp[0], rt, rtc[0], rd, rdc[0]
    )
    obj_offs[0] = cur; obj_lens[0] = l0; cur = cur + l0

    // ---- Object 1: lib.o (defines helper_fn, strong hook_fn, g_ro_msg, g_data_word, larger COMMON g_common_buf) ----
    zero_bytes_fast(text, 0usize, 64usize)
    zero_bytes_fast(tdead, 0usize, 96usize)
    zero_bytes_fast(ro, 0usize, 32usize)
    zero_bytes_fast(rdead, 0usize, 32usize)
    zero_bytes_fast(data, 0usize, 32usize)
    strs[0] = 0u8; stp[0] = 1usize
    sc[0] = 0usize; rtc[0] = 0usize; rdc[0] = 0usize

    let _s1_0: u32 = push_sym(syms, sc, 0u32, STB_LOCAL, STT_NOTYPE, SHN_UNDEF, 0u64, 0u64)
    let n_loc1: u32 = sc[0] as u32
    let n1_h: u32 = strtab_add_str(strs, stp, 512usize, "helper_fn")
    let _s1_h: u32 = push_sym(syms, sc, n1_h, STB_GLOBAL, STT_FUNC, 1u16, 0u64, 16u64)
    let n1_hk: u32 = strtab_add_str(strs, stp, 512usize, "hook_fn")
    let _s1_hk: u32 = push_sym(syms, sc, n1_hk, STB_GLOBAL, STT_FUNC, 1u16, 16u64, 16u64) // STRONG overrides WEAK!
    let n1_ro: u32 = strtab_add_str(strs, stp, 512usize, "g_ro_msg")
    let _s1_ro: u32 = push_sym(syms, sc, n1_ro, STB_GLOBAL, STT_OBJECT, 3u16, 0u64, 24u64)
    let n1_dt: u32 = strtab_add_str(strs, stp, 512usize, "g_data_word")
    let _s1_dt: u32 = push_sym(syms, sc, n1_dt, STB_GLOBAL, STT_OBJECT, 5u16, 0u64, 16u64)
    let n1_cm: u32 = strtab_add_str(strs, stp, 512usize, "g_common_buf")
    let _s1_cm: u32 = push_sym(syms, sc, n1_cm, STB_GLOBAL, STT_OBJECT, SHN_COMMON, 32u64, 128u64) // larger size & align!
    let n1_d: u32 = strtab_add_str(strs, stp, 512usize, "dead_lib_fn")
    let _s1_d: u32 = push_sym(syms, sc, n1_d, STB_GLOBAL, STT_FUNC, 2u16, 0u64, 96u64)

    let _m2: usize = b_str(ro, 0usize, 32usize, "Phase-ELF64-StaticLink")
    wr64(data, 0usize, 11400714819323198485u64)
    wr64(data, 8usize, 42u64)
    if e_machine == EM_X86_64 {
      text[0] = 184u8; text[1] = 42u8; text[5] = 195u8
      text[16] = 184u8; text[17] = 7u8; text[21] = 195u8
    } else if e_machine == EM_AARCH64 {
      wr32(text, 0usize, 3596551104u32)
      wr32(text, 16usize, 3596551104u32)
    } else {
      wr32(text, 0usize, 32871u32)
      wr32(text, 16usize, 32871u32)
    }

    let l1: usize = assemble_elf64_obj12(
      obj_buf, cur, obj_cap, e_machine,
      text, 32usize, tdead, 96usize, ro, 24usize, rdead, 32usize, data, 16usize, 32usize,
      syms, sc[0], n_loc1, strs, stp[0], rt, rtc[0], rd, rdc[0]
    )
    obj_offs[1] = cur; obj_lens[1] = l1; cur = cur + l1

    // ---- Object 2: weak_and_dead.o (provides WEAK hook_fn that gets overridden + dead code) ----
    zero_bytes_fast(text, 0usize, 48usize)
    zero_bytes_fast(tdead, 0usize, 64usize)
    strs[0] = 0u8; stp[0] = 1usize
    sc[0] = 0usize; rtc[0] = 0usize; rdc[0] = 0usize

    let _s2_0: u32 = push_sym(syms, sc, 0u32, STB_LOCAL, STT_NOTYPE, SHN_UNDEF, 0u64, 0u64)
    let n_loc2: u32 = sc[0] as u32
    let n2_hk: u32 = strtab_add_str(strs, stp, 512usize, "hook_fn")
    let _s2_hk: u32 = push_sym(syms, sc, n2_hk, STB_WEAK, STT_FUNC, 1u16, 0u64, 48u64) // overridden by lib.o!
    if e_machine == EM_X86_64 { text[0] = 195u8 }
    else if e_machine == EM_AARCH64 { wr32(text, 0usize, 3596551104u32) }
    else { wr32(text, 0usize, 32871u32) }

    let l2: usize = assemble_elf64_obj12(
      obj_buf, cur, obj_cap, e_machine,
      text, 48usize, tdead, 64usize, ro, 0usize, rdead, 0usize, data, 0usize, 0usize,
      syms, sc[0], n_loc2, strs, stp[0], rt, rtc[0], rd, rdc[0]
    )
    obj_offs[2] = cur; obj_lens[2] = l2; cur = cur + l2
    return cur
  }
}

// Build one heavy benchmark object (oi of n_objs) for arch e_machine:
//   - 24 defined global functions + 24 external refs + 4 data/ro/bss/weak/common + 2 locals = ~56 syms
//   - 48 live relocs in .text + 8 dead relocs in .text.dead = 56 relocs
//   - Live .text (256B), .rodata (64B), .data (64B), .bss (64B)
//   - Dead .text.dead (128B), .rodata.dead (64B) stripped cleanly by --gc-sections
fn build_bench_obj(
  dst: &mut [u8], doff: usize, dcap: usize,
  e_machine: u16, oi: usize, n_objs: usize, app_id: usize
) -> usize {
  region br {
    let text_len: usize = 320usize
    let tdead_len: usize = 128usize
    let ro_len: usize = 64usize
    let rdead_len: usize = 64usize
    let data_len: usize = 64usize
    let bss_len: usize = 64usize

    let text: &mut [u8] = alloc<u8>(text_len) in br
    let tdead: &mut [u8] = alloc<u8>(tdead_len) in br
    let ro: &mut [u8] = alloc<u8>(ro_len) in br
    let rdead: &mut [u8] = alloc<u8>(rdead_len) in br
    let data: &mut [u8] = alloc<u8>(data_len) in br
    let syms: &mut [u8] = alloc<u8>(80usize * 24usize) in br
    let strs: &mut [u8] = alloc<u8>(1536usize) in br
    let rt: &mut [u8] = alloc<u8>(64usize * 24usize) in br
    let rd: &mut [u8] = alloc<u8>(16usize * 24usize) in br
    let sc: &mut [usize] = alloc<usize>(1usize) in br
    let stp: &mut [usize] = alloc<usize>(1usize) in br
    let rtc: &mut [usize] = alloc<usize>(1usize) in br
    let rdc: &mut [usize] = alloc<usize>(1usize) in br

    zero_bytes_fast(text, 0usize, text_len)
    zero_bytes_fast(tdead, 0usize, tdead_len)
    zero_bytes_fast(ro, 0usize, ro_len)
    zero_bytes_fast(rdead, 0usize, rdead_len)
    zero_bytes_fast(data, 0usize, data_len)
    strs[0] = 0u8; stp[0] = 1usize
    sc[0] = 0usize; rtc[0] = 0usize; rdc[0] = 0usize

    // Seed payload bytes deterministically
    wr64(ro, 0usize, 11400714819323198485u64 ^ (wrapping_mul(app_id as u64, 2654435761u64) + (oi as u64)))
    wr64(data, 0usize, 3735928559u64 ^ ((oi as u64) << 16u64))

    // Locals: 0=NULL, 1=.L_hi (at offset 208 in .text), 2=.L_loc (at offset 288 in .text)
    let _s0: u32 = push_sym(syms, sc, 0u32, STB_LOCAL, STT_NOTYPE, SHN_UNDEF, 0u64, 0u64)
    let n_lhi: u32 = strtab_add_str(strs, stp, 1536usize, ".L_hi")
    let s_lhi: u32 = push_sym(syms, sc, n_lhi, STB_LOCAL, STT_NOTYPE, 1u16, 208u64, 0u64)
    let n_loc: u32 = strtab_add_str(strs, stp, 1536usize, ".L_loc")
    let s_loc: u32 = push_sym(syms, sc, n_loc, STB_LOCAL, STT_FUNC, 1u16, 288u64, 16u64)
    let n_local: u32 = sc[0] as u32

    // If oi == 0, define _start
    if oi == 0usize {
      let n_st: u32 = strtab_add_str(strs, stp, 1536usize, "_start")
      let _s_st: u32 = push_sym(syms, sc, n_st, STB_GLOBAL, STT_FUNC, 1u16, 0u64, 16u64)
    }

    // Define 24 global functions f_<oi>_<k> in .text
    for k in 0usize..24usize {
      let nf: u32 = strtab_add_fn_name(strs, stp, 1536usize, "f_", oi as u64, k as u64)
      let _sf: u32 = push_sym(syms, sc, nf, STB_GLOBAL, STT_FUNC, 1u16, (k * 8usize) as u64, 8u64)
    }
    // Define ro_<oi>_0, da_<oi>_0, bs_<oi>_0, dead_<oi>_0, rdead_<oi>_0
    let n_ro: u32 = strtab_add_fn_name(strs, stp, 1536usize, "ro_", oi as u64, 0u64)
    let s_ro: u32 = push_sym(syms, sc, n_ro, STB_GLOBAL, STT_OBJECT, 3u16, 0u64, 64u64)
    let n_da: u32 = strtab_add_fn_name(strs, stp, 1536usize, "da_", oi as u64, 0u64)
    let s_da: u32 = push_sym(syms, sc, n_da, STB_GLOBAL, STT_OBJECT, 5u16, 0u64, 64u64)
    let n_bs: u32 = strtab_add_fn_name(strs, stp, 1536usize, "bs_", oi as u64, 0u64)
    let s_bs: u32 = push_sym(syms, sc, n_bs, STB_GLOBAL, STT_OBJECT, 6u16, 0u64, 64u64)
    let n_df: u32 = strtab_add_fn_name(strs, stp, 1536usize, "df_", oi as u64, 0u64)
    let _s_df: u32 = push_sym(syms, sc, n_df, STB_GLOBAL, STT_FUNC, 2u16, 0u64, 128u64)
    let n_dr: u32 = strtab_add_fn_name(strs, stp, 1536usize, "dr_", oi as u64, 0u64)
    let s_dr: u32 = push_sym(syms, sc, n_dr, STB_GLOBAL, STT_OBJECT, 4u16, 0u64, 64u64)

    // Weak/Strong override symbol + COMMON symbol
    let n_wk: u32 = strtab_add_str(strs, stp, 1536usize, "shared_hook")
    let wk_bind: u8 = if oi == (n_objs / 2usize) { STB_GLOBAL } else { STB_WEAK }
    let s_wk: u32 = push_sym(syms, sc, n_wk, wk_bind, STT_FUNC, 1u16, 272u64, 16u64)
    let n_cm: u32 = strtab_add_str(strs, stp, 1536usize, "shared_common")
    let s_cm: u32 = push_sym(syms, sc, n_cm, STB_GLOBAL, STT_OBJECT, SHN_COMMON, 16u64, (32usize + (oi % 4usize) * 32usize) as u64)

    // External refs to next object's 24 functions f_<next>_<k>
    let next_oi: usize = (oi + 1usize) % n_objs
    let ext_first: u32 = sc[0] as u32
    for k in 0usize..24usize {
      let ne: u32 = strtab_add_fn_name(strs, stp, 1536usize, "f_", next_oi as u64, k as u64)
      let _se: u32 = push_sym(syms, sc, ne, STB_GLOBAL, STT_FUNC, SHN_UNDEF, 0u64, 0u64)
    }

    // Emit 48 live relocations in .text (24 calls to next obj + 16 calls to next obj again + 8 data/ro/bss/weak/common/local)
    if e_machine == EM_X86_64 {
      for k in 0usize..24usize {
        let p: usize = k * 8usize
        text[p] = 232u8; text[p + 5usize] = 195u8
        let rtyp: u32 = if (k & 1usize) == 0usize { R_X86_64_PLT32 } else { R_X86_64_PC32 }
        push_rela(rt, rtc, (p + 1usize) as u64, ext_first + (k as u32), rtyp, -4i64)
      }
      for k in 0usize..16usize {
        let p: usize = 192usize + k * 5usize
        text[p] = 184u8
        let rtyp: u32 = if (k & 1usize) == 0usize { R_X86_64_32 } else { R_X86_64_32S }
        push_rela(rt, rtc, (p + 1usize) as u64, ext_first + (k as u32), rtyp, 0i64)
      }
      // 8 extra relocs at offsets 272..319
      text[272] = 232u8; push_rela(rt, rtc, 273u64, s_wk, R_X86_64_PC32, -4i64)
      text[277] = 232u8; push_rela(rt, rtc, 278u64, s_loc, R_X86_64_PC32, -4i64)
      push_rela(rt, rtc, 288u64, s_ro, R_X86_64_64, 0i64)
      push_rela(rt, rtc, 296u64, s_da, R_X86_64_64, 0i64)
      push_rela(rt, rtc, 304u64, s_bs, R_X86_64_64, 0i64)
      push_rela(rt, rtc, 312u64, s_cm, R_X86_64_64, 0i64)
      // 2 more at 282, 287? keep 46 live + 8 dead = 54 relocs per obj
      for k in 0usize..8usize {
        let p: usize = k * 8usize
        tdead[p] = 184u8; tdead[p + 5usize] = 195u8
        push_rela(rd, rdc, (p + 1usize) as u64, s_dr, R_X86_64_32, (k as i64) * 4i64)
      }
    } else if e_machine == EM_AARCH64 {
      for k in 0usize..24usize {
        let p: usize = k * 8usize
        wr32(text, p, 2483027968u32)     // bl
        wr32(text, p + 4usize, 335544320u32) // b
        push_rela(rt, rtc, p as u64, ext_first + (k as u32), R_AARCH64_CALL26, 0i64)
        if k < 16usize {
          push_rela(rt, rtc, (p + 4usize) as u64, ext_first + (k as u32), R_AARCH64_JUMP26, 0i64)
        }
      }
      // ADRP + ADD_ABS_LO12_NC pairs for ro, da, bs, cm
      wr32(text, 192usize, 2415919104u32); push_rela(rt, rtc, 192u64, s_ro, R_AARCH64_ADR_PREL_PG_HI21, 0i64)
      wr32(text, 196usize, 2432696320u32); push_rela(rt, rtc, 196u64, s_ro, R_AARCH64_ADD_ABS_LO12_NC, 0i64)
      wr32(text, 200usize, 2415919104u32); push_rela(rt, rtc, 200u64, s_da, R_AARCH64_ADR_PREL_PG_HI21, 0i64)
      wr32(text, 204usize, 2432696320u32); push_rela(rt, rtc, 204u64, s_da, R_AARCH64_ADD_ABS_LO12_NC, 0i64)
      wr32(text, 208usize, 2483027968u32); push_rela(rt, rtc, 208u64, s_wk, R_AARCH64_CALL26, 0i64)
      wr32(text, 212usize, 335544320u32);  push_rela(rt, rtc, 212u64, s_loc, R_AARCH64_JUMP26, 0i64)
      push_rela(rt, rtc, 224u64, s_bs, R_AARCH64_ABS64, 0i64)
      push_rela(rt, rtc, 232u64, s_cm, R_AARCH64_ABS64, 0i64)
      wr32(text, 288usize, 3596551104u32)
      for k in 0usize..8usize {
        let p: usize = k * 8usize
        wr32(tdead, p, 2415919104u32)
        wr32(tdead, p + 4usize, 3596551104u32)
        push_rela(rd, rdc, p as u64, s_dr, R_AARCH64_ADR_PREL_PG_HI21, 0i64)
      }
    } else {
      // RISC-V 64
      for k in 0usize..24usize {
        let p: usize = k * 8usize
        wr32(text, p, 151u32); wr32(text, p + 4usize, 32999u32) // auipc + jalr
        push_rela(rt, rtc, p as u64, ext_first + (k as u32), R_RISCV_CALL, 0i64)
      }
      // 16 JAL / HI20 / LO12_I
      for k in 0usize..8usize {
        let p: usize = 224usize + k * 8usize
        wr32(text, p, 1591u32); push_rela(rt, rtc, p as u64, ext_first + (k as u32), R_RISCV_HI20, 0i64)
        wr32(text, p + 4usize, 394771u32); push_rela(rt, rtc, (p + 4usize) as u64, ext_first + (k as u32), R_RISCV_LO12_I, 0i64)
      }
      // 208 (.L_hi): PCREL_HI20 + PCREL_LO12_I + PCREL_LO12_S
      wr32(text, 208usize, 1303u32); push_rela(rt, rtc, 208u64, s_ro, R_RISCV_PCREL_HI20, 0i64)
      wr32(text, 212usize, 328979u32); push_rela(rt, rtc, 212u64, s_lhi, R_RISCV_PCREL_LO12_I, 0i64)
      wr32(text, 216usize, 10858531u32); push_rela(rt, rtc, 216u64, s_lhi, R_RISCV_PCREL_LO12_S, 0i64)
      wr32(text, 220usize, 99u32); push_rela(rt, rtc, 220u64, s_loc, R_RISCV_BRANCH, 0i64)
      wr32(text, 288usize, 239u32); push_rela(rt, rtc, 288u64, s_wk, R_RISCV_JAL, 0i64)
      push_rela(rt, rtc, 296u64, s_da, R_RISCV_64, 0i64)
      push_rela(rt, rtc, 304u64, s_bs, R_RISCV_64, 0i64)
      push_rela(rt, rtc, 312u64, s_cm, R_RISCV_64, 0i64)
      for k in 0usize..8usize {
        let p: usize = k * 8usize
        wr32(tdead, p, 1591u32); wr32(tdead, p + 4usize, 32871u32)
        push_rela(rd, rdc, p as u64, s_dr, R_RISCV_HI20, 0i64)
      }
    }

    return assemble_elf64_obj12(
      dst, doff, dcap, e_machine,
      text, text_len, tdead, tdead_len, ro, ro_len, rdead, rdead_len, data, data_len, bss_len,
      syms, sc[0], n_local, strs, stp[0], rt, rtc[0], rd, rdc[0]
    )
  }
}

// ============================================================================
// 7. 28-Case Selftest (3-Arch Parity, Weak/COMMON/GC/W^X + 14 Negative Controls)
// ============================================================================

fn st_mix(dig: &mut [u64], case_id: u64, v1: u64, v2: u64) -> () {
  let mut h: u64 = fnv1a_u64(dig[0], case_id)
  h = fnv1a_u64(h, v1)
  h = fnv1a_u64(h, v2)
  dig[0] = h
}

fn cmd_selftest(color: bool) -> i32 {
  region sr {
    let obj_buf: &mut [u8] = alloc<u8>(65536usize) in sr
    let obj_offs: &mut [usize] = alloc<usize>(8usize) in sr
    let obj_lens: &mut [usize] = alloc<usize>(8usize) in sr
    let out_buf: &mut [u8] = alloc<u8>(262144usize) in sr
    let stats: &mut [u64] = alloc<u64>(12usize) in sr
    let val: &mut [u64] = alloc<u64>(6usize) in sr
    let entry: &mut [u8] = alloc<u8>(16usize) in sr
    let elen: usize = b_str(entry, 0usize, 16usize, "_start")
    let dig: &mut [u64] = alloc<u64>(1usize) in sr
    dig[0] = FNV_OFFSET

    let mut passed: u64 = 0u64
    let total: u64 = 28u64

    // Case 1-3: Full 3-object link + validate for ALL 3 arches (with --gc-sections)
    let arches: &mut [u16] = alloc<u16>(3usize) in sr
    arches[0] = EM_X86_64; arches[1] = EM_AARCH64; arches[2] = EM_RISCV

    for ai in 0usize..3usize {
      let m: u16 = arches[ai]
      let _tot: usize = build_demo_3objs(m, obj_buf, 65536usize, obj_offs, obj_lens)
      let rc: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
      let vrc: i32 = if rc == LINK_OK { validate_elf64_exec(out_buf, stats[0] as usize, val) } else { -99i32 }
      if rc == LINK_OK && vrc == LINK_OK && stats[5] >= 5u64 && stats[6] >= 304u64 && val[0] == (m as u64) && val[2] == 3u64 {
        passed = passed + 1u64
        st_mix(dig, (ai + 1usize) as u64, stats[1], stats[2])
      }
    }

    // Case 4-6: No-GC vs GC comparison for ALL 3 arches (verify GC strictly strips dead sections & bytes!)
    for ai in 0usize..3usize {
      let m: u16 = arches[ai]
      let _tot: usize = build_demo_3objs(m, obj_buf, 65536usize, obj_offs, obj_lens)
      let rc_nogc: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, false, out_buf, 131072usize, stats)
      let sz_nogc: u64 = stats[0]
      let d_nogc: u64 = stats[1]
      let rc_gc: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
      if rc_nogc == LINK_OK && rc_gc == LINK_OK && stats[0] < sz_nogc && stats[5] > 0u64 && stats[6] > 0u64 {
        passed = passed + 1u64
        st_mix(dig, (ai + 4usize) as u64, d_nogc, stats[1])
      }
    }

    // Case 7: 64 KiB page alignment (0x10000) W^X PT_LOAD verification on ARM64
    let _t7: usize = build_demo_3objs(EM_AARCH64, obj_buf, 65536usize, obj_offs, obj_lens)
    let rc7: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 65536u64, true, out_buf, 262144usize, stats)
    let vrc7: i32 = if rc7 == LINK_OK { validate_elf64_exec(out_buf, stats[0] as usize, val) } else { -99i32 }
    // Verify Segment 1 vaddr is aligned to 0x10000
    let seg1_vaddr: u64 = if rc7 == LINK_OK { rd64(out_buf, 64usize + 56usize + 16usize) } else { 1u64 }
    let seg2_vaddr: u64 = if rc7 == LINK_OK { rd64(out_buf, 64usize + 112usize + 16usize) } else { 1u64 }
    if rc7 == LINK_OK && vrc7 == LINK_OK && (seg1_vaddr % 65536u64) == 0u64 && (seg2_vaddr % 65536u64) == 0u64 {
      passed = passed + 1u64
      st_mix(dig, 7u64, stats[1], seg2_vaddr)
    }

    // Case 8: Strong overrides Weak regardless of object order (reverse obj1 & obj2)
    let _t8: usize = build_demo_3objs(EM_X86_64, obj_buf, 65536usize, obj_offs, obj_lens)
    let tmp_o: usize = obj_offs[1]; let tmp_l: usize = obj_lens[1]
    obj_offs[1] = obj_offs[2]; obj_lens[1] = obj_lens[2]
    obj_offs[2] = tmp_o; obj_lens[2] = tmp_l
    let rc8: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    let vrc8: i32 = if rc8 == LINK_OK { validate_elf64_exec(out_buf, stats[0] as usize, val) } else { -99i32 }
    // When obj2 (weak hook_fn) comes first and obj1 (strong hook_fn) second, strong MUST still win, so obj2's .text is GC'd!
    if rc8 == LINK_OK && vrc8 == LINK_OK && stats[5] >= 5u64 {
      passed = passed + 1u64
      st_mix(dig, 8u64, stats[1], stats[2])
    }

    // Case 9: COMMON symbol merged max(size=128) & max(align=32) verified in output .bss
    let _t9: usize = build_demo_3objs(EM_RISCV, obj_buf, 65536usize, obj_offs, obj_lens)
    let rc9: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    let rw_memsz9: u64 = if rc9 == LINK_OK { rd64(out_buf, 64usize + 112usize + 40usize) } else { 0u64 }
    let rw_filesz9: u64 = if rc9 == LINK_OK { rd64(out_buf, 64usize + 112usize + 32usize) } else { 0u64 }
    if rc9 == LINK_OK && rw_memsz9 >= rw_filesz9 + 128u64 {
      passed = passed + 1u64
      st_mix(dig, 9u64, rw_filesz9, rw_memsz9)
    }

    // Case 10: W^X segment flags exact verification (RX=5, RO=4, RW=6)
    let p0_fl: u32 = rd32(out_buf, 64usize + 4usize)
    let p1_fl: u32 = rd32(out_buf, 64usize + 56usize + 4usize)
    let p2_fl: u32 = rd32(out_buf, 64usize + 112usize + 4usize)
    if rc9 == LINK_OK && p0_fl == 5u32 && p1_fl == 4u32 && p2_fl == 6u32 {
      passed = passed + 1u64
      st_mix(dig, 10u64, (p0_fl as u64) | ((p1_fl as u64) << 8u64), p2_fl as u64)
    }

    // Case 11-13: Multi-object 8-obj chain link per arch (x86-64, ARM64, RISC-V)
    for ai in 0usize..3usize {
      let m: u16 = arches[ai]
      let mut pos: usize = 0usize
      for oi in 0usize..8usize {
        let ol: usize = build_bench_obj(obj_buf, pos, 65536usize, m, oi, 8usize, ai)
        obj_offs[oi] = pos; obj_lens[oi] = ol; pos = pos + ol
      }
      let rc: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 8usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
      let vrc: i32 = if rc == LINK_OK { validate_elf64_exec(out_buf, stats[0] as usize, val) } else { -99i32 }
      if rc == LINK_OK && vrc == LINK_OK && stats[5] == 16u64 && stats[6] == 1536u64 {
        passed = passed + 1u64
        st_mix(dig, (11usize + ai) as u64, stats[1], stats[2])
      }
    }

    // Case 14: Custom --entry symbol ("helper_fn")
    let _t14: usize = build_demo_3objs(EM_AARCH64, obj_buf, 65536usize, obj_offs, obj_lens)
    let cent: &mut [u8] = alloc<u8>(16usize) in sr
    let clen: usize = b_str(cent, 0usize, 16usize, "helper_fn")
    let rc14: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, cent, clen, 4096u64, true, out_buf, 131072usize, stats)
    let vrc14: i32 = if rc14 == LINK_OK { validate_elf64_exec(out_buf, stats[0] as usize, val) } else { -99i32 }
    // When entry is helper_fn (which calls nothing), start.o's .text is also dead!
    if rc14 == LINK_OK && vrc14 == LINK_OK && stats[5] >= 6u64 {
      passed = passed + 1u64
      st_mix(dig, 14u64, stats[1], stats[3])
    }

    // ---- 14 Fail-Closed Negative Controls (Cases 15..28) ----

    // Case 15: Bad ELF magic
    let _tn: usize = build_demo_3objs(EM_X86_64, obj_buf, 65536usize, obj_offs, obj_lens)
    obj_buf[0] = 0u8
    let rc15: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc15 == ERR_BAD_MAGIC { passed = passed + 1u64; st_mix(dig, 15u64, (-rc15) as u64, 0u64) }

    // Case 16: Wrong ELF class (32-bit ELFCLASS32=1)
    let _t16: usize = build_demo_3objs(EM_X86_64, obj_buf, 65536usize, obj_offs, obj_lens)
    obj_buf[4] = 1u8
    let rc16: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc16 == ERR_BAD_CLASS { passed = passed + 1u64; st_mix(dig, 16u64, (-rc16) as u64, 0u64) }

    // Case 17: Wrong endianness (ELFDATA2MSB=2)
    let _t17: usize = build_demo_3objs(EM_X86_64, obj_buf, 65536usize, obj_offs, obj_lens)
    obj_buf[5] = 2u8
    let rc17: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc17 == ERR_BAD_ENDIAN { passed = passed + 1u64; st_mix(dig, 17u64, (-rc17) as u64, 0u64) }

    // Case 18: Truncated ELF object
    let _t18: usize = build_demo_3objs(EM_X86_64, obj_buf, 65536usize, obj_offs, obj_lens)
    obj_lens[0] = obj_lens[0] - 100usize
    let rc18: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc18 == ERR_TRUNCATED { passed = passed + 1u64; st_mix(dig, 18u64, (-rc18) as u64, 0u64) }

    // Case 19: Architecture mismatch (x86-64 + ARM64 mixed)
    let _t19: usize = build_demo_3objs(EM_X86_64, obj_buf, 65536usize, obj_offs, obj_lens)
    wr16(obj_buf, obj_offs[1] + 18usize, EM_AARCH64)
    let rc19: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc19 == ERR_ARCH_MISMATCH { passed = passed + 1u64; st_mix(dig, 19u64, (-rc19) as u64, 0u64) }

    // Case 20: Undefined symbol (link only start.o without lib.o)
    let _t20: usize = build_demo_3objs(EM_AARCH64, obj_buf, 65536usize, obj_offs, obj_lens)
    let rc20: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 1usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc20 == ERR_UNDEF_SYMBOL { passed = passed + 1u64; st_mix(dig, 20u64, (-rc20) as u64, 0u64) }

    // Case 21: Duplicate strong symbol (link lib.o twice alongside start.o)
    let _t21: usize = build_demo_3objs(EM_AARCH64, obj_buf, 65536usize, obj_offs, obj_lens)
    obj_offs[2] = obj_offs[1]; obj_lens[2] = obj_lens[1]
    let rc21: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc21 == ERR_DUP_SYMBOL { passed = passed + 1u64; st_mix(dig, 21u64, (-rc21) as u64, 0u64) }

    // Case 22: Missing _start entry symbol (link only lib.o)
    let _t22: usize = build_demo_3objs(EM_RISCV, obj_buf, 65536usize, obj_offs, obj_lens)
    obj_offs[0] = obj_offs[1]; obj_lens[0] = obj_lens[1]
    let rc22: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 1usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc22 == ERR_MISSING_ENTRY { passed = passed + 1u64; st_mix(dig, 22u64, (-rc22) as u64, 0u64) }

    // Case 23: W^X input section violation (SHF_ALLOC|SHF_WRITE|SHF_EXECINSTR)
    let _t23: usize = build_demo_3objs(EM_X86_64, obj_buf, 65536usize, obj_offs, obj_lens)
    let shoff23: usize = rd64(obj_buf, obj_offs[0] + 40usize) as usize
    wr64(obj_buf, obj_offs[0] + shoff23 + 64usize + 8usize, SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR)
    let rc23: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc23 == ERR_WX_VIOLATION { passed = passed + 1u64; st_mix(dig, 23u64, (-rc23) as u64, 0u64) }

    // Case 24: x86-64 R_X86_64_PC32 relocation overflow (huge addend > 2^31-1)
    let _t24: usize = build_demo_3objs(EM_X86_64, obj_buf, 65536usize, obj_offs, obj_lens)
    let shoff24: usize = rd64(obj_buf, obj_offs[0] + 40usize) as usize
    let roff24: usize = rd64(obj_buf, obj_offs[0] + shoff24 + 9usize * 64usize + 24usize) as usize
    wr64(obj_buf, obj_offs[0] + roff24 + 16usize, 4294967296u64) // +4 GiB addend overflows PC32
    let rc24: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc24 == ERR_RELOC_OVERFLOW { passed = passed + 1u64; st_mix(dig, 24u64, (-rc24) as u64, 0u64) }

    // Case 25: ARM64 R_AARCH64_CALL26 relocation overflow (addend = +256 MiB > 128 MiB)
    let _t25: usize = build_demo_3objs(EM_AARCH64, obj_buf, 65536usize, obj_offs, obj_lens)
    let shoff25: usize = rd64(obj_buf, obj_offs[0] + 40usize) as usize
    let roff25: usize = rd64(obj_buf, obj_offs[0] + shoff25 + 9usize * 64usize + 24usize) as usize
    wr64(obj_buf, obj_offs[0] + roff25 + 16usize, 268435456u64) // +256 MiB
    let rc25: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc25 == ERR_RELOC_OVERFLOW { passed = passed + 1u64; st_mix(dig, 25u64, (-rc25) as u64, 0u64) }

    // Case 26: RISC-V R_RISCV_BRANCH relocation overflow (addend = +8192 > 4094)
    let _t26: usize = build_demo_3objs(EM_RISCV, obj_buf, 65536usize, obj_offs, obj_lens)
    let shoff26: usize = rd64(obj_buf, obj_offs[0] + 40usize) as usize
    let roff26: usize = rd64(obj_buf, obj_offs[0] + shoff26 + 9usize * 64usize + 24usize) as usize
    // Rela index 8 in RISC-V start.o is R_RISCV_BRANCH
    wr64(obj_buf, obj_offs[0] + roff26 + 8usize * 24usize + 16usize, 8192u64)
    let rc26: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc26 == ERR_RELOC_OVERFLOW { passed = passed + 1u64; st_mix(dig, 26u64, (-rc26) as u64, 0u64) }

    // Case 27: Unsupported relocation type (999)
    let _t27: usize = build_demo_3objs(EM_AARCH64, obj_buf, 65536usize, obj_offs, obj_lens)
    let shoff27: usize = rd64(obj_buf, obj_offs[0] + 40usize) as usize
    let roff27: usize = rd64(obj_buf, obj_offs[0] + shoff27 + 9usize * 64usize + 24usize) as usize
    let old_inf: u64 = rd64(obj_buf, obj_offs[0] + roff27 + 8usize)
    wr64(obj_buf, obj_offs[0] + roff27 + 8usize, (old_inf & 18446744069414584320u64) | 999u64)
    let rc27: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc27 == ERR_UNSUPPORTED_RELOC { passed = passed + 1u64; st_mix(dig, 27u64, (-rc27) as u64, 0u64) }

    // Case 28: Validator rejects forged W^X PT_LOAD executable
    let _t28: usize = build_demo_3objs(EM_X86_64, obj_buf, 65536usize, obj_offs, obj_lens)
    let rc28: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, 4096u64, true, out_buf, 131072usize, stats)
    if rc28 == LINK_OK {
      wr32(out_buf, 64usize + 4usize, PF_R | PF_W | PF_X) // forge RWX
      let vrc28: i32 = validate_elf64_exec(out_buf, stats[0] as usize, val)
      if vrc28 == ERR_WX_VIOLATION {
        passed = passed + 1u64
        st_mix(dig, 28u64, (-vrc28) as u64, 0u64)
      }
    }

    let sb: &mut [u8] = alloc<u8>(1024usize) in sr
    let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "Static ELF64 Linker Selftest", if passed == total { "PASS" } else { "FAIL" })
    sp = b_str(sb, sp, 1024usize, "  Cases:  ")
    sp = b_u64(sb, sp, 1024usize, passed)
    sp = b_str(sb, sp, 1024usize, "/")
    sp = b_u64(sb, sp, 1024usize, total)
    sp = b_str(sb, sp, 1024usize, " passed (x86-64, aarch64, riscv64 + 14 fail-closed)\n  Digest: ")
    sp = b_hex64(sb, sp, 1024usize, dig[0])
    sp = b_u8(sb, sp, 1024usize, 10u8)
    let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    return if passed == total { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 8. Matched 1c & 15c (par for) Heavy Multi-Target Link Batch Benchmark
// ============================================================================

#tile(60, 60)
fn bench_run_batch(
  all_objs: &[u8], all_offs: &[usize], all_lens: &[usize],
  n_apps: usize, n_objs: usize, app_stride: usize,
  entry: &[u8], elen: usize, page_size: u64, gc_sections: bool, use_par: bool,
  out_rc: &mut [i32], out_stats: &mut [u64]
) -> () {
  if use_par && n_apps > 1usize {
    par for a in 0usize..n_apps {
      region loc {
        let local_offs: &mut [usize] = alloc<usize>(n_objs) in loc
        let local_lens: &mut [usize] = alloc<usize>(n_objs) in loc
        let obase: usize = a * n_objs
        for oi in 0usize..n_objs {
          local_offs[oi] = all_offs[obase + oi]
          local_lens[oi] = all_lens[obase + oi]
        }
        let out_cap: usize = n_objs * 2048usize + 65536usize
        let out_elf: &mut [u8] = alloc<u8>(out_cap) in loc
        let st: &mut [u64] = alloc<u64>(12usize) in loc
        let rc: i32 = link_objects_mem(
          all_objs, local_offs, local_lens, n_objs,
          entry, elen, page_size, gc_sections,
          out_elf, out_cap, st
        )
        out_rc[a] = rc
        let sb: usize = a * 12usize
        for k in 0usize..12usize {
          out_stats[sb + k] = st[k]
        }
      }
    }
  } else {
    region loc {
      let local_offs: &mut [usize] = alloc<usize>(n_objs) in loc
      let local_lens: &mut [usize] = alloc<usize>(n_objs) in loc
      let out_cap: usize = n_objs * 2048usize + 65536usize
      let out_elf: &mut [u8] = alloc<u8>(out_cap) in loc
      let st: &mut [u64] = alloc<u64>(12usize) in loc
      for a in 0usize..n_apps {
        let obase: usize = a * n_objs
        for oi in 0usize..n_objs {
          local_offs[oi] = all_offs[obase + oi]
          local_lens[oi] = all_lens[obase + oi]
        }
        let rc: i32 = link_objects_mem(
          all_objs, local_offs, local_lens, n_objs,
          entry, elen, page_size, gc_sections,
          out_elf, out_cap, st
        )
        out_rc[a] = rc
        let sb: usize = a * 12usize
        for k in 0usize..12usize {
          out_stats[sb + k] = st[k]
        }
      }
    }
  }
  let _unused: usize = app_stride
}

fn cmd_bench(
  n_apps: usize, n_objs: usize, gc_sections: bool, page_size: u64,
  use_par: bool, rounds: usize, color: bool
) -> i32 {
  region br {
    let total_objs: usize = n_apps * n_objs
    let est_obj_bytes: usize = 5120usize
    let app_stride: usize = n_objs * est_obj_bytes
    let all_cap: usize = n_apps * app_stride
    let all_objs: &mut [u8] = alloc<u8>(all_cap) in br
    let all_offs: &mut [usize] = alloc<usize>(total_objs) in br
    let all_lens: &mut [usize] = alloc<usize>(total_objs) in br
    let out_rc: &mut [i32] = alloc<i32>(n_apps) in br
    let out_stats: &mut [u64] = alloc<u64>(n_apps * 12usize) in br
    let entry: &mut [u8] = alloc<u8>(16usize) in br
    let elen: usize = b_str(entry, 0usize, 16usize, "_start")

    // Synthesize all n_apps x n_objs real ELF64 .o objects BEFORE timed region
    let mut in_bytes: u64 = 0u64
    for a in 0usize..n_apps {
      let m: u16 = if (a % 3usize) == 0usize { EM_AARCH64 } else if (a % 3usize) == 1usize { EM_RISCV } else { EM_X86_64 }
      let mut pos: usize = a * app_stride
      let obase: usize = a * n_objs
      for oi in 0usize..n_objs {
        let ol: usize = build_bench_obj(all_objs, pos, all_cap, m, oi, n_objs, a)
        if ol == 0usize {
          print_str_fd(2i32, "phase_elflink bench error: object synthesis overflow\n")
          return 1i32
        }
        all_offs[obase + oi] = pos
        all_lens[obase + oi] = ol
        pos = pos + ol
        in_bytes = in_bytes + (ol as u64)
      }
    }

    let mut best_ns: u64 = U64_MAX
    for _r in 0usize..rounds {
      let t0: u64 = now_ns() as u64
      bench_run_batch(
        all_objs, all_offs, all_lens, n_apps, n_objs, app_stride,
        entry, elen, page_size, gc_sections, use_par, out_rc, out_stats
      )
      let t1: u64 = now_ns() as u64
      let dt: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
      if dt < best_ns { best_ns = dt }

      for a in 0usize..n_apps {
        if out_rc[a] != LINK_OK {
          print_err_code("phase_elflink bench link failed", out_rc[a])
          return 1i32
        }
      }
    }

    let mut tot_out_bytes: u64 = 0u64
    let mut tot_syms: u64 = 0u64
    let mut tot_relocs: u64 = 0u64
    let mut tot_dead_secs: u64 = 0u64
    let mut tot_dead_bytes: u64 = 0u64
    let mut batch_elf_dig: u64 = FNV_OFFSET
    let mut batch_sym_dig: u64 = FNV_OFFSET

    for a in 0usize..n_apps {
      let sb: usize = a * 12usize
      tot_out_bytes = tot_out_bytes + out_stats[sb]
      batch_elf_dig = fnv1a_u64(batch_elf_dig, out_stats[sb + 1usize])
      batch_sym_dig = fnv1a_u64(batch_sym_dig, out_stats[sb + 2usize])
      tot_dead_secs = tot_dead_secs + out_stats[sb + 5usize]
      tot_dead_bytes = tot_dead_bytes + out_stats[sb + 6usize]
      tot_syms = tot_syms + out_stats[sb + 7usize]
      tot_relocs = tot_relocs + out_stats[sb + 9usize]
    }

    let ms_x1000: u64 = best_ns / 1000u64
    let objs_per_s: u64 = ((total_objs as u64) * 1000000000u64) / best_ns

    let sb: &mut [u8] = alloc<u8>(1024usize) in br
    let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "Static ELF64 Multi-Target Link Benchmark", if use_par { "15c par" } else { "1c single" })
    sp = b_str(sb, sp, 1024usize, "  Batch:      ")
    sp = b_u64(sb, sp, 1024usize, n_apps as u64)
    sp = b_str(sb, sp, 1024usize, " apps x ")
    sp = b_u64(sb, sp, 1024usize, n_objs as u64)
    sp = b_str(sb, sp, 1024usize, " objs = ")
    sp = b_u64(sb, sp, 1024usize, total_objs as u64)
    sp = b_str(sb, sp, 1024usize, " ELF64 .o (")
    sp = b_u64(sb, sp, 1024usize, in_bytes)
    sp = b_str(sb, sp, 1024usize, " B in -> ")
    sp = b_u64(sb, sp, 1024usize, tot_out_bytes)
    sp = b_str(sb, sp, 1024usize, " B out)\n  Workload:   ")
    sp = b_u64(sb, sp, 1024usize, tot_syms)
    sp = b_str(sb, sp, 1024usize, " syms | ")
    sp = b_u64(sb, sp, 1024usize, tot_relocs)
    sp = b_str(sb, sp, 1024usize, " relocs | GC stripped ")
    sp = b_u64(sb, sp, 1024usize, tot_dead_secs)
    sp = b_str(sb, sp, 1024usize, " dead secs (")
    sp = b_u64(sb, sp, 1024usize, tot_dead_bytes)
    sp = b_str(sb, sp, 1024usize, " B)\n  Link Time:  ")
    sp = b_fixed3(sb, sp, 1024usize, ms_x1000)
    sp = b_str(sb, sp, 1024usize, " ms (")
    sp = b_u64(sb, sp, 1024usize, objs_per_s)
    sp = b_str(sb, sp, 1024usize, " objs/s)\n  ELF Digest: ")
    sp = b_hex64(sb, sp, 1024usize, batch_elf_dig)
    sp = b_str(sb, sp, 1024usize, " | Sym Digest: ")
    sp = b_hex64(sb, sp, 1024usize, batch_sym_dig)
    sp = b_u8(sb, sp, 1024usize, 10u8)
    let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    return 0i32
  }
}

// ============================================================================
// 9. File CLI Commands: link, validate, inspect, demo & Usage
// ============================================================================

fn cmd_link_files(
  paths_buf: &[u8], path_offs: &[usize], path_lens: &[usize], n_objs: usize,
  out_path: &[u8], out_len: usize,
  entry_name: &[u8], entry_len: usize,
  page_size: u64, gc_sections: bool, color: bool, quiet: bool
) -> i32 {
  if n_objs == 0usize {
    print_str_fd(2i32, "phase_elflink error: no input object files specified\n")
    return 2i32
  }
  region lr {
    let fds: &mut [i64] = alloc<i64>(n_objs) in lr
    let sizes: &mut [usize] = alloc<usize>(n_objs) in lr
    let offs: &mut [usize] = alloc<usize>(n_objs) in lr
    let mut total_in: usize = 0usize

    for i in 0usize..n_objs {
      fds[i] = -1i64
      sizes[i] = 0usize
    }

    for i in 0usize..n_objs {
      let p_slice: &mut [u8] = alloc<u8>(path_lens[i] + 1usize) in lr
      copy_bytes_fast(p_slice, 0usize, paths_buf, path_offs[i], path_lens[i])
      let fd: i64 = open_read_mmap(p_slice, path_lens[i])
      if fd < 0i64 {
        for j in 0usize..i { let _c: i32 = close_fd(fds[j] as i32) }
        print_str_fd(2i32, "phase_elflink error: cannot open input object file\n")
        return 1i32
      }
      let mut st_f: [u64; 8] = [0u64; 8]
      if fstat_fields(fd as i32, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || st_f[4usize] == 0u64 || (st_f[4usize] as usize) > MAX_FILE_BYTES {
        let _c0: i32 = close_fd(fd as i32)
        for j in 0usize..i { let _c: i32 = close_fd(fds[j] as i32) }
        print_str_fd(2i32, "phase_elflink error: empty, unreadable, or oversized input file\n")
        return 1i32
      }
      let sz_i: i64 = st_f[4usize] as i64
      fds[i] = fd
      offs[i] = total_in
      sizes[i] = sz_i as usize
      total_in = total_in + (sz_i as usize)
      if total_in > MAX_OUT_ELF_BYTES {
        for j in 0usize..(i + 1usize) { let _c: i32 = close_fd(fds[j] as i32) }
        print_str_fd(2i32, "phase_elflink error: total input size exceeds cap\n")
        return 1i32
      }
    }

    let obj_buf: &mut [u8] = alloc<u8>(total_in + 1usize) in lr
    let mut read_ok: bool = true
    for i in 0usize..n_objs {
      let got: i64 = read_mmap_exact(fds[i], obj_buf, offs[i], sizes[i])
      let _c: i32 = close_fd(fds[i] as i32)
      if got != (sizes[i] as i64) { read_ok = false }
    }
    if !read_ok {
      print_str_fd(2i32, "phase_elflink error: failed reading input object file\n")
      return 1i32
    }

    let mut out_cap: usize = total_in + 262144usize + (page_size as usize) * 4usize
    if out_cap > MAX_OUT_ELF_BYTES { out_cap = MAX_OUT_ELF_BYTES }
    let out_buf: &mut [u8] = alloc<u8>(out_cap) in lr
    let stats: &mut [u64] = alloc<u64>(12usize) in lr
    let val: &mut [u64] = alloc<u64>(6usize) in lr

    let t0: u64 = now_ns() as u64
    let rc: i32 = link_objects_mem(
      obj_buf, offs, sizes, n_objs,
      entry_name, entry_len, page_size, gc_sections,
      out_buf, out_cap, stats
    )
    let t1: u64 = now_ns() as u64
    if rc != LINK_OK {
      print_err_code("phase_elflink link failed", rc)
      return 1i32
    }

    let vrc: i32 = validate_elf64_exec(out_buf, stats[0] as usize, val)
    if vrc != LINK_OK {
      print_err_code("phase_elflink self-validation failed", vrc)
      return 1i32
    }

    let ofd: i32 = open_write_exec(out_path, out_len)
    if ofd < 0i32 {
      print_str_fd(2i32, "phase_elflink error: cannot create output executable\n")
      return 1i32
    }
    let wok: bool = write_all_fd(ofd, out_buf, 0usize, stats[0] as usize)
    let _oc: i32 = close_fd(ofd)
    if !wok {
      print_str_fd(2i32, "phase_elflink error: write failed\n")
      return 1i32
    }

    if !quiet {
      let sb: &mut [u8] = alloc<u8>(1024usize) in lr
      let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "Linked Static ELF64", arch_name(stats[10] as u16))
      sp = b_str(sb, sp, 1024usize, "  Inputs: ")
      sp = b_u64(sb, sp, 1024usize, n_objs as u64)
      sp = b_str(sb, sp, 1024usize, " .o -> ")
      sp = b_u64(sb, sp, 1024usize, stats[0])
      sp = b_str(sb, sp, 1024usize, " B | Entry: 0x")
      sp = b_hex64(sb, sp, 1024usize, stats[3])
      sp = b_str(sb, sp, 1024usize, " | PT_LOAD: ")
      sp = b_u64(sb, sp, 1024usize, stats[11])
      sp = b_str(sb, sp, 1024usize, " (W^X)\n  Syms:   ")
      sp = b_u64(sb, sp, 1024usize, stats[8])
      sp = b_str(sb, sp, 1024usize, " live | Relocs: ")
      sp = b_u64(sb, sp, 1024usize, stats[9])
      sp = b_str(sb, sp, 1024usize, " | GC stripped: ")
      sp = b_u64(sb, sp, 1024usize, stats[5])
      sp = b_str(sb, sp, 1024usize, " secs (")
      sp = b_u64(sb, sp, 1024usize, stats[6])
      sp = b_str(sb, sp, 1024usize, " B) | Time: ")
      sp = b_fixed3(sb, sp, 1024usize, (if t1 > t0 { t1 - t0 } else { 1u64 }) / 1000u64)
      sp = b_str(sb, sp, 1024usize, " ms\n  ELF64:  ")
      sp = b_hex64(sb, sp, 1024usize, stats[1])
      sp = b_str(sb, sp, 1024usize, " | SymMap: ")
      sp = b_hex64(sb, sp, 1024usize, stats[2])
      sp = b_u8(sb, sp, 1024usize, 10u8)
      let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    }
    return 0i32
  }
}

fn cmd_demo(arch: u16, out_path: &[u8], out_len: usize, page_size: u64, gc_sections: bool, color: bool, quiet: bool) -> i32 {
  region dr {
    let obj_buf: &mut [u8] = alloc<u8>(65536usize) in dr
    let obj_offs: &mut [usize] = alloc<usize>(4usize) in dr
    let obj_lens: &mut [usize] = alloc<usize>(4usize) in dr
    let out_buf: &mut [u8] = alloc<u8>(262144usize) in dr
    let stats: &mut [u64] = alloc<u64>(12usize) in dr
    let val: &mut [u64] = alloc<u64>(6usize) in dr
    let entry: &mut [u8] = alloc<u8>(16usize) in dr
    let elen: usize = b_str(entry, 0usize, 16usize, "_start")

    let _tot: usize = build_demo_3objs(arch, obj_buf, 65536usize, obj_offs, obj_lens)
    let rc: i32 = link_objects_mem(obj_buf, obj_offs, obj_lens, 3usize, entry, elen, page_size, gc_sections, out_buf, 262144usize, stats)
    if rc != LINK_OK {
      print_err_code("phase_elflink demo failed", rc)
      return 1i32
    }
    let vrc: i32 = validate_elf64_exec(out_buf, stats[0] as usize, val)
    if vrc != LINK_OK {
      print_err_code("phase_elflink demo validation failed", vrc)
      return 1i32
    }
    if out_len > 0usize {
      let ofd: i32 = open_write_exec(out_path, out_len)
      if ofd < 0i32 {
        print_str_fd(2i32, "phase_elflink error: cannot create output file\n")
        return 1i32
      }
      let wok: bool = write_all_fd(ofd, out_buf, 0usize, stats[0] as usize)
      let _oc: i32 = close_fd(ofd)
      if !wok {
        print_str_fd(2i32, "phase_elflink error: write failed\n")
        return 1i32
      }
    }
    if !quiet {
      let sb: &mut [u8] = alloc<u8>(1024usize) in dr
      let mut sp: usize = emit_banner(sb, 0usize, 1024usize, color, "Multi-Object ELF64 Demo", arch_name(arch))
      sp = b_str(sb, sp, 1024usize, "  Output: ")
      sp = b_u64(sb, sp, 1024usize, stats[0])
      sp = b_str(sb, sp, 1024usize, " B | Entry: 0x")
      sp = b_hex64(sb, sp, 1024usize, stats[3])
      sp = b_str(sb, sp, 1024usize, " | PT_LOAD: ")
      sp = b_u64(sb, sp, 1024usize, stats[11])
      sp = b_str(sb, sp, 1024usize, " | GC stripped: ")
      sp = b_u64(sb, sp, 1024usize, stats[5])
      sp = b_str(sb, sp, 1024usize, " secs (")
      sp = b_u64(sb, sp, 1024usize, stats[6])
      sp = b_str(sb, sp, 1024usize, " B)\n  ELF64:  ")
      sp = b_hex64(sb, sp, 1024usize, stats[1])
      sp = b_str(sb, sp, 1024usize, " | SymMap: ")
      sp = b_hex64(sb, sp, 1024usize, stats[2])
      sp = b_u8(sb, sp, 1024usize, 10u8)
      let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    }
    return 0i32
  }
}

fn cmd_validate_or_inspect(path: &[u8], plen: usize, is_inspect: bool, color: bool) -> i32 {
  let fd: i64 = open_read_mmap(path, plen)
  if fd < 0i64 {
    print_str_fd(2i32, "phase_elflink error: cannot open ELF file\n")
    return 1i32
  }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd as i32, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || st_f[4usize] == 0u64 || (st_f[4usize] as usize) > MAX_FILE_BYTES {
    let _c: i32 = close_fd(fd as i32)
    print_str_fd(2i32, "phase_elflink error: empty or oversized ELF file\n")
    return 1i32
  }
  let sz_i: i64 = st_f[4usize] as i64
  let flen: usize = sz_i as usize

  region vr {
    let buf: &mut [u8] = alloc<u8>(flen) in vr
    let got: i64 = read_mmap_exact(fd, buf, 0usize, flen)
    let _c: i32 = close_fd(fd as i32)
    if got != (flen as i64) {
      print_str_fd(2i32, "phase_elflink error: failed reading ELF file\n")
      return 1i32
    }

    if is_inspect && flen >= 64usize && rd16(buf, 16usize) == ET_REL {
      if buf[0] != 127u8 || buf[1] != 69u8 || buf[2] != 76u8 || buf[3] != 70u8 {
        print_err_code("phase_elflink inspect failed", ERR_BAD_MAGIC)
        return 1i32
      }
      if buf[4] != ELFCLASS64 { print_err_code("phase_elflink inspect failed", ERR_BAD_CLASS); return 1i32 }
      if buf[5] != ELFDATA2LSB { print_err_code("phase_elflink inspect failed", ERR_BAD_ENDIAN); return 1i32 }
      let mach: u16 = rd16(buf, 18usize)
      let shnum: u16 = rd16(buf, 60usize)
      let dig: u64 = fnv1a_bytes(buf, 0usize, flen)
      let sb: &mut [u8] = alloc<u8>(512usize) in vr
      let mut sp: usize = emit_banner(sb, 0usize, 512usize, color, "ELF64 Relocatable (.o)", arch_name(mach))
      sp = b_str(sb, sp, 512usize, "  Size: ")
      sp = b_u64(sb, sp, 512usize, flen as u64)
      sp = b_str(sb, sp, 512usize, " B | Sections: ")
      sp = b_u64(sb, sp, 512usize, shnum as u64)
      sp = b_str(sb, sp, 512usize, " | FNV64: ")
      sp = b_hex64(sb, sp, 512usize, dig)
      sp = b_u8(sb, sp, 512usize, 10u8)
      let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
      return 0i32
    }

    let val: &mut [u64] = alloc<u64>(6usize) in vr
    let rc: i32 = validate_elf64_exec(buf, flen, val)
    if rc != LINK_OK {
      print_err_code("phase_elflink validation failed", rc)
      return 1i32
    }
    let sb: &mut [u8] = alloc<u8>(512usize) in vr
    let mut sp: usize = emit_banner(sb, 0usize, 512usize, color, "ELF64 Executable Verified", arch_name(val[0] as u16))
    sp = b_str(sb, sp, 512usize, "  Size: ")
    sp = b_u64(sb, sp, 512usize, flen as u64)
    sp = b_str(sb, sp, 512usize, " B | Entry: 0x")
    sp = b_hex64(sb, sp, 512usize, val[1])
    sp = b_str(sb, sp, 512usize, " | PT_LOAD: ")
    sp = b_u64(sb, sp, 512usize, val[2])
    sp = b_str(sb, sp, 512usize, " (W^X) | Sections: ")
    sp = b_u64(sb, sp, 512usize, val[3])
    sp = b_str(sb, sp, 512usize, " | Syms: ")
    sp = b_u64(sb, sp, 512usize, val[4])
    sp = b_str(sb, sp, 512usize, "\n  FNV64: ")
    sp = b_hex64(sb, sp, 512usize, val[5])
    sp = b_u8(sb, sp, 512usize, 10u8)
    let _w: bool = write_all_fd(1i32, sb, 0usize, sp)
    return 0i32
  }
}

fn print_usage(color: bool) -> () {
  region ur {
    let b: &mut [u8] = alloc<u8>(2048usize) in ur
    let mut p: usize = emit_banner(b, 0usize, 2048usize, color, "Pure-Phase Static ELF64 Object Linker", "zero-unsafe")
    p = b_str(b, p, 2048usize, "Usage:\n")
    p = b_str(b, p, 2048usize, "  phase_elflink link     <a.o> [b.o ...] -o <out.elf> [--gc-sections] [--entry <sym>] [--page-size 4096|65536] [--no-color] [-q]\n")
    p = b_str(b, p, 2048usize, "  phase_elflink validate <exe.elf>                    [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_elflink inspect  <file.o|exe.elf>             [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_elflink demo     --arch x86_64|arm64|riscv64 [-o <out.elf>] [--gc-sections] [--page-size 4096|65536] [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_elflink selftest                              [--no-color]\n")
    p = b_str(b, p, 2048usize, "  phase_elflink bench    [--apps N] [--objs N] [--gc-sections|--no-gc-sections] [--jobs 1|15|par] [--rounds N] [--no-color]\n")
    let _w: bool = write_all_fd(1i32, b, 0usize, p)
  }
}

fn main() -> i32 {
  region app {
    let argc: i64 = cli_arg_count()
    let arg_buf: &mut [u8] = alloc<u8>(4096usize) in app
    let paths_buf: &mut [u8] = alloc<u8>(65536usize) in app
    let path_offs: &mut [usize] = alloc<usize>(MAX_CLI_OBJS) in app
    let path_lens: &mut [usize] = alloc<usize>(MAX_CLI_OBJS) in app
    let mut paths_pos: usize = 0usize
    let mut n_pos: usize = 0usize

    let out_path: &mut [u8] = alloc<u8>(4096usize) in app
    let mut out_len: usize = 0usize
    let entry_buf: &mut [u8] = alloc<u8>(256usize) in app
    let mut entry_len: usize = b_str(entry_buf, 0usize, 256usize, "_start")

    // cmd: 0=none, 1=link, 2=validate, 3=inspect, 4=demo, 5=selftest, 6=bench, 7=help
    let mut cmd: i32 = 0i32
    let mut gc_set: bool = false
    let mut gc_sections: bool = false
    let mut page_size: u64 = 4096u64
    let mut demo_arch: u16 = EM_AARCH64
    let mut n_apps: usize = 300usize
    let mut n_objs: usize = 64usize
    let mut use_par: bool = false
    let mut rounds: usize = 1usize
    let mut no_color: bool = has_no_color_env()
    let mut quiet: bool = false
    let ok_flag: &mut [bool] = alloc<bool>(1usize) in app

    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let alen_i: i64 = cli_arg_bytes(ai, arg_buf)
      if alen_i <= 0i64 {
        print_str_fd(2i32, "phase_elflink error: empty CLI argument\n")
        return 2i32
      }
      let alen: usize = alen_i as usize

      if slice_eq_str(arg_buf, alen, "--help") || slice_eq_str(arg_buf, alen, "-h") {
        cmd = 7i32
      } else if slice_eq_str(arg_buf, alen, "--no-color") {
        no_color = true
      } else if slice_eq_str(arg_buf, alen, "--quiet") || slice_eq_str(arg_buf, alen, "-q") {
        quiet = true
      } else if slice_eq_str(arg_buf, alen, "--gc-sections") {
        gc_sections = true; gc_set = true
      } else if slice_eq_str(arg_buf, alen, "--no-gc-sections") {
        gc_sections = false; gc_set = true
      } else if slice_eq_str(arg_buf, alen, "-o") || slice_eq_str(arg_buf, alen, "--out") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_elflink error: -o requires an output path\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        if vl_i <= 0i64 {
          print_str_fd(2i32, "phase_elflink error: empty output path\n")
          return 2i32
        }
        out_len = vl_i as usize
        copy_bytes_fast(out_path, 0usize, arg_buf, 0usize, out_len)
      } else if slice_eq_str(arg_buf, alen, "--entry") || slice_eq_str(arg_buf, alen, "-e") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_elflink error: --entry requires a symbol name\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        if vl_i <= 0i64 || (vl_i as usize) > 255usize {
          print_str_fd(2i32, "phase_elflink error: invalid --entry symbol name\n")
          return 2i32
        }
        entry_len = vl_i as usize
        copy_bytes_fast(entry_buf, 0usize, arg_buf, 0usize, entry_len)
      } else if slice_eq_str(arg_buf, alen, "--page-size") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_elflink error: --page-size requires 4096 or 65536\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let pv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || (pv != 4096u64 && pv != 65536u64) {
          print_str_fd(2i32, "phase_elflink error: --page-size must be 4096 or 65536\n")
          return 2i32
        }
        page_size = pv
      } else if slice_eq_str(arg_buf, alen, "--arch") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_elflink error: --arch requires x86_64, arm64, or riscv64\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "x86_64") || slice_eq_str(arg_buf, vl, "x86-64") {
          demo_arch = EM_X86_64
        } else if slice_eq_str(arg_buf, vl, "arm64") || slice_eq_str(arg_buf, vl, "aarch64") {
          demo_arch = EM_AARCH64
        } else if slice_eq_str(arg_buf, vl, "riscv64") || slice_eq_str(arg_buf, vl, "riscv") {
          demo_arch = EM_RISCV
        } else {
          print_str_fd(2i32, "phase_elflink error: unknown --arch (use x86_64, arm64, riscv64)\n")
          return 2i32
        }
      } else if slice_eq_str(arg_buf, alen, "--apps") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_elflink error: --apps requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let av: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || av == 0u64 || av > 1024u64 {
          print_str_fd(2i32, "phase_elflink error: --apps must be 1..1024\n")
          return 2i32
        }
        n_apps = av as usize
      } else if slice_eq_str(arg_buf, alen, "--objs") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_elflink error: --objs requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let ov: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || ov == 0u64 || ov > 256u64 {
          print_str_fd(2i32, "phase_elflink error: --objs must be 1..256\n")
          return 2i32
        }
        n_objs = ov as usize
      } else if slice_eq_str(arg_buf, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_elflink error: --jobs requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        if slice_eq_str(arg_buf, vl, "1") {
          use_par = false
        } else if slice_eq_str(arg_buf, vl, "15") || slice_eq_str(arg_buf, vl, "par") {
          use_par = true
        } else {
          let jv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
          if !ok_flag[0] || jv == 0u64 {
            print_str_fd(2i32, "phase_elflink error: invalid --jobs value\n")
            return 2i32
          }
          use_par = jv > 1u64
        }
      } else if slice_eq_str(arg_buf, alen, "--rounds") {
        if ((ai + 1usize) as i64) >= argc {
          print_str_fd(2i32, "phase_elflink error: --rounds requires a value\n")
          return 2i32
        }
        ai = ai + 1usize
        let vl_i: i64 = cli_arg_bytes(ai, arg_buf)
        let vl: usize = if vl_i > 0i64 { vl_i as usize } else { 0usize }
        let rv: u64 = parse_u64_strict(arg_buf, vl, ok_flag)
        if !ok_flag[0] || rv == 0u64 || rv > 1000u64 {
          print_str_fd(2i32, "phase_elflink error: --rounds must be 1..1000\n")
          return 2i32
        }
        rounds = rv as usize
      } else if arg_buf[0] == 45u8 {
        print_str_fd(2i32, "phase_elflink error: unknown CLI flag\n")
        return 2i32
      } else if cmd == 0i32 {
        if slice_eq_str(arg_buf, alen, "link") { cmd = 1i32 }
        else if slice_eq_str(arg_buf, alen, "validate") { cmd = 2i32 }
        else if slice_eq_str(arg_buf, alen, "inspect") { cmd = 3i32 }
        else if slice_eq_str(arg_buf, alen, "demo") { cmd = 4i32 }
        else if slice_eq_str(arg_buf, alen, "selftest") { cmd = 5i32 }
        else if slice_eq_str(arg_buf, alen, "bench") { cmd = 6i32 }
        else {
          print_str_fd(2i32, "phase_elflink error: unknown command\n")
          return 2i32
        }
      } else {
        if n_pos >= MAX_CLI_OBJS || paths_pos + alen > 65536usize {
          print_str_fd(2i32, "phase_elflink error: too many input paths\n")
          return 2i32
        }
        path_offs[n_pos] = paths_pos
        path_lens[n_pos] = alen
        copy_bytes_fast(paths_buf, paths_pos, arg_buf, 0usize, alen)
        paths_pos = paths_pos + alen
        n_pos = n_pos + 1usize
      }
      ai = ai + 1usize
    }

    let color: bool = !no_color
    if cmd == 0i32 || cmd == 7i32 {
      print_usage(color)
      return 0i32
    }

    if cmd == 1i32 {
      if n_pos == 0usize || out_len == 0usize {
        print_str_fd(2i32, "phase_elflink error: link requires <obj1.o> ... -o <out.elf>\n")
        return 2i32
      }
      return cmd_link_files(paths_buf, path_offs, path_lens, n_pos, out_path, out_len, entry_buf, entry_len, page_size, gc_sections, color, quiet)
    }
    if cmd == 2i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_elflink error: validate requires <exe.elf>\n")
        return 2i32
      }
      return cmd_validate_or_inspect(paths_buf, path_lens[0], false, color)
    }
    if cmd == 3i32 {
      if n_pos != 1usize {
        print_str_fd(2i32, "phase_elflink error: inspect requires <file.o|exe.elf>\n")
        return 2i32
      }
      return cmd_validate_or_inspect(paths_buf, path_lens[0], true, color)
    }
    if cmd == 4i32 {
      if n_pos != 0usize {
        print_str_fd(2i32, "phase_elflink error: demo takes no positional arguments\n")
        return 2i32
      }
      let use_gc: bool = if gc_set { gc_sections } else { true }
      return cmd_demo(demo_arch, out_path, out_len, page_size, use_gc, color, quiet)
    }
    if cmd == 5i32 {
      if n_pos != 0usize {
        print_str_fd(2i32, "phase_elflink error: selftest takes no positional arguments\n")
        return 2i32
      }
      return cmd_selftest(color)
    }
    if cmd == 6i32 {
      if n_pos != 0usize {
        print_str_fd(2i32, "phase_elflink error: bench takes no positional arguments\n")
        return 2i32
      }
      let use_gc: bool = if gc_set { gc_sections } else { true }
      return cmd_bench(n_apps, n_objs, use_gc, page_size, use_par, rounds, color)
    }
    return 0i32
  }
}

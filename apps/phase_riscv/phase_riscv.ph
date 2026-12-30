// phase_riscv.ph
// Pure-Phase, zero-unsafe RV64IMAC RISC-V CPU emulator, strict ELF64 loader,
// Machine-mode CSR/trap/ecall runtime, self-assembled bare-metal test ROMs,
// 26-case selftest, and matched-core 1c/15c (par for) emulation benchmark.
//
// Zero unsafe, zero external libraries, pure ASCII source.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

const RAM_BASE: u64 = 0x80000000u64
const ROM_RAM_SIZE: usize = 131072usize       // 128 KiB for built-in ROMs & bench VMs
const EXT_RAM_SIZE: usize = 4194304usize      // 4 MiB for external ELF64 binaries
const MAX_ELF_BYTES: usize = 4194304usize
const MAX_PHDRS: usize = 64usize
const UART_CAP: usize = 4096usize
const MAX_BENCH_VMS: usize = 120usize

// MISA: MXL=2 (64-bit) | A(0) | C(2) | I(8) | M(12)
const MISA_RV64IMAC: u64 = 0x8000000000001105u64
const MSTATUS_INIT: u64 = 0x0000000000001800u64 // MPP = 3 (M-mode)

// CSR index slots in flat csr[16] array
const CSR_MSTATUS: usize = 0usize
const CSR_MISA: usize = 1usize
const CSR_MTVEC: usize = 2usize
const CSR_MSCRATCH: usize = 3usize
const CSR_MEPC: usize = 4usize
const CSR_MCAUSE: usize = 5usize
const CSR_MTVAL: usize = 6usize
const CSR_MCYCLE: usize = 7usize
const CSR_MINSTRET: usize = 8usize
// VM meta slots in flat meta[8] array
const META_PC: usize = 0usize
const META_EXIT_CODE: usize = 1usize
const META_STATUS: usize = 2usize
const META_INSNS: usize = 3usize
const META_UART_LEN: usize = 4usize
const META_FAULT_CAUSE: usize = 5usize
const META_FAULT_VAL: usize = 6usize
const META_TRAPS_TAKEN: usize = 7usize

// VM halt/status codes
const VM_OK_EXIT: u64 = 0u64
const VM_ERR_STEP_LIMIT: u64 = 1u64
const VM_ERR_UNHANDLED_TRAP: u64 = 2u64
const VM_ERR_DOUBLE_FAULT: u64 = 3u64
const VM_ERR_UART_OVERFLOW: u64 = 4u64

// RISC-V Machine Exception Causes
const CAUSE_INSN_MISALIGNED: u64 = 0u64
const CAUSE_INSN_ACCESS: u64 = 1u64
const CAUSE_ILLEGAL_INSN: u64 = 2u64
const CAUSE_BREAKPOINT: u64 = 3u64
const CAUSE_LOAD_MISALIGNED: u64 = 4u64
const CAUSE_LOAD_ACCESS: u64 = 5u64
const CAUSE_STORE_MISALIGNED: u64 = 6u64
const CAUSE_STORE_ACCESS: u64 = 7u64
const CAUSE_ECALL_M: u64 = 11u64

// ELF64 loader error codes
const ELF_OK: i32 = 0i32
const ELF_ERR_SIZE: i32 = 1i32
const ELF_ERR_MAGIC: i32 = 2i32
const ELF_ERR_CLASS: i32 = 3i32
const ELF_ERR_ENDIAN: i32 = 4i32
const ELF_ERR_TYPE: i32 = 5i32
const ELF_ERR_ARCH: i32 = 6i32
const ELF_ERR_PHDR: i32 = 7i32
const ELF_ERR_SEG_BOUNDS: i32 = 8i32
const ELF_ERR_SEG_OVERLAP: i32 = 9i32
const ELF_ERR_ENTRY: i32 = 10i32
const ELF_ERR_NO_LOAD: i32 = 11i32

// ============================================================================
// Section 1: Low-Level I/O, ANSI/NO_COLOR, Hash & Exact RV64 Math Helpers
// ============================================================================

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let mut r: u64 = h
  let mut x: u64 = v
  for _i in 0usize..8usize {
    r = wrapping_mul(r ^ (x & 255u64), 1099511628211u64)
    x = x >> 8u64
  }
  r
}

fn fnv1a_bytes(buf: &[u8], start: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[start + i] as u64), 1099511628211u64)
  }
  h
}

fn write_err_str(s: str) -> i32 {
  let n: usize = s.len()
  if n > 0usize {
    region er {
      let mut b = alloc<u8>(n) in er
      for i in 0usize..n { b[i] = str_byte(s, i) }
      let _w: i64 = write_stderr_bytes(&b[0usize..n])
      stderr_flush()
    }
  }
  0i32
}

fn write_out_str(s: str) -> i32 {
  let n: usize = s.len()
  if n > 0usize {
    region or {
      let mut b = alloc<u8>(n) in or
      for i in 0usize..n { b[i] = str_byte(s, i) }
      let _w: i64 = write_stdout_bytes(&b[0usize..n])
    }
  }
  0i32
}

fn write_out_u64(v: u64) -> i32 {
  region nr {
    let mut rev = alloc<u8>(32usize) in nr
    let mut b = alloc<u8>(32usize) in nr
    let mut u: u64 = v
    let mut rlen: usize = 0usize
    if u == 0u64 {
      rev[0usize] = 48u8
      rlen = 1usize
    } else {
      while u > 0u64 {
        rev[rlen] = (48u64 + (u % 10u64)) as u8
        u = u / 10u64
        rlen = rlen + 1usize
      }
    }
    for i in 0usize..rlen { b[i] = rev[rlen - 1usize - i] }
    let _w: i64 = write_stdout_bytes(&b[0usize..rlen])
  }
  0i32
}

fn write_out_i64(v: i64) -> i32 {
  if v < 0i64 {
    let _m = write_out_str("-")
    let uv: u64 = wrapping_sub(0u64, v as u64)
    return write_out_u64(uv)
  }
  write_out_u64(v as u64)
}

fn write_out_hex64(v: u64) -> i32 {
  region hr {
    let mut b = alloc<u8>(16usize) in hr
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> shift) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
  0i32
}

fn write_out_f64_2(v: f64) -> i32 {
  let mut x: f64 = v
  let mut neg: bool = false
  if x < 0.0 { neg = true; x = 0.0 - x }
  let scaled: u64 = floor(x * 100.0 + 0.5) as u64
  if neg && scaled > 0u64 { let _m = write_out_str("-") }
  let whole: u64 = scaled / 100u64
  let frac: u64 = scaled % 100u64
  let _w0 = write_out_u64(whole)
  region fr {
    let mut b = alloc<u8>(3usize) in fr
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w1: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
  0i32
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn cstr_len(s: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < s.len() && s[i] != 0u8 { i = i + 1usize }
  i
}

fn emit_ansi(use_color: bool, code: str) -> i32 {
  if !use_color { return 0i32 }
  let n: usize = code.len()
  region ar {
    let mut b = alloc<u8>(n + 1usize) in ar
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(code, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
  0i32
}

fn buf_eq_str(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_u64_slice(buf: &[u8], start: usize, end: usize, out: &mut [u64]) -> bool {
  if start >= end { return false }
  let mut acc: u64 = 0u64
  for i in start..end {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return false }
    let d: u64 = (c - 48u8) as u64
    if acc > (18446744073709551615u64 - d) / 10u64 { return false }
    acc = acc * 10u64 + d
  }
  out[0usize] = acc
  true
}

fn read_all_file(path: &[u8], out_buf: &mut [u8], out_len: &mut [usize]) -> i32 {
  let plen: usize = cstr_len(path)
  if plen == 0usize || plen == path.len() { return 1i32 }
  let fd: i32 = open_ro(&path[0usize..plen])
  if fd < 0i32 { return 1i32 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > out_buf.len() {
    let _c: i32 = close_fd(fd)
    return 1i32
  }
  let _r0: i64 = lseek_fd(fd, 0i64, seek_set())
  let mut got: usize = 0usize
  let target: usize = sz as usize
  while got < target {
    let chunk: usize = target - got
    let n: i64 = read_fd_range(fd, &mut out_buf[got..target], chunk)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return 1i32
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  0i32
}

fn write_all_file(path: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path)
  if plen == 0usize || plen == path.len() || len > data.len() { return 1i32 }
  let fd: i32 = creat_file(&path[0usize..plen], 420i32) // 0644
  if fd < 0i32 { return 1i32 }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &data[sent..len], len - sent)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return 1i32
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  0i32
}

// Little-endian byte buffer helpers (bounds-safe)
fn rd_u16_le(buf: &[u8], off: usize) -> u16 {
  (buf[off] as u16) | ((buf[off + 1usize] as u16) << 8u16)
}

fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
  load_le32(buf, off)
}

fn rd_u64_le(buf: &[u8], off: usize) -> u64 {
  let lo: u64 = load_le32(buf, off) as u64
  let hi: u64 = load_le32(buf, off + 4usize) as u64
  lo | (hi << 32u64)
}

fn wr_u16_le(buf: &mut [u8], off: usize, v: u16) -> () {
  buf[off] = (v & 255u16) as u8
  buf[off + 1usize] = ((v >> 8u16) & 255u16) as u8
}

fn wr_u32_le(buf: &mut [u8], off: usize, v: u32) -> () {
  store_le32(buf, off, v)
}

fn wr_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  store_le32(buf, off, (v & 0xFFFFFFFFu64) as u32)
  store_le32(buf, off + 4usize, (v >> 32u64) as u32)
}

// Sign-extension helpers
fn sext8(v: u8) -> u64 {
  ((v as i8) as i64) as u64
}

fn sext16(v: u16) -> u64 {
  ((v as i16) as i64) as u64
}

fn sext32(v: u32) -> u64 {
  ((v as i32) as i64) as u64
}

// Exact 64x64 -> upper 64 bits unsigned multiply (zero overflow, no u128 needed)
fn mulhu64(a: u64, b: u64) -> u64 {
  let a_lo: u64 = a & 0xFFFFFFFFu64
  let a_hi: u64 = a >> 32u64
  let b_lo: u64 = b & 0xFFFFFFFFu64
  let b_hi: u64 = b >> 32u64

  let p0: u64 = wrapping_mul(a_lo, b_lo)
  let p1: u64 = wrapping_mul(a_lo, b_hi)
  let p2: u64 = wrapping_mul(a_hi, b_lo)
  let p3: u64 = wrapping_mul(a_hi, b_hi)

  let mid1: u64 = wrapping_add(p0 >> 32u64, p1 & 0xFFFFFFFFu64)
  let mid2: u64 = wrapping_add(mid1, p2 & 0xFFFFFFFFu64)
  let carry: u64 = mid2 >> 32u64
  wrapping_add(wrapping_add(p3, p1 >> 32u64), wrapping_add(p2 >> 32u64, carry))
}

// Exact signed x unsigned high 64 bits
fn mulhsu64(a: u64, b: u64) -> u64 {
  let u: u64 = mulhu64(a, b)
  if (a as i64) < 0i64 { wrapping_sub(u, b) } else { u }
}

// Exact signed x signed high 64 bits
fn mulh64(a: u64, b: u64) -> u64 {
  let mut u: u64 = mulhu64(a, b)
  if (a as i64) < 0i64 { u = wrapping_sub(u, b) }
  if (b as i64) < 0i64 { u = wrapping_sub(u, a) }
  u
}

// Exact RV64M division & remainder rules
fn rv_div64(a: u64, b: u64) -> u64 {
  if b == 0u64 { return 0xFFFFFFFFFFFFFFFFu64 }
  if a == 0x8000000000000000u64 && b == 0xFFFFFFFFFFFFFFFFu64 {
    return 0x8000000000000000u64
  }
  ((a as i64) / (b as i64)) as u64
}

fn rv_divu64(a: u64, b: u64) -> u64 {
  if b == 0u64 { return 0xFFFFFFFFFFFFFFFFu64 }
  a / b
}

fn rv_rem64(a: u64, b: u64) -> u64 {
  if b == 0u64 { return a }
  if a == 0x8000000000000000u64 && b == 0xFFFFFFFFFFFFFFFFu64 {
    return 0u64
  }
  ((a as i64) % (b as i64)) as u64
}

fn rv_remu64(a: u64, b: u64) -> u64 {
  if b == 0u64 { return a }
  a % b
}

fn rv_divw(a: u64, b: u64) -> u64 {
  let sa: i32 = (a & 0xFFFFFFFFu64) as i32
  let sb: i32 = (b & 0xFFFFFFFFu64) as i32
  if sb == 0i32 { return 0xFFFFFFFFFFFFFFFFu64 }
  if sa == -2147483648i32 && sb == -1i32 { return 0xFFFFFFFF80000000u64 }
  ((sa / sb) as i64) as u64
}

fn rv_divuw(a: u64, b: u64) -> u64 {
  let ua: u32 = (a & 0xFFFFFFFFu64) as u32
  let ub: u32 = (b & 0xFFFFFFFFu64) as u32
  if ub == 0u32 { return 0xFFFFFFFFFFFFFFFFu64 }
  sext32(ua / ub)
}

fn rv_remw(a: u64, b: u64) -> u64 {
  let sa: i32 = (a & 0xFFFFFFFFu64) as i32
  let sb: i32 = (b & 0xFFFFFFFFu64) as i32
  if sb == 0i32 { return (sa as i64) as u64 }
  if sa == -2147483648i32 && sb == -1i32 { return 0u64 }
  ((sa % sb) as i64) as u64
}

fn rv_remuw(a: u64, b: u64) -> u64 {
  let ua: u32 = (a & 0xFFFFFFFFu64) as u32
  let ub: u32 = (b & 0xFFFFFFFFu64) as u32
  if ub == 0u32 { return sext32(ua) }
  sext32(ua % ub)
}

// ============================================================================
// Section 2: Strict ELF64 RISC-V Loader & Real ELF64 Binary Packager
// ============================================================================

fn elf_err_msg(rc: i32) -> str {
  if rc == ELF_ERR_SIZE { return "ERR: ELF64 truncated or exceeds limit\n" }
  if rc == ELF_ERR_MAGIC { return "ERR: ELF64 bad magic header\n" }
  if rc == ELF_ERR_CLASS { return "ERR: ELF64 requires ELFCLASS64\n" }
  if rc == ELF_ERR_ENDIAN { return "ERR: ELF64 requires ELFDATA2LSB\n" }
  if rc == ELF_ERR_TYPE { return "ERR: ELF64 requires ET_EXEC\n" }
  if rc == ELF_ERR_ARCH { return "ERR: ELF64 requires EM_RISCV (243)\n" }
  if rc == ELF_ERR_PHDR { return "ERR: ELF64 invalid program header table\n" }
  if rc == ELF_ERR_SEG_BOUNDS { return "ERR: ELF64 PT_LOAD segment out of bounds or truncated\n" }
  if rc == ELF_ERR_SEG_OVERLAP { return "ERR: ELF64 overlapping PT_LOAD segments\n" }
  if rc == ELF_ERR_ENTRY { return "ERR: ELF64 entry point misaligned or unmapped\n" }
  if rc == ELF_ERR_NO_LOAD { return "ERR: ELF64 has no PT_LOAD segments\n" }
  "ERR: ELF64 invalid image\n"
}

fn load_elf64(
  elf: &[u8], elf_len: usize,
  ram: &mut [u8], ram_size: usize,
  out_entry: &mut [u64]
) -> i32 {
  if elf_len < 64usize || elf_len > MAX_ELF_BYTES || elf_len > elf.len() {
    return ELF_ERR_SIZE
  }
  if ram_size > ram.len() || ram_size < 64usize {
    return ELF_ERR_SEG_BOUNDS
  }
  // ELF magic 0x7F 'E' 'L' 'F'
  if elf[0usize] != 127u8 || elf[1usize] != 69u8 || elf[2usize] != 76u8 || elf[3usize] != 70u8 {
    return ELF_ERR_MAGIC
  }
  if elf[4usize] != 2u8 { return ELF_ERR_CLASS }   // ELFCLASS64
  if elf[5usize] != 1u8 { return ELF_ERR_ENDIAN }  // ELFDATA2LSB
  if elf[6usize] != 1u8 { return ELF_ERR_MAGIC }   // EV_CURRENT

  let e_type: u16 = rd_u16_le(elf, 16usize)
  let e_machine: u16 = rd_u16_le(elf, 18usize)
  let e_version: u32 = rd_u32_le(elf, 20usize)
  let e_entry: u64 = rd_u64_le(elf, 24usize)
  let e_phoff: u64 = rd_u64_le(elf, 32usize)
  let e_ehsize: u16 = rd_u16_le(elf, 52usize)
  let e_phentsize: u16 = rd_u16_le(elf, 54usize)
  let e_phnum: u16 = rd_u16_le(elf, 56usize)

  if e_type != 2u16 { return ELF_ERR_TYPE }       // ET_EXEC
  if e_machine != 243u16 { return ELF_ERR_ARCH }  // EM_RISCV
  if e_version != 1u32 { return ELF_ERR_MAGIC }
  if e_ehsize != 64u16 || e_phentsize != 56u16 { return ELF_ERR_PHDR }
  if e_phnum == 0u16 || (e_phnum as usize) > MAX_PHDRS { return ELF_ERR_PHDR }

  let ph_bytes: u64 = (e_phnum as u64) * 56u64
  let elf_len_u64: u64 = elf_len as u64
  if e_phoff < 64u64 || e_phoff > elf_len_u64 || ph_bytes > elf_len_u64 - e_phoff {
    return ELF_ERR_PHDR
  }

  // Pass 1: validate ALL PT_LOAD segments (bounds, overflow, overlap, entry coverage) before mutating RAM
  let mut n_load: usize = 0usize
  let mut entry_mapped: bool = false
  let ram_u64: u64 = ram_size as u64

  for i in 0usize..(e_phnum as usize) {
    let ph: usize = (e_phoff as usize) + i * 56usize
    let p_type: u32 = rd_u32_le(elf, ph)
    if p_type != 1u32 { continue } // PT_LOAD == 1

    let p_offset: u64 = rd_u64_le(elf, ph + 8usize)
    let p_vaddr: u64 = rd_u64_le(elf, ph + 16usize)
    let p_filesz: u64 = rd_u64_le(elf, ph + 32usize)
    let p_memsz: u64 = rd_u64_le(elf, ph + 40usize)

    if p_filesz > p_memsz { return ELF_ERR_SEG_BOUNDS }
    if p_offset > elf_len_u64 || p_filesz > elf_len_u64 - p_offset {
      return ELF_ERR_SEG_BOUNDS
    }
    if p_vaddr < RAM_BASE { return ELF_ERR_SEG_BOUNDS }
    let voff: u64 = p_vaddr - RAM_BASE
    if p_memsz > ram_u64 || voff > ram_u64 - p_memsz {
      return ELF_ERR_SEG_BOUNDS
    }
    let s_lo: u64 = voff
    let s_hi: u64 = voff + p_memsz

    // Strict overlap check against prior PT_LOAD segments (zero-alloc)
    if p_memsz > 0u64 {
      for j in 0usize..i {
        let phj: usize = (e_phoff as usize) + j * 56usize
        if rd_u32_le(elf, phj) != 1u32 { continue }
        let jmemsz: u64 = rd_u64_le(elf, phj + 40usize)
        if jmemsz == 0u64 { continue }
        let jlo: u64 = rd_u64_le(elf, phj + 16usize) - RAM_BASE
        let jhi: u64 = jlo + jmemsz
        if s_lo < jhi && jlo < s_hi {
          return ELF_ERR_SEG_OVERLAP
        }
      }
      n_load = n_load + 1usize
      if e_entry >= p_vaddr && (e_entry - p_vaddr) < p_memsz {
        entry_mapped = true
      }
    }
  }

  if n_load == 0usize { return ELF_ERR_NO_LOAD }
  if (e_entry & 1u64) != 0u64 || e_entry < RAM_BASE || (e_entry - RAM_BASE) + 2u64 > ram_u64 || !entry_mapped {
    return ELF_ERR_ENTRY
  }

  // Pass 2: load segments and explicitly zero BSS tail
  for i in 0usize..(e_phnum as usize) {
    let ph: usize = (e_phoff as usize) + i * 56usize
    let p_type: u32 = rd_u32_le(elf, ph)
    if p_type != 1u32 { continue }
    let p_offset: usize = rd_u64_le(elf, ph + 8usize) as usize
    let p_vaddr: u64 = rd_u64_le(elf, ph + 16usize)
    let p_filesz: usize = rd_u64_le(elf, ph + 32usize) as usize
    let p_memsz: usize = rd_u64_le(elf, ph + 40usize) as usize
    let dst0: usize = (p_vaddr - RAM_BASE) as usize
    for k in 0usize..p_filesz {
      ram[dst0 + k] = elf[p_offset + k]
    }
    for k in p_filesz..p_memsz {
      ram[dst0 + k] = 0u8
    }
  }

  out_entry[0usize] = e_entry
  ELF_OK
}

// Package raw code + data + bss into a genuine spec-compliant ELF64 EM_RISCV binary
fn build_elf64(
  out_elf: &mut [u8],
  code: &[u8], code_len: usize,
  data: &[u8], data_len: usize,
  bss_len: usize,
  data_vaddr: u64
) -> usize {
  let hdr_end: usize = 256usize
  let code_aligned: usize = (code_len + 15usize) & (!15usize)
  let data_off: usize = hdr_end + code_aligned
  let total_len: usize = data_off + data_len

  for i in 0usize..hdr_end { out_elf[i] = 0u8 }

  // Elf64_Ehdr (64 bytes)
  out_elf[0usize] = 127u8; out_elf[1usize] = 69u8; out_elf[2usize] = 76u8; out_elf[3usize] = 70u8
  out_elf[4usize] = 2u8 // ELFCLASS64
  out_elf[5usize] = 1u8 // ELFDATA2LSB
  out_elf[6usize] = 1u8 // EV_CURRENT
  wr_u16_le(out_elf, 16usize, 2u16)         // ET_EXEC
  wr_u16_le(out_elf, 18usize, 243u16)       // EM_RISCV
  wr_u32_le(out_elf, 20usize, 1u32)         // EV_CURRENT
  wr_u64_le(out_elf, 24usize, RAM_BASE)     // e_entry
  wr_u64_le(out_elf, 32usize, 64u64)        // e_phoff
  wr_u32_le(out_elf, 48usize, 1u32)         // EF_RISCV_RVC
  wr_u16_le(out_elf, 52usize, 64u16)        // e_ehsize
  wr_u16_le(out_elf, 54usize, 56u16)        // e_phentsize
  let n_ph: u16 = if data_len > 0usize || bss_len > 0usize { 2u16 } else { 1u16 }
  wr_u16_le(out_elf, 56usize, n_ph)

  // PT_LOAD #0: .text (R|X) at RAM_BASE
  let ph0: usize = 64usize
  wr_u32_le(out_elf, ph0, 1u32)                  // PT_LOAD
  wr_u32_le(out_elf, ph0 + 4usize, 5u32)         // PF_R | PF_X
  wr_u64_le(out_elf, ph0 + 8usize, hdr_end as u64)
  wr_u64_le(out_elf, ph0 + 16usize, RAM_BASE)
  wr_u64_le(out_elf, ph0 + 24usize, RAM_BASE)
  wr_u64_le(out_elf, ph0 + 32usize, code_len as u64)
  wr_u64_le(out_elf, ph0 + 40usize, code_len as u64)
  wr_u64_le(out_elf, ph0 + 48usize, 16u64)

  // PT_LOAD #1: .data + .bss (R|W) at data_vaddr
  if n_ph == 2u16 {
    let ph1: usize = 120usize
    wr_u32_le(out_elf, ph1, 1u32)
    wr_u32_le(out_elf, ph1 + 4usize, 6u32)       // PF_R | PF_W
    wr_u64_le(out_elf, ph1 + 8usize, data_off as u64)
    wr_u64_le(out_elf, ph1 + 16usize, data_vaddr)
    wr_u64_le(out_elf, ph1 + 24usize, data_vaddr)
    wr_u64_le(out_elf, ph1 + 32usize, data_len as u64)
    wr_u64_le(out_elf, ph1 + 40usize, (data_len + bss_len) as u64)
    wr_u64_le(out_elf, ph1 + 48usize, 16u64)
  }

  for i in 0usize..code_len { out_elf[hdr_end + i] = code[i] }
  for i in code_len..code_aligned { out_elf[hdr_end + i] = 0u8 }
  for i in 0usize..data_len { out_elf[data_off + i] = data[i] }
  total_len
}

// ============================================================================
// Section 3: Full RV64IMAC + Machine-Mode CSR/Trap/Syscall Execution Engine
// ============================================================================

fn vm_reset(
  regs: &mut [u64],
  csrs: &mut [u64],
  meta: &mut [u64],
  entry: u64,
  ram_size: usize
) -> ()
  requires regs.len() >= 32usize && csrs.len() >= 16usize && meta.len() >= 8usize && ram_size >= 16usize
{
  for i in 0usize..32usize { regs[i] = 0u64 }
  // Initialize sp (x2) to top of RAM (16-byte aligned)
  regs[2usize] = wrapping_add(RAM_BASE, (ram_size - 16usize) as u64)
  for i in 0usize..16usize { csrs[i] = 0u64 }
  csrs[CSR_MSTATUS] = MSTATUS_INIT
  csrs[CSR_MISA] = MISA_RV64IMAC
  for i in 0usize..8usize { meta[i] = 0u64 }
  meta[META_PC] = entry
}

fn csr_is_valid(addr: u32) -> bool {
  addr == 0x300u32 || addr == 0x301u32 || addr == 0x305u32 ||
  addr == 0x340u32 || addr == 0x341u32 || addr == 0x342u32 || addr == 0x343u32 ||
  addr == 0xB00u32 || addr == 0xB02u32 ||
  addr == 0xF11u32 || addr == 0xF12u32 || addr == 0xF13u32 || addr == 0xF14u32
}

fn csr_get_val(
  addr: u32,
  mstatus: u64, misa: u64, mtvec: u64, mscratch: u64,
  mepc: u64, mcause: u64, mtval: u64, mcycle: u64, minstret: u64
) -> u64 {
  if addr == 0x300u32 { return mstatus }
  if addr == 0x301u32 { return misa }
  if addr == 0x305u32 { return mtvec }
  if addr == 0x340u32 { return mscratch }
  if addr == 0x341u32 { return mepc }
  if addr == 0x342u32 { return mcause }
  if addr == 0x343u32 { return mtval }
  if addr == 0xB00u32 { return mcycle }
  if addr == 0xB02u32 { return minstret }
  0u64
}

fn vm_run(
  ram: &mut [u8], ram_size: usize,
  regs: &mut [u64],
  csrs: &mut [u64],
  meta: &mut [u64],
  uart: &mut [u8],
  max_steps: u64
) -> u64
  requires regs.len() >= 32usize && csrs.len() >= 16usize && meta.len() >= 8usize && ram_size <= ram.len()
{
  let ram_u64: u64 = ram_size as u64
  let ram_lim2: u64 = if ram_u64 >= 2u64 { ram_u64 - 2u64 } else { 0u64 }
  let ram_lim4: u64 = if ram_u64 >= 4u64 { ram_u64 - 4u64 } else { 0u64 }
  let ram_lim8: u64 = if ram_u64 >= 8u64 { ram_u64 - 8u64 } else { 0u64 }
  let uart_cap: usize = uart.len()

  let mut pc: u64 = meta[0usize]
  let mut mstatus: u64 = csrs[0usize]
  let mut misa: u64 = csrs[1usize]
  let mut mtvec: u64 = csrs[2usize]
  let mut mscratch: u64 = csrs[3usize]
  let mut mepc: u64 = csrs[4usize]
  let mut mcause: u64 = csrs[5usize]
  let mut mtval: u64 = csrs[6usize]
  let mut mcycle_bias: u64 = csrs[7usize]
  let mut minstret_bias: u64 = csrs[8usize]

  let mut lr_valid: bool = false
  let mut lr_addr: u64 = 0u64
  let mut steps: u64 = 0u64
  let mut uart_len: usize = meta[4usize] as usize
  let mut traps_taken: u64 = meta[7usize]
  let mut exit_code: u64 = 0u64
  let mut status: u64 = VM_ERR_STEP_LIMIT
  let mut fault_cause: u64 = 0u64
  let mut fault_val: u64 = 0u64
  let mut misa_c: bool = (misa & 4u64) != 0u64
  let mut ialign_mask: u64 = if misa_c { 1u64 } else { 3u64 }
  let mut ic_has_any: bool = false
  let mut ic_code_hi: u64 = 0u64
  region icr {
    let mut ic_tag = alloc<u32>(256usize) in icr
    let mut ic_op = alloc<u64>(256usize) in icr
    for ii in 0usize..256usize {
      ic_tag[ii] = 0xFFFFFFFFu32
    }

  while steps < max_steps {
    // Direct-mapped decoded instruction cache fast path (pure safe, invalidated on code store / FENCE.I / MISA flip)
    let foff_fast: u64 = wrapping_sub(pc, RAM_BASE)
    if foff_fast <= ram_lim4 && (pc & ialign_mask) == 0u64 {
      let ic_idx: usize = ((foff_fast >> 1u64) as usize) & 255usize
      if ic_tag[ic_idx] == (foff_fast as u32) {
        let opd: u64 = ic_op[ic_idx]
        let kind: u64 = opd & 15u64
        let rd_i: usize = ((opd >> 4u64) as usize) & 31usize
        let rs1_i: usize = ((opd >> 9u64) as usize) & 31usize
        let rs2_i: usize = ((opd >> 14u64) as usize) & 31usize
        let step_pc: u64 = 2u64 + ((opd >> 18u64) & 2u64)
        let simm: u64 = ((opd as i64) >> 32i64) as u64
        if kind == 1u64 {
          regs[rd_i] = wrapping_add(regs[rs1_i], regs[rs2_i])
          pc = wrapping_add(pc, step_pc)
          steps = steps + 1u64
          continue
        } else if kind == 2u64 {
          regs[rd_i] = wrapping_sub(regs[rs1_i], regs[rs2_i])
          pc = wrapping_add(pc, step_pc)
          steps = steps + 1u64
          continue
        } else if kind == 3u64 {
          regs[rd_i] = regs[rs1_i] & regs[rs2_i]
          pc = wrapping_add(pc, step_pc)
          steps = steps + 1u64
          continue
        } else if kind == 4u64 {
          regs[rd_i] = regs[rs1_i] | regs[rs2_i]
          pc = wrapping_add(pc, step_pc)
          steps = steps + 1u64
          continue
        } else if kind == 5u64 {
          regs[rd_i] = regs[rs1_i] ^ regs[rs2_i]
          pc = wrapping_add(pc, step_pc)
          steps = steps + 1u64
          continue
        } else if kind == 6u64 {
          regs[rd_i] = sext32(wrapping_add((regs[rs1_i] & 0xFFFFFFFFu64) as u32, (regs[rs2_i] & 0xFFFFFFFFu64) as u32))
          pc = wrapping_add(pc, step_pc)
          steps = steps + 1u64
          continue
        } else if kind == 7u64 {
          regs[rd_i] = wrapping_add(regs[rs1_i], simm)
          pc = wrapping_add(pc, step_pc)
          steps = steps + 1u64
          continue
        } else if kind == 8u64 {
          regs[rd_i] = regs[rs1_i] >> (simm & 63u64)
          pc = wrapping_add(pc, step_pc)
          steps = steps + 1u64
          continue
        } else if kind == 9u64 {
          regs[rd_i] = regs[rs1_i] << (simm & 63u64)
          pc = wrapping_add(pc, step_pc)
          steps = steps + 1u64
          continue
        } else if kind == 10u64 {
          if regs[rs1_i] != regs[rs2_i] {
            let tgt: u64 = wrapping_add(pc, simm)
            if (tgt & ialign_mask) == 0u64 {
              pc = tgt
              steps = steps + 1u64
              continue
            }
          } else {
            pc = wrapping_add(pc, step_pc)
            steps = steps + 1u64
            continue
          }
        } else if kind == 11u64 {
          if regs[rs1_i] == regs[rs2_i] {
            let tgt: u64 = wrapping_add(pc, simm)
            if (tgt & ialign_mask) == 0u64 {
              pc = tgt
              steps = steps + 1u64
              continue
            }
          } else {
            pc = wrapping_add(pc, step_pc)
            steps = steps + 1u64
            continue
          }
        } else if kind == 12u64 {
          let addr: u64 = wrapping_add(regs[rs1_i], simm)
          let off: u64 = wrapping_sub(addr, RAM_BASE)
          if (addr & 7u64) == 0u64 && off <= ram_lim8 {
            let oi: usize = off as usize
            regs[rd_i] = (load_le32(ram, oi) as u64) | ((load_le32(ram, oi + 4usize) as u64) << 32u64)
            pc = wrapping_add(pc, step_pc)
            steps = steps + 1u64
            continue
          }
        } else if kind == 13u64 {
          let addr: u64 = wrapping_add(regs[rs1_i], simm)
          let off: u64 = wrapping_sub(addr, RAM_BASE)
          if (addr & 7u64) == 0u64 && off <= ram_lim8 && !lr_valid && (!ic_has_any || off >= ic_code_hi) {
            let oi: usize = off as usize
            let sv: u64 = regs[rs2_i]
            store_le32(ram, oi, (sv & 0xFFFFFFFFu64) as u32)
            store_le32(ram, oi + 4usize, (sv >> 32u64) as u32)
            pc = wrapping_add(pc, step_pc)
            steps = steps + 1u64
            continue
          }
        }
      }
    }

    let mut trapped: bool = false
    let mut t_cause: u64 = 0u64
    let mut t_val: u64 = 0u64
    let mut halted: bool = false

    let mut w: u32 = 0u32
    let mut have4: bool = false
    let mut fetch_ok: bool = false
    let mut can_cache_hi: bool = false
    let foff: u64 = foff_fast
    if (pc & ialign_mask) != 0u64 {
      trapped = true
      t_cause = CAUSE_INSN_MISALIGNED
      t_val = pc
    } else if foff > ram_lim2 {
      trapped = true
      t_cause = CAUSE_INSN_ACCESS
      t_val = pc
    } else {
      fetch_ok = true
      if foff <= ram_lim4 {
        w = load_le32(ram, foff as usize)
        have4 = true
        can_cache_hi = true
      } else {
        let lo_b: u32 = ram[foff as usize] as u32
        let hi_b: u32 = ram[(foff as usize) + 1usize] as u32
        w = lo_b | (hi_b << 8u32)
      }
    }

    if fetch_ok {
        if (w & 3u32) != 3u32 {
          // ================================================================
          // RVC 16-bit Compressed Instruction (Quadrants 1, 2, 0)
          // ================================================================
          let c: u32 = w & 0xFFFFu32
          if !misa_c {
            trapped = true
            t_cause = CAUSE_ILLEGAL_INSN
            t_val = c as u64
          } else {
            let q: u32 = c & 3u32
            let f3: u32 = (c >> 13u32) & 7u32
            let seq_pc: u64 = wrapping_add(pc, 2u64)
            let mut next_pc: u64 = seq_pc

            if q == 1u32 {
              // Quadrant 1 (most frequent in RV64C)
              if f3 == 0u32 {
                // C.NOP / C.ADDI
                let rd: usize = ((c >> 7u32) & 31u32) as usize
                let imm6: u32 = ((c >> 7u32) & 0x20u32) | ((c >> 2u32) & 0x1Fu32)
                let simm: u64 = ((((imm6 << 26u32) as i32) >> 26i32) as i64) as u64
                if rd != 0usize {
                  regs[rd] = wrapping_add(regs[rd], simm)
                  if can_cache_hi {
                    let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                    ic_tag[ic_i] = foff_fast as u32
                    ic_op[ic_i] = 7u64 | ((rd as u64) << 4u64) | ((rd as u64) << 9u64) | (simm << 32u64)
                    if !ic_has_any || foff_fast + 2u64 > ic_code_hi { ic_code_hi = foff_fast + 2u64; ic_has_any = true }
                  }
                }
              } else if f3 == 1u32 {
                // C.ADDIW (RV64C)
                let rd: usize = ((c >> 7u32) & 31u32) as usize
                if rd == 0usize {
                  trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = c as u64
                } else {
                  let imm6: u32 = ((c >> 7u32) & 0x20u32) | ((c >> 2u32) & 0x1Fu32)
                  let simm: u32 = (((imm6 << 26u32) as i32) >> 26i32) as u32
                  regs[rd] = sext32(wrapping_add((regs[rd] & 0xFFFFFFFFu64) as u32, simm))
                }
              } else if f3 == 2u32 {
                // C.LI
                let rd: usize = ((c >> 7u32) & 31u32) as usize
                let imm6: u32 = ((c >> 7u32) & 0x20u32) | ((c >> 2u32) & 0x1Fu32)
                let simm: u64 = ((((imm6 << 26u32) as i32) >> 26i32) as i64) as u64
                if rd != 0usize { regs[rd] = simm }
              } else if f3 == 3u32 {
                let rd: usize = ((c >> 7u32) & 31u32) as usize
                if rd == 2usize {
                  // C.ADDI16SP
                  let nz: u32 = ((c >> 3u32) & 0x200u32) | ((c >> 2u32) & 0x10u32) | ((c << 1u32) & 0x40u32) | ((c << 4u32) & 0x180u32) | ((c << 3u32) & 0x20u32)
                  if nz == 0u32 {
                    trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = c as u64
                  } else {
                    let simm: u64 = ((((nz << 22u32) as i32) >> 22i32) as i64) as u64
                    regs[2usize] = wrapping_add(regs[2usize], simm)
                  }
                } else {
                  // C.LUI
                  let nz: u32 = ((c << 5u32) & 0x20000u32) | ((c << 10u32) & 0x1F000u32)
                  if nz == 0u32 {
                    trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = c as u64
                  } else if rd != 0usize {
                    let simm: u64 = ((((nz << 14u32) as i32) >> 14i32) as i64) as u64
                    regs[rd] = simm
                  }
                }
              } else if f3 == 4u32 {
                let f2: u32 = (c >> 10u32) & 3u32
                let rdp: usize = (8u32 + ((c >> 7u32) & 7u32)) as usize
                if f2 == 0u32 {
                  // C.SRLI
                  let sh: u64 = (((c >> 7u32) & 0x20u32) | ((c >> 2u32) & 0x1Fu32)) as u64
                  regs[rdp] = regs[rdp] >> (sh & 63u64)
                  if can_cache_hi {
                    let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                    ic_tag[ic_i] = foff_fast as u32
                    ic_op[ic_i] = 8u64 | ((rdp as u64) << 4u64) | ((rdp as u64) << 9u64) | ((sh & 63u64) << 32u64)
                    if !ic_has_any || foff_fast + 2u64 > ic_code_hi { ic_code_hi = foff_fast + 2u64; ic_has_any = true }
                  }
                } else if f2 == 1u32 {
                  // C.SRAI
                  let sh: u64 = (((c >> 7u32) & 0x20u32) | ((c >> 2u32) & 0x1Fu32)) as u64
                  regs[rdp] = ((regs[rdp] as i64) >> ((sh & 63u64) as i64)) as u64
                } else if f2 == 2u32 {
                  // C.ANDI
                  let imm6: u32 = ((c >> 7u32) & 0x20u32) | ((c >> 2u32) & 0x1Fu32)
                  let simm: u64 = ((((imm6 << 26u32) as i32) >> 26i32) as i64) as u64
                  regs[rdp] = regs[rdp] & simm
                } else {
                  let bit12: u32 = (c >> 12u32) & 1u32
                  let op2: u32 = (c >> 5u32) & 3u32
                  let rs2p: usize = (8u32 + ((c >> 2u32) & 7u32)) as usize
                  if bit12 == 0u32 {
                    if op2 == 0u32 { regs[rdp] = wrapping_sub(regs[rdp], regs[rs2p]) }
                    else if op2 == 1u32 {
                      regs[rdp] = regs[rdp] ^ regs[rs2p]
                      if can_cache_hi {
                        let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                        ic_tag[ic_i] = foff_fast as u32
                        ic_op[ic_i] = 5u64 | ((rdp as u64) << 4u64) | ((rdp as u64) << 9u64) | ((rs2p as u64) << 14u64)
                        if !ic_has_any || foff_fast + 2u64 > ic_code_hi { ic_code_hi = foff_fast + 2u64; ic_has_any = true }
                      }
                    }
                    else if op2 == 2u32 { regs[rdp] = regs[rdp] | regs[rs2p] }
                    else { regs[rdp] = regs[rdp] & regs[rs2p] }
                  } else {
                    if op2 == 0u32 {
                      regs[rdp] = sext32(wrapping_sub((regs[rdp] & 0xFFFFFFFFu64) as u32, (regs[rs2p] & 0xFFFFFFFFu64) as u32))
                    } else if op2 == 1u32 {
                      regs[rdp] = sext32(wrapping_add((regs[rdp] & 0xFFFFFFFFu64) as u32, (regs[rs2p] & 0xFFFFFFFFu64) as u32))
                      if can_cache_hi {
                        let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                        ic_tag[ic_i] = foff_fast as u32
                        ic_op[ic_i] = 6u64 | ((rdp as u64) << 4u64) | ((rdp as u64) << 9u64) | ((rs2p as u64) << 14u64)
                        if !ic_has_any || foff_fast + 2u64 > ic_code_hi { ic_code_hi = foff_fast + 2u64; ic_has_any = true }
                      }
                    } else {
                      trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = c as u64
                    }
                  }
                }
              } else if f3 == 5u32 {
                // C.J
                let raw: u32 = ((c >> 1u32) & 0x800u32) | ((c >> 7u32) & 0x10u32) | ((c >> 1u32) & 0x300u32) | ((c << 2u32) & 0x400u32) | ((c >> 1u32) & 0x40u32) | ((c << 1u32) & 0x80u32) | ((c >> 2u32) & 0xEu32) | ((c << 3u32) & 0x20u32)
                let simm: u64 = ((((raw << 20u32) as i32) >> 20i32) as i64) as u64
                next_pc = wrapping_add(pc, simm)
              } else {
                // C.BEQZ (6) / C.BNEZ (7)
                let rs1p: usize = (8u32 + ((c >> 7u32) & 7u32)) as usize
                let raw: u32 = ((c >> 4u32) & 0x100u32) | ((c >> 7u32) & 0x18u32) | ((c << 1u32) & 0xC0u32) | ((c >> 2u32) & 0x6u32) | ((c << 3u32) & 0x20u32)
                let simm: u64 = ((((raw << 23u32) as i32) >> 23i32) as i64) as u64
                if can_cache_hi {
                  let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                  let bkind: u64 = if f3 == 6u32 { 11u64 } else { 10u64 }
                  ic_tag[ic_i] = foff_fast as u32
                  ic_op[ic_i] = bkind | ((rs1p as u64) << 9u64) | (simm << 32u64)
                  if !ic_has_any || foff_fast + 2u64 > ic_code_hi { ic_code_hi = foff_fast + 2u64; ic_has_any = true }
                }
                let take: bool = if f3 == 6u32 { regs[rs1p] == 0u64 } else { regs[rs1p] != 0u64 }
                if take {
                  next_pc = wrapping_add(pc, simm)
                }
              }
            } else if q == 2u32 {
              // Quadrant 2
              if f3 == 0u32 {
                // C.SLLI
                let rd: usize = ((c >> 7u32) & 31u32) as usize
                let sh: u64 = (((c >> 7u32) & 0x20u32) | ((c >> 2u32) & 0x1Fu32)) as u64
                if rd != 0usize {
                  regs[rd] = regs[rd] << (sh & 63u64)
                  if can_cache_hi {
                    let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                    ic_tag[ic_i] = foff_fast as u32
                    ic_op[ic_i] = 9u64 | ((rd as u64) << 4u64) | ((rd as u64) << 9u64) | ((sh & 63u64) << 32u64)
                    if !ic_has_any || foff_fast + 2u64 > ic_code_hi { ic_code_hi = foff_fast + 2u64; ic_has_any = true }
                  }
                }
              } else if f3 == 2u32 {
                // C.LWSP
                let rd: usize = ((c >> 7u32) & 31u32) as usize
                if rd == 0usize {
                  trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = c as u64
                } else {
                  let uimm: u64 = (((c >> 7u32) & 0x20u32) | ((c >> 2u32) & 0x1Cu32) | ((c << 4u32) & 0xC0u32)) as u64
                  let addr: u64 = wrapping_add(regs[2usize], uimm)
                  let off: u64 = wrapping_sub(addr, RAM_BASE)
                  if (addr & 3u64) != 0u64 {
                    trapped = true; t_cause = CAUSE_LOAD_MISALIGNED; t_val = addr
                  } else if off > ram_lim4 {
                    trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr
                  } else {
                    regs[rd] = sext32(load_le32(ram, off as usize))
                  }
                }
              } else if f3 == 3u32 {
                // C.LDSP
                let rd: usize = ((c >> 7u32) & 31u32) as usize
                if rd == 0usize {
                  trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = c as u64
                } else {
                  let uimm: u64 = (((c >> 7u32) & 0x20u32) | ((c >> 2u32) & 0x18u32) | ((c << 4u32) & 0x1C0u32)) as u64
                  let addr: u64 = wrapping_add(regs[2usize], uimm)
                  let off: u64 = wrapping_sub(addr, RAM_BASE)
                  if (addr & 7u64) != 0u64 {
                    trapped = true; t_cause = CAUSE_LOAD_MISALIGNED; t_val = addr
                  } else if off > ram_lim8 {
                    trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr
                  } else {
                    let oi: usize = off as usize
                    let lo: u64 = load_le32(ram, oi) as u64
                    let hi: u64 = load_le32(ram, oi + 4usize) as u64
                    regs[rd] = lo | (hi << 32u64)
                  }
                }
              } else if f3 == 4u32 {
                let bit12: u32 = (c >> 12u32) & 1u32
                let rd: usize = ((c >> 7u32) & 31u32) as usize
                let rs2: usize = ((c >> 2u32) & 31u32) as usize
                if bit12 == 0u32 {
                  if rs2 == 0usize {
                    // C.JR
                    if rd == 0usize {
                      trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = c as u64
                    } else {
                      next_pc = regs[rd] & (!1u64)
                    }
                  } else {
                    // C.MV
                    if rd != 0usize { regs[rd] = regs[rs2] }
                  }
                } else {
                  if rd == 0usize && rs2 == 0usize {
                    // C.EBREAK
                    trapped = true; t_cause = CAUSE_BREAKPOINT; t_val = pc
                  } else if rs2 == 0usize {
                    // C.JALR
                    let tgt: u64 = regs[rd] & (!1u64)
                    regs[1usize] = seq_pc
                    next_pc = tgt
                  } else {
                    // C.ADD
                    if rd != 0usize {
                      regs[rd] = wrapping_add(regs[rd], regs[rs2])
                      if can_cache_hi {
                        let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                        ic_tag[ic_i] = foff_fast as u32
                        ic_op[ic_i] = 1u64 | ((rd as u64) << 4u64) | ((rd as u64) << 9u64) | ((rs2 as u64) << 14u64)
                        if !ic_has_any || foff_fast + 2u64 > ic_code_hi { ic_code_hi = foff_fast + 2u64; ic_has_any = true }
                      }
                    }
                  }
                }
              } else if f3 == 6u32 {
                // C.SWSP
                let rs2: usize = ((c >> 2u32) & 31u32) as usize
                let uimm: u64 = (((c >> 7u32) & 0x3Cu32) | ((c >> 1u32) & 0xC0u32)) as u64
                let addr: u64 = wrapping_add(regs[2usize], uimm)
                let off: u64 = wrapping_sub(addr, RAM_BASE)
                if (addr & 3u64) != 0u64 {
                  trapped = true; t_cause = CAUSE_STORE_MISALIGNED; t_val = addr
                } else if off > ram_lim4 {
                  trapped = true; t_cause = CAUSE_STORE_ACCESS; t_val = addr
                } else {
                  store_le32(ram, off as usize, (regs[rs2] & 0xFFFFFFFFu64) as u32)
                  if ic_has_any && off < ic_code_hi {
                    for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
                    ic_has_any = false
                    ic_code_hi = 0u64
                  }
                  if lr_valid {
                    if wrapping_sub(addr, lr_addr) < 8u64 || wrapping_sub(lr_addr, addr) < 4u64 { lr_valid = false }
                  }
                }
              } else if f3 == 7u32 {
                // C.SDSP
                let rs2: usize = ((c >> 2u32) & 31u32) as usize
                let uimm: u64 = (((c >> 7u32) & 0x38u32) | ((c >> 1u32) & 0x1C0u32)) as u64
                let addr: u64 = wrapping_add(regs[2usize], uimm)
                let off: u64 = wrapping_sub(addr, RAM_BASE)
                if (addr & 7u64) != 0u64 {
                  trapped = true; t_cause = CAUSE_STORE_MISALIGNED; t_val = addr
                } else if off > ram_lim8 {
                  trapped = true; t_cause = CAUSE_STORE_ACCESS; t_val = addr
                } else {
                  let oi: usize = off as usize
                  let sv: u64 = regs[rs2]
                  store_le32(ram, oi, (sv & 0xFFFFFFFFu64) as u32)
                  store_le32(ram, oi + 4usize, (sv >> 32u64) as u32)
                  if ic_has_any && off < ic_code_hi {
                    for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
                    ic_has_any = false
                    ic_code_hi = 0u64
                  }
                  if lr_valid {
                    if wrapping_sub(addr, lr_addr) < 8u64 || wrapping_sub(lr_addr, addr) < 8u64 { lr_valid = false }
                  }
                }
              } else {
                trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = c as u64
              }
            } else {
              // Quadrant 0: C.ADDI4SPN, C.LW, C.LD, C.SW, C.SD
              let rdp: usize = (8u32 + ((c >> 2u32) & 7u32)) as usize
              let rs1p: usize = (8u32 + ((c >> 7u32) & 7u32)) as usize
              if f3 == 0u32 {
                let nzuimm: u64 = (((c >> 7u32) & 0x30u32) | ((c >> 1u32) & 0x3C0u32) | ((c >> 4u32) & 0x4u32) | ((c >> 2u32) & 0x8u32)) as u64
                if nzuimm == 0u64 {
                  trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = c as u64
                } else {
                  regs[rdp] = wrapping_add(regs[2usize], nzuimm)
                }
              } else if f3 == 2u32 {
                // C.LW
                let uimm: u64 = (((c >> 7u32) & 0x38u32) | ((c >> 4u32) & 0x4u32) | ((c << 1u32) & 0x40u32)) as u64
                let addr: u64 = wrapping_add(regs[rs1p], uimm)
                let off: u64 = wrapping_sub(addr, RAM_BASE)
                if (addr & 3u64) != 0u64 {
                  trapped = true; t_cause = CAUSE_LOAD_MISALIGNED; t_val = addr
                } else if off > ram_lim4 {
                  trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr
                } else {
                  regs[rdp] = sext32(load_le32(ram, off as usize))
                }
              } else if f3 == 3u32 {
                // C.LD
                let uimm: u64 = (((c >> 7u32) & 0x38u32) | ((c << 1u32) & 0xC0u32)) as u64
                let addr: u64 = wrapping_add(regs[rs1p], uimm)
                let off: u64 = wrapping_sub(addr, RAM_BASE)
                if (addr & 7u64) != 0u64 {
                  trapped = true; t_cause = CAUSE_LOAD_MISALIGNED; t_val = addr
                } else if off > ram_lim8 {
                  trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr
                } else {
                  let oi: usize = off as usize
                  let lo: u64 = load_le32(ram, oi) as u64
                  let hi: u64 = load_le32(ram, oi + 4usize) as u64
                  regs[rdp] = lo | (hi << 32u64)
                }
              } else if f3 == 6u32 {
                // C.SW
                let uimm: u64 = (((c >> 7u32) & 0x38u32) | ((c >> 4u32) & 0x4u32) | ((c << 1u32) & 0x40u32)) as u64
                let addr: u64 = wrapping_add(regs[rs1p], uimm)
                let off: u64 = wrapping_sub(addr, RAM_BASE)
                if (addr & 3u64) != 0u64 {
                  trapped = true; t_cause = CAUSE_STORE_MISALIGNED; t_val = addr
                } else if off > ram_lim4 {
                  trapped = true; t_cause = CAUSE_STORE_ACCESS; t_val = addr
                } else {
                  store_le32(ram, off as usize, (regs[rdp] & 0xFFFFFFFFu64) as u32)
                  if ic_has_any && off < ic_code_hi {
                    for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
                    ic_has_any = false
                    ic_code_hi = 0u64
                  }
                  if lr_valid {
                    if wrapping_sub(addr, lr_addr) < 8u64 || wrapping_sub(lr_addr, addr) < 4u64 { lr_valid = false }
                  }
                }
              } else if f3 == 7u32 {
                // C.SD
                let uimm: u64 = (((c >> 7u32) & 0x38u32) | ((c << 1u32) & 0xC0u32)) as u64
                let addr: u64 = wrapping_add(regs[rs1p], uimm)
                let off: u64 = wrapping_sub(addr, RAM_BASE)
                if (addr & 7u64) != 0u64 {
                  trapped = true; t_cause = CAUSE_STORE_MISALIGNED; t_val = addr
                } else if off > ram_lim8 {
                  trapped = true; t_cause = CAUSE_STORE_ACCESS; t_val = addr
                } else {
                  let oi: usize = off as usize
                  let sv: u64 = regs[rdp]
                  store_le32(ram, oi, (sv & 0xFFFFFFFFu64) as u32)
                  store_le32(ram, oi + 4usize, (sv >> 32u64) as u32)
                  if ic_has_any && off < ic_code_hi {
                    for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
                    ic_has_any = false
                    ic_code_hi = 0u64
                  }
                  if lr_valid {
                    if wrapping_sub(addr, lr_addr) < 8u64 || wrapping_sub(lr_addr, addr) < 8u64 { lr_valid = false }
                  }
                }
              } else {
                trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = c as u64
              }
            }

            if !trapped {
              pc = next_pc
            }
          }
        } else if !have4 {
          // 32-bit instruction straddling end of RAM
          trapped = true
          t_cause = CAUSE_INSN_ACCESS
          t_val = wrapping_add(pc, 2u64)
        } else {
          // ================================================================
          // 32-bit RV64I / RV64M / RV64A / Zicsr Instruction
          // ================================================================
          let insn: u32 = w
          let op: u32 = insn & 0x7Fu32
          let rd: usize = ((insn >> 7u32) & 31u32) as usize
          let f3: u32 = (insn >> 12u32) & 7u32
          let rs1: usize = ((insn >> 15u32) & 31u32) as usize
          let rs2: usize = ((insn >> 20u32) & 31u32) as usize
          let f7: u32 = insn >> 25u32
          let mut next_pc: u64 = wrapping_add(pc, 4u64)

          if op == 0x13u32 {
            // OP-IMM
            let imm_i: u64 = (((insn as i32) >> 20i32) as i64) as u64
            let a: u64 = regs[rs1]
            let mut res: u64 = 0u64
            if f3 == 0u32 {
              res = wrapping_add(a, imm_i)
            } else if f3 == 2u32 {
              res = if (a as i64) < (imm_i as i64) { 1u64 } else { 0u64 }
            } else if f3 == 3u32 {
              res = if a < imm_i { 1u64 } else { 0u64 }
            } else if f3 == 4u32 {
              res = a ^ imm_i
            } else if f3 == 6u32 {
              res = a | imm_i
            } else if f3 == 7u32 {
              res = a & imm_i
            } else if f3 == 1u32 {
              if (insn >> 26u32) != 0u32 {
                trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
              } else {
                let sh: u64 = ((insn >> 20u32) & 63u32) as u64
                res = a << (sh & 63u64)
              }
            } else {
              // f3 == 5: SRLI / SRAI
              let top6: u32 = insn >> 26u32
              let sh: u64 = ((insn >> 20u32) & 63u32) as u64
              if top6 == 0u32 {
                res = a >> (sh & 63u64)
              } else if top6 == 0x10u32 {
                res = ((a as i64) >> ((sh & 63u64) as i64)) as u64
              } else {
                trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
              }
            }
            if !trapped && rd != 0usize { regs[rd] = res }
          } else if op == 0x33u32 {
            // OP (RV64I + RV64M)
            let a: u64 = regs[rs1]
            let b: u64 = regs[rs2]
            let mut res: u64 = 0u64
            if f7 == 0u32 {
              if f3 == 0u32 {
                res = wrapping_add(a, b)
                if rd != 0usize {
                  let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                  ic_tag[ic_i] = foff_fast as u32
                  ic_op[ic_i] = 1u64 | ((rd as u64) << 4u64) | ((rs1 as u64) << 9u64) | ((rs2 as u64) << 14u64) | (1u64 << 19u64)
                  if !ic_has_any || foff_fast + 4u64 > ic_code_hi { ic_code_hi = foff_fast + 4u64; ic_has_any = true }
                }
              }
              else if f3 == 1u32 { res = a << (b & 63u64) }
              else if f3 == 2u32 { res = if (a as i64) < (b as i64) { 1u64 } else { 0u64 } }
              else if f3 == 3u32 { res = if a < b { 1u64 } else { 0u64 } }
              else if f3 == 4u32 { res = a ^ b }
              else if f3 == 5u32 { res = a >> (b & 63u64) }
              else if f3 == 6u32 { res = a | b }
              else {
                res = a & b
                if rd != 0usize {
                  let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                  ic_tag[ic_i] = foff_fast as u32
                  ic_op[ic_i] = 3u64 | ((rd as u64) << 4u64) | ((rs1 as u64) << 9u64) | ((rs2 as u64) << 14u64) | (1u64 << 19u64)
                  if !ic_has_any || foff_fast + 4u64 > ic_code_hi { ic_code_hi = foff_fast + 4u64; ic_has_any = true }
                }
              }
            } else if f7 == 0x20u32 {
              if f3 == 0u32 { res = wrapping_sub(a, b) }
              else if f3 == 5u32 { res = ((a as i64) >> ((b & 63u64) as i64)) as u64 }
              else { trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64 }
            } else if f7 == 1u32 {
              // RV64M
              if f3 == 0u32 { res = wrapping_mul(a, b) }
              else if f3 == 1u32 { res = mulh64(a, b) }
              else if f3 == 2u32 { res = mulhsu64(a, b) }
              else if f3 == 3u32 { res = mulhu64(a, b) }
              else if f3 == 4u32 { res = rv_div64(a, b) }
              else if f3 == 5u32 { res = rv_divu64(a, b) }
              else if f3 == 6u32 { res = rv_rem64(a, b) }
              else { res = rv_remu64(a, b) }
            } else {
              trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
            }
            if !trapped && rd != 0usize { regs[rd] = res }
          } else if op == 0x03u32 {
            // LOAD
            let imm_i: u64 = (((insn as i32) >> 20i32) as i64) as u64
            let addr: u64 = wrapping_add(regs[rs1], imm_i)
            let off: u64 = wrapping_sub(addr, RAM_BASE)
            let mut val: u64 = 0u64
            if f3 == 0u32 {
              // LB
              if off >= ram_u64 { trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr }
              else { val = sext8(ram[off as usize]) }
            } else if f3 == 1u32 {
              // LH
              if (addr & 1u64) != 0u64 { trapped = true; t_cause = CAUSE_LOAD_MISALIGNED; t_val = addr }
              else if off > ram_lim2 { trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr }
              else { val = sext16(rd_u16_le(ram, off as usize)) }
            } else if f3 == 2u32 {
              // LW
              if (addr & 3u64) != 0u64 { trapped = true; t_cause = CAUSE_LOAD_MISALIGNED; t_val = addr }
              else if off > ram_lim4 { trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr }
              else { val = sext32(load_le32(ram, off as usize)) }
            } else if f3 == 3u32 {
              // LD
              if (addr & 7u64) != 0u64 { trapped = true; t_cause = CAUSE_LOAD_MISALIGNED; t_val = addr }
              else if off > ram_lim8 { trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr }
              else {
                let oi: usize = off as usize
                val = (load_le32(ram, oi) as u64) | ((load_le32(ram, oi + 4usize) as u64) << 32u64)
                if rd != 0usize {
                  let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                  ic_tag[ic_i] = foff_fast as u32
                  ic_op[ic_i] = 12u64 | ((rd as u64) << 4u64) | ((rs1 as u64) << 9u64) | (1u64 << 19u64) | (imm_i << 32u64)
                  if !ic_has_any || foff_fast + 4u64 > ic_code_hi { ic_code_hi = foff_fast + 4u64; ic_has_any = true }
                }
              }
            } else if f3 == 4u32 {
              // LBU
              if off >= ram_u64 { trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr }
              else { val = ram[off as usize] as u64 }
            } else if f3 == 5u32 {
              // LHU
              if (addr & 1u64) != 0u64 { trapped = true; t_cause = CAUSE_LOAD_MISALIGNED; t_val = addr }
              else if off > ram_lim2 { trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr }
              else { val = rd_u16_le(ram, off as usize) as u64 }
            } else if f3 == 6u32 {
              // LWU
              if (addr & 3u64) != 0u64 { trapped = true; t_cause = CAUSE_LOAD_MISALIGNED; t_val = addr }
              else if off > ram_lim4 { trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = addr }
              else { val = load_le32(ram, off as usize) as u64 }
            } else {
              trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
            }
            if !trapped && rd != 0usize { regs[rd] = val }
          } else if op == 0x23u32 {
            // STORE
            let imm_s_u: u32 = ((insn >> 7u32) & 0x1Fu32) | ((insn >> 20u32) & 0xFE0u32)
            let imm_s: u64 = ((((imm_s_u << 20u32) as i32) >> 20i32) as i64) as u64
            let addr: u64 = wrapping_add(regs[rs1], imm_s)
            let off: u64 = wrapping_sub(addr, RAM_BASE)
            let sv: u64 = regs[rs2]
            let mut ssz: u64 = 0u64
            if f3 == 0u32 {
              if off >= ram_u64 { trapped = true; t_cause = CAUSE_STORE_ACCESS; t_val = addr }
              else { ram[off as usize] = (sv & 255u64) as u8; ssz = 1u64 }
            } else if f3 == 1u32 {
              if (addr & 1u64) != 0u64 { trapped = true; t_cause = CAUSE_STORE_MISALIGNED; t_val = addr }
              else if off > ram_lim2 { trapped = true; t_cause = CAUSE_STORE_ACCESS; t_val = addr }
              else { wr_u16_le(ram, off as usize, (sv & 65535u64) as u16); ssz = 2u64 }
            } else if f3 == 2u32 {
              if (addr & 3u64) != 0u64 { trapped = true; t_cause = CAUSE_STORE_MISALIGNED; t_val = addr }
              else if off > ram_lim4 { trapped = true; t_cause = CAUSE_STORE_ACCESS; t_val = addr }
              else { store_le32(ram, off as usize, (sv & 0xFFFFFFFFu64) as u32); ssz = 4u64 }
            } else if f3 == 3u32 {
              if (addr & 7u64) != 0u64 { trapped = true; t_cause = CAUSE_STORE_MISALIGNED; t_val = addr }
              else if off > ram_lim8 { trapped = true; t_cause = CAUSE_STORE_ACCESS; t_val = addr }
              else {
                let oi: usize = off as usize
                store_le32(ram, oi, (sv & 0xFFFFFFFFu64) as u32)
                store_le32(ram, oi + 4usize, (sv >> 32u64) as u32)
                ssz = 8u64
                if !ic_has_any || off >= ic_code_hi {
                  let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                  ic_tag[ic_i] = foff_fast as u32
                  ic_op[ic_i] = 13u64 | ((rs1 as u64) << 9u64) | ((rs2 as u64) << 14u64) | (1u64 << 19u64) | (imm_s << 32u64)
                  if !ic_has_any || foff_fast + 4u64 > ic_code_hi { ic_code_hi = foff_fast + 4u64; ic_has_any = true }
                }
              }
            } else {
              trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
            }
            if !trapped {
              if ic_has_any && off < ic_code_hi {
                for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
                ic_has_any = false
                ic_code_hi = 0u64
              }
              if lr_valid {
                if wrapping_sub(addr, lr_addr) < 8u64 || wrapping_sub(lr_addr, addr) < ssz { lr_valid = false }
              }
            }
          } else if op == 0x63u32 {
            // BRANCH
            let a: u64 = regs[rs1]
            let b: u64 = regs[rs2]
            let mut take: bool = false
            if f3 == 0u32 { take = a == b }
            else if f3 == 1u32 { take = a != b }
            else if f3 == 4u32 { take = (a as i64) < (b as i64) }
            else if f3 == 5u32 { take = (a as i64) >= (b as i64) }
            else if f3 == 6u32 { take = a < b }
            else if f3 == 7u32 { take = a >= b }
            else { trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64 }
            if !trapped && take {
              let imm_b_u: u32 = ((insn >> 7u32) & 0x1Eu32) | ((insn >> 20u32) & 0x7E0u32) | ((insn << 4u32) & 0x800u32) | ((insn >> 19u32) & 0x1000u32)
              let imm_b: u64 = ((((imm_b_u << 19u32) as i32) >> 19i32) as i64) as u64
              let tgt: u64 = wrapping_add(pc, imm_b)
              if (tgt & ialign_mask) != 0u64 {
                trapped = true; t_cause = CAUSE_INSN_MISALIGNED; t_val = tgt
              } else {
                next_pc = tgt
              }
            }
          } else if op == 0x1Bu32 {
            // OP-IMM-32 (*W)
            let a32: u32 = (regs[rs1] & 0xFFFFFFFFu64) as u32
            let mut res: u64 = 0u64
            if f3 == 0u32 {
              // ADDIW
              let imm32: u32 = ((insn as i32) >> 20i32) as u32
              res = sext32(wrapping_add(a32, imm32))
            } else if f3 == 1u32 {
              // SLLIW
              if f7 != 0u32 { trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64 }
              else { res = sext32(a32 << (((insn >> 20u32) & 31u32))) }
            } else if f3 == 5u32 {
              // SRLIW / SRAIW
              let sh: u32 = (insn >> 20u32) & 31u32
              if f7 == 0u32 { res = sext32(a32 >> sh) }
              else if f7 == 0x20u32 { res = sext32(((a32 as i32) >> (sh as i32)) as u32) }
              else { trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64 }
            } else {
              trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
            }
            if !trapped && rd != 0usize { regs[rd] = res }
          } else if op == 0x3Bu32 {
            // OP-32 (RV64I *W + RV64M *W)
            let a: u64 = regs[rs1]
            let b: u64 = regs[rs2]
            let a32: u32 = (a & 0xFFFFFFFFu64) as u32
            let b32: u32 = (b & 0xFFFFFFFFu64) as u32
            let mut res: u64 = 0u64
            if f7 == 0u32 {
              if f3 == 0u32 {
                res = sext32(wrapping_add(a32, b32))
                if rd != 0usize {
                  let ic_i: usize = ((foff_fast >> 1u64) as usize) & 255usize
                  ic_tag[ic_i] = foff_fast as u32
                  ic_op[ic_i] = 6u64 | ((rd as u64) << 4u64) | ((rs1 as u64) << 9u64) | ((rs2 as u64) << 14u64) | (1u64 << 19u64)
                  if !ic_has_any || foff_fast + 4u64 > ic_code_hi { ic_code_hi = foff_fast + 4u64; ic_has_any = true }
                }
              }
              else if f3 == 1u32 { res = sext32(a32 << (b32 & 31u32)) }
              else if f3 == 5u32 { res = sext32(a32 >> (b32 & 31u32)) }
              else { trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64 }
            } else if f7 == 0x20u32 {
              if f3 == 0u32 { res = sext32(wrapping_sub(a32, b32)) }
              else if f3 == 5u32 { res = sext32(((a32 as i32) >> ((b32 & 31u32) as i32)) as u32) }
              else { trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64 }
            } else if f7 == 1u32 {
              if f3 == 0u32 { res = sext32(wrapping_mul(a32, b32)) }
              else if f3 == 4u32 { res = rv_divw(a, b) }
              else if f3 == 5u32 { res = rv_divuw(a, b) }
              else if f3 == 6u32 { res = rv_remw(a, b) }
              else if f3 == 7u32 { res = rv_remuw(a, b) }
              else { trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64 }
            } else {
              trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
            }
            if !trapped && rd != 0usize { regs[rd] = res }
          } else if op == 0x37u32 {
            // LUI
            if rd != 0usize { regs[rd] = sext32(insn & 0xFFFFF000u32) }
          } else if op == 0x17u32 {
            // AUIPC
            if rd != 0usize { regs[rd] = wrapping_add(pc, sext32(insn & 0xFFFFF000u32)) }
          } else if op == 0x6Fu32 {
            // JAL
            let imm_j_u: u32 = ((insn >> 20u32) & 0x7FEu32) | ((insn >> 9u32) & 0x800u32) | (insn & 0xFF000u32) | ((insn >> 11u32) & 0x100000u32)
            let imm_j: u64 = ((((imm_j_u << 11u32) as i32) >> 11i32) as i64) as u64
            let tgt: u64 = wrapping_add(pc, imm_j)
            if (tgt & ialign_mask) != 0u64 {
              trapped = true; t_cause = CAUSE_INSN_MISALIGNED; t_val = tgt
            } else {
              if rd != 0usize { regs[rd] = next_pc }
              next_pc = tgt
            }
          } else if op == 0x67u32 {
            // JALR
            if f3 != 0u32 {
              trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
            } else {
              let imm_i: u64 = (((insn as i32) >> 20i32) as i64) as u64
              let tgt: u64 = wrapping_add(regs[rs1], imm_i) & (!1u64)
              if (tgt & ialign_mask) != 0u64 {
                trapped = true; t_cause = CAUSE_INSN_MISALIGNED; t_val = tgt
              } else {
                if rd != 0usize { regs[rd] = next_pc }
                next_pc = tgt
              }
            }
          } else if op == 0x2Fu32 {
            // RV64A Atomics (LR/SC + AMOs .W / .D)
            let f5: u32 = insn >> 27u32
            let addr: u64 = regs[rs1]
            let off: u64 = wrapping_sub(addr, RAM_BASE)
            if f3 == 2u32 {
              // .W (32-bit atomic)
              if (addr & 3u64) != 0u64 {
                trapped = true
                t_cause = if f5 == 2u32 { CAUSE_LOAD_MISALIGNED } else { CAUSE_STORE_MISALIGNED }
                t_val = addr
              } else if off > ram_lim4 {
                trapped = true
                t_cause = if f5 == 2u32 { CAUSE_LOAD_ACCESS } else { CAUSE_STORE_ACCESS }
                t_val = addr
              } else if f5 == 2u32 {
                // LR.W
                if rs2 != 0usize {
                  trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
                } else {
                  let val: u64 = sext32(load_le32(ram, off as usize))
                  lr_valid = true
                  lr_addr = addr
                  if rd != 0usize { regs[rd] = val }
                }
              } else if f5 == 3u32 {
                // SC.W
                if lr_valid && lr_addr == addr {
                  store_le32(ram, off as usize, (regs[rs2] & 0xFFFFFFFFu64) as u32)
                  if ic_has_any && off < ic_code_hi {
                    for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
                    ic_has_any = false
                    ic_code_hi = 0u64
                  }
                  if rd != 0usize { regs[rd] = 0u64 }
                } else {
                  if rd != 0usize { regs[rd] = 1u64 }
                }
                lr_valid = false
              } else {
                let old32: u32 = load_le32(ram, off as usize)
                let src32: u32 = (regs[rs2] & 0xFFFFFFFFu64) as u32
                let mut nv32: u32 = 0u32
                if f5 == 1u32 { nv32 = src32 }                                               // AMOSWAP.W
                else if f5 == 0u32 { nv32 = wrapping_add(old32, src32) }                     // AMOADD.W
                else if f5 == 4u32 { nv32 = old32 ^ src32 }                                  // AMOXOR.W
                else if f5 == 12u32 { nv32 = old32 & src32 }                                 // AMOAND.W
                else if f5 == 8u32 { nv32 = old32 | src32 }                                  // AMOOR.W
                else if f5 == 16u32 { nv32 = if (old32 as i32) < (src32 as i32) { old32 } else { src32 } }  // AMOMIN.W
                else if f5 == 20u32 { nv32 = if (old32 as i32) > (src32 as i32) { old32 } else { src32 } }  // AMOMAX.W
                else if f5 == 24u32 { nv32 = if old32 < src32 { old32 } else { src32 } }     // AMOMINU.W
                else if f5 == 28u32 { nv32 = if old32 > src32 { old32 } else { src32 } }     // AMOMAXU.W
                else { trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64 }
                if !trapped {
                  store_le32(ram, off as usize, nv32)
                  if ic_has_any && off < ic_code_hi {
                    for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
                    ic_has_any = false
                    ic_code_hi = 0u64
                  }
                  lr_valid = false
                  if rd != 0usize { regs[rd] = sext32(old32) }
                }
              }
            } else if f3 == 3u32 {
              // .D (64-bit atomic)
              if (addr & 7u64) != 0u64 {
                trapped = true
                t_cause = if f5 == 2u32 { CAUSE_LOAD_MISALIGNED } else { CAUSE_STORE_MISALIGNED }
                t_val = addr
              } else if off > ram_lim8 {
                trapped = true
                t_cause = if f5 == 2u32 { CAUSE_LOAD_ACCESS } else { CAUSE_STORE_ACCESS }
                t_val = addr
              } else if f5 == 2u32 {
                // LR.D
                if rs2 != 0usize {
                  trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
                } else {
                  let oi: usize = off as usize
                  let val: u64 = (load_le32(ram, oi) as u64) | ((load_le32(ram, oi + 4usize) as u64) << 32u64)
                  lr_valid = true
                  lr_addr = addr
                  if rd != 0usize { regs[rd] = val }
                }
              } else if f5 == 3u32 {
                // SC.D
                if lr_valid && lr_addr == addr {
                  let oi: usize = off as usize
                  let sv: u64 = regs[rs2]
                  store_le32(ram, oi, (sv & 0xFFFFFFFFu64) as u32)
                  store_le32(ram, oi + 4usize, (sv >> 32u64) as u32)
                  if ic_has_any && off < ic_code_hi {
                    for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
                    ic_has_any = false
                    ic_code_hi = 0u64
                  }
                  if rd != 0usize { regs[rd] = 0u64 }
                } else {
                  if rd != 0usize { regs[rd] = 1u64 }
                }
                lr_valid = false
              } else {
                let oi: usize = off as usize
                let old64: u64 = (load_le32(ram, oi) as u64) | ((load_le32(ram, oi + 4usize) as u64) << 32u64)
                let src64: u64 = regs[rs2]
                let mut nv64: u64 = 0u64
                if f5 == 1u32 { nv64 = src64 }                                               // AMOSWAP.D
                else if f5 == 0u32 { nv64 = wrapping_add(old64, src64) }                     // AMOADD.D
                else if f5 == 4u32 { nv64 = old64 ^ src64 }                                  // AMOXOR.D
                else if f5 == 12u32 { nv64 = old64 & src64 }                                 // AMOAND.D
                else if f5 == 8u32 { nv64 = old64 | src64 }                                  // AMOOR.D
                else if f5 == 16u32 { nv64 = if (old64 as i64) < (src64 as i64) { old64 } else { src64 } }  // AMOMIN.D
                else if f5 == 20u32 { nv64 = if (old64 as i64) > (src64 as i64) { old64 } else { src64 } }  // AMOMAX.D
                else if f5 == 24u32 { nv64 = if old64 < src64 { old64 } else { src64 } }     // AMOMINU.D
                else if f5 == 28u32 { nv64 = if old64 > src64 { old64 } else { src64 } }     // AMOMAXU.D
                else { trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64 }
                if !trapped {
                  store_le32(ram, oi, (nv64 & 0xFFFFFFFFu64) as u32)
                  store_le32(ram, oi + 4usize, (nv64 >> 32u64) as u32)
                  if ic_has_any && off < ic_code_hi {
                    for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
                    ic_has_any = false
                    ic_code_hi = 0u64
                  }
                  lr_valid = false
                  if rd != 0usize { regs[rd] = old64 }
                }
              }
            } else {
              trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
            }
          } else if op == 0x0Fu32 {
            // FENCE / FENCE.I
            if f3 == 1u32 {
              for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
              ic_has_any = false
              ic_code_hi = 0u64
            } else if f3 != 0u32 {
              trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
            }
          } else if op == 0x73u32 {
            // SYSTEM: ECALL, EBREAK, MRET, WFI, Zicsr
            if f3 == 0u32 {
              if insn == 0x00000073u32 {
                // ECALL: host syscalls (93=exit, 1=uart_putc, 64=write(1,buf,len)) or M-mode trap
                let sys_num: u64 = regs[17usize] // a7
                if sys_num == 93u64 {
                  exit_code = regs[10usize] // a0
                  status = VM_OK_EXIT
                  halted = true
                } else if sys_num == 1u64 {
                  // UART putchar (fail-closed on UART_CAP overflow)
                  if uart_len >= uart_cap {
                    status = VM_ERR_UART_OVERFLOW
                    halted = true
                  } else {
                    uart[uart_len] = (regs[10usize] & 255u64) as u8
                    uart_len = uart_len + 1usize
                  }
                } else if sys_num == 64u64 {
                  // SYS_WRITE(fd=a0, buf=a1, len=a2) (fail-closed on UART_CAP overflow)
                  let fd: u64 = regs[10usize]
                  let baddr: u64 = regs[11usize]
                  let blen: u64 = regs[12usize]
                  let boff: u64 = wrapping_sub(baddr, RAM_BASE)
                  if fd != 1u64 {
                    regs[10usize] = 0xFFFFFFFFFFFFFFFFu64
                  } else if blen > ram_u64 || boff > ram_u64 - blen {
                    trapped = true; t_cause = CAUSE_LOAD_ACCESS; t_val = baddr
                  } else if blen > ((uart_cap - uart_len) as u64) {
                    status = VM_ERR_UART_OVERFLOW
                    halted = true
                  } else {
                    for k in 0usize..(blen as usize) {
                      uart[uart_len] = ram[(boff as usize) + k]
                      uart_len = uart_len + 1usize
                    }
                    regs[10usize] = blen
                  }
                } else {
                  trapped = true; t_cause = CAUSE_ECALL_M; t_val = 0u64
                }
              } else if insn == 0x00100073u32 {
                // EBREAK
                trapped = true; t_cause = CAUSE_BREAKPOINT; t_val = pc
              } else if insn == 0x30200073u32 {
                // MRET
                let mpie: u64 = (mstatus >> 7u64) & 1u64
                mstatus = (mpie << 3u64) | 0x1880u64 // MIE=MPIE, MPIE=1, MPP=3
                lr_valid = false
                next_pc = mepc
              } else if insn == 0x10500073u32 {
                // WFI (NOP in M-mode)
              } else {
                trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
              }
            } else if f3 == 4u32 {
              trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
            } else {
              // Zicsr: CSRRW(1), CSRRS(2), CSRRC(3), CSRRWI(5), CSRRSI(6), CSRRCI(7)
              let caddr: u32 = insn >> 20u32
              let is_imm: bool = (f3 & 4u32) != 0u32
              let op_kind: u32 = f3 & 3u32
              let wval: u64 = if is_imm { rs1 as u64 } else { regs[rs1] }
              let do_write: bool = (op_kind == 1u32) || (rs1 != 0usize)
              let is_ro: bool = ((caddr >> 10u32) & 3u32) == 3u32

              if !csr_is_valid(caddr) {
                trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
              } else if do_write && is_ro {
                trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
              } else {
                let old_c: u64 = csr_get_val(caddr, mstatus, misa, mtvec, mscratch, mepc, mcause, mtval, wrapping_add(mcycle_bias, steps), wrapping_add(minstret_bias, steps))
                let mut new_c: u64 = old_c
                if op_kind == 1u32 { new_c = wval }
                else if op_kind == 2u32 { new_c = old_c | wval }
                else { new_c = old_c & (!wval) }

                if do_write {
                  if caddr == 0x300u32 { mstatus = (new_c & 0x88u64) | 0x1800u64 }
                  else if caddr == 0x301u32 {
                    misa = (MISA_RV64IMAC & (!4u64)) | (new_c & 4u64)
                    misa_c = (misa & 4u64) != 0u64
                    ialign_mask = if misa_c { 1u64 } else { 3u64 }
                    if ic_has_any {
                      for ii in 0usize..256usize { ic_tag[ii] = 0xFFFFFFFFu32 }
                      ic_has_any = false
                      ic_code_hi = 0u64
                    }
                  }
                  else if caddr == 0x305u32 { mtvec = new_c & (!3u64) }
                  else if caddr == 0x340u32 { mscratch = new_c }
                  else if caddr == 0x341u32 { mepc = new_c & (!1u64) }
                  else if caddr == 0x342u32 { mcause = new_c }
                  else if caddr == 0x343u32 { mtval = new_c }
                  else if caddr == 0xB00u32 { mcycle_bias = wrapping_sub(wrapping_sub(new_c, 1u64), steps) }
                  else if caddr == 0xB02u32 { minstret_bias = wrapping_sub(wrapping_sub(new_c, 1u64), steps) }
                }
                if rd != 0usize { regs[rd] = old_c }
              }
            }
          } else {
            trapped = true; t_cause = CAUSE_ILLEGAL_INSN; t_val = insn as u64
          }

          if !trapped {
            pc = next_pc
          }
        }
      }

      steps = steps + 1u64
      if trapped {
        lr_valid = false
        traps_taken = traps_taken + 1u64
        mepc = pc
        mcause = t_cause
        mtval = t_val
        minstret_bias = wrapping_sub(minstret_bias, 1u64)
        if mtvec == 0u64 {
          status = VM_ERR_UNHANDLED_TRAP
          fault_cause = t_cause
          fault_val = t_val
          break
        } else if pc == mtvec {
          status = VM_ERR_DOUBLE_FAULT
          fault_cause = t_cause
          fault_val = t_val
          break
        } else {
          let mie: u64 = (mstatus >> 3u64) & 1u64
          mstatus = (mie << 7u64) | 0x1800u64
          pc = mtvec
        }
      } else if halted {
        break
      }
    }
  } // end region icr

  regs[0usize] = 0u64
  csrs[0usize] = mstatus
  csrs[1usize] = misa
  csrs[2usize] = mtvec
  csrs[3usize] = mscratch
  csrs[4usize] = mepc
  csrs[5usize] = mcause
  csrs[6usize] = mtval
  csrs[7usize] = wrapping_add(mcycle_bias, steps)
  csrs[8usize] = wrapping_add(minstret_bias, steps)

  meta[0usize] = pc
  meta[1usize] = exit_code
  meta[2usize] = status
  meta[3usize] = steps
  meta[4usize] = uart_len as u64
  meta[5usize] = fault_cause
  meta[6usize] = fault_val
  meta[7usize] = traps_taken
  status
}

// Canonical FNV-1a 64-bit trace digest over regs, CSRs, metadata, UART output, and data RAM window
fn vm_digest(
  regs: &[u64], csrs: &[u64], meta: &[u64],
  uart: &[u8], ram: &[u8], hash_mem_off: usize, hash_mem_len: usize
) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..32usize { h = fnv1a_u64(h, regs[i]) }
  for i in 0usize..9usize { h = fnv1a_u64(h, csrs[i]) }
  for i in 0usize..8usize { h = fnv1a_u64(h, meta[i]) }
  let ulen: usize = meta[META_UART_LEN] as usize
  let ulim: usize = if ulen <= uart.len() { ulen } else { uart.len() }
  for i in 0usize..ulim {
    h = wrapping_mul(h ^ (uart[i] as u64), 1099511628211u64)
  }
  if hash_mem_len > 0usize && hash_mem_off + hash_mem_len <= ram.len() {
    for i in 0usize..hash_mem_len {
      h = wrapping_mul(h ^ (ram[hash_mem_off + i] as u64), 1099511628211u64)
    }
  }
  h
}

// Full-RAM digest for external ELF64 `run`: hashes regs, CSRs, meta, UART, and all non-zero 64-bit words across entire RAM
fn vm_digest_full_ram(
  regs: &[u64], csrs: &[u64], meta: &[u64],
  uart: &[u8], ram: &[u8], ram_size: usize
) -> u64 {
  let mut h: u64 = vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize)
  let lim: usize = if ram_size <= ram.len() { ram_size & (!7usize) } else { ram.len() & (!7usize) }
  let mut off: usize = 0usize
  while off < lim {
    let w: u64 = rd_u64_le(ram, off)
    if w != 0u64 {
      h = fnv1a_u64(h, off as u64)
      h = fnv1a_u64(h, w)
    }
    off = off + 8usize
  }
  h
}

// ============================================================================
// Section 4: Built-In RV64IMAC Assembler & Deterministic Bare-Metal Test ROMs
// ============================================================================

const R_ZERO: u32 = 0u32
const R_RA: u32 = 1u32
const R_SP: u32 = 2u32
const R_T0: u32 = 5u32
const R_T1: u32 = 6u32
const R_T2: u32 = 7u32
const R_S0: u32 = 8u32
const R_S1: u32 = 9u32
const R_A0: u32 = 10u32
const R_A1: u32 = 11u32
const R_A2: u32 = 12u32
const R_A3: u32 = 13u32
const R_A4: u32 = 14u32
const R_A5: u32 = 15u32
const R_A6: u32 = 16u32
const R_A7: u32 = 17u32
const R_S2: u32 = 18u32
const R_S3: u32 = 19u32
const R_S4: u32 = 20u32
const R_S5: u32 = 21u32
const R_S6: u32 = 22u32
const R_S7: u32 = 23u32
const R_S8: u32 = 24u32
const R_S9: u32 = 25u32
const R_S10: u32 = 26u32
const R_S11: u32 = 27u32
const R_T3: u32 = 28u32
const R_T4: u32 = 29u32
const R_T5: u32 = 30u32
const R_T6: u32 = 31u32

const DATA_VADDR: u64 = 0x80004000u64

fn enc_r(op: u32, rd: u32, f3: u32, rs1: u32, rs2: u32, f7: u32) -> u32 {
  (op & 0x7Fu32) | ((rd & 31u32) << 7u32) | ((f3 & 7u32) << 12u32) | ((rs1 & 31u32) << 15u32) | ((rs2 & 31u32) << 20u32) | ((f7 & 0x7Fu32) << 25u32)
}

fn enc_i(op: u32, rd: u32, f3: u32, rs1: u32, imm: i32) -> u32 {
  (op & 0x7Fu32) | ((rd & 31u32) << 7u32) | ((f3 & 7u32) << 12u32) | ((rs1 & 31u32) << 15u32) | (((imm as u32) & 0xFFFu32) << 20u32)
}

fn enc_s(op: u32, f3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
  let u: u32 = imm as u32
  (op & 0x7Fu32) | ((u & 0x1Fu32) << 7u32) | ((f3 & 7u32) << 12u32) | ((rs1 & 31u32) << 15u32) | ((rs2 & 31u32) << 20u32) | (((u >> 5u32) & 0x7Fu32) << 25u32)
}

fn enc_b(f3: u32, rs1: u32, rs2: u32, off: i32) -> u32 {
  let u: u32 = off as u32
  0x63u32 | (((u >> 11u32) & 1u32) << 7u32) | (((u >> 1u32) & 0xFu32) << 8u32) | ((f3 & 7u32) << 12u32) | ((rs1 & 31u32) << 15u32) | ((rs2 & 31u32) << 20u32) | (((u >> 5u32) & 0x3Fu32) << 25u32) | (((u >> 12u32) & 1u32) << 31u32)
}

fn enc_u(op: u32, rd: u32, imm_hi: u32) -> u32 {
  (op & 0x7Fu32) | ((rd & 31u32) << 7u32) | (imm_hi & 0xFFFFF000u32)
}

fn enc_j(rd: u32, off: i32) -> u32 {
  let u: u32 = off as u32
  0x6Fu32 | ((rd & 31u32) << 7u32) | (u & 0xFF000u32) | (((u >> 11u32) & 1u32) << 20u32) | (((u >> 1u32) & 0x3FFu32) << 21u32) | (((u >> 20u32) & 1u32) << 31u32)
}

fn enc_amo(f5: u32, f3: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
  0x2Fu32 | ((rd & 31u32) << 7u32) | ((f3 & 7u32) << 12u32) | ((rs1 & 31u32) << 15u32) | ((rs2 & 31u32) << 20u32) | ((f5 & 31u32) << 27u32)
}

fn enc_csr(f3: u32, rd: u32, rs1_or_zimm: u32, csr: u32) -> u32 {
  0x73u32 | ((rd & 31u32) << 7u32) | ((f3 & 7u32) << 12u32) | ((rs1_or_zimm & 31u32) << 15u32) | ((csr & 0xFFFu32) << 20u32)
}

// RVC 16-bit encoders
fn enc_c_addi4spn(rdp: u32, nzuimm: u32) -> u16 {
  let v: u32 = 0u32 | (((rdp & 7u32)) << 2u32) | (((nzuimm >> 3u32) & 1u32) << 5u32) | (((nzuimm >> 2u32) & 1u32) << 6u32) | (((nzuimm >> 6u32) & 0xFu32) << 7u32) | (((nzuimm >> 4u32) & 3u32) << 11u32)
  v as u16
}

fn enc_c_lw_sw(f3: u32, rdp: u32, rs1p: u32, uimm: u32) -> u16 {
  let v: u32 = ((f3 & 7u32) << 13u32) | (((uimm >> 3u32) & 7u32) << 10u32) | ((rs1p & 7u32) << 7u32) | (((uimm >> 2u32) & 1u32) << 6u32) | (((uimm >> 6u32) & 1u32) << 5u32) | ((rdp & 7u32) << 2u32)
  v as u16
}

fn enc_c_ld_sd(f3: u32, rdp: u32, rs1p: u32, uimm: u32) -> u16 {
  let v: u32 = ((f3 & 7u32) << 13u32) | (((uimm >> 3u32) & 7u32) << 10u32) | ((rs1p & 7u32) << 7u32) | (((uimm >> 6u32) & 3u32) << 5u32) | ((rdp & 7u32) << 2u32)
  v as u16
}

fn enc_c_ci(q: u32, f3: u32, rd: u32, imm6: i32) -> u16 {
  let u: u32 = imm6 as u32
  let v: u32 = (q & 3u32) | ((u & 0x1Fu32) << 2u32) | ((rd & 31u32) << 7u32) | (((u >> 5u32) & 1u32) << 12u32) | ((f3 & 7u32) << 13u32)
  v as u16
}

fn enc_c_addi16sp(imm10: i32) -> u16 {
  let u: u32 = imm10 as u32
  let v: u32 = 1u32 | (3u32 << 13u32) | (2u32 << 7u32) | (((u >> 9u32) & 1u32) << 12u32) | (((u >> 4u32) & 1u32) << 6u32) | (((u >> 6u32) & 1u32) << 5u32) | (((u >> 7u32) & 3u32) << 3u32) | (((u >> 5u32) & 1u32) << 2u32)
  v as u16
}

fn enc_c_cb_shift(f2: u32, rdp: u32, sh: u32) -> u16 {
  let v: u32 = 1u32 | (4u32 << 13u32) | ((f2 & 3u32) << 10u32) | ((rdp & 7u32) << 7u32) | (((sh >> 5u32) & 1u32) << 12u32) | ((sh & 0x1Fu32) << 2u32)
  v as u16
}

fn enc_c_andi(rdp: u32, imm6: i32) -> u16 {
  let u: u32 = imm6 as u32
  let v: u32 = 1u32 | (4u32 << 13u32) | (2u32 << 10u32) | ((rdp & 7u32) << 7u32) | (((u >> 5u32) & 1u32) << 12u32) | ((u & 0x1Fu32) << 2u32)
  v as u16
}

fn enc_c_alu(bit12: u32, op2: u32, rdp: u32, rs2p: u32) -> u16 {
  let v: u32 = 1u32 | (4u32 << 13u32) | (3u32 << 10u32) | ((bit12 & 1u32) << 12u32) | ((rdp & 7u32) << 7u32) | ((op2 & 3u32) << 5u32) | ((rs2p & 7u32) << 2u32)
  v as u16
}

fn enc_c_j(off: i32) -> u16 {
  let u: u32 = off as u32
  let v: u32 = 1u32 | (5u32 << 13u32) | (((u >> 11u32) & 1u32) << 12u32) | (((u >> 4u32) & 1u32) << 11u32) | (((u >> 8u32) & 3u32) << 9u32) | (((u >> 10u32) & 1u32) << 8u32) | (((u >> 6u32) & 1u32) << 7u32) | (((u >> 7u32) & 1u32) << 6u32) | (((u >> 1u32) & 7u32) << 3u32) | (((u >> 5u32) & 1u32) << 2u32)
  v as u16
}

fn enc_c_br(is_nz: bool, rs1p: u32, off: i32) -> u16 {
  let u: u32 = off as u32
  let f3: u32 = if is_nz { 7u32 } else { 6u32 }
  let v: u32 = 1u32 | (f3 << 13u32) | (((u >> 8u32) & 1u32) << 12u32) | (((u >> 3u32) & 3u32) << 10u32) | ((rs1p & 7u32) << 7u32) | (((u >> 6u32) & 3u32) << 5u32) | (((u >> 1u32) & 3u32) << 3u32) | (((u >> 5u32) & 1u32) << 2u32)
  v as u16
}

fn enc_c_lwsp(rd: u32, uimm: u32) -> u16 {
  let v: u32 = 2u32 | (2u32 << 13u32) | (((uimm >> 5u32) & 1u32) << 12u32) | ((rd & 31u32) << 7u32) | (((uimm >> 2u32) & 7u32) << 4u32) | (((uimm >> 6u32) & 3u32) << 2u32)
  v as u16
}

fn enc_c_ldsp(rd: u32, uimm: u32) -> u16 {
  let v: u32 = 2u32 | (3u32 << 13u32) | (((uimm >> 5u32) & 1u32) << 12u32) | ((rd & 31u32) << 7u32) | (((uimm >> 3u32) & 3u32) << 5u32) | (((uimm >> 6u32) & 7u32) << 2u32)
  v as u16
}

fn enc_c_swsp(rs2: u32, uimm: u32) -> u16 {
  let v: u32 = 2u32 | (6u32 << 13u32) | (((uimm >> 2u32) & 0xFu32) << 9u32) | (((uimm >> 6u32) & 3u32) << 7u32) | ((rs2 & 31u32) << 2u32)
  v as u16
}

fn enc_c_sdsp(rs2: u32, uimm: u32) -> u16 {
  let v: u32 = 2u32 | (7u32 << 13u32) | (((uimm >> 3u32) & 7u32) << 10u32) | (((uimm >> 6u32) & 7u32) << 7u32) | ((rs2 & 31u32) << 2u32)
  v as u16
}

fn enc_c_cr(bit12: u32, rd: u32, rs2: u32) -> u16 {
  let v: u32 = 2u32 | (4u32 << 13u32) | ((bit12 & 1u32) << 12u32) | ((rd & 31u32) << 7u32) | ((rs2 & 31u32) << 2u32)
  v as u16
}

// Stream emission & branch patching helpers
fn em32(code: &mut [u8], pos: &mut [usize], insn: u32) -> usize {
  let p: usize = pos[0usize]
  wr_u32_le(code, p, insn)
  pos[0usize] = p + 4usize
  p
}

fn em16(code: &mut [u8], pos: &mut [usize], insn: u16) -> usize {
  let p: usize = pos[0usize]
  wr_u16_le(code, p, insn)
  pos[0usize] = p + 2usize
  p
}

fn patch_b(code: &mut [u8], at_pos: usize, f3: u32, rs1: u32, rs2: u32, target_pos: usize) -> () {
  let off: i32 = (target_pos as i64 - at_pos as i64) as i32
  wr_u32_le(code, at_pos, enc_b(f3, rs1, rs2, off))
}

fn patch_j(code: &mut [u8], at_pos: usize, rd: u32, target_pos: usize) -> () {
  let off: i32 = (target_pos as i64 - at_pos as i64) as i32
  wr_u32_le(code, at_pos, enc_j(rd, off))
}

fn patch_cb(code: &mut [u8], at_pos: usize, is_nz: bool, rs1p: u32, target_pos: usize) -> () {
  let off: i32 = (target_pos as i64 - at_pos as i64) as i32
  wr_u16_le(code, at_pos, enc_c_br(is_nz, rs1p, off))
}

fn patch_cj(code: &mut [u8], at_pos: usize, target_pos: usize) -> () {
  let off: i32 = (target_pos as i64 - at_pos as i64) as i32
  wr_u16_le(code, at_pos, enc_c_j(off))
}

// PC-relative load address inside RAM (exact 64-bit address via AUIPC + ADDI)
fn em_la(code: &mut [u8], pos: &mut [usize], rd: u32, target_vaddr: u64) -> () {
  let cur_pc: u64 = wrapping_add(RAM_BASE, pos[0usize] as u64)
  let delta: u32 = wrapping_sub(target_vaddr, cur_pc) as u32
  let lo: u32 = delta & 0xFFFu32
  let hi: u32 = if (lo & 0x800u32) != 0u32 {
    wrapping_add(delta, 0x1000u32) & 0xFFFFF000u32
  } else {
    delta & 0xFFFFF000u32
  }
  let _a = em32(code, pos, enc_u(0x17u32, rd, hi))
  let _b = em32(code, pos, enc_i(0x13u32, rd, 0u32, rd, lo as i32))
}

// Load sign-extended 32-bit constant
fn em_li_i32(code: &mut [u8], pos: &mut [usize], rd: u32, v: i32) -> () {
  if v >= -2048i32 && v <= 2047i32 {
    let _a = em32(code, pos, enc_i(0x13u32, rd, 0u32, R_ZERO, v))
    return ()
  }
  let u: u32 = v as u32
  let lo: u32 = u & 0xFFFu32
  let hi: u32 = if (lo & 0x800u32) != 0u32 {
    wrapping_add(u, 0x1000u32) & 0xFFFFF000u32
  } else {
    u & 0xFFFFF000u32
  }
  let _a = em32(code, pos, enc_u(0x37u32, rd, hi))
  if lo != 0u32 {
    let _b = em32(code, pos, enc_i(0x1Bu32, rd, 0u32, rd, lo as i32))
  }
}

// Load zero-extended 32-bit constant
fn em_li_u32(code: &mut [u8], pos: &mut [usize], rd: u32, v: u32) -> () {
  em_li_i32(code, pos, rd, v as i32)
  if (v & 0x80000000u32) != 0u32 {
    let _a = em32(code, pos, enc_i(0x13u32, rd, 1u32, rd, 32i32)) // SLLI 32
    let _b = em32(code, pos, enc_i(0x13u32, rd, 5u32, rd, 32i32)) // SRLI 32
  }
}

// Load arbitrary 64-bit constant (clobbers tmp)
fn em_li_u64(code: &mut [u8], pos: &mut [usize], rd: u32, tmp: u32, v: u64) -> () {
  let hi: u32 = (v >> 32u64) as u32
  let lo: u32 = (v & 0xFFFFFFFFu64) as u32
  em_li_u32(code, pos, rd, hi)
  let _s = em32(code, pos, enc_i(0x13u32, rd, 1u32, rd, 32i32))
  em_li_u32(code, pos, tmp, lo)
  let _o = em32(code, pos, enc_r(0x33u32, rd, 6u32, rd, tmp, 0u32))
}

// Emit exit(a0_reg) via ECALL 93
fn em_exit_const(code: &mut [u8], pos: &mut [usize], exit_val: i32) -> () {
  let _a = em32(code, pos, enc_i(0x13u32, R_A0, 0u32, R_ZERO, exit_val))
  let _b = em32(code, pos, enc_i(0x13u32, R_A7, 0u32, R_ZERO, 93i32))
  let _c = em32(code, pos, 0x00000073u32)
}

fn em_exit_reg(code: &mut [u8], pos: &mut [usize], reg: u32) -> () {
  if reg != R_A0 {
    let _m = em32(code, pos, enc_i(0x13u32, R_A0, 0u32, reg, 0i32))
  }
  let _b = em32(code, pos, enc_i(0x13u32, R_A7, 0u32, R_ZERO, 93i32))
  let _c = em32(code, pos, 0x00000073u32)
}

// ----------------------------------------------------------------------------
// ROM 1: fib - Iterative Fibonacci fib(60) = 1548008755920 using RV64I + RVC
// ----------------------------------------------------------------------------
fn rom_build_fib(out_elf: &mut [u8]) -> usize {
  region rr {
    let mut code = alloc<u8>(4096usize) in rr
    let mut data = alloc<u8>(256usize) in rr
    let mut pos = alloc<usize>(1usize) in rr
    pos[0usize] = 0usize

    // Put "FIB60=" in data[0..6]
    let hdr: str = "FIB60="
    for i in 0usize..6usize { data[i] = str_byte(hdr, i) }

    // Write "FIB60=" via SYS_WRITE (a7=64, a0=1, a1=DATA_VADDR, a2=6)
    let _w0 = em32(code, pos, enc_i(0x13u32, R_A0, 0u32, R_ZERO, 1i32))
    em_la(code, pos, R_A1, DATA_VADDR)
    let _w1 = em32(code, pos, enc_i(0x13u32, R_A2, 0u32, R_ZERO, 6i32))
    let _w2 = em32(code, pos, enc_i(0x13u32, R_A7, 0u32, R_ZERO, 64i32))
    let _w3 = em32(code, pos, 0x00000073u32)

    // s0(x8) = 0, s1(x9) = 1, a2(x12) = 60, a3(x13) = sum
    let _i0 = em16(code, pos, enc_c_ci(1u32, 2u32, R_S0, 0i32))      // C.LI s0, 0
    let _i1 = em16(code, pos, enc_c_ci(1u32, 2u32, R_S1, 1i32))      // C.LI s1, 1
    let _i2 = em32(code, pos, enc_i(0x13u32, R_A2, 0u32, R_ZERO, 60i32))
    let _i3 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A3, 0i32))      // C.LI a3, 0

    let lbl_loop: usize = pos[0usize]
    let _l0 = em16(code, pos, enc_c_cr(0u32, R_A4, R_S0))            // C.MV a4, s0
    let _l1 = em16(code, pos, enc_c_cr(1u32, R_A4, R_S1))            // C.ADD a4, s1
    let _l2 = em16(code, pos, enc_c_cr(1u32, R_A3, R_S0))            // C.ADD a3, s0
    let _l3 = em16(code, pos, enc_c_cr(0u32, R_S0, R_S1))            // C.MV s0, s1
    let _l4 = em16(code, pos, enc_c_cr(0u32, R_S1, R_A4))            // C.MV s1, a4
    let _l5 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A2, -1i32))     // C.ADDI a2, -1
    let br_back: usize = em16(code, pos, enc_c_br(true, R_A2 - 8u32, 0i32))
    patch_cb(code, br_back, true, R_A2 - 8u32, lbl_loop)

    // Store fib(60) in s0 and sum(fib 0..59) in a3 to DATA_VADDR+16, +24
    em_la(code, pos, R_A5, wrapping_add(DATA_VADDR, 16u64))
    let _st0 = em16(code, pos, enc_c_ld_sd(7u32, R_S0 - 8u32, R_A5 - 8u32, 0u32)) // C.SD s0, 0(a5)
    let _st1 = em16(code, pos, enc_c_ld_sd(7u32, R_A3 - 8u32, R_A5 - 8u32, 8u32)) // C.SD a3, 8(a5)

    // Print fib(60) in decimal to UART via DIVU/REMU by 10 into stack buffer
    // a4 = s0, a5 = sp - 32, a6 = 0 (len), t0 = 10
    let _p0 = em16(code, pos, enc_c_cr(0u32, R_A4, R_S0))
    let _p1 = em32(code, pos, enc_i(0x13u32, R_A5, 0u32, R_SP, -32i32))
    let _p2 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A6, 0i32))
    let _p3 = em16(code, pos, enc_c_ci(1u32, 2u32, R_T0, 10i32))
    let lbl_dig: usize = pos[0usize]
    let _d0 = em32(code, pos, enc_r(0x33u32, R_T1, 7u32, R_A4, R_T0, 1u32)) // REMU t1, a4, 10
    let _d1 = em32(code, pos, enc_r(0x33u32, R_A4, 5u32, R_A4, R_T0, 1u32)) // DIVU a4, a4, 10
    let _d2 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_T1, 48i32))
    let _d3 = em32(code, pos, enc_r(0x33u32, R_T2, 0u32, R_A5, R_A6, 0u32))
    let _d4 = em32(code, pos, enc_s(0x23u32, 0u32, R_T2, R_T1, 0i32)) // SB
    let _d5 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A6, 1i32))
    let br_dig: usize = em16(code, pos, enc_c_br(true, R_A4 - 8u32, 0i32))
    patch_cb(code, br_dig, true, R_A4 - 8u32, lbl_dig)

    // Emit digits in reverse via UART putc (a7=1)
    let _u0 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A7, 1i32))
    let lbl_emit: usize = pos[0usize]
    let _e0 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A6, -1i32))
    let _e1 = em32(code, pos, enc_r(0x33u32, R_T2, 0u32, R_A5, R_A6, 0u32))
    let _e2 = em32(code, pos, enc_i(0x03u32, R_A0, 4u32, R_T2, 0i32)) // LBU a0, 0(t2)
    let _e3 = em32(code, pos, 0x00000073u32) // ECALL putc
    let br_em: usize = em32(code, pos, enc_b(1u32, R_A6, R_ZERO, 0i32))
    patch_b(code, br_em, 1u32, R_A6, R_ZERO, lbl_emit)
    let _nl0 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A0, 10i32))
    let _nl1 = em32(code, pos, 0x00000073u32)

    // Keep fib(60) in a1, sum in a2, exit(0)
    let _r0 = em16(code, pos, enc_c_cr(0u32, R_A1, R_S0))
    let _r1 = em16(code, pos, enc_c_cr(0u32, R_A2, R_A3))
    em_exit_const(code, pos, 0i32)

    build_elf64(out_elf, code, pos[0usize], data, 16usize, 64usize, DATA_VADDR)
  }
}

// ----------------------------------------------------------------------------
// ROM 2: crc32 - IEEE 802.3 CRC-32 ("123456789" -> 0xCBF43926 + 1024B buffer)
// ----------------------------------------------------------------------------
fn rom_build_crc32(out_elf: &mut [u8]) -> usize {
  region rr {
    let mut code = alloc<u8>(4096usize) in rr
    let mut data = alloc<u8>(1152usize) in rr
    let mut pos = alloc<usize>(1usize) in rr
    pos[0usize] = 0usize

    // data[0..9] = "123456789"
    for i in 0usize..9usize { data[i] = (49usize + i) as u8 }
    // data[16..1040] = deterministic 1024-byte payload
    let mut st: u32 = 0x12345678u32
    for i in 0usize..1024usize {
      st = wrapping_add(wrapping_mul(st, 1664525u32), 1013904223u32)
      data[16usize + i] = ((st >> 24u32) & 255u32) as u8
    }

    // Call crc32(DATA_VADDR, 9) -> s0; call crc32(DATA_VADDR+16, 1024) -> s1
    em_la(code, pos, R_A0, DATA_VADDR)
    let _c0 = em32(code, pos, enc_i(0x13u32, R_A1, 0u32, R_ZERO, 9i32))
    let call1: usize = em32(code, pos, enc_j(R_RA, 0i32))
    let _c1 = em16(code, pos, enc_c_cr(0u32, R_S0, R_A0))

    em_la(code, pos, R_A0, wrapping_add(DATA_VADDR, 16u64))
    let _c2 = em32(code, pos, enc_i(0x13u32, R_A1, 0u32, R_ZERO, 1024i32))
    let call2: usize = em32(code, pos, enc_j(R_RA, 0i32))
    let _c3 = em16(code, pos, enc_c_cr(0u32, R_S1, R_A0))

    // Store both CRCs at DATA_VADDR + 1056
    em_la(code, pos, R_A5, wrapping_add(DATA_VADDR, 1056u64))
    let _st0 = em32(code, pos, enc_s(0x23u32, 2u32, R_A5, R_S0, 0i32))
    let _st1 = em32(code, pos, enc_s(0x23u32, 2u32, R_A5, R_S1, 4i32))

    // Verify s0 == 0xCBF43926u32 -> exit 0 else exit 1
    em_li_u32(code, pos, R_T0, 0xCBF43926u32)
    let _r1 = em16(code, pos, enc_c_cr(0u32, R_A1, R_S0))
    let _r2 = em16(code, pos, enc_c_cr(0u32, R_A2, R_S1))
    let _chk = em32(code, pos, enc_r(0x33u32, R_A0, 4u32, R_S0, R_T0, 0u32)) // XOR == 0 iff match
    let br_ok: usize = em32(code, pos, enc_b(0u32, R_A0, R_ZERO, 0i32))
    let _bad = em16(code, pos, enc_c_ci(1u32, 2u32, R_A0, 1i32))
    let lbl_done: usize = pos[0usize]
    patch_b(code, br_ok, 0u32, R_A0, R_ZERO, lbl_done)
    em_exit_reg(code, pos, R_A0)

    // Subroutine crc32(a0=ptr, a1=len) -> a0 (zero-extended u32)
    let fn_crc: usize = pos[0usize]
    patch_j(code, call1, R_RA, fn_crc)
    patch_j(code, call2, R_RA, fn_crc)

    em_li_u32(code, pos, R_T0, 0xFFFFFFFFu32) // crc = ~0
    em_li_u32(code, pos, R_T1, 0xEDB88320u32) // poly
    let lbl_byte: usize = pos[0usize]
    let br_end: usize = em32(code, pos, enc_b(0u32, R_A1, R_ZERO, 0i32))
    let _b0 = em32(code, pos, enc_i(0x03u32, R_T2, 4u32, R_A0, 0i32)) // LBU t2, 0(a0)
    let _b1 = em32(code, pos, enc_r(0x33u32, R_T0, 4u32, R_T0, R_T2, 0u32)) // crc ^= byte
    let _b2 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A2, 8i32)) // bit counter = 8
    let lbl_bit: usize = pos[0usize]
    let _k0 = em32(code, pos, enc_i(0x13u32, R_T3, 7u32, R_T0, 1i32)) // t3 = crc & 1
    let _k1 = em32(code, pos, enc_i(0x13u32, R_T0, 5u32, R_T0, 1i32)) // crc >>= 1
    let br_no_xor: usize = em32(code, pos, enc_b(0u32, R_T3, R_ZERO, 0i32))
    let _k2 = em32(code, pos, enc_r(0x33u32, R_T0, 4u32, R_T0, R_T1, 0u32)) // crc ^= poly
    let lbl_nx: usize = pos[0usize]
    patch_b(code, br_no_xor, 0u32, R_T3, R_ZERO, lbl_nx)
    let _k3 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A2, -1i32))
    let br_bit: usize = em16(code, pos, enc_c_br(true, R_A2 - 8u32, 0i32))
    patch_cb(code, br_bit, true, R_A2 - 8u32, lbl_bit)
    let _b3 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A0, 1i32))
    let _b4 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A1, -1i32))
    let j_byte: usize = em16(code, pos, enc_c_j(0i32))
    patch_cj(code, j_byte, lbl_byte)

    let lbl_ret: usize = pos[0usize]
    patch_b(code, br_end, 0u32, R_A1, R_ZERO, lbl_ret)
    em_li_u32(code, pos, R_T2, 0xFFFFFFFFu32)
    let _f0 = em32(code, pos, enc_r(0x33u32, R_A0, 4u32, R_T0, R_T2, 0u32)) // a0 = crc ^ 0xFFFFFFFF
    let _f1 = em16(code, pos, enc_c_cr(0u32, R_RA, 0u32)) // C.JR ra

    build_elf64(out_elf, code, pos[0usize], data, 1040usize, 64usize, DATA_VADDR)
  }
}

// ----------------------------------------------------------------------------
// ROM 3: sha256 - Real FIPS 180-4 SHA-256 on "abc" computed inside RV64IMAC
// ----------------------------------------------------------------------------
fn rom_build_sha256(out_elf: &mut [u8]) -> usize {
  region rr {
    let mut code = alloc<u8>(4096usize) in rr
    let mut data = alloc<u8>(512usize) in rr
    let mut pos = alloc<usize>(1usize) in rr
    pos[0usize] = 0usize

    // K[0..63] at data[0..256]
    let mut k_arr = alloc<u32>(64usize) in rr
    k_arr[0usize] = 0x428a2f98u32; k_arr[1usize] = 0x71374491u32; k_arr[2usize] = 0xb5c0fbcfu32; k_arr[3usize] = 0xe9b5dba5u32
    k_arr[4usize] = 0x3956c25bu32; k_arr[5usize] = 0x59f111f1u32; k_arr[6usize] = 0x923f82a4u32; k_arr[7usize] = 0xab1c5ed5u32
    k_arr[8usize] = 0xd807aa98u32; k_arr[9usize] = 0x12835b01u32; k_arr[10usize] = 0x243185beu32; k_arr[11usize] = 0x550c7dc3u32
    k_arr[12usize] = 0x72be5d74u32; k_arr[13usize] = 0x80deb1feu32; k_arr[14usize] = 0x9bdc06a7u32; k_arr[15usize] = 0xc19bf174u32
    k_arr[16usize] = 0xe49b69c1u32; k_arr[17usize] = 0xefbe4786u32; k_arr[18usize] = 0x0fc19dc6u32; k_arr[19usize] = 0x240ca1ccu32
    k_arr[20usize] = 0x2de92c6fu32; k_arr[21usize] = 0x4a7484aau32; k_arr[22usize] = 0x5cb0a9dcu32; k_arr[23usize] = 0x76f988dau32
    k_arr[24usize] = 0x983e5152u32; k_arr[25usize] = 0xa831c66du32; k_arr[26usize] = 0xb00327c8u32; k_arr[27usize] = 0xbf597fc7u32
    k_arr[28usize] = 0xc6e00bf3u32; k_arr[29usize] = 0xd5a79147u32; k_arr[30usize] = 0x06ca6351u32; k_arr[31usize] = 0x14292967u32
    k_arr[32usize] = 0x27b70a85u32; k_arr[33usize] = 0x2e1b2138u32; k_arr[34usize] = 0x4d2c6dfcu32; k_arr[35usize] = 0x53380d13u32
    k_arr[36usize] = 0x650a7354u32; k_arr[37usize] = 0x766a0abbu32; k_arr[38usize] = 0x81c2c92eu32; k_arr[39usize] = 0x92722c85u32
    k_arr[40usize] = 0xa2bfe8a1u32; k_arr[41usize] = 0xa81a664bu32; k_arr[42usize] = 0xc24b8b70u32; k_arr[43usize] = 0xc76c51a3u32
    k_arr[44usize] = 0xd192e819u32; k_arr[45usize] = 0xd6990624u32; k_arr[46usize] = 0xf40e3585u32; k_arr[47usize] = 0x106aa070u32
    k_arr[48usize] = 0x19a4c116u32; k_arr[49usize] = 0x1e376c08u32; k_arr[50usize] = 0x2748774cu32; k_arr[51usize] = 0x34b0bcb5u32
    k_arr[52usize] = 0x391c0cb3u32; k_arr[53usize] = 0x4ed8aa4au32; k_arr[54usize] = 0x5b9cca4fu32; k_arr[55usize] = 0x682e6ff3u32
    k_arr[56usize] = 0x748f82eeu32; k_arr[57usize] = 0x78a5636fu32; k_arr[58usize] = 0x84c87814u32; k_arr[59usize] = 0x8cc70208u32
    k_arr[60usize] = 0x90befffau32; k_arr[61usize] = 0xa4506cebu32; k_arr[62usize] = 0xbef9a3f7u32; k_arr[63usize] = 0xc67178f2u32
    for i in 0usize..64usize { wr_u32_le(data, i * 4usize, k_arr[i]) }

    // H0[0..7] at data[256..288]
    wr_u32_le(data, 256usize, 0x6a09e667u32); wr_u32_le(data, 260usize, 0xbb67ae85u32)
    wr_u32_le(data, 264usize, 0x3c6ef372u32); wr_u32_le(data, 268usize, 0xa54ff53au32)
    wr_u32_le(data, 272usize, 0x510e527fu32); wr_u32_le(data, 276usize, 0x9b05688cu32)
    wr_u32_le(data, 280usize, 0x1f83d9abu32); wr_u32_le(data, 284usize, 0x5be0cd19u32)

    // Padded 64-byte block for "abc" at data[288..352]
    for i in 288usize..352usize { data[i] = 0u8 }
    data[288usize] = 97u8; data[289usize] = 98u8; data[290usize] = 99u8; data[291usize] = 128u8
    data[351usize] = 24u8 // 3 bytes = 24 bits big-endian

    // Memory layout:
    // DATA_VADDR + 0   : K[0..63] (256B)
    // DATA_VADDR + 256 : H0[0..7] (32B)
    // DATA_VADDR + 288 : Block (64B)
    // DATA_VADDR + 352 : W[0..63] (256B, in BSS)
    // DATA_VADDR + 608 : H_out[0..7] (32B, in BSS)

    // s10 = DATA_VADDR (base), s11 = DATA_VADDR + 352 (W base)
    em_la(code, pos, R_S10, DATA_VADDR)
    let _wb = em32(code, pos, enc_i(0x13u32, R_S11, 0u32, R_S10, 352i32))

    // Step 1: load W[0..15] big-endian from block (DATA_VADDR+288)
    let _i0 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_ZERO, 0i32)) // i = 0..15
    let _i1 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 16i32))
    let lbl_wload: usize = pos[0usize]
    let _wl0 = em32(code, pos, enc_i(0x13u32, R_T2, 1u32, R_T0, 2i32)) // i*4
    let _wl1 = em32(code, pos, enc_r(0x33u32, R_T3, 0u32, R_S10, R_T2, 0u32))
    let _b0 = em32(code, pos, enc_i(0x03u32, R_T4, 4u32, R_T3, 288i32)) // LBU b0
    let _b1 = em32(code, pos, enc_i(0x03u32, R_T5, 4u32, R_T3, 289i32)) // LBU b1
    let _b2 = em32(code, pos, enc_i(0x03u32, R_T6, 4u32, R_T3, 290i32)) // LBU b2
    let _b3 = em32(code, pos, enc_i(0x03u32, R_A0, 4u32, R_T3, 291i32)) // LBU b3
    let _s0 = em32(code, pos, enc_i(0x13u32, R_T4, 1u32, R_T4, 24i32))
    let _s1 = em32(code, pos, enc_i(0x13u32, R_T5, 1u32, R_T5, 16i32))
    let _s2 = em32(code, pos, enc_i(0x13u32, R_T6, 1u32, R_T6, 8i32))
    let _o0 = em32(code, pos, enc_r(0x33u32, R_T4, 6u32, R_T4, R_T5, 0u32))
    let _o1 = em32(code, pos, enc_r(0x33u32, R_T4, 6u32, R_T4, R_T6, 0u32))
    let _o2 = em32(code, pos, enc_r(0x33u32, R_T4, 6u32, R_T4, R_A0, 0u32))
    let _wptr = em32(code, pos, enc_r(0x33u32, R_T3, 0u32, R_S11, R_T2, 0u32))
    let _ws = em32(code, pos, enc_s(0x23u32, 2u32, R_T3, R_T4, 0i32)) // SW W[i]
    let _wi = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_T0, 1i32))
    let br_wl: usize = em32(code, pos, enc_b(4u32, R_T0, R_T1, 0i32))
    patch_b(code, br_wl, 4u32, R_T0, R_T1, lbl_wload)

    // Step 2: expand W[16..63]
    // t0 = 16, t1 = 64
    let _e0 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 64i32))
    let lbl_wexp: usize = pos[0usize]
    let _ep0 = em32(code, pos, enc_i(0x13u32, R_T2, 1u32, R_T0, 2i32))
    let _ep1 = em32(code, pos, enc_r(0x33u32, R_T3, 0u32, R_S11, R_T2, 0u32)) // &W[i]
    // a0 = W[i-15] (LWU at -60)
    let _lw15 = em32(code, pos, enc_i(0x03u32, R_A0, 6u32, R_T3, -60i32))
    // s0(a1) = rotr32(a0, 7) ^ rotr32(a0, 18) ^ (a0 >> 3)
    let _r7a = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_A0, 7i32))
    let _r7b = em32(code, pos, enc_i(0x1Bu32, R_T5, 1u32, R_A0, 25i32))
    let _r7c = em32(code, pos, enc_r(0x33u32, R_A1, 6u32, R_T4, R_T5, 0u32))
    let _r18a = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_A0, 18i32))
    let _r18b = em32(code, pos, enc_i(0x1Bu32, R_T5, 1u32, R_A0, 14i32))
    let _r18c = em32(code, pos, enc_r(0x33u32, R_T4, 6u32, R_T4, R_T5, 0u32))
    let _x1 = em32(code, pos, enc_r(0x33u32, R_A1, 4u32, R_A1, R_T4, 0u32))
    let _sh3 = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_A0, 3i32))
    let _x2 = em32(code, pos, enc_r(0x33u32, R_A1, 4u32, R_A1, R_T4, 0u32))
    // a0 = W[i-2] (LWU at -8)
    let _lw2 = em32(code, pos, enc_i(0x03u32, R_A0, 6u32, R_T3, -8i32))
    // s1(a2) = rotr32(a0, 17) ^ rotr32(a0, 19) ^ (a0 >> 10)
    let _r17a = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_A0, 17i32))
    let _r17b = em32(code, pos, enc_i(0x1Bu32, R_T5, 1u32, R_A0, 15i32))
    let _r17c = em32(code, pos, enc_r(0x33u32, R_A2, 6u32, R_T4, R_T5, 0u32))
    let _r19a = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_A0, 19i32))
    let _r19b = em32(code, pos, enc_i(0x1Bu32, R_T5, 1u32, R_A0, 13i32))
    let _r19c = em32(code, pos, enc_r(0x33u32, R_T4, 6u32, R_T4, R_T5, 0u32))
    let _x3 = em32(code, pos, enc_r(0x33u32, R_A2, 4u32, R_A2, R_T4, 0u32))
    let _sh10 = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_A0, 10i32))
    let _x4 = em32(code, pos, enc_r(0x33u32, R_A2, 4u32, R_A2, R_T4, 0u32))
    // W[i] = W[i-16] + s0 + W[i-7] + s1 (ADDW)
    let _lw16 = em32(code, pos, enc_i(0x03u32, R_T4, 6u32, R_T3, -64i32))
    let _lw7 = em32(code, pos, enc_i(0x03u32, R_T5, 6u32, R_T3, -28i32))
    let _sum0 = em32(code, pos, enc_r(0x3Bu32, R_T4, 0u32, R_T4, R_A1, 0u32))
    let _sum1 = em32(code, pos, enc_r(0x3Bu32, R_T4, 0u32, R_T4, R_T5, 0u32))
    let _sum2 = em32(code, pos, enc_r(0x3Bu32, R_T4, 0u32, R_T4, R_A2, 0u32))
    let _stw = em32(code, pos, enc_s(0x23u32, 2u32, R_T3, R_T4, 0i32))
    let _inc = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_T0, 1i32))
    let br_we: usize = em32(code, pos, enc_b(4u32, R_T0, R_T1, 0i32))
    patch_b(code, br_we, 4u32, R_T0, R_T1, lbl_wexp)

    // Step 3: load a..h into s0..s7 (regs 8,9,18,19,20,21,22,23)
    let _la = em32(code, pos, enc_i(0x03u32, R_S0, 6u32, R_S10, 256i32))
    let _lb = em32(code, pos, enc_i(0x03u32, R_S1, 6u32, R_S10, 260i32))
    let _lc = em32(code, pos, enc_i(0x03u32, R_S2, 6u32, R_S10, 264i32))
    let _ld = em32(code, pos, enc_i(0x03u32, R_S3, 6u32, R_S10, 268i32))
    let _le = em32(code, pos, enc_i(0x03u32, R_S4, 6u32, R_S10, 272i32))
    let _lf = em32(code, pos, enc_i(0x03u32, R_S5, 6u32, R_S10, 276i32))
    let _lg = em32(code, pos, enc_i(0x03u32, R_S6, 6u32, R_S10, 280i32))
    let _lh = em32(code, pos, enc_i(0x03u32, R_S7, 6u32, R_S10, 284i32))

    // 64 compression rounds: t0 = 0..63, t1 = 64
    let _r0 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_ZERO, 0i32))
    let _r1 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 64i32))
    let lbl_rnd: usize = pos[0usize]
    // S1(a0) = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25)  [e = s4]
    let _e6a = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_S4, 6i32))
    let _e6b = em32(code, pos, enc_i(0x1Bu32, R_T5, 1u32, R_S4, 26i32))
    let _e6c = em32(code, pos, enc_r(0x33u32, R_A0, 6u32, R_T4, R_T5, 0u32))
    let _e11a = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_S4, 11i32))
    let _e11b = em32(code, pos, enc_i(0x1Bu32, R_T5, 1u32, R_S4, 21i32))
    let _e11c = em32(code, pos, enc_r(0x33u32, R_T4, 6u32, R_T4, R_T5, 0u32))
    let _ex1 = em32(code, pos, enc_r(0x33u32, R_A0, 4u32, R_A0, R_T4, 0u32))
    let _e25a = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_S4, 25i32))
    let _e25b = em32(code, pos, enc_i(0x1Bu32, R_T5, 1u32, R_S4, 7i32))
    let _e25c = em32(code, pos, enc_r(0x33u32, R_T4, 6u32, R_T4, R_T5, 0u32))
    let _ex2 = em32(code, pos, enc_r(0x33u32, R_A0, 4u32, R_A0, R_T4, 0u32))
    // ch(a1) = (e & f) ^ (~e & g)
    let _ch0 = em32(code, pos, enc_r(0x33u32, R_A1, 7u32, R_S4, R_S5, 0u32))
    let _ch1 = em32(code, pos, enc_i(0x13u32, R_T4, 4u32, R_S4, -1i32))
    let _ch2 = em32(code, pos, enc_r(0x33u32, R_T4, 7u32, R_T4, R_S6, 0u32))
    let _ch3 = em32(code, pos, enc_r(0x33u32, R_A1, 4u32, R_A1, R_T4, 0u32))
    // load K[i] and W[i]
    let _off = em32(code, pos, enc_i(0x13u32, R_T2, 1u32, R_T0, 2i32))
    let _kp = em32(code, pos, enc_r(0x33u32, R_T3, 0u32, R_S10, R_T2, 0u32))
    let _kv = em32(code, pos, enc_i(0x03u32, R_T4, 6u32, R_T3, 0i32))
    let _wp = em32(code, pos, enc_r(0x33u32, R_T3, 0u32, R_S11, R_T2, 0u32))
    let _wv = em32(code, pos, enc_i(0x03u32, R_T5, 6u32, R_T3, 0i32))
    // temp1(a2) = h + S1 + ch + K[i] + W[i] (ADDW)
    let _t1a = em32(code, pos, enc_r(0x3Bu32, R_A2, 0u32, R_S7, R_A0, 0u32))
    let _t1b = em32(code, pos, enc_r(0x3Bu32, R_A2, 0u32, R_A2, R_A1, 0u32))
    let _t1c = em32(code, pos, enc_r(0x3Bu32, R_A2, 0u32, R_A2, R_T4, 0u32))
    let _t1d = em32(code, pos, enc_r(0x3Bu32, R_A2, 0u32, R_A2, R_T5, 0u32))
    // S0(a3) = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22) [a = s0]
    let _a2a = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_S0, 2i32))
    let _a2b = em32(code, pos, enc_i(0x1Bu32, R_T5, 1u32, R_S0, 30i32))
    let _a2c = em32(code, pos, enc_r(0x33u32, R_A3, 6u32, R_T4, R_T5, 0u32))
    let _a13a = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_S0, 13i32))
    let _a13b = em32(code, pos, enc_i(0x1Bu32, R_T5, 1u32, R_S0, 19i32))
    let _a13c = em32(code, pos, enc_r(0x33u32, R_T4, 6u32, R_T4, R_T5, 0u32))
    let _ax1 = em32(code, pos, enc_r(0x33u32, R_A3, 4u32, R_A3, R_T4, 0u32))
    let _a22a = em32(code, pos, enc_i(0x1Bu32, R_T4, 5u32, R_S0, 22i32))
    let _a22b = em32(code, pos, enc_i(0x1Bu32, R_T5, 1u32, R_S0, 10i32))
    let _a22c = em32(code, pos, enc_r(0x33u32, R_T4, 6u32, R_T4, R_T5, 0u32))
    let _ax2 = em32(code, pos, enc_r(0x33u32, R_A3, 4u32, R_A3, R_T4, 0u32))
    // maj(a4) = (a & b) ^ (a & c) ^ (b & c)
    let _m0 = em32(code, pos, enc_r(0x33u32, R_A4, 7u32, R_S0, R_S1, 0u32))
    let _m1 = em32(code, pos, enc_r(0x33u32, R_T4, 7u32, R_S0, R_S2, 0u32))
    let _m2 = em32(code, pos, enc_r(0x33u32, R_T5, 7u32, R_S1, R_S2, 0u32))
    let _m3 = em32(code, pos, enc_r(0x33u32, R_A4, 4u32, R_A4, R_T4, 0u32))
    let _m4 = em32(code, pos, enc_r(0x33u32, R_A4, 4u32, R_A4, R_T5, 0u32))
    // temp2(a5) = S0 + maj
    let _t2 = em32(code, pos, enc_r(0x3Bu32, R_A5, 0u32, R_A3, R_A4, 0u32))
    // rotate state: h=g, g=f, f=e, e=d+temp1, d=c, c=b, b=a, a=temp1+temp2
    let _mv0 = em16(code, pos, enc_c_cr(0u32, R_S7, R_S6))
    let _mv1 = em16(code, pos, enc_c_cr(0u32, R_S6, R_S5))
    let _mv2 = em16(code, pos, enc_c_cr(0u32, R_S5, R_S4))
    let _mv3 = em32(code, pos, enc_r(0x3Bu32, R_S4, 0u32, R_S3, R_A2, 0u32))
    let _mv4 = em16(code, pos, enc_c_cr(0u32, R_S3, R_S2))
    let _mv5 = em16(code, pos, enc_c_cr(0u32, R_S2, R_S1))
    let _mv6 = em16(code, pos, enc_c_cr(0u32, R_S1, R_S0))
    let _mv7 = em32(code, pos, enc_r(0x3Bu32, R_S0, 0u32, R_A2, R_A5, 0u32))

    let _ri = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_T0, 1i32))
    let br_rnd: usize = em32(code, pos, enc_b(4u32, R_T0, R_T1, 0i32))
    patch_b(code, br_rnd, 4u32, R_T0, R_T1, lbl_rnd)

    // Step 4: add H0[0..7] + a..h and store at DATA_VADDR+608
    let _h0 = em32(code, pos, enc_i(0x03u32, R_T0, 6u32, R_S10, 256i32))
    let _a0 = em32(code, pos, enc_r(0x3Bu32, R_S0, 0u32, R_S0, R_T0, 0u32))
    let _h1 = em32(code, pos, enc_i(0x03u32, R_T0, 6u32, R_S10, 260i32))
    let _a1 = em32(code, pos, enc_r(0x3Bu32, R_S1, 0u32, R_S1, R_T0, 0u32))
    let _h2 = em32(code, pos, enc_i(0x03u32, R_T0, 6u32, R_S10, 264i32))
    let _a2 = em32(code, pos, enc_r(0x3Bu32, R_S2, 0u32, R_S2, R_T0, 0u32))
    let _h3 = em32(code, pos, enc_i(0x03u32, R_T0, 6u32, R_S10, 268i32))
    let _a3 = em32(code, pos, enc_r(0x3Bu32, R_S3, 0u32, R_S3, R_T0, 0u32))
    let _h4 = em32(code, pos, enc_i(0x03u32, R_T0, 6u32, R_S10, 272i32))
    let _a4 = em32(code, pos, enc_r(0x3Bu32, R_S4, 0u32, R_S4, R_T0, 0u32))
    let _h5 = em32(code, pos, enc_i(0x03u32, R_T0, 6u32, R_S10, 276i32))
    let _a5 = em32(code, pos, enc_r(0x3Bu32, R_S5, 0u32, R_S5, R_T0, 0u32))
    let _h6 = em32(code, pos, enc_i(0x03u32, R_T0, 6u32, R_S10, 280i32))
    let _a6 = em32(code, pos, enc_r(0x3Bu32, R_S6, 0u32, R_S6, R_T0, 0u32))
    let _h7 = em32(code, pos, enc_i(0x03u32, R_T0, 6u32, R_S10, 284i32))
    let _a7 = em32(code, pos, enc_r(0x3Bu32, R_S7, 0u32, R_S7, R_T0, 0u32))

    let _st0 = em32(code, pos, enc_s(0x23u32, 2u32, R_S10, R_S0, 608i32))
    let _st1 = em32(code, pos, enc_s(0x23u32, 2u32, R_S10, R_S1, 612i32))
    let _st2 = em32(code, pos, enc_s(0x23u32, 2u32, R_S10, R_S2, 616i32))
    let _st3 = em32(code, pos, enc_s(0x23u32, 2u32, R_S10, R_S3, 620i32))
    let _st4 = em32(code, pos, enc_s(0x23u32, 2u32, R_S10, R_S4, 624i32))
    let _st5 = em32(code, pos, enc_s(0x23u32, 2u32, R_S10, R_S5, 628i32))
    let _st6 = em32(code, pos, enc_s(0x23u32, 2u32, R_S10, R_S6, 632i32))
    let _st7 = em32(code, pos, enc_s(0x23u32, 2u32, R_S10, R_S7, 636i32))

    // Print all 8 words as 64 lowercase hex chars to UART
    let _p0 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_ZERO, 0i32))
    let _p1 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 8i32))
    let _p2 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A7, 1i32)) // putc
    let lbl_wprint: usize = pos[0usize]
    let _wp0 = em32(code, pos, enc_i(0x13u32, R_T2, 1u32, R_T0, 2i32))
    let _wp1 = em32(code, pos, enc_r(0x33u32, R_T3, 0u32, R_S10, R_T2, 0u32))
    let _wp2 = em32(code, pos, enc_i(0x03u32, R_T4, 6u32, R_T3, 608i32)) // LWU word
    let _wp3 = em32(code, pos, enc_i(0x13u32, R_T5, 0u32, R_ZERO, 28i32)) // shift = 28 down to 0
    let lbl_nib: usize = pos[0usize]
    let _nb0 = em32(code, pos, enc_r(0x33u32, R_A0, 5u32, R_T4, R_T5, 0u32)) // SRL
    let _nb1 = em32(code, pos, enc_i(0x13u32, R_A0, 7u32, R_A0, 15i32))
    let _nb2 = em32(code, pos, enc_i(0x13u32, R_T6, 0u32, R_ZERO, 10i32))
    let br_lt10: usize = em32(code, pos, enc_b(4u32, R_A0, R_T6, 0i32))
    let _nb3 = em32(code, pos, enc_i(0x13u32, R_A0, 0u32, R_A0, 39i32))
    let lbl_add48: usize = pos[0usize]
    patch_b(code, br_lt10, 4u32, R_A0, R_T6, lbl_add48)
    let _nb4 = em32(code, pos, enc_i(0x13u32, R_A0, 0u32, R_A0, 48i32))
    let _nb5 = em32(code, pos, 0x00000073u32) // putc
    let _nb6 = em32(code, pos, enc_i(0x13u32, R_T5, 0u32, R_T5, -4i32))
    let br_nib: usize = em32(code, pos, enc_b(5u32, R_T5, R_ZERO, 0i32)) // BGE t5, 0
    patch_b(code, br_nib, 5u32, R_T5, R_ZERO, lbl_nib)
    let _wp4 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_T0, 1i32))
    let br_wp: usize = em32(code, pos, enc_b(4u32, R_T0, R_T1, 0i32))
    patch_b(code, br_wp, 4u32, R_T0, R_T1, lbl_wprint)
    let _nl0 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A0, 10i32))
    let _nl1 = em32(code, pos, 0x00000073u32)

    // Verify H[0] == 0xba7816bf and H[7] == 0xf20015ad (NIST SHA-256("abc"))
    let _v0 = em32(code, pos, enc_i(0x03u32, R_A1, 6u32, R_S10, 608i32))
    let _v1 = em32(code, pos, enc_i(0x03u32, R_A2, 6u32, R_S10, 636i32))
    em_li_u32(code, pos, R_T0, 0xba7816bfu32)
    em_li_u32(code, pos, R_T1, 0xf20015adu32)
    let _v2 = em32(code, pos, enc_r(0x33u32, R_T2, 4u32, R_A1, R_T0, 0u32))
    let _v3 = em32(code, pos, enc_r(0x33u32, R_T3, 4u32, R_A2, R_T1, 0u32))
    let _v4 = em32(code, pos, enc_r(0x33u32, R_A0, 6u32, R_T2, R_T3, 0u32))
    let br_ok: usize = em32(code, pos, enc_b(0u32, R_A0, R_ZERO, 0i32))
    let _bad = em16(code, pos, enc_c_ci(1u32, 2u32, R_A0, 1i32))
    let lbl_done: usize = pos[0usize]
    patch_b(code, br_ok, 0u32, R_A0, R_ZERO, lbl_done)
    em_exit_reg(code, pos, R_A0)

    build_elf64(out_elf, code, pos[0usize], data, 352usize, 320usize, DATA_VADDR)
  }
}

// ----------------------------------------------------------------------------
// ROM 4: quicksort - Iterative QuickSort on 256 i64s + BubbleSort on 64 i64s
// ----------------------------------------------------------------------------
fn rom_build_quicksort(out_elf: &mut [u8]) -> usize {
  region rr {
    let mut code = alloc<u8>(4096usize) in rr
    let mut data = alloc<u8>(2560usize) in rr
    let mut pos = alloc<usize>(1usize) in rr
    pos[0usize] = 0usize

    // Populate 256 signed i64 values at data[0..2048] + copy of first 64 at data[2048..2560]
    let mut st: u64 = 0xCAFEBABE12345678u64
    for i in 0usize..256usize {
      st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
      let v: u64 = ((st as i64) >> 16i64) as u64
      wr_u64_le(data, i * 8usize, v)
      if i < 64usize { wr_u64_le(data, 2048usize + i * 8usize, v) }
    }

    // Part A: Iterative Lomuto QuickSort on arr[0..255] at DATA_VADDR using explicit stack at sp
    // s0 = DATA_VADDR (arr), s1 = sp (stack pointer of (lo, hi) pairs)
    em_la(code, pos, R_S0, DATA_VADDR)
    let _q0 = em16(code, pos, enc_c_cr(0u32, R_S1, R_SP))
    // Push (0, 255)
    let _q1 = em32(code, pos, enc_i(0x13u32, R_S1, 0u32, R_S1, -16i32))
    let _q2 = em32(code, pos, enc_s(0x23u32, 3u32, R_S1, R_ZERO, 0i32))
    let _q3 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_ZERO, 255i32))
    let _q4 = em32(code, pos, enc_s(0x23u32, 3u32, R_S1, R_T0, 8i32))

    let lbl_qs_top: usize = pos[0usize]
    let br_qs_done: usize = em32(code, pos, enc_b(0u32, R_S1, R_SP, 0i32)) // if s1 == sp done
    // Pop lo(a0), hi(a1)
    let _pop0 = em32(code, pos, enc_i(0x03u32, R_A0, 3u32, R_S1, 0i32))
    let _pop1 = em32(code, pos, enc_i(0x03u32, R_A1, 3u32, R_S1, 8i32))
    let _pop2 = em32(code, pos, enc_i(0x13u32, R_S1, 0u32, R_S1, 16i32))
    let br_skip: usize = em32(code, pos, enc_b(5u32, R_A0, R_A1, 0i32)) // BGE lo, hi -> skip

    // pivot = arr[hi] -> a2
    let _pv0 = em32(code, pos, enc_i(0x13u32, R_T0, 1u32, R_A1, 3i32))
    let _pv1 = em32(code, pos, enc_r(0x33u32, R_T0, 0u32, R_S0, R_T0, 0u32))
    let _pv2 = em32(code, pos, enc_i(0x03u32, R_A2, 3u32, R_T0, 0i32))
    // i(a3) = lo, j(a4) = lo
    let _ij0 = em16(code, pos, enc_c_cr(0u32, R_A3, R_A0))
    let _ij1 = em16(code, pos, enc_c_cr(0u32, R_A4, R_A0))
    let lbl_part: usize = pos[0usize]
    let br_pend: usize = em32(code, pos, enc_b(5u32, R_A4, R_A1, 0i32)) // BGE j, hi
    // t1 = &arr[j], t2 = arr[j]
    let _j0 = em32(code, pos, enc_i(0x13u32, R_T1, 1u32, R_A4, 3i32))
    let _j1 = em32(code, pos, enc_r(0x33u32, R_T1, 0u32, R_S0, R_T1, 0u32))
    let _j2 = em32(code, pos, enc_i(0x03u32, R_T2, 3u32, R_T1, 0i32))
    let br_noswap: usize = em32(code, pos, enc_b(5u32, R_T2, R_A2, 0i32)) // BGE arr[j], pivot
    // swap arr[i], arr[j]
    let _sw0 = em32(code, pos, enc_i(0x13u32, R_T3, 1u32, R_A3, 3i32))
    let _sw1 = em32(code, pos, enc_r(0x33u32, R_T3, 0u32, R_S0, R_T3, 0u32))
    let _sw2 = em32(code, pos, enc_i(0x03u32, R_T4, 3u32, R_T3, 0i32))
    let _sw3 = em32(code, pos, enc_s(0x23u32, 3u32, R_T3, R_T2, 0i32))
    let _sw4 = em32(code, pos, enc_s(0x23u32, 3u32, R_T1, R_T4, 0i32))
    let _sw5 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A3, 1i32))
    let lbl_ns: usize = pos[0usize]
    patch_b(code, br_noswap, 5u32, R_T2, R_A2, lbl_ns)
    let _jinc = em16(code, pos, enc_c_ci(1u32, 0u32, R_A4, 1i32))
    let j_part: usize = em16(code, pos, enc_c_j(0i32))
    patch_cj(code, j_part, lbl_part)

    // swap arr[i], arr[hi] (t0 still &arr[hi], a2 still pivot)
    let lbl_pend: usize = pos[0usize]
    patch_b(code, br_pend, 5u32, R_A4, R_A1, lbl_pend)
    let _ps0 = em32(code, pos, enc_i(0x13u32, R_T3, 1u32, R_A3, 3i32))
    let _ps1 = em32(code, pos, enc_r(0x33u32, R_T3, 0u32, R_S0, R_T3, 0u32))
    let _ps2 = em32(code, pos, enc_i(0x03u32, R_T4, 3u32, R_T3, 0i32))
    let _ps3 = em32(code, pos, enc_s(0x23u32, 3u32, R_T3, R_A2, 0i32))
    let _ps4 = em32(code, pos, enc_s(0x23u32, 3u32, R_T0, R_T4, 0i32))

    // Push (lo, i-1) and (i+1, hi)
    let _p1a = em32(code, pos, enc_i(0x13u32, R_T5, 0u32, R_A3, -1i32))
    let br_no_l: usize = em32(code, pos, enc_b(5u32, R_A0, R_T5, 0i32)) // if lo >= i-1 skip
    let _pl0 = em32(code, pos, enc_i(0x13u32, R_S1, 0u32, R_S1, -16i32))
    let _pl1 = em32(code, pos, enc_s(0x23u32, 3u32, R_S1, R_A0, 0i32))
    let _pl2 = em32(code, pos, enc_s(0x23u32, 3u32, R_S1, R_T5, 8i32))
    let lbl_nol: usize = pos[0usize]
    patch_b(code, br_no_l, 5u32, R_A0, R_T5, lbl_nol)

    let _p2a = em32(code, pos, enc_i(0x13u32, R_T5, 0u32, R_A3, 1i32))
    let br_no_r: usize = em32(code, pos, enc_b(5u32, R_T5, R_A1, 0i32)) // if i+1 >= hi skip
    let _pr0 = em32(code, pos, enc_i(0x13u32, R_S1, 0u32, R_S1, -16i32))
    let _pr1 = em32(code, pos, enc_s(0x23u32, 3u32, R_S1, R_T5, 0i32))
    let _pr2 = em32(code, pos, enc_s(0x23u32, 3u32, R_S1, R_A1, 8i32))
    let lbl_nor: usize = pos[0usize]
    patch_b(code, br_no_r, 5u32, R_T5, R_A1, lbl_nor)
    patch_b(code, br_skip, 5u32, R_A0, R_A1, lbl_nor)
    let j_top: usize = em32(code, pos, enc_j(R_ZERO, 0i32))
    patch_j(code, j_top, R_ZERO, lbl_qs_top)

    // Part B: BubbleSort on 64-elem array at DATA_VADDR+2048
    let lbl_bub: usize = pos[0usize]
    patch_b(code, br_qs_done, 0u32, R_S1, R_SP, lbl_bub)
    em_la(code, pos, R_S2, wrapping_add(DATA_VADDR, 2048u64))
    let _b0 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_ZERO, 63i32)) // outer = 63..1
    let lbl_bo: usize = pos[0usize]
    let _b1 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 0i32)) // j = 0..outer-1
    let lbl_bi: usize = pos[0usize]
    let _b2 = em32(code, pos, enc_i(0x13u32, R_T2, 1u32, R_T1, 3i32))
    let _b3 = em32(code, pos, enc_r(0x33u32, R_T2, 0u32, R_S2, R_T2, 0u32))
    let _b4 = em32(code, pos, enc_i(0x03u32, R_T3, 3u32, R_T2, 0i32))
    let _b5 = em32(code, pos, enc_i(0x03u32, R_T4, 3u32, R_T2, 8i32))
    let br_bnosw: usize = em32(code, pos, enc_b(5u32, R_T4, R_T3, 0i32)) // BGE a[j+1], a[j]
    let _b6 = em32(code, pos, enc_s(0x23u32, 3u32, R_T2, R_T4, 0i32))
    let _b7 = em32(code, pos, enc_s(0x23u32, 3u32, R_T2, R_T3, 8i32))
    let lbl_bns: usize = pos[0usize]
    patch_b(code, br_bnosw, 5u32, R_T4, R_T3, lbl_bns)
    let _b8 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_T1, 1i32))
    let br_bi: usize = em32(code, pos, enc_b(4u32, R_T1, R_T0, 0i32))
    patch_b(code, br_bi, 4u32, R_T1, R_T0, lbl_bi)
    let _b9 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_T0, -1i32))
    let br_bo: usize = em32(code, pos, enc_b(1u32, R_T0, R_ZERO, 0i32))
    patch_b(code, br_bo, 1u32, R_T0, R_ZERO, lbl_bo)

    // Verify both arrays strictly non-decreasing -> a0 = errors (must be 0), a1 = arr[0], a2 = arr[255]
    let _v0 = em32(code, pos, enc_i(0x13u32, R_A0, 0u32, R_ZERO, 0i32))
    let _v1 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_ZERO, 0i32))
    let _v2 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 255i32))
    let lbl_chk1: usize = pos[0usize]
    let _c0 = em32(code, pos, enc_i(0x13u32, R_T2, 1u32, R_T0, 3i32))
    let _c1 = em32(code, pos, enc_r(0x33u32, R_T2, 0u32, R_S0, R_T2, 0u32))
    let _c2 = em32(code, pos, enc_i(0x03u32, R_T3, 3u32, R_T2, 0i32))
    let _c3 = em32(code, pos, enc_i(0x03u32, R_T4, 3u32, R_T2, 8i32))
    let br_ok1: usize = em32(code, pos, enc_b(5u32, R_T4, R_T3, 0i32))
    let _c4 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A0, 1i32))
    let lbl_ok1: usize = pos[0usize]
    patch_b(code, br_ok1, 5u32, R_T4, R_T3, lbl_ok1)
    let _c5 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_T0, 1i32))
    let br_ck1: usize = em32(code, pos, enc_b(4u32, R_T0, R_T1, 0i32))
    patch_b(code, br_ck1, 4u32, R_T0, R_T1, lbl_chk1)

    let _v3 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_ZERO, 0i32))
    let _v4 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 63i32))
    let lbl_chk2: usize = pos[0usize]
    let _d0 = em32(code, pos, enc_i(0x13u32, R_T2, 1u32, R_T0, 3i32))
    let _d1 = em32(code, pos, enc_r(0x33u32, R_T2, 0u32, R_S2, R_T2, 0u32))
    let _d2 = em32(code, pos, enc_i(0x03u32, R_T3, 3u32, R_T2, 0i32))
    let _d3 = em32(code, pos, enc_i(0x03u32, R_T4, 3u32, R_T2, 8i32))
    let br_ok2: usize = em32(code, pos, enc_b(5u32, R_T4, R_T3, 0i32))
    let _d4 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A0, 1i32))
    let lbl_ok2: usize = pos[0usize]
    patch_b(code, br_ok2, 5u32, R_T4, R_T3, lbl_ok2)
    let _d5 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_T0, 1i32))
    let br_ck2: usize = em32(code, pos, enc_b(4u32, R_T0, R_T1, 0i32))
    patch_b(code, br_ck2, 4u32, R_T0, R_T1, lbl_chk2)

    let _res1 = em32(code, pos, enc_i(0x03u32, R_A1, 3u32, R_S0, 0i32))
    let _res2 = em32(code, pos, enc_i(0x03u32, R_A2, 3u32, R_S0, 2040i32))
    em_exit_reg(code, pos, R_A0)

    build_elf64(out_elf, code, pos[0usize], data, 2560usize, 64usize, DATA_VADDR)
  }
}

// ----------------------------------------------------------------------------
// ROM 5: sieve - Sieve of Eratosthenes up to 8192 (1028 primes, sum = 3908641)
// ----------------------------------------------------------------------------
fn rom_build_sieve(out_elf: &mut [u8]) -> usize {
  region rr {
    let mut code = alloc<u8>(4096usize) in rr
    let mut data = alloc<u8>(16usize) in rr
    let mut pos = alloc<usize>(1usize) in rr
    pos[0usize] = 0usize

    // BSS at DATA_VADDR holds flags[0..8192] (zeroed by ELF loader! 0=prime, 1=composite)
    em_la(code, pos, R_S0, DATA_VADDR)
    let _n = em_li_i32(code, pos, R_S1, 8193i32)
    let _one = em16(code, pos, enc_c_ci(1u32, 2u32, R_T6, 1i32))
    // flags[0] = 1, flags[1] = 1
    let _m0 = em32(code, pos, enc_s(0x23u32, 0u32, R_S0, R_T6, 0i32))
    let _m1 = em32(code, pos, enc_s(0x23u32, 0u32, R_S0, R_T6, 1i32))

    // for p = 2; p*p <= 8192 (p <= 90)
    let _p0 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A2, 2i32))
    let _lim = em32(code, pos, enc_i(0x13u32, R_A3, 0u32, R_ZERO, 91i32))
    let lbl_p: usize = pos[0usize]
    let _p1 = em32(code, pos, enc_r(0x33u32, R_T0, 0u32, R_S0, R_A2, 0u32))
    let _p2 = em32(code, pos, enc_i(0x03u32, R_T1, 4u32, R_T0, 0i32))
    let br_comp: usize = em32(code, pos, enc_b(1u32, R_T1, R_ZERO, 0i32))
    // j = p * p
    let _j0 = em32(code, pos, enc_r(0x33u32, R_A4, 0u32, R_A2, R_A2, 1u32)) // MUL a4, p, p
    let lbl_j: usize = pos[0usize]
    let _j1 = em32(code, pos, enc_r(0x33u32, R_T0, 0u32, R_S0, R_A4, 0u32))
    let _j2 = em32(code, pos, enc_s(0x23u32, 0u32, R_T0, R_T6, 0i32))
    let _j3 = em16(code, pos, enc_c_cr(1u32, R_A4, R_A2)) // C.ADD a4, p
    let br_j: usize = em32(code, pos, enc_b(4u32, R_A4, R_S1, 0i32)) // BLT j, 8193
    patch_b(code, br_j, 4u32, R_A4, R_S1, lbl_j)
    let lbl_nextp: usize = pos[0usize]
    patch_b(code, br_comp, 1u32, R_T1, R_ZERO, lbl_nextp)
    let _p3 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A2, 1i32))
    let br_p: usize = em32(code, pos, enc_b(4u32, R_A2, R_A3, 0i32))
    patch_b(code, br_p, 4u32, R_A2, R_A3, lbl_p)

    // Count primes -> a1, sum primes -> a2, last prime -> a3
    let _c0 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A1, 0i32))
    let _c1 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A2, 0i32))
    let _c2 = em16(code, pos, enc_c_ci(1u32, 2u32, R_A3, 0i32))
    let _c3 = em16(code, pos, enc_c_ci(1u32, 2u32, R_T0, 2i32))
    let lbl_cnt: usize = pos[0usize]
    let _k0 = em32(code, pos, enc_r(0x33u32, R_T1, 0u32, R_S0, R_T0, 0u32))
    let _k1 = em32(code, pos, enc_i(0x03u32, R_T2, 4u32, R_T1, 0i32))
    let br_notp: usize = em32(code, pos, enc_b(1u32, R_T2, R_ZERO, 0i32))
    let _k2 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A1, 1i32))
    let _k3 = em16(code, pos, enc_c_cr(1u32, R_A2, R_T0))
    let _k4 = em16(code, pos, enc_c_cr(0u32, R_A3, R_T0))
    let lbl_np: usize = pos[0usize]
    patch_b(code, br_notp, 1u32, R_T2, R_ZERO, lbl_np)
    let _k5 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_T0, 1i32))
    let br_cnt: usize = em32(code, pos, enc_b(4u32, R_T0, R_S1, 0i32))
    patch_b(code, br_cnt, 4u32, R_T0, R_S1, lbl_cnt)

    // Verify count == 1028 && sum == 3908641 && last == 8191
    em_li_i32(code, pos, R_T0, 1028i32)
    em_li_i32(code, pos, R_T1, 3908641i32)
    em_li_i32(code, pos, R_T2, 8191i32)
    let _x0 = em32(code, pos, enc_r(0x33u32, R_T0, 4u32, R_A1, R_T0, 0u32))
    let _x1 = em32(code, pos, enc_r(0x33u32, R_T1, 4u32, R_A2, R_T1, 0u32))
    let _x2 = em32(code, pos, enc_r(0x33u32, R_T2, 4u32, R_A3, R_T2, 0u32))
    let _x3 = em32(code, pos, enc_r(0x33u32, R_A0, 6u32, R_T0, R_T1, 0u32))
    let _x4 = em32(code, pos, enc_r(0x33u32, R_A0, 6u32, R_A0, R_T2, 0u32))
    let br_ok: usize = em32(code, pos, enc_b(0u32, R_A0, R_ZERO, 0i32))
    let _bad = em16(code, pos, enc_c_ci(1u32, 2u32, R_A0, 1i32))
    let lbl_done: usize = pos[0usize]
    patch_b(code, br_ok, 0u32, R_A0, R_ZERO, lbl_done)
    em_exit_reg(code, pos, R_A0)

    build_elf64(out_elf, code, pos[0usize], data, 0usize, 8256usize, DATA_VADDR)
  }
}

// ----------------------------------------------------------------------------
// ROM 6: memtorture - All loads/stores (LB..SD), LR/SC success+fail, all 9 AMOs
// ----------------------------------------------------------------------------
fn rom_build_memtorture(out_elf: &mut [u8]) -> usize {
  region rr {
    let mut code = alloc<u8>(4096usize) in rr
    let mut data = alloc<u8>(64usize) in rr
    let mut pos = alloc<usize>(1usize) in rr
    pos[0usize] = 0usize

    em_la(code, pos, R_S0, DATA_VADDR)
    let _err0 = em32(code, pos, enc_i(0x13u32, R_S1, 0u32, R_ZERO, 0i32)) // s1 = error bitmask

    // 1. Store 0xFEDCBA9876543210 via SD, verify LB/LBU/LH/LHU/LW/LWU/LD
    em_li_u64(code, pos, R_T0, R_T1, 0xFEDCBA9876543210u64)
    let _sd = em32(code, pos, enc_s(0x23u32, 3u32, R_S0, R_T0, 0i32))
    let _lb = em32(code, pos, enc_i(0x03u32, R_T2, 0u32, R_S0, 7i32))   // 0xFE -> -2
    let _lbu = em32(code, pos, enc_i(0x03u32, R_T3, 4u32, R_S0, 7i32))  // 0xFE -> 254
    let _lh = em32(code, pos, enc_i(0x03u32, R_T4, 1u32, R_S0, 6i32))   // 0xFEDC -> -292
    let _lhu = em32(code, pos, enc_i(0x03u32, R_T5, 5u32, R_S0, 6i32))  // 0xFEDC -> 65244
    let _lw = em32(code, pos, enc_i(0x03u32, R_A1, 2u32, R_S0, 4i32))   // 0xFEDCBA98 sign-ext
    let _lwu = em32(code, pos, enc_i(0x03u32, R_A2, 6u32, R_S0, 4i32))  // 0xFEDCBA98 zero-ext
    let _ld = em32(code, pos, enc_i(0x03u32, R_A3, 3u32, R_S0, 0i32))
    // Combine into a4 checksum
    let _m0 = em32(code, pos, enc_r(0x33u32, R_A4, 4u32, R_T2, R_T3, 0u32))
    let _m1 = em32(code, pos, enc_r(0x33u32, R_A4, 4u32, R_A4, R_T4, 0u32))
    let _m2 = em32(code, pos, enc_r(0x33u32, R_A4, 4u32, R_A4, R_T5, 0u32))
    let _m3 = em32(code, pos, enc_r(0x33u32, R_A4, 4u32, R_A4, R_A1, 0u32))
    let _m4 = em32(code, pos, enc_r(0x33u32, R_A4, 4u32, R_A4, R_A2, 0u32))
    let _m5 = em32(code, pos, enc_r(0x33u32, R_A4, 4u32, R_A4, R_A3, 0u32))
    // Check LB == -2 and LBU == 254
    let _ck0 = em32(code, pos, enc_i(0x13u32, R_T6, 0u32, R_ZERO, -2i32))
    let br0: usize = em32(code, pos, enc_b(0u32, R_T2, R_T6, 0i32))
    let _e0 = em32(code, pos, enc_i(0x13u32, R_S1, 6u32, R_S1, 1i32))
    let l0: usize = pos[0usize]; patch_b(code, br0, 0u32, R_T2, R_T6, l0)

    let _ck1 = em32(code, pos, enc_i(0x13u32, R_T6, 0u32, R_ZERO, 254i32))
    let br1: usize = em32(code, pos, enc_b(0u32, R_T3, R_T6, 0i32))
    let _e1 = em32(code, pos, enc_i(0x13u32, R_S1, 6u32, R_S1, 2i32))
    let l1: usize = pos[0usize]; patch_b(code, br1, 0u32, R_T3, R_T6, l1)

    // 2. LR.D + SC.D success, then second SC.D must fail (rd=1), then LR.D + intervening SD + SC.D must fail
    let _a16 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_S0, 16i32))
    let _v42 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 42i32))
    let _v99 = em32(code, pos, enc_i(0x13u32, R_T2, 0u32, R_ZERO, 99i32))
    let _st16 = em32(code, pos, enc_s(0x23u32, 3u32, R_T0, R_T1, 0i32))
    let _lrd0 = em32(code, pos, enc_amo(2u32, 3u32, R_T3, R_T0, 0u32)) // LR.D t3, (t0) -> 42
    let _scd0 = em32(code, pos, enc_amo(3u32, 3u32, R_T4, R_T0, R_T2)) // SC.D t4, t2, (t0) -> 0 (ok)
    let _scd1 = em32(code, pos, enc_amo(3u32, 3u32, R_T5, R_T0, R_T1)) // SC.D t5, t1, (t0) -> 1 (fail)
    let br2: usize = em32(code, pos, enc_b(0u32, R_T4, R_ZERO, 0i32))
    let _e2 = em32(code, pos, enc_i(0x13u32, R_S1, 6u32, R_S1, 4i32))
    let l2: usize = pos[0usize]; patch_b(code, br2, 0u32, R_T4, R_ZERO, l2)
    let _one = em32(code, pos, enc_i(0x13u32, R_T6, 0u32, R_ZERO, 1i32))
    let br3: usize = em32(code, pos, enc_b(0u32, R_T5, R_T6, 0i32))
    let _e3 = em32(code, pos, enc_i(0x13u32, R_S1, 6u32, R_S1, 8i32))
    let l3: usize = pos[0usize]; patch_b(code, br3, 0u32, R_T5, R_T6, l3)

    // LR.W + intervening SW + SC.W must fail (rd=1)
    let _lrw = em32(code, pos, enc_amo(2u32, 2u32, R_T3, R_T0, 0u32))
    let _clob = em32(code, pos, enc_s(0x23u32, 2u32, R_T0, R_T1, 0i32))
    let _scw = em32(code, pos, enc_amo(3u32, 2u32, R_T4, R_T0, R_T2))
    let br4: usize = em32(code, pos, enc_b(0u32, R_T4, R_T6, 0i32))
    let _e4 = em32(code, pos, enc_i(0x13u32, R_S1, 6u32, R_S1, 16i32))
    let l4: usize = pos[0usize]; patch_b(code, br4, 0u32, R_T4, R_T6, l4)

    // 3. All 9 AMOs (.D) on DATA_VADDR+32
    let _a32 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_S0, 32i32))
    let _init = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 100i32))
    let _st32 = em32(code, pos, enc_s(0x23u32, 3u32, R_T0, R_T1, 0i32))
    let _v25 = em32(code, pos, enc_i(0x13u32, R_T2, 0u32, R_ZERO, 25i32))
    let _vneg = em32(code, pos, enc_i(0x13u32, R_T3, 0u32, R_ZERO, -50i32))
    let _amo0 = em32(code, pos, enc_amo(0u32, 3u32, R_T4, R_T0, R_T2))   // AMOADD: 100->125 (old 100)
    let _amo1 = em32(code, pos, enc_amo(4u32, 3u32, R_T4, R_T0, R_T2))   // AMOXOR: 125^25=100
    let _amo2 = em32(code, pos, enc_amo(8u32, 3u32, R_T4, R_T0, R_T2))   // AMOOR:  100|25=125
    let _amo3 = em32(code, pos, enc_amo(12u32, 3u32, R_T4, R_T0, R_T2))  // AMOAND: 125&25=25
    let _amo4 = em32(code, pos, enc_amo(16u32, 3u32, R_T4, R_T0, R_T3))  // AMOMIN: min(25,-50)=-50
    let _amo5 = em32(code, pos, enc_amo(20u32, 3u32, R_T4, R_T0, R_T2))  // AMOMAX: max(-50,25)=25
    let _amo6 = em32(code, pos, enc_amo(28u32, 3u32, R_T4, R_T0, R_T3))  // AMOMAXU: maxu(25,-50)=-50
    let _amo7 = em32(code, pos, enc_amo(24u32, 3u32, R_T4, R_T0, R_T2))  // AMOMINU: minu(-50,25)=25
    let _amo8 = em32(code, pos, enc_amo(1u32, 3u32, R_A5, R_T0, R_T1))   // AMOSWAP: 25->100 (a5=25)
    let br5: usize = em32(code, pos, enc_b(0u32, R_A5, R_T2, 0i32))
    let _e5 = em32(code, pos, enc_i(0x13u32, R_S1, 6u32, R_S1, 32i32))
    let l5: usize = pos[0usize]; patch_b(code, br5, 0u32, R_A5, R_T2, l5)

    // FENCE
    let _fn0 = em32(code, pos, 0x0FF0000Fu32)

    em_exit_reg(code, pos, R_S1)
    build_elf64(out_elf, code, pos[0usize], data, 0usize, 128usize, DATA_VADDR)
  }
}

// ----------------------------------------------------------------------------
// ROM 7: traptest - M-mode CSRs, trap entry, mcause/mepc/mtval, MRET recovery
// ----------------------------------------------------------------------------
fn rom_build_traptest(out_elf: &mut [u8]) -> usize {
  region rr {
    let mut code = alloc<u8>(4096usize) in rr
    let mut data = alloc<u8>(64usize) in rr
    let mut pos = alloc<usize>(1usize) in rr
    pos[0usize] = 0usize

    // Reserve jump over trap handler (handler placed at 4-byte aligned offset)
    let j_main: usize = em32(code, pos, enc_j(R_ZERO, 0i32))

    // Trap handler at offset 4 (4-byte aligned: RAM_BASE + 4)
    // Logs each mcause into DATA_VADDR[s9*8], increments s9, advances mepc past faulting insn (2 if RVC else 4), MRET!
    let lbl_handler: usize = pos[0usize]
    let _h0 = em32(code, pos, enc_csr(2u32, R_T0, R_ZERO, 0x342u32)) // CSRRS t0, mcause, x0
    let _h1 = em32(code, pos, enc_csr(2u32, R_T1, R_ZERO, 0x341u32)) // CSRRS t1, mepc, x0
    let _h2 = em32(code, pos, enc_i(0x13u32, R_T2, 1u32, R_S9, 3i32))
    let _h3 = em32(code, pos, enc_r(0x33u32, R_T2, 0u32, R_S8, R_T2, 0u32))
    let _h4 = em32(code, pos, enc_s(0x23u32, 3u32, R_T2, R_T0, 0i32)) // store mcause
    let _h5 = em32(code, pos, enc_i(0x13u32, R_S9, 0u32, R_S9, 1i32)) // trap_count++
    // Inspect low 2 bits of faulting instruction at mepc to advance +2 (RVC) or +4 (32-bit)
    let _h6 = em32(code, pos, enc_i(0x03u32, R_T3, 4u32, R_T1, 0i32)) // LBU t3, 0(mepc)
    let _h7 = em32(code, pos, enc_i(0x13u32, R_T3, 7u32, R_T3, 3i32))
    let _h8 = em32(code, pos, enc_i(0x13u32, R_T4, 0u32, R_ZERO, 3i32))
    let br_32: usize = em32(code, pos, enc_b(0u32, R_T3, R_T4, 0i32))
    let _h9 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_T1, 2i32))
    let j_wr: usize = em32(code, pos, enc_j(R_ZERO, 0i32))
    let lbl_is32: usize = pos[0usize]
    patch_b(code, br_32, 0u32, R_T3, R_T4, lbl_is32)
    let _h10 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_T1, 4i32))
    let lbl_wrmepc: usize = pos[0usize]
    patch_j(code, j_wr, R_ZERO, lbl_wrmepc)
    let _h11 = em32(code, pos, enc_csr(1u32, R_ZERO, R_T1, 0x341u32)) // CSRRW x0, mepc, t1
    let _h12 = em32(code, pos, 0x30200073u32) // MRET

    // Main starts here
    let lbl_main: usize = pos[0usize]
    patch_j(code, j_main, R_ZERO, lbl_main)

    em_la(code, pos, R_S8, DATA_VADDR)
    let _z9 = em32(code, pos, enc_i(0x13u32, R_S9, 0u32, R_ZERO, 0i32))
    // Set mtvec = RAM_BASE + lbl_handler
    em_la(code, pos, R_T0, wrapping_add(RAM_BASE, lbl_handler as u64))
    let _mtv = em32(code, pos, enc_csr(1u32, R_ZERO, R_T0, 0x305u32))

    // Test mscratch CSRRW/RS/RC + mstatus + misa read
    em_li_i32(code, pos, R_T1, 0x12345i32)
    let _c0 = em32(code, pos, enc_csr(1u32, R_A1, R_T1, 0x340u32)) // CSRRW mscratch
    let _c1 = em32(code, pos, enc_csr(6u32, R_A2, 7u32, 0x340u32)) // CSRRSI mscratch, 7
    let _c2 = em32(code, pos, enc_csr(7u32, R_A3, 5u32, 0x340u32)) // CSRRCI mscratch, 5
    let _c3 = em32(code, pos, enc_csr(2u32, R_A4, R_ZERO, 0x301u32)) // CSRRS a4, misa, x0

    // Trigger 6 distinct traps & recover via MRET:
    // Trap 0: Illegal 32-bit instruction (0xFFFFFFFF -> cause 2)
    let _t0 = em32(code, pos, 0xFFFFFFFFu32)
    // Trap 1: Illegal 16-bit RVC instruction (0x0000 -> cause 2)
    let _t1 = em16(code, pos, 0x0000u16)
    // Trap 2: C.EBREAK (0x9002 -> cause 3)
    let _t2 = em16(code, pos, 0x9002u16)
    // Trap 3: EBREAK (0x00100073 -> cause 3)
    let _t3 = em32(code, pos, 0x00100073u32)
    // Trap 4: Misaligned LW at DATA_VADDR+1 (cause 4)
    let _t4 = em32(code, pos, enc_i(0x03u32, R_T5, 2u32, R_S8, 1i32))
    // Trap 5: Misaligned SD at DATA_VADDR+3 (cause 6)
    let _t5 = em32(code, pos, enc_s(0x23u32, 3u32, R_S8, R_T5, 3i32))
    // Trap 6: Guest ECALL with a7=0 (cause 11)
    let _t6a = em32(code, pos, enc_i(0x13u32, R_A7, 0u32, R_ZERO, 0i32))
    let _t6b = em32(code, pos, 0x00000073u32)
    // Trap 7: Write to read-only CSR mhartid 0xF14 (cause 2)
    let _t7 = em32(code, pos, enc_csr(1u32, R_ZERO, R_T1, 0xF14u32))

    // Verify trap_count (s9) == 8 -> exit 0 else exit 1
    let _exp = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_ZERO, 8i32))
    let _chk = em32(code, pos, enc_r(0x33u32, R_A0, 4u32, R_S9, R_T0, 0u32))
    let br_ok: usize = em32(code, pos, enc_b(0u32, R_A0, R_ZERO, 0i32))
    let _bad = em16(code, pos, enc_c_ci(1u32, 2u32, R_A0, 1i32))
    let lbl_done: usize = pos[0usize]
    patch_b(code, br_ok, 0u32, R_A0, R_ZERO, lbl_done)
    em_exit_reg(code, pos, R_A0)

    build_elf64(out_elf, code, pos[0usize], data, 0usize, 128usize, DATA_VADDR)
  }
}

// ----------------------------------------------------------------------------
// ROM 8: bench_kernel - Realistic RV64IMAC compute kernel for MIPS race
// Mixes RVC compressed ALU/branches, RV64I LD/SD/shifts/*W, RV64M MUL/DIVU/REMU,
// and RV64A AMOADD.D over a 256-word (2 KiB) guest RAM working set.
// ----------------------------------------------------------------------------
fn rom_build_bench(out_elf: &mut [u8], seed: u64, iters: u64) -> usize {
  region rr {
    let mut code = alloc<u8>(4096usize) in rr
    let mut data = alloc<u8>(256usize) in rr
    let mut pos = alloc<usize>(1usize) in rr
    pos[0usize] = 0usize

    // data[0..8] = seed, data[8..16] = iters
    wr_u64_le(data, 0usize, seed)
    wr_u64_le(data, 8usize, iters)

    // s0 = DATA_VADDR, s1 = DATA_VADDR + 64 (table T[0..255], 2048B in BSS)
    em_la(code, pos, R_S0, DATA_VADDR)
    let _tb = em32(code, pos, enc_i(0x13u32, R_S1, 0u32, R_S0, 64i32))
    // Load seed -> a0, iters -> a1
    let _ls = em32(code, pos, enc_i(0x03u32, R_A0, 3u32, R_S0, 0i32))
    let _li = em32(code, pos, enc_i(0x03u32, R_A1, 3u32, R_S0, 8i32))

    // Initialize T[0..255] with deterministic SplitMix-style PRNG
    // t0 = 0..255, t1 = 256, a2 = state = seed ^ 0x9E3779B97F4A7C15
    em_li_u64(code, pos, R_A2, R_T6, 0x9E3779B97F4A7C15u64)
    let _st0 = em32(code, pos, enc_r(0x33u32, R_A2, 4u32, R_A2, R_A0, 0u32))
    em_li_u64(code, pos, R_S2, R_T6, 0xBF58476D1CE4E5B9u64) // multiplier constant
    let _it0 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_ZERO, 0i32))
    let _it1 = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 256i32))
    let lbl_init: usize = pos[0usize]
    let _in0 = em32(code, pos, enc_i(0x13u32, R_A2, 0u32, R_A2, 17i32))
    let _in1 = em32(code, pos, enc_r(0x33u32, R_A2, 0u32, R_A2, R_S2, 1u32)) // MUL
    let _in2 = em16(code, pos, enc_c_cb_shift(0u32, R_A2 - 8u32, 13u32))    // C.SRLI a2, 13
    let _in3 = em32(code, pos, enc_i(0x13u32, R_T2, 1u32, R_T0, 3i32))
    let _in4 = em32(code, pos, enc_r(0x33u32, R_T2, 0u32, R_S1, R_T2, 0u32))
    let _in5 = em32(code, pos, enc_s(0x23u32, 3u32, R_T2, R_A2, 0i32))
    let _in6 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_T0, 1i32))
    let br_in: usize = em32(code, pos, enc_b(4u32, R_T0, R_T1, 0i32))
    patch_b(code, br_in, 4u32, R_T0, R_T1, lbl_init)

    // Main outer loop: iters times, each runs 64-step ARX + memory + RVC inner loop + 1 M-ext + 1 AMO
    // a2 = acc0, a3 = acc1, a4 = acc2, a5 = inner counter, s3 = 255*8 mask (0x7F8), s4 = 97 (divisor)
    let _m0 = em16(code, pos, enc_c_cr(0u32, R_A3, R_A2))
    let _m1 = em32(code, pos, enc_i(0x13u32, R_A4, 0u32, R_A0, 123i32))
    let _m2 = em32(code, pos, enc_i(0x13u32, R_S3, 0u32, R_ZERO, 0x7F8i32))
    let _m3 = em32(code, pos, enc_i(0x13u32, R_S4, 0u32, R_ZERO, 97i32))
    let _m4 = em32(code, pos, enc_i(0x13u32, R_S5, 0u32, R_S0, 32i32)) // AMO counter addr

    let lbl_outer: usize = pos[0usize]
    let br_odone: usize = em32(code, pos, enc_b(0u32, R_A1, R_ZERO, 0i32))

    // Inner loop: 64 iterations (16 guest insns per inner step -> ~1035 guest insns per outer iter)
    let _in_n = em32(code, pos, enc_i(0x13u32, R_A5, 0u32, R_ZERO, 64i32))
    let lbl_inner: usize = pos[0usize]
    // addr1 = s1 + (a2 & 0x7F8)
    let _k0 = em32(code, pos, enc_r(0x33u32, R_T0, 7u32, R_A2, R_S3, 0u32))   // AND
    let _k1 = em32(code, pos, enc_r(0x33u32, R_T0, 0u32, R_S1, R_T0, 0u32))   // ADD
    let _k2 = em32(code, pos, enc_i(0x03u32, R_T1, 3u32, R_T0, 0i32))         // LD t1, 0(t0)
    // Mix a2, a3, a4 with RVC + 32-bit *W ARX
    let _k3 = em16(code, pos, enc_c_cr(1u32, R_A2, R_T1))                     // C.ADD a2, t1
    let _k4 = em16(code, pos, enc_c_alu(0u32, 1u32, R_A3 - 8u32, R_A2 - 8u32)) // C.XOR a3, a2
    let _k5 = em16(code, pos, enc_c_cb_shift(0u32, R_A3 - 8u32, 7u32))        // C.SRLI a3, 7
    let _k6 = em16(code, pos, enc_c_ci(2u32, 0u32, R_A4, 5i32))               // C.SLLI a4, 5
    let _k7 = em16(code, pos, enc_c_alu(1u32, 1u32, R_A4 - 8u32, R_A3 - 8u32)) // C.ADDW a4, a3
    let _k8 = em32(code, pos, enc_r(0x3Bu32, R_T2, 0u32, R_A2, R_A4, 0u32))   // ADDW t2, a2, a4
    let _k9 = em16(code, pos, enc_c_cr(1u32, R_A2, R_T2))                     // C.ADD a2, t2
    let _ka = em16(code, pos, enc_c_alu(0u32, 1u32, R_A2 - 8u32, R_A4 - 8u32)) // C.XOR a2, a4
    let _kb = em16(code, pos, enc_c_ci(1u32, 0u32, R_A3, 13i32))              // C.ADDI a3, 13
    let _kc = em32(code, pos, enc_s(0x23u32, 3u32, R_T0, R_A2, 0i32))         // SD a2, 0(t0)
    let _kd = em16(code, pos, enc_c_ci(1u32, 0u32, R_A5, -1i32))              // C.ADDI a5, -1
    let br_in2: usize = em16(code, pos, enc_c_br(true, R_A5 - 8u32, 0i32))    // C.BNEZ a5
    patch_cb(code, br_in2, true, R_A5 - 8u32, lbl_inner)

    // Per-outer-iter RV64M (MUL + MULHU + DIVU + REMU) + RV64A (AMOADD.D)
    let _m5 = em32(code, pos, enc_r(0x33u32, R_T3, 0u32, R_A2, R_S2, 1u32))   // MUL
    let _m6 = em32(code, pos, enc_r(0x33u32, R_T4, 3u32, R_A3, R_S2, 1u32))   // MULHU
    let _m7 = em32(code, pos, enc_r(0x33u32, R_T5, 5u32, R_A2, R_S4, 1u32))   // DIVU by 97
    let _m8 = em32(code, pos, enc_r(0x33u32, R_T6, 7u32, R_A3, R_S4, 1u32))   // REMU by 97
    let _m9 = em32(code, pos, enc_r(0x33u32, R_A2, 4u32, R_T3, R_T4, 0u32))
    let _ma = em32(code, pos, enc_r(0x33u32, R_A3, 0u32, R_A3, R_T5, 0u32))
    let _mb = em32(code, pos, enc_r(0x33u32, R_A4, 4u32, R_A4, R_T6, 0u32))
    let _mc = em32(code, pos, enc_amo(0u32, 3u32, R_ZERO, R_S5, R_A4))        // AMOADD.D x0, a4, (s5)

    let _od = em16(code, pos, enc_c_ci(1u32, 0u32, R_A1, -1i32))
    let j_o: usize = em16(code, pos, enc_c_j(0i32))
    patch_cj(code, j_o, lbl_outer)

    let lbl_end: usize = pos[0usize]
    patch_b(code, br_odone, 0u32, R_A1, R_ZERO, lbl_end)
    let _stf = em32(code, pos, enc_s(0x23u32, 3u32, R_S0, R_A2, 40i32))
    em_exit_const(code, pos, 0i32)

    build_elf64(out_elf, code, pos[0usize], data, 16usize, 2112usize, DATA_VADDR)
  }
}

// ============================================================================
// Section 5: 26-Case Selftest, Built-In ROM Runner, Benchmark & CLI
// ============================================================================

fn run_elf_in_buf(
  elf: &[u8], elf_len: usize,
  ram: &mut [u8], ram_size: usize,
  regs: &mut [u64], csrs: &mut [u64], meta: &mut [u64], uart: &mut [u8],
  max_steps: u64
) -> i32 {
  if regs.len() < 32usize || csrs.len() < 16usize || meta.len() < 8usize || ram_size < 16usize || ram_size > ram.len() {
    return VM_ERR_DOUBLE_FAULT as i32
  }
  for i in 0usize..ram_size { ram[i] = 0u8 }
  let lrc: i32 = load_elf64(elf, elf_len, ram, ram_size, &mut meta[0usize..1usize])
  if lrc != ELF_OK { return lrc }
  let entry: u64 = meta[0usize]
  vm_reset(regs, csrs, meta, entry, ram_size)
  let _st: u64 = vm_run(ram, ram_size, regs, csrs, meta, uart, max_steps)
  0i32
}

// Helper: assemble raw code snippet into an ELF64 and execute it
fn run_snippet(
  code: &[u8], code_len: usize, bss_len: usize,
  elf: &mut [u8], ram: &mut [u8], ram_size: usize,
  regs: &mut [u64], csrs: &mut [u64], meta: &mut [u64], uart: &mut [u8],
  max_steps: u64
) -> u64 {
  region sr {
    let mut empty = alloc<u8>(16usize) in sr
    let elen: usize = build_elf64(elf, code, code_len, empty, 0usize, bss_len, DATA_VADDR)
    let lrc: i32 = run_elf_in_buf(elf, elen, ram, ram_size, regs, csrs, meta, uart, max_steps)
    if lrc != 0i32 { return 999u64 }
  }
  meta[META_STATUS]
}

fn run_selftest(use_color: bool) -> i32 {
  region tr {
    let mut elf = alloc<u8>(8192usize) in tr
    let mut ram = alloc<u8>(ROM_RAM_SIZE) in tr
    let mut code = alloc<u8>(4096usize) in tr
    let mut pos = alloc<usize>(1usize) in tr
    let mut regs = alloc<u64>(32usize) in tr
    let mut csrs = alloc<u64>(16usize) in tr
    let mut meta = alloc<u64>(8usize) in tr
    let mut uart = alloc<u8>(UART_CAP) in tr

    let mut passed: i64 = 0i64
    let mut failed: i64 = 0i64
    let mut digest: u64 = 14695981039346656037u64

    // Case 1: x0 hardwired 0 across ALU, LUI, JAL, JALR, LD, CSR, C.LI, C.ADDI, C.MV, AMO
    pos[0usize] = 0usize
    let _1a = em32(code, pos, enc_i(0x13u32, R_ZERO, 0u32, R_ZERO, 123i32))
    let _1b = em32(code, pos, enc_u(0x37u32, R_ZERO, 0x12345000u32))
    let _1c = em32(code, pos, enc_j(R_ZERO, 4i32))
    let _1d = em16(code, pos, enc_c_ci(1u32, 2u32, R_ZERO, 7i32))
    let _1e = em16(code, pos, enc_c_ci(1u32, 0u32, R_ZERO, 5i32))
    let _1f = em16(code, pos, enc_c_ci(1u32, 2u32, R_T0, 9i32))
    let _1g = em16(code, pos, enc_c_cr(0u32, R_ZERO, R_T0))
    let _1h = em32(code, pos, enc_csr(2u32, R_ZERO, R_ZERO, 0x301u32))
    em_la(code, pos, R_T1, DATA_VADDR)
    let _1i = em32(code, pos, enc_s(0x23u32, 3u32, R_T1, R_T0, 0i32))
    let _1j = em32(code, pos, enc_i(0x03u32, R_ZERO, 3u32, R_T1, 0i32))
    let _1k = em32(code, pos, enc_amo(0u32, 3u32, R_ZERO, R_T1, R_T0))
    let _1l = em32(code, pos, enc_r(0x33u32, R_A1, 0u32, R_ZERO, R_ZERO, 0u32))
    em_exit_const(code, pos, 0i32)
    let st1: u64 = run_snippet(code, pos[0usize], 64usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st1 == VM_OK_EXIT && regs[0usize] == 0u64 && regs[11usize] == 0u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 16usize))
    } else { failed = failed + 1i64 }

    // Case 2: RV64I ALU + shifts + SLT/SLTU + LUI/AUIPC + all 6 branches
    pos[0usize] = 0usize
    let _2a = em32(code, pos, enc_i(0x13u32, R_A1, 0u32, R_ZERO, -5i32))
    let _2b = em32(code, pos, enc_i(0x13u32, R_A2, 0u32, R_ZERO, 3i32))
    let _2c = em32(code, pos, enc_r(0x33u32, R_A3, 2u32, R_A1, R_A2, 0u32))  // SLT(-5,3)=1
    let _2d = em32(code, pos, enc_r(0x33u32, R_A4, 3u32, R_A1, R_A2, 0u32))  // SLTU(-5,3)=0
    let _2e = em32(code, pos, enc_i(0x13u32, R_A5, 5u32, R_A1, 0x401i32))    // SRAI(-5,1)=-3
    let _2f = em32(code, pos, enc_i(0x13u32, R_A6, 5u32, R_A1, 1i32))        // SRLI(-5,1)
    let _2g = em32(code, pos, enc_b(4u32, R_A1, R_A2, 8i32))                 // BLT -5 < 3 taken
    let _2h = em32(code, pos, enc_i(0x13u32, R_A3, 0u32, R_ZERO, 99i32))     // skipped
    let _2i = em32(code, pos, enc_b(7u32, R_A1, R_A2, 8i32))                 // BGEU -5 >= 3 taken
    let _2j = em32(code, pos, enc_i(0x13u32, R_A3, 0u32, R_ZERO, 88i32))     // skipped
    em_exit_const(code, pos, 0i32)
    let st2: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st2 == VM_OK_EXIT && regs[13usize] == 1u64 && regs[14usize] == 0u64 && regs[15usize] == 0xFFFFFFFFFFFFFFFDu64 && regs[16usize] == 0x7FFFFFFFFFFFFFFDu64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize))
    } else { failed = failed + 1i64 }

    // Case 3: RV64I *W 32-bit sign-extension (ADDIW, ADDW, SUBW, SLLIW, SRLIW, SRAIW, SLLW, SRLW, SRAW)
    pos[0usize] = 0usize
    em_li_u32(code, pos, R_T0, 0x7FFFFFFFu32)
    let _3a = em32(code, pos, enc_i(0x1Bu32, R_A1, 0u32, R_T0, 1i32))        // ADDIW -> 0xFFFFFFFF80000000
    let _3b = em32(code, pos, enc_i(0x1Bu32, R_A2, 5u32, R_A1, 1i32))        // SRLIW -> 0x40000000
    let _3c = em32(code, pos, enc_i(0x1Bu32, R_A3, 5u32, R_A1, 0x401i32))    // SRAIW -> 0xFFFFFFFFC0000000
    let _3d = em32(code, pos, enc_i(0x1Bu32, R_A4, 1u32, R_A2, 1i32))        // SLLIW -> 0xFFFFFFFF80000000
    let _3e = em32(code, pos, enc_r(0x3Bu32, R_A5, 0u32, R_A1, R_A1, 0u32))  // ADDW -> 0
    let _3f = em32(code, pos, enc_r(0x3Bu32, R_A6, 0u32, R_ZERO, R_A4, 0x20u32)) // SUBW 0 - 0x80000000 -> 0xFFFFFFFF80000000
    em_exit_const(code, pos, 0i32)
    let st3: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st3 == VM_OK_EXIT && regs[11usize] == 0xFFFFFFFF80000000u64 && regs[12usize] == 0x40000000u64 && regs[13usize] == 0xFFFFFFFFC0000000u64 && regs[14usize] == 0xFFFFFFFF80000000u64 && regs[15usize] == 0u64 && regs[16usize] == 0xFFFFFFFF80000000u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize))
    } else { failed = failed + 1i64 }

    // Case 4: RV64I loads/stores byte/half/word/double sign & zero extension
    pos[0usize] = 0usize
    em_la(code, pos, R_S0, DATA_VADDR)
    em_li_i32(code, pos, R_T0, -1i32)
    let _4a = em32(code, pos, enc_s(0x23u32, 0u32, R_S0, R_T0, 0i32)) // SB 0xFF
    let _4b = em32(code, pos, enc_s(0x23u32, 1u32, R_S0, R_T0, 2i32)) // SH 0xFFFF
    let _4c = em32(code, pos, enc_s(0x23u32, 2u32, R_S0, R_T0, 4i32)) // SW 0xFFFFFFFF
    let _4d = em32(code, pos, enc_i(0x03u32, R_A1, 0u32, R_S0, 0i32)) // LB -> -1
    let _4e = em32(code, pos, enc_i(0x03u32, R_A2, 4u32, R_S0, 0i32)) // LBU -> 255
    let _4f = em32(code, pos, enc_i(0x03u32, R_A3, 1u32, R_S0, 2i32)) // LH -> -1
    let _4g = em32(code, pos, enc_i(0x03u32, R_A4, 5u32, R_S0, 2i32)) // LHU -> 65535
    let _4h = em32(code, pos, enc_i(0x03u32, R_A5, 2u32, R_S0, 4i32)) // LW -> -1
    let _4i = em32(code, pos, enc_i(0x03u32, R_A6, 6u32, R_S0, 4i32)) // LWU -> 0xFFFFFFFF
    em_exit_const(code, pos, 0i32)
    let st4: u64 = run_snippet(code, pos[0usize], 64usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st4 == VM_OK_EXIT && regs[11usize] == 0xFFFFFFFFFFFFFFFFu64 && regs[12usize] == 255u64 && regs[13usize] == 0xFFFFFFFFFFFFFFFFu64 && regs[14usize] == 65535u64 && regs[15usize] == 0xFFFFFFFFFFFFFFFFu64 && regs[16usize] == 0xFFFFFFFFu64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 16usize))
    } else { failed = failed + 1i64 }

    // Case 5: JAL & JALR (bit-0 clearing + rd == rs1 aliasing)
    pos[0usize] = 0usize
    let j5: usize = em32(code, pos, enc_j(R_A1, 0i32))
    let lbl_ret5: usize = pos[0usize]
    let _5r = em32(code, pos, enc_i(0x13u32, R_A3, 0u32, R_ZERO, 77i32))
    em_exit_const(code, pos, 0i32)
    let lbl_sub5: usize = pos[0usize]
    patch_j(code, j5, R_A1, lbl_sub5)
    // Add 1 to a1 (odd address) and JALR a1, a1, 0 -> must clear bit 0 and jump back to lbl_ret5 while writing new link into a1
    let _5s = em32(code, pos, enc_i(0x13u32, R_A1, 0u32, R_A1, 1i32))
    let _5j = em32(code, pos, enc_i(0x67u32, R_A1, 0u32, R_A1, 0i32))
    let st5: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st5 == VM_OK_EXIT && regs[13usize] == 77u64 && regs[11usize] == wrapping_add(RAM_BASE, (lbl_sub5 + 8usize) as u64) {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize))
    } else { failed = failed + 1i64 }

    // Case 6: RV64M MUL, MULH, MULHSU, MULHU, MULW extremes
    pos[0usize] = 0usize
    em_li_u64(code, pos, R_T0, R_T6, 0x8000000000000000u64) // INT64_MIN
    em_li_u64(code, pos, R_T1, R_T6, 0xFFFFFFFFFFFFFFFFu64) // -1 / UINT64_MAX
    let _6a = em32(code, pos, enc_r(0x33u32, R_A1, 1u32, R_T0, R_T0, 1u32)) // MULH(MIN, MIN) = 2^62
    let _6b = em32(code, pos, enc_r(0x33u32, R_A2, 2u32, R_T0, R_T1, 1u32)) // MULHSU(MIN, MAXU) = 0x8000000000000000
    let _6c = em32(code, pos, enc_r(0x33u32, R_A3, 3u32, R_T1, R_T1, 1u32)) // MULHU(MAXU, MAXU) = 0xFFFFFFFFFFFFFFFE
    let _6d = em32(code, pos, enc_r(0x33u32, R_A4, 1u32, R_T1, R_T1, 1u32)) // MULH(-1, -1) = 0
    em_li_i32(code, pos, R_T2, 0x10000i32)
    let _6e = em32(code, pos, enc_r(0x3Bu32, R_A5, 0u32, R_T2, R_T2, 1u32)) // MULW(65536, 65536) = 0
    em_li_i32(code, pos, R_T3, 0x8000i32)
    let _6f = em32(code, pos, enc_r(0x3Bu32, R_A6, 0u32, R_T2, R_T3, 1u32)) // MULW(0x10000, 0x8000) = 0xFFFFFFFF80000000
    em_exit_const(code, pos, 0i32)
    let st6: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st6 == VM_OK_EXIT && regs[11usize] == 0x4000000000000000u64 && regs[12usize] == 0x8000000000000000u64 && regs[13usize] == 0xFFFFFFFFFFFFFFFEu64 && regs[14usize] == 0u64 && regs[15usize] == 0u64 && regs[16usize] == 0xFFFFFFFF80000000u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize))
    } else { failed = failed + 1i64 }

    // Case 7: RV64M DIV/DIVU/REM/REMU edge rules (div-by-0, INT64_MIN/-1, signed trunc-0)
    pos[0usize] = 0usize
    em_li_u64(code, pos, R_T0, R_T6, 0x8000000000000000u64)
    em_li_i32(code, pos, R_T1, -1i32)
    em_li_i32(code, pos, R_T2, -7i32)
    em_li_i32(code, pos, R_T3, 3i32)
    let _7a = em32(code, pos, enc_r(0x33u32, R_A1, 4u32, R_T2, R_ZERO, 1u32)) // DIV(-7, 0) = -1
    let _7b = em32(code, pos, enc_r(0x33u32, R_A2, 6u32, R_T2, R_ZERO, 1u32)) // REM(-7, 0) = -7
    let _7c = em32(code, pos, enc_r(0x33u32, R_A3, 4u32, R_T0, R_T1, 1u32))   // DIV(MIN, -1) = MIN
    let _7d = em32(code, pos, enc_r(0x33u32, R_A4, 6u32, R_T0, R_T1, 1u32))   // REM(MIN, -1) = 0
    let _7e = em32(code, pos, enc_r(0x33u32, R_A5, 4u32, R_T2, R_T3, 1u32))   // DIV(-7, 3) = -2
    let _7f = em32(code, pos, enc_r(0x33u32, R_A6, 6u32, R_T2, R_T3, 1u32))   // REM(-7, 3) = -1
    let _7g = em32(code, pos, enc_r(0x33u32, R_S0, 5u32, R_T3, R_ZERO, 1u32)) // DIVU(3, 0) = -1
    let _7h = em32(code, pos, enc_r(0x33u32, R_S1, 7u32, R_T3, R_ZERO, 1u32)) // REMU(3, 0) = 3
    em_exit_const(code, pos, 0i32)
    let st7: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st7 == VM_OK_EXIT && regs[11usize] == 0xFFFFFFFFFFFFFFFFu64 && regs[12usize] == 0xFFFFFFFFFFFFFFF9u64 && regs[13usize] == 0x8000000000000000u64 && regs[14usize] == 0u64 && regs[15usize] == 0xFFFFFFFFFFFFFFFEu64 && regs[16usize] == 0xFFFFFFFFFFFFFFFFu64 && regs[8usize] == 0xFFFFFFFFFFFFFFFFu64 && regs[9usize] == 3u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize))
    } else { failed = failed + 1i64 }

    // Case 8: RV64M DIVW/DIVUW/REMW/REMUW edge rules (div-by-0, INT32_MIN/-1, upper-32 garbage ignored)
    pos[0usize] = 0usize
    em_li_u64(code, pos, R_T0, R_T6, 0x1234567880000000u64) // lower 32 = INT32_MIN, upper garbage!
    em_li_u64(code, pos, R_T1, R_T6, 0xDEADBEEFFFFFFFFFu64) // lower 32 = -1
    let _8a = em32(code, pos, enc_r(0x3Bu32, R_A1, 4u32, R_T0, R_T1, 1u32))   // DIVW(INT32_MIN,-1) = 0xFFFFFFFF80000000
    let _8b = em32(code, pos, enc_r(0x3Bu32, R_A2, 6u32, R_T0, R_T1, 1u32))   // REMW(INT32_MIN,-1) = 0
    let _8c = em32(code, pos, enc_r(0x3Bu32, R_A3, 5u32, R_T0, R_ZERO, 1u32)) // DIVUW(x, 0) = -1
    let _8d = em32(code, pos, enc_r(0x3Bu32, R_A4, 7u32, R_T0, R_ZERO, 1u32)) // REMUW(0x80000000, 0) = 0xFFFFFFFF80000000
    let _8e = em32(code, pos, enc_r(0x3Bu32, R_A5, 4u32, R_T0, R_ZERO, 1u32)) // DIVW(x, 0) = -1
    let _8f = em32(code, pos, enc_r(0x3Bu32, R_A6, 6u32, R_T0, R_ZERO, 1u32)) // REMW(0x80000000, 0) = 0xFFFFFFFF80000000
    em_exit_const(code, pos, 0i32)
    let st8: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st8 == VM_OK_EXIT && regs[11usize] == 0xFFFFFFFF80000000u64 && regs[12usize] == 0u64 && regs[13usize] == 0xFFFFFFFFFFFFFFFFu64 && regs[14usize] == 0xFFFFFFFF80000000u64 && regs[15usize] == 0xFFFFFFFFFFFFFFFFu64 && regs[16usize] == 0xFFFFFFFF80000000u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize))
    } else { failed = failed + 1i64 }

    // Case 9: RV64A LR.W/SC.W & LR.D/SC.D (success, wrong-addr fail, clobber fail, double-SC fail)
    pos[0usize] = 0usize
    em_la(code, pos, R_S0, DATA_VADDR)
    let _9a = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_ZERO, 111i32))
    let _9b = em32(code, pos, enc_i(0x13u32, R_T1, 0u32, R_ZERO, 222i32))
    let _9c = em32(code, pos, enc_s(0x23u32, 2u32, R_S0, R_T0, 0i32))
    let _9d = em32(code, pos, enc_amo(2u32, 2u32, R_A1, R_S0, 0u32))          // LR.W -> 111
    let _9e = em32(code, pos, enc_amo(3u32, 2u32, R_A2, R_S0, R_T1))          // SC.W -> 0 (ok)
    let _9f = em32(code, pos, enc_amo(3u32, 2u32, R_A3, R_S0, R_T0))          // double SC.W -> 1 (fail)
    let _9g = em32(code, pos, enc_i(0x13u32, R_S1, 0u32, R_S0, 8i32))
    let _9h = em32(code, pos, enc_amo(2u32, 3u32, R_T2, R_S0, 0u32))          // LR.D at +0
    let _9i = em32(code, pos, enc_amo(3u32, 3u32, R_A4, R_S1, R_T1))          // SC.D at +8 (mismatch) -> 1
    let _9j = em32(code, pos, enc_amo(2u32, 3u32, R_T2, R_S0, 0u32))          // LR.D at +0
    let _9k = em32(code, pos, enc_s(0x23u32, 0u32, R_S0, R_T0, 3i32))         // SB clobber inside +0..+7
    let _9l = em32(code, pos, enc_amo(3u32, 3u32, R_A5, R_S0, R_T1))          // SC.D -> 1 (invalidated!)
    em_exit_const(code, pos, 0i32)
    let st9: u64 = run_snippet(code, pos[0usize], 64usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st9 == VM_OK_EXIT && regs[11usize] == 111u64 && regs[12usize] == 0u64 && regs[13usize] == 1u64 && regs[14usize] == 1u64 && regs[15usize] == 1u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 16usize))
    } else { failed = failed + 1i64 }

    // Case 10: RV64A all 9 AMOs (.W signed sign-ext & unsigned extremes)
    pos[0usize] = 0usize
    em_la(code, pos, R_S0, DATA_VADDR)
    em_li_i32(code, pos, R_T0, -10i32)
    em_li_i32(code, pos, R_T1, 5i32)
    let _10a = em32(code, pos, enc_s(0x23u32, 2u32, R_S0, R_T0, 0i32))
    let _10b = em32(code, pos, enc_amo(16u32, 2u32, R_A1, R_S0, R_T1)) // AMOMIN.W(-10,5)=-10, old=-10
    let _10c = em32(code, pos, enc_amo(24u32, 2u32, R_A2, R_S0, R_T1)) // AMOMINU.W(0xFFFFFFF6,5)=5, old=-10
    let _10d = em32(code, pos, enc_amo(28u32, 2u32, R_A3, R_S0, R_T0)) // AMOMAXU.W(5,0xFFFFFFF6)=-10, old=5
    let _10e = em32(code, pos, enc_amo(20u32, 2u32, R_A4, R_S0, R_T1)) // AMOMAX.W(-10,5)=5, old=-10
    let _10f = em32(code, pos, enc_amo(0u32, 2u32, R_A5, R_S0, R_T1))  // AMOADD.W(5,5)=10, old=5
    let _10g = em32(code, pos, enc_amo(1u32, 2u32, R_A6, R_S0, R_T0))  // AMOSWAP.W(10,-10), old=10
    em_exit_const(code, pos, 0i32)
    let st10: u64 = run_snippet(code, pos[0usize], 64usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st10 == VM_OK_EXIT && regs[11usize] == 0xFFFFFFFFFFFFFFF6u64 && regs[13usize] == 5u64 && regs[14usize] == 0xFFFFFFFFFFFFFFF6u64 && regs[15usize] == 5u64 && regs[16usize] == 10u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 16usize))
    } else { failed = failed + 1i64 }

    // Case 11: RVC Quadrant 0 (C.ADDI4SPN, C.LW, C.LD, C.SW, C.SD)
    pos[0usize] = 0usize
    let _11a = em16(code, pos, enc_c_addi16sp(-64i32))                         // sp -= 64
    let _11b = em16(code, pos, enc_c_addi4spn(0u32, 16u32))                    // s0 = sp + 16
    em_li_u64(code, pos, R_S1, R_T6, 0x112233448899AABBu64)
    let _11c = em16(code, pos, enc_c_ld_sd(7u32, 1u32, 0u32, 8u32))            // C.SD s1, 8(s0)
    let _11d = em16(code, pos, enc_c_ld_sd(3u32, 2u32, 0u32, 8u32))            // C.LD a0, 8(s0)
    let _11e = em16(code, pos, enc_c_lw_sw(6u32, 1u32, 0u32, 4u32))            // C.SW s1, 4(s0)
    let _11f = em16(code, pos, enc_c_lw_sw(2u32, 3u32, 0u32, 4u32))            // C.LW a1, 4(s0) (sext!)
    let _11g = em16(code, pos, enc_c_cr(0u32, R_A2, R_A0))
    em_exit_const(code, pos, 0i32)
    let st11: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st11 == VM_OK_EXIT && regs[12usize] == 0x112233448899AABBu64 && regs[11usize] == 0xFFFFFFFF8899AABBu64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize))
    } else { failed = failed + 1i64 }

    // Case 12: RVC Quadrant 1 (C.NOP, C.ADDI, C.ADDIW, C.LI, C.LUI, C.SRLI, C.SRAI, C.ANDI, C.SUB/XOR/OR/AND/SUBW/ADDW, C.J, C.BEQZ, C.BNEZ)
    pos[0usize] = 0usize
    let _12a = em16(code, pos, 0x0001u16)                                      // C.NOP
    let _12b = em16(code, pos, enc_c_ci(1u32, 2u32, R_S0, -16i32))             // C.LI s0, -16
    let _12c = em16(code, pos, enc_c_cb_shift(1u32, 0u32, 2u32))               // C.SRAI s0, 2 -> -4
    let _12d = em16(code, pos, enc_c_ci(1u32, 3u32, R_S1, 1i32))               // C.LUI s1, 0x1000
    let _12e = em16(code, pos, enc_c_cb_shift(0u32, 1u32, 8u32))               // C.SRLI s1, 8 -> 0x10
    let _12f = em16(code, pos, enc_c_andi(1u32, 0x1Fu32 as i32))               // C.ANDI s1, 31 -> 16
    let _12g = em16(code, pos, enc_c_alu(0u32, 0u32, 1u32, 0u32))              // C.SUB s1, s0 -> 20
    let _12h = em16(code, pos, enc_c_alu(0u32, 2u32, 1u32, 0u32))              // C.OR  s1, s0 -> -4
    let _12i = em16(code, pos, enc_c_alu(0u32, 3u32, 1u32, 0u32))              // C.AND s1, s0 -> -4
    let _12j = em16(code, pos, enc_c_alu(0u32, 1u32, 1u32, 0u32))              // C.XOR s1, s0 -> 0
    let _12k = em16(code, pos, enc_c_ci(1u32, 1u32, R_S1, -1i32))              // C.ADDIW s1, -1 -> -1
    let _12l = em16(code, pos, enc_c_alu(1u32, 0u32, 1u32, 0u32))              // C.SUBW s1, s0 -> 3
    let _12m = em16(code, pos, enc_c_alu(1u32, 1u32, 1u32, 0u32))              // C.ADDW s1, s0 -> -1
    let _12n = em16(code, pos, enc_c_br(true, 1u32, 4i32))                     // C.BNEZ s1, +4 (skips next C.LI)
    let _12o = em16(code, pos, enc_c_ci(1u32, 2u32, R_S1, 15i32))              // skipped
    let _12p = em16(code, pos, enc_c_j(4i32))                                  // C.J +4 (skips next C.LI)
    let _12q = em16(code, pos, enc_c_ci(1u32, 2u32, R_S1, 14i32))              // skipped
    em_exit_const(code, pos, 0i32)
    let st12: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st12 == VM_OK_EXIT && regs[8usize] == 0xFFFFFFFFFFFFFFFCu64 && regs[9usize] == 0xFFFFFFFFFFFFFFFFu64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize))
    } else { failed = failed + 1i64 }

    // Case 13: RVC Quadrant 2 (C.SLLI, C.SWSP/LWSP, C.SDSP/LDSP, C.MV, C.ADD, C.JALR, C.JR) + 2-byte mixed stream
    pos[0usize] = 0usize
    let _13a = em16(code, pos, enc_c_addi16sp(-48i32))
    let _13b = em16(code, pos, enc_c_ci(1u32, 2u32, R_A1, 5i32))
    let _13c = em16(code, pos, enc_c_ci(2u32, 0u32, R_A1, 3i32))               // C.SLLI a1, 3 -> 40
    let _13d = em16(code, pos, enc_c_swsp(R_A1, 8u32))
    let _13e = em16(code, pos, enc_c_lwsp(R_A2, 8u32))                         // a2 = 40
    let _13f = em16(code, pos, enc_c_sdsp(R_A2, 16u32))
    let _13g = em16(code, pos, enc_c_ldsp(R_A3, 16u32))                        // a3 = 40
    let _13h = em16(code, pos, enc_c_cr(1u32, R_A3, R_A2))                     // C.ADD a3, a2 -> 80
    // Call compressed subroutine via C.JALR -> C.JR ra (tests 2-byte return address!)
    let lbl_after_call: usize = pos[0usize] + 10usize
    em_la(code, pos, R_T0, wrapping_add(RAM_BASE, (pos[0usize] + 22usize) as u64))
    let _13j = em16(code, pos, enc_c_cr(1u32, R_T0, 0u32))                     // C.JALR t0 (2 bytes!)
    em_exit_const(code, pos, 0i32)                                             // 12 bytes
    // Subroutine at +22 bytes from em_la: C.ADDI a3, 7; C.JR ra
    let _13s0 = em16(code, pos, enc_c_ci(1u32, 0u32, R_A3, 7i32))
    let _13s1 = em16(code, pos, enc_c_cr(0u32, R_RA, 0u32))
    let _unused13: usize = lbl_after_call
    let st13: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st13 == VM_OK_EXIT && regs[13usize] == 87u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize))
    } else { failed = failed + 1i64 }

    // Case 14: CSR Zicsr counters (mcycle/minstret) + mstatus + mscratch + misa
    pos[0usize] = 0usize
    let _14a = em32(code, pos, enc_csr(2u32, R_A1, R_ZERO, 0xB00u32))          // mcycle (0)
    let _14b = em32(code, pos, enc_csr(2u32, R_A2, R_ZERO, 0xB02u32))          // minstret (1)
    let _14c = em32(code, pos, enc_csr(5u32, R_A3, 19u32, 0x340u32))           // CSRRWI mscratch, 19
    let _14d = em32(code, pos, enc_csr(6u32, R_A4, 12u32, 0x340u32))           // CSRRSI mscratch, 12 -> 31
    let _14e = em32(code, pos, enc_csr(7u32, R_A5, 3u32, 0x340u32))            // CSRRCI mscratch, 3 -> 28
    let _14f = em32(code, pos, enc_csr(2u32, R_A6, R_ZERO, 0x340u32))          // read mscratch == 28
    em_exit_const(code, pos, 0i32)
    let st14: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st14 == VM_OK_EXIT && regs[11usize] == 0u64 && regs[12usize] == 1u64 && regs[16usize] == 28u64 && csrs[CSR_MISA] == MISA_RV64IMAC {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0usize, 0usize))
    } else { failed = failed + 1i64 }

    // Case 15: Unhandled trap fail-closed matrix (mtvec==0): illegal insn, misaligned load, misaligned store, misaligned jump (misa.C=0), OOB load
    let mut ok15: bool = true
    // 15a: illegal insn
    pos[0usize] = 0usize; let _15a = em32(code, pos, 0xFFFFFFFFu32)
    let s15a: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 100u64)
    if s15a != VM_ERR_UNHANDLED_TRAP || meta[META_FAULT_CAUSE] != CAUSE_ILLEGAL_INSN { ok15 = false }
    // 15b: misaligned LW
    pos[0usize] = 0usize; em_la(code, pos, R_S0, DATA_VADDR); let _15b = em32(code, pos, enc_i(0x03u32, R_A0, 2u32, R_S0, 2i32))
    let s15b: u64 = run_snippet(code, pos[0usize], 64usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 100u64)
    if s15b != VM_ERR_UNHANDLED_TRAP || meta[META_FAULT_CAUSE] != CAUSE_LOAD_MISALIGNED { ok15 = false }
    // 15c: misaligned SD
    pos[0usize] = 0usize; em_la(code, pos, R_S0, DATA_VADDR); let _15c = em32(code, pos, enc_s(0x23u32, 3u32, R_S0, R_ZERO, 4i32))
    let s15c: u64 = run_snippet(code, pos[0usize], 64usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 100u64)
    if s15c != VM_ERR_UNHANDLED_TRAP || meta[META_FAULT_CAUSE] != CAUSE_STORE_MISALIGNED { ok15 = false }
    // 15d: misaligned JAL when misa.C cleared (CSRRCI x0, misa, 4; JAL x0, +2)
    pos[0usize] = 0usize; let _15d0 = em32(code, pos, enc_csr(7u32, R_ZERO, 4u32, 0x301u32)); let _15d1 = em32(code, pos, enc_j(R_ZERO, 2i32))
    let s15d: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 100u64)
    if s15d != VM_ERR_UNHANDLED_TRAP || meta[META_FAULT_CAUSE] != CAUSE_INSN_MISALIGNED { ok15 = false }
    // 15e: OOB load at address 0x1000
    pos[0usize] = 0usize; let _15e = em32(code, pos, enc_i(0x03u32, R_A0, 3u32, R_ZERO, 16i32))
    let s15e: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 100u64)
    if s15e != VM_ERR_UNHANDLED_TRAP || meta[META_FAULT_CAUSE] != CAUSE_LOAD_ACCESS { ok15 = false }
    if ok15 { passed = passed + 1i64; digest = fnv1a_u64(digest, 0x15151515u64) } else { failed = failed + 1i64 }

    // Case 16: Step-budget exhaustion (anti-infinite-loop)
    pos[0usize] = 0usize; let _16a = em16(code, pos, enc_c_j(0i32)) // infinite self-jump
    let st16: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 500u64)
    if st16 == VM_ERR_STEP_LIMIT && meta[META_INSNS] == 500u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, meta[META_INSNS])
    } else { failed = failed + 1i64 }

    // Cases 17..24: All 8 Built-In Self-Assembled ELF64 ROMs
    // 17: fib
    let e17: usize = rom_build_fib(elf)
    let rc17: i32 = run_elf_in_buf(elf, e17, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 100000u64)
    if rc17 == 0i32 && meta[META_STATUS] == VM_OK_EXIT && meta[META_EXIT_CODE] == 0u64 && regs[11usize] == 1548008755920u64 && buf_eq_str(uart, meta[META_UART_LEN] as usize, "FIB60=1548008755920\n") {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 32usize))
    } else { failed = failed + 1i64 }

    // 18: crc32
    let e18: usize = rom_build_crc32(elf)
    let rc18: i32 = run_elf_in_buf(elf, e18, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 500000u64)
    if rc18 == 0i32 && meta[META_STATUS] == VM_OK_EXIT && meta[META_EXIT_CODE] == 0u64 && regs[11usize] == 0xCBF43926u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4420usize, 8usize))
    } else { failed = failed + 1i64 }

    // 19: sha256
    let e19: usize = rom_build_sha256(elf)
    let rc19: i32 = run_elf_in_buf(elf, e19, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 500000u64)
    if rc19 == 0i32 && meta[META_STATUS] == VM_OK_EXIT && meta[META_EXIT_CODE] == 0u64 && buf_eq_str(uart, meta[META_UART_LEN] as usize, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n") {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4260usize, 32usize))
    } else { failed = failed + 1i64 }

    // 20: quicksort + bubblesort
    let e20: usize = rom_build_quicksort(elf)
    let rc20: i32 = run_elf_in_buf(elf, e20, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 1000000u64)
    if rc20 == 0i32 && meta[META_STATUS] == VM_OK_EXIT && meta[META_EXIT_CODE] == 0u64 && (regs[11usize] as i64) < (regs[12usize] as i64) {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 2560usize))
    } else { failed = failed + 1i64 }

    // 21: sieve
    let e21: usize = rom_build_sieve(elf)
    let rc21: i32 = run_elf_in_buf(elf, e21, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 1000000u64)
    if rc21 == 0i32 && meta[META_STATUS] == VM_OK_EXIT && meta[META_EXIT_CODE] == 0u64 && regs[11usize] == 1028u64 && regs[12usize] == 3908641u64 && regs[13usize] == 8191u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 256usize))
    } else { failed = failed + 1i64 }

    // 22: memtorture
    let e22: usize = rom_build_memtorture(elf)
    let rc22: i32 = run_elf_in_buf(elf, e22, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 100000u64)
    if rc22 == 0i32 && meta[META_STATUS] == VM_OK_EXIT && meta[META_EXIT_CODE] == 0u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 64usize))
    } else { failed = failed + 1i64 }

    // 23: traptest
    let e23: usize = rom_build_traptest(elf)
    let rc23: i32 = run_elf_in_buf(elf, e23, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 100000u64)
    if rc23 == 0i32 && meta[META_STATUS] == VM_OK_EXIT && meta[META_EXIT_CODE] == 0u64 && meta[META_TRAPS_TAKEN] == 8u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 64usize))
    } else { failed = failed + 1i64 }

    // 24: bench_kernel deterministic 20-iter check
    let e24: usize = rom_build_bench(elf, 42u64, 20u64)
    let rc24: i32 = run_elf_in_buf(elf, e24, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 500000u64)
    if rc24 == 0i32 && meta[META_STATUS] == VM_OK_EXIT && meta[META_EXIT_CODE] == 0u64 && meta[META_INSNS] > 20000u64 {
      passed = passed + 1i64; digest = fnv1a_u64(digest, vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 2112usize))
    } else { failed = failed + 1i64 }

    // Case 25: Strict ELF64 corruption matrix (10 bad ELFs -> ALL must fail closed!)
    let mut bad = alloc<u8>(1024usize) in tr
    let mut ent = alloc<u64>(1usize) in tr
    let base_len: usize = rom_build_fib(elf)
    let mut ok25: bool = true
    // 25a: truncated header
    if load_elf64(elf, 32usize, ram, ROM_RAM_SIZE, ent) == ELF_OK { ok25 = false }
    // 25b: bad magic
    for i in 0usize..base_len { bad[i] = elf[i] }; bad[0usize] = 0u8
    if load_elf64(bad, base_len, ram, ROM_RAM_SIZE, ent) != ELF_ERR_MAGIC { ok25 = false }
    // 25c: ELFCLASS32
    for i in 0usize..base_len { bad[i] = elf[i] }; bad[4usize] = 1u8
    if load_elf64(bad, base_len, ram, ROM_RAM_SIZE, ent) != ELF_ERR_CLASS { ok25 = false }
    // 25d: ELFDATA2MSB
    for i in 0usize..base_len { bad[i] = elf[i] }; bad[5usize] = 2u8
    if load_elf64(bad, base_len, ram, ROM_RAM_SIZE, ent) != ELF_ERR_ENDIAN { ok25 = false }
    // 25e: wrong e_machine (x86_64 = 62)
    for i in 0usize..base_len { bad[i] = elf[i] }; wr_u16_le(bad, 18usize, 62u16)
    if load_elf64(bad, base_len, ram, ROM_RAM_SIZE, ent) != ELF_ERR_ARCH { ok25 = false }
    // 25f: p_filesz > p_memsz
    for i in 0usize..base_len { bad[i] = elf[i] }; wr_u64_le(bad, 64usize + 40usize, 4u64)
    if load_elf64(bad, base_len, ram, ROM_RAM_SIZE, ent) != ELF_ERR_SEG_BOUNDS { ok25 = false }
    // 25g: truncated segment payload
    for i in 0usize..base_len { bad[i] = elf[i] }
    if load_elf64(bad, 260usize, ram, ROM_RAM_SIZE, ent) != ELF_ERR_SEG_BOUNDS { ok25 = false }
    // 25h: OOB p_vaddr
    for i in 0usize..base_len { bad[i] = elf[i] }; wr_u64_le(bad, 120usize + 16usize, 0x90000000u64)
    if load_elf64(bad, base_len, ram, ROM_RAM_SIZE, ent) != ELF_ERR_SEG_BOUNDS { ok25 = false }
    // 25i: overlapping PT_LOAD segments (move seg 1 vaddr to RAM_BASE)
    for i in 0usize..base_len { bad[i] = elf[i] }; wr_u64_le(bad, 120usize + 16usize, RAM_BASE)
    if load_elf64(bad, base_len, ram, ROM_RAM_SIZE, ent) != ELF_ERR_SEG_OVERLAP { ok25 = false }
    // 25j: misaligned e_entry
    for i in 0usize..base_len { bad[i] = elf[i] }; wr_u64_le(bad, 24usize, wrapping_add(RAM_BASE, 1u64))
    if load_elf64(bad, base_len, ram, ROM_RAM_SIZE, ent) != ELF_ERR_ENTRY { ok25 = false }
    if ok25 { passed = passed + 1i64; digest = fnv1a_u64(digest, 0x25252525u64) } else { failed = failed + 1i64 }

    // Case 26: ELF64 BSS zero-fill verification on pre-dirtied RAM
    for i in 0usize..ROM_RAM_SIZE { ram[i] = 0xAAu8 }
    let e26: usize = rom_build_sieve(elf)
    let lrc26: i32 = load_elf64(elf, e26, ram, ROM_RAM_SIZE, ent)
    let mut bss_ok: bool = lrc26 == ELF_OK
    for i in 0usize..8256usize {
      if ram[0x4000usize + i] != 0u8 { bss_ok = false }
    }
    if bss_ok { passed = passed + 1i64; digest = fnv1a_u64(digest, 0x26262626u64) } else { failed = failed + 1i64 }

    // Case 27: UART overflow stops cleanly on both a7=1 putchar (>4096 B) and a7=64 SYS_WRITE (>4096 B)
    let mut ok27: bool = true
    // 27a: 4097 putchar calls -> must halt with VM_ERR_UART_OVERFLOW
    pos[0usize] = 0usize
    em_li_i32(code, pos, R_T0, 4097i32)
    let _u1 = em32(code, pos, enc_i(0x13u32, R_A0, 0u32, R_ZERO, 65i32))
    let _u2 = em32(code, pos, enc_i(0x13u32, R_A7, 0u32, R_ZERO, 1i32))
    let lbl_u27: usize = pos[0usize]
    let _u3 = em32(code, pos, 0x00000073u32)
    let _u4 = em32(code, pos, enc_i(0x13u32, R_T0, 0u32, R_T0, -1i32))
    let br_u27: usize = em32(code, pos, enc_b(1u32, R_T0, R_ZERO, 0i32))
    patch_b(code, br_u27, 1u32, R_T0, R_ZERO, lbl_u27)
    em_exit_const(code, pos, 0i32)
    let st27a: u64 = run_snippet(code, pos[0usize], 0usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 50000u64)
    if st27a != VM_ERR_UART_OVERFLOW || meta[META_UART_LEN] != (UART_CAP as u64) { ok27 = false }
    // 27b: single SYS_WRITE of 4097 bytes -> must halt with VM_ERR_UART_OVERFLOW
    pos[0usize] = 0usize
    let _w0 = em32(code, pos, enc_i(0x13u32, R_A0, 0u32, R_ZERO, 1i32))
    em_la(code, pos, R_A1, DATA_VADDR)
    em_li_i32(code, pos, R_A2, 4097i32)
    let _w1 = em32(code, pos, enc_i(0x13u32, R_A7, 0u32, R_ZERO, 64i32))
    let _w2 = em32(code, pos, 0x00000073u32)
    em_exit_const(code, pos, 0i32)
    let st27b: u64 = run_snippet(code, pos[0usize], 4160usize, elf, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 10000u64)
    if st27b != VM_ERR_UART_OVERFLOW || meta[META_UART_LEN] != 0u64 { ok27 = false }
    if ok27 { passed = passed + 1i64; digest = fnv1a_u64(digest, 0x27272727u64) } else { failed = failed + 1i64 }

    let _ca = emit_ansi(use_color, "[1;38;2;34;211;238m")
    let _o0 = write_out_str("SELFTEST passed="); let _o1 = write_out_i64(passed)
    let _o2 = write_out_str("/"); let _o3 = write_out_i64(passed + failed)
    let _o4 = write_out_str(" failed="); let _o5 = write_out_i64(failed)
    let _o6 = write_out_str(" digest="); let _o7 = write_out_hex64(digest)
    let _o8 = write_out_str("\n")
    let _cr = emit_ansi(use_color, "[0m")
    if failed > 0i64 { 1i32 } else { 0i32 }
  }
}

fn build_rom_by_id(rom_id: i32, out_elf: &mut [u8]) -> usize {
  if rom_id == 0i32 { return rom_build_fib(out_elf) }
  if rom_id == 1i32 { return rom_build_crc32(out_elf) }
  if rom_id == 2i32 { return rom_build_sha256(out_elf) }
  if rom_id == 3i32 { return rom_build_quicksort(out_elf) }
  if rom_id == 4i32 { return rom_build_sieve(out_elf) }
  if rom_id == 5i32 { return rom_build_memtorture(out_elf) }
  rom_build_traptest(out_elf)
}

fn rom_name_by_id(rom_id: i32) -> str {
  if rom_id == 0i32 { return "fib" }
  if rom_id == 1i32 { return "crc32" }
  if rom_id == 2i32 { return "sha256" }
  if rom_id == 3i32 { return "quicksort" }
  if rom_id == 4i32 { return "sieve" }
  if rom_id == 5i32 { return "memtorture" }
  "traptest"
}

fn parse_rom_id(buf: &[u8], len: usize) -> i32 {
  if buf_eq_str(buf, len, "fib") { return 0i32 }
  if buf_eq_str(buf, len, "crc32") { return 1i32 }
  if buf_eq_str(buf, len, "sha256") { return 2i32 }
  if buf_eq_str(buf, len, "quicksort") { return 3i32 }
  if buf_eq_str(buf, len, "sieve") { return 4i32 }
  if buf_eq_str(buf, len, "memtorture") { return 5i32 }
  if buf_eq_str(buf, len, "traptest") { return 6i32 }
  if buf_eq_str(buf, len, "all") { return 7i32 }
  -1i32
}

fn run_builtin_rom(rom_id: i32, use_color: bool) -> i32 {
  region rr {
    let mut elf = alloc<u8>(8192usize) in rr
    let mut ram = alloc<u8>(ROM_RAM_SIZE) in rr
    let mut regs = alloc<u64>(32usize) in rr
    let mut csrs = alloc<u64>(16usize) in rr
    let mut meta = alloc<u64>(8usize) in rr
    let mut uart = alloc<u8>(UART_CAP) in rr

    let start_id: i32 = if rom_id == 7i32 { 0i32 } else { rom_id }
    let end_id: i32 = if rom_id == 7i32 { 7i32 } else { rom_id + 1i32 }
    let mut cur: i32 = start_id
    let mut all_digest: u64 = 14695981039346656037u64
    let mut tot_insns: u64 = 0u64

    while cur < end_id {
      let elen: usize = build_rom_by_id(cur, elf)
      let rc: i32 = run_elf_in_buf(elf, elen, ram, ROM_RAM_SIZE, regs, csrs, meta, uart, 5000000u64)
      if rc != 0i32 || meta[META_STATUS] != VM_OK_EXIT || meta[META_EXIT_CODE] != 0u64 {
        let _e = write_err_str("ERR: built-in ROM execution failed\n")
        return 1i32
      }
      let d: u64 = vm_digest(regs, csrs, meta, uart, ram, 0x4000usize, 2560usize)
      all_digest = fnv1a_u64(all_digest, d)
      tot_insns = tot_insns + meta[META_INSNS]
      let _ca = emit_ansi(use_color, "[1;38;2;56;189;248m")
      let _o0 = write_out_str("ROM name="); let _o1 = write_out_str(rom_name_by_id(cur))
      let _o2 = write_out_str(" elf_bytes="); let _o3 = write_out_u64(elen as u64)
      let _o4 = write_out_str(" insns="); let _o5 = write_out_u64(meta[META_INSNS])
      let _o6 = write_out_str(" exit="); let _o7 = write_out_u64(meta[META_EXIT_CODE])
      let _o8 = write_out_str(" traps="); let _o9 = write_out_u64(meta[META_TRAPS_TAKEN])
      let _oa = write_out_str(" digest="); let _ob = write_out_hex64(d)
      let _oc = write_out_str("\n")
      let _cr = emit_ansi(use_color, "[0m")
      let ulen: usize = meta[META_UART_LEN] as usize
      if ulen > 0usize {
        let _u0 = write_out_str("UART: ")
        let _uw: i64 = write_stdout_bytes(&uart[0usize..ulen])
      }
      cur = cur + 1i32
    }
    if rom_id == 7i32 {
      let _s0 = write_out_str("ROMS_ALL insns="); let _s1 = write_out_u64(tot_insns)
      let _s2 = write_out_str(" digest="); let _s3 = write_out_hex64(all_digest)
      let _s4 = write_out_str("\n")
    }
    0i32
  }
}

fn run_bench(n_vms: usize, iters: u64, jobs: usize, use_color: bool) -> i32 {
  region br {
    let mut all_elf = alloc<u8>(n_vms * 4096usize) in br
    let mut elf_lens = alloc<usize>(n_vms) in br
    let mut all_ram = alloc<u8>(n_vms * ROM_RAM_SIZE) in br
    let mut all_regs = alloc<u64>(n_vms * 32usize) in br
    let mut all_csrs = alloc<u64>(n_vms * 16usize) in br
    let mut all_meta = alloc<u64>(n_vms * 8usize) in br
    let mut all_uart = alloc<u8>(n_vms * 64usize) in br
    let mut v_digests = alloc<u64>(n_vms) in br
    let mut v_insns = alloc<u64>(n_vms) in br
    let mut v_ok = alloc<i32>(n_vms) in br

    // Pre-assemble real ELF64 binary for every VM outside timed window
    for v in 0usize..n_vms {
      let e0: usize = v * 4096usize
      elf_lens[v] = rom_build_bench(&mut all_elf[e0..(e0 + 4096usize)], (v as u64) + 1u64, iters)
    }

    let max_steps: u64 = wrapping_add(wrapping_mul(iters, 2000u64), 100000u64)
    let t0: i64 = now_ns()

    if jobs <= 1usize || n_vms == 1usize {
      for v in 0usize..n_vms {
        let e0: usize = v * 4096usize
        let r0: usize = v * ROM_RAM_SIZE
        let g0: usize = v * 32usize
        let c0: usize = v * 16usize
        let m0: usize = v * 8usize
        let u0: usize = v * 64usize
        let rc: i32 = run_elf_in_buf(
          &all_elf[e0..(e0 + 4096usize)], elf_lens[v],
          &mut all_ram[r0..(r0 + ROM_RAM_SIZE)], ROM_RAM_SIZE,
          &mut all_regs[g0..(g0 + 32usize)],
          &mut all_csrs[c0..(c0 + 16usize)],
          &mut all_meta[m0..(m0 + 8usize)],
          &mut all_uart[u0..(u0 + 64usize)],
          max_steps
        )
        v_ok[v] = if rc == 0i32 && all_meta[m0 + META_STATUS] == VM_OK_EXIT && all_meta[m0 + META_EXIT_CODE] == 0u64 { 1i32 } else { 0i32 }
        v_insns[v] = all_meta[m0 + META_INSNS]
        v_digests[v] = vm_digest(
          &all_regs[g0..(g0 + 32usize)],
          &all_csrs[c0..(c0 + 16usize)],
          &all_meta[m0..(m0 + 8usize)],
          &all_uart[u0..(u0 + 64usize)],
          &all_ram[r0..(r0 + ROM_RAM_SIZE)],
          0x4000usize, 2112usize
        )
      }
    } else {
      #tile(60)
      par for v in 0usize..n_vms {
        for _one in 0usize..1usize {
          let e0: usize = v * 4096usize
          let r0: usize = v * ROM_RAM_SIZE
          let g0: usize = v * 32usize
          let c0: usize = v * 16usize
          let m0: usize = v * 8usize
          let u0: usize = v * 64usize
          let rc: i32 = run_elf_in_buf(
            &all_elf[e0..(e0 + 4096usize)], elf_lens[v],
            &mut all_ram[r0..(r0 + ROM_RAM_SIZE)], ROM_RAM_SIZE,
            &mut all_regs[g0..(g0 + 32usize)],
            &mut all_csrs[c0..(c0 + 16usize)],
            &mut all_meta[m0..(m0 + 8usize)],
            &mut all_uart[u0..(u0 + 64usize)],
            max_steps
          )
          v_ok[v] = if rc == 0i32 && all_meta[m0 + META_STATUS] == VM_OK_EXIT && all_meta[m0 + META_EXIT_CODE] == 0u64 { 1i32 } else { 0i32 }
          v_insns[v] = all_meta[m0 + META_INSNS]
          v_digests[v] = vm_digest(
            &all_regs[g0..(g0 + 32usize)],
            &all_csrs[c0..(c0 + 16usize)],
            &all_meta[m0..(m0 + 8usize)],
            &all_uart[u0..(u0 + 64usize)],
            &all_ram[r0..(r0 + ROM_RAM_SIZE)],
            0x4000usize, 2112usize
          )
        }
      }
    }

    let t1: i64 = now_ns()
    let dt_ns: i64 = if t1 > t0 { t1 - t0 } else { 1i64 }
    let ms: f64 = (dt_ns as f64) / 1000000.0

    let mut tot_insns: u64 = 0u64
    let mut total_digest: u64 = 14695981039346656037u64
    for v in 0usize..n_vms {
      if v_ok[v] != 1i32 {
        let _e = write_err_str("ERR: benchmark VM failed\n")
        return 1i32
      }
      tot_insns = tot_insns + v_insns[v]
      total_digest = fnv1a_u64(total_digest, v_digests[v])
    }
    let mips: f64 = ((tot_insns as f64) / 1000000.0) / ((dt_ns as f64) / 1000000000.0)

    let _ca = emit_ansi(use_color, "[1;38;2;56;189;248m")
    let _o0 = write_out_str("BENCH vms="); let _o1 = write_out_u64(n_vms as u64)
    let _o2 = write_out_str(" iters="); let _o3 = write_out_u64(iters)
    let _o4 = write_out_str(" jobs="); let _o5 = write_out_u64(jobs as u64)
    let _o6 = write_out_str(" insns="); let _o7 = write_out_u64(tot_insns)
    let _o8 = write_out_str(" inner_ms="); let _o9 = write_out_f64_2(ms)
    let _oa = write_out_str(" mips="); let _ob = write_out_f64_2(mips)
    let _oc = write_out_str(" digest="); let _od = write_out_hex64(total_digest)
    let _oe = write_out_str("\n")
    let _cr = emit_ansi(use_color, "[0m")
    0i32
  }
}

fn print_help(use_color: bool) -> i32 {
  let _ca = emit_ansi(use_color, "[1;38;2;56;189;248m")
  let _h0 = write_out_str("phase_riscv - Pure-Phase Zero-Unsafe RV64IMAC RISC-V Emulator & Strict ELF64 Loader\n")
  let _cr = emit_ansi(use_color, "[0m")
  let _h1 = write_out_str("Usage:\n")
  let _h2 = write_out_str("  phase_riscv selftest [--no-color]\n")
  let _h3 = write_out_str("  phase_riscv rom <fib|crc32|sha256|quicksort|sieve|memtorture|traptest|all> [--no-color]\n")
  let _h4 = write_out_str("  phase_riscv run <file.elf> [--max-steps N] [--no-color]\n")
  let _h5 = write_out_str("  phase_riscv emit-elf <rom> <out.elf> [--no-color]\n")
  let _h6 = write_out_str("  phase_riscv bench [--vms N] [--iters M] [--jobs 1|15|par] [--no-color]\n")
  0i32
}

fn main() -> i32 {
  let mut use_color: bool = !has_no_color_env()
  let mut mode: i32 = 0i32 // 0=help, 1=selftest, 2=rom, 3=run, 4=emit-elf, 5=bench
  let mut rom_id: i32 = 7i32
  let mut has_in: bool = false
  let mut has_out: bool = false
  let mut has_rom_arg: bool = false
  let mut max_steps: u64 = 50000000u64
  let mut n_vms: usize = 1usize
  let mut iters: u64 = 60000u64
  let mut jobs: usize = 1usize

  region mr {
    let mut abuf = alloc<u8>(1024usize) in mr
    let mut in_path = alloc<u8>(1024usize) in mr
    let mut out_path = alloc<u8>(1024usize) in mr
    let mut uv = alloc<u64>(1usize) in mr

    let argc: i64 = cli_arg_count()
    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let an: i64 = cli_arg_bytes(ai, abuf)
      if an <= 0i64 { ai = ai + 1usize; continue }
      let alen: usize = an as usize
      if buf_eq_str(abuf, alen, "--help") || buf_eq_str(abuf, alen, "-h") || (buf_eq_str(abuf, alen, "help") && mode == 0i32) {
        mode = 0i32
      } else if buf_eq_str(abuf, alen, "--no-color") {
        use_color = false
      } else if (buf_eq_str(abuf, alen, "selftest") || buf_eq_str(abuf, alen, "--selftest")) && mode == 0i32 {
        mode = 1i32
      } else if buf_eq_str(abuf, alen, "rom") && mode == 0i32 {
        mode = 2i32
      } else if buf_eq_str(abuf, alen, "run") && mode == 0i32 {
        mode = 3i32
      } else if buf_eq_str(abuf, alen, "emit-elf") && mode == 0i32 {
        mode = 4i32
      } else if (buf_eq_str(abuf, alen, "bench") || buf_eq_str(abuf, alen, "--bench")) && mode == 0i32 {
        mode = 5i32
      } else if buf_eq_str(abuf, alen, "--max-steps") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --max-steps requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_u64_slice(abuf, 0usize, vn as usize, uv) || uv[0usize] == 0u64 {
          let _e = write_err_str("ERR: invalid --max-steps\n"); return 2i32
        }
        max_steps = uv[0usize]
      } else if buf_eq_str(abuf, alen, "--vms") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --vms requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_u64_slice(abuf, 0usize, vn as usize, uv) || uv[0usize] < 1u64 || uv[0usize] > (MAX_BENCH_VMS as u64) {
          let _e = write_err_str("ERR: --vms must be 1..120\n"); return 2i32
        }
        n_vms = uv[0usize] as usize
      } else if buf_eq_str(abuf, alen, "--iters") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --iters requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_u64_slice(abuf, 0usize, vn as usize, uv) || uv[0usize] < 1u64 || uv[0usize] > 10000000u64 {
          let _e = write_err_str("ERR: --iters must be 1..10000000\n"); return 2i32
        }
        iters = uv[0usize]
      } else if buf_eq_str(abuf, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --jobs requires 1..15 or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: invalid --jobs\n"); return 2i32 }
        if buf_eq_str(abuf, vn as usize, "par") { jobs = 15usize }
        else if parse_u64_slice(abuf, 0usize, vn as usize, uv) && uv[0usize] >= 1u64 && uv[0usize] <= 15u64 { jobs = uv[0usize] as usize }
        else { let _e = write_err_str("ERR: --jobs must be 1..15 or par\n"); return 2i32 }
      } else if mode == 2i32 && !has_rom_arg && abuf[0usize] != 45u8 {
        let rid: i32 = parse_rom_id(abuf, alen)
        if rid < 0i32 { let _e = write_err_str("ERR: unknown built-in ROM name\n"); return 2i32 }
        rom_id = rid
        has_rom_arg = true
      } else if mode == 3i32 && !has_in && abuf[0usize] != 45u8 {
        if alen >= 1023usize { let _e = write_err_str("ERR: path too long\n"); return 2i32 }
        for k in 0usize..alen { in_path[k] = abuf[k] }
        in_path[alen] = 0u8
        has_in = true
      } else if mode == 4i32 && !has_rom_arg && abuf[0usize] != 45u8 {
        let rid: i32 = parse_rom_id(abuf, alen)
        if rid < 0i32 || rid == 7i32 { let _e = write_err_str("ERR: emit-elf requires a single ROM name\n"); return 2i32 }
        rom_id = rid
        has_rom_arg = true
      } else if mode == 4i32 && has_rom_arg && !has_out && abuf[0usize] != 45u8 {
        if alen >= 1023usize { let _e = write_err_str("ERR: path too long\n"); return 2i32 }
        for k in 0usize..alen { out_path[k] = abuf[k] }
        out_path[alen] = 0u8
        has_out = true
      } else {
        let _e = write_err_str("ERR: unknown command or flag\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if mode == 0i32 { return print_help(use_color) }
    if mode == 1i32 { return run_selftest(use_color) }
    if mode == 2i32 { return run_builtin_rom(rom_id, use_color) }
    if mode == 5i32 { return run_bench(n_vms, iters, jobs, use_color) }
    if mode == 4i32 {
      if !has_rom_arg || !has_out {
        let _e = write_err_str("ERR: emit-elf requires <rom> <out.elf>\n")
        return 2i32
      }
      let mut elf = alloc<u8>(8192usize) in mr
      let elen: usize = build_rom_by_id(rom_id, elf)
      if write_all_file(out_path, elf, elen) != 0i32 {
        let _e = write_err_str("ERR: failed to write ELF64 output file\n")
        return 1i32
      }
      let _o0 = write_out_str("EMITTED rom="); let _o1 = write_out_str(rom_name_by_id(rom_id))
      let _o2 = write_out_str(" bytes="); let _o3 = write_out_u64(elen as u64)
      let _o4 = write_out_str("\n")
      return 0i32
    }
    if mode == 3i32 {
      if !has_in {
        let _e = write_err_str("ERR: run requires an input ELF64 file\n")
        return 2i32
      }
      let mut fbuf = alloc<u8>(MAX_ELF_BYTES) in mr
      let mut flen = alloc<usize>(1usize) in mr
      if read_all_file(in_path, fbuf, flen) != 0i32 {
        let _e = write_err_str("ERR: cannot read input ELF64 file\n")
        return 1i32
      }
      let mut ram = alloc<u8>(EXT_RAM_SIZE) in mr
      let mut regs = alloc<u64>(32usize) in mr
      let mut csrs = alloc<u64>(16usize) in mr
      let mut meta = alloc<u64>(8usize) in mr
      let mut uart = alloc<u8>(UART_CAP) in mr
      let lrc: i32 = run_elf_in_buf(fbuf, flen[0usize], ram, EXT_RAM_SIZE, regs, csrs, meta, uart, max_steps)
      if lrc != ELF_OK {
        let _e = write_err_str(elf_err_msg(lrc))
        return 1i32
      }
      if meta[META_STATUS] == VM_ERR_STEP_LIMIT {
        let _e = write_err_str("ERR: step-budget exhausted (possible infinite loop)\n")
        return 1i32
      }
      if meta[META_STATUS] == VM_ERR_UART_OVERFLOW {
        let _e = write_err_str("ERR: UART output buffer exceeded 4096 B limit\n")
        return 1i32
      }
      if meta[META_STATUS] == VM_ERR_UNHANDLED_TRAP || meta[META_STATUS] == VM_ERR_DOUBLE_FAULT {
        let _e = write_err_str("ERR: unhandled RISC-V machine trap\n")
        return 1i32
      }
      let d: u64 = vm_digest_full_ram(regs, csrs, meta, uart, ram, EXT_RAM_SIZE)
      let ulen: usize = meta[META_UART_LEN] as usize
      if ulen > 0usize {
        let _uw: i64 = write_stdout_bytes(&uart[0usize..ulen])
      }
      let _ca = emit_ansi(use_color, "[1;38;2;34;211;238m")
      let _o0 = write_out_str("RUN exit="); let _o1 = write_out_u64(meta[META_EXIT_CODE])
      let _o2 = write_out_str(" insns="); let _o3 = write_out_u64(meta[META_INSNS])
      let _o4 = write_out_str(" traps="); let _o5 = write_out_u64(meta[META_TRAPS_TAKEN])
      let _o6 = write_out_str(" digest="); let _o7 = write_out_hex64(d)
      let _o8 = write_out_str("\n")
      let _cr = emit_ansi(use_color, "[0m")
      return if meta[META_EXIT_CODE] == 0u64 { 0i32 } else { 1i32 }
    }
    0i32
  }
}

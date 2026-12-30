// phase_dwarf.ph - Pure-Phase Zero-Unsafe DWARF v5 Debugger, .debug_line VM,
// .debug_abbrev/.debug_info DIE Tree Reader & .eh_frame/.debug_frame CFI Stack Unwinder.
//
// Zero external libraries. Zero unsafe. Pure ASCII source.
// Links only /usr/lib/libSystem.B.dylib (POSIX I/O, getenv, strlen, GCD par for).

use std::env::env_is_nonempty;
use std::fs::{open_ro, lseek_fd, seek_set, seek_end, read_fd_range, close_fd};

use std::proc::proc_exit
fn dw_bundle_fail() -> usize {
  stderr_str("phase_dwarf: dwarf5 bundle buffer overflow\n")
  proc_exit(1i32)
  0usize
}

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_EMPTY: i32 = -2i32
const ERR_BAD_MAGIC: i32 = -3i32
const ERR_BAD_VERSION: i32 = -4i32
const ERR_TRUNCATED: i32 = -5i32
const ERR_LEB_OVERFLOW: i32 = -6i32
const ERR_BAD_ABBREV: i32 = -7i32
const ERR_BAD_FORM: i32 = -8i32
const ERR_LINE_OP: i32 = -9i32
const ERR_CFA_OP: i32 = -10i32
const ERR_CFA_STACK: i32 = -11i32
const ERR_BAD_CIE: i32 = -12i32
const ERR_NUL_STRING: i32 = -13i32
const ERR_CAP_OVERFLOW: i32 = -14i32
const ERR_NOT_FOUND: i32 = -15i32

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

// Section IDs in DW5B bundle / extracted table
const SEC_DEBUG_INFO: usize = 0usize
const SEC_DEBUG_ABBREV: usize = 1usize
const SEC_DEBUG_LINE: usize = 2usize
const SEC_DEBUG_STR: usize = 3usize
const SEC_EH_FRAME: usize = 4usize
const SEC_DEBUG_FRAME: usize = 5usize
const SEC_DEBUG_STR_OFFS: usize = 6usize
const SEC_DEBUG_ADDR: usize = 7usize
const SEC_DEBUG_LINE_STR: usize = 8usize
const NUM_SECS: usize = 9usize

// DWARF v5 Tags
const DW_TAG_FORMAL_PARAM: u64 = 5u64
const DW_TAG_COMPILE_UNIT: u64 = 17u64
const DW_TAG_INLINED_SUBROUTINE: u64 = 29u64
const DW_TAG_BASE_TYPE: u64 = 36u64
const DW_TAG_SUBPROGRAM: u64 = 46u64
const DW_TAG_VARIABLE: u64 = 52u64

// DWARF v5 Attributes
const DW_AT_NAME: u64 = 3u64
const DW_AT_STMT_LIST: u64 = 16u64
const DW_AT_LOW_PC: u64 = 17u64
const DW_AT_HIGH_PC: u64 = 18u64
const DW_AT_COMP_DIR: u64 = 27u64
const DW_AT_DECL_FILE: u64 = 58u64
const DW_AT_DECL_LINE: u64 = 59u64

// DWARF v5 Forms
const DW_FORM_ADDR: u64 = 1u64
const DW_FORM_BLOCK2: u64 = 3u64
const DW_FORM_BLOCK4: u64 = 4u64
const DW_FORM_DATA2: u64 = 5u64
const DW_FORM_DATA4: u64 = 6u64
const DW_FORM_DATA8: u64 = 7u64
const DW_FORM_STRING: u64 = 8u64
const DW_FORM_BLOCK: u64 = 9u64
const DW_FORM_BLOCK1: u64 = 10u64
const DW_FORM_DATA1: u64 = 11u64
const DW_FORM_FLAG: u64 = 12u64
const DW_FORM_SDATA: u64 = 13u64
const DW_FORM_STRP: u64 = 14u64
const DW_FORM_UDATA: u64 = 15u64
const DW_FORM_REF_ADDR: u64 = 16u64
const DW_FORM_REF1: u64 = 17u64
const DW_FORM_REF2: u64 = 18u64
const DW_FORM_REF4: u64 = 19u64
const DW_FORM_REF8: u64 = 20u64
const DW_FORM_REF_UDATA: u64 = 21u64
const DW_FORM_SEC_OFFSET: u64 = 23u64
const DW_FORM_EXPRLOC: u64 = 24u64
const DW_FORM_FLAG_PRESENT: u64 = 25u64
const DW_FORM_STRX: u64 = 26u64
const DW_FORM_ADDRX: u64 = 27u64
const DW_FORM_DATA16: u64 = 30u64
const DW_FORM_LINE_STRP: u64 = 31u64
const DW_FORM_IMPLICIT_CONST: u64 = 33u64
const DW_FORM_STRX1: u64 = 37u64
const DW_FORM_STRX2: u64 = 38u64
const DW_FORM_STRX4: u64 = 40u64
const DW_FORM_ADDRX1: u64 = 41u64
const DW_FORM_ADDRX2: u64 = 42u64
const DW_FORM_ADDRX4: u64 = 44u64

// DWARF v5 Line Content Types
const DW_LNCT_PATH: u64 = 1u64
const DW_LNCT_DIR_INDEX: u64 = 2u64

// DWARF v5 CFI Register Rule Kinds
const RULE_SAME: u8 = 0u8
const RULE_UNDEF: u8 = 1u8
const RULE_OFFSET: u8 = 2u8
const RULE_VAL_OFFSET: u8 = 3u8
const RULE_REGISTER: u8 = 4u8

const MAX_REGS: usize = 32usize
const MAX_CFA_STACK: usize = 16usize
const MAX_DIE_DEPTH: usize = 64usize

fn err_name(code: i32) -> str {
  if code == OK { return "OK" }
  if code == ERR_IO { return "ERR_IO" }
  if code == ERR_EMPTY { return "ERR_EMPTY" }
  if code == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if code == ERR_BAD_VERSION { return "ERR_BAD_VERSION" }
  if code == ERR_TRUNCATED { return "ERR_TRUNCATED" }
  if code == ERR_LEB_OVERFLOW { return "ERR_LEB_OVERFLOW" }
  if code == ERR_BAD_ABBREV { return "ERR_BAD_ABBREV" }
  if code == ERR_BAD_FORM { return "ERR_BAD_FORM" }
  if code == ERR_LINE_OP { return "ERR_LINE_OP" }
  if code == ERR_CFA_OP { return "ERR_CFA_OP" }
  if code == ERR_CFA_STACK { return "ERR_CFA_STACK" }
  if code == ERR_BAD_CIE { return "ERR_BAD_CIE" }
  if code == ERR_NUL_STRING { return "ERR_NUL_STRING" }
  if code == ERR_CAP_OVERFLOW { return "ERR_CAP_OVERFLOW" }
  if code == ERR_NOT_FOUND { return "ERR_NOT_FOUND" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level I/O, NO_COLOR, Formatting & Hashing
// ============================================================================

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn stdout_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len()
  region r {
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn stdout_bytes_slice(buf: &[u8], off: usize, len: usize) -> ()
  requires off <= buf.len() && len <= buf.len() - off
{
  if len == 0usize { return }
  let _w: i64 = write_stdout_bytes(&buf[off..(off + len)])
}

fn stdout_u64(v_in: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    if v_in == 0u64 {
      b[0usize] = 48u8
      let _w: i64 = write_stdout_bytes(&b[0usize..1usize])
      return
    }
    let mut v: u64 = v_in
    let mut n: usize = 0usize
    while v > 0u64 && n < 24usize {
      b[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut out = alloc<u8>(24usize) in r
    for i in 0usize..n { out[i] = b[n - 1usize - i] }
    let _w: i64 = write_stdout_bytes(&out[0usize..n])
  }
}

fn stdout_i64(v: i64) -> () {
  if v < 0i64 {
    stdout_str("-")
    let uv: u64 = (0u64 - (v as u64))
    stdout_u64(uv)
  } else {
    stdout_u64(v as u64)
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let mut i: usize = 0usize
    while i < 16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      let d: u8 = ((v >> sh) & 15u64) as u8
      b[i] = if d < 10u8 { 48u8 + d } else { 87u8 + d }
      i = i + 1usize
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_fixed3(val_x1000: u64) -> () {
  stdout_u64(val_x1000 / 1000u64)
  stdout_str(".")
  let frac: u64 = val_x1000 % 1000u64
  if frac < 100u64 { stdout_str("0") }
  if frac < 10u64 { stdout_str("0") }
  stdout_u64(frac)
}

fn fnv1a_mix_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  h = wrapping_mul(h ^ (v & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  h
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool
  requires len <= buf.len()
{
  let ln: usize = lit.len()
  if len != ln { return false }
  let mut i: usize = 0usize
  while i < ln {
    if buf[i] != str_byte(lit, i) { return false }
    i = i + 1usize
  }
  true
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, lit: str) -> bool
  requires off <= buf.len() && len <= buf.len() - off
{
  let ln: usize = lit.len()
  if len != ln { return false }
  let mut i: usize = 0usize
  while i < ln {
    if buf[off + i] != str_byte(lit, i) { return false }
    i = i + 1usize
  }
  true
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64
  requires len <= buf.len()
{
  if len == 0usize || len > 18usize { return -1i64 }
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < len {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    acc = acc * 10u64 + ((c - 48u8) as u64)
    i = i + 1usize
  }
  acc as i64
}

fn parse_hex_arg(buf: &[u8], len: usize, out_val: &mut [u64]) -> bool
  requires len <= buf.len() && out_val.len() >= 1usize
{
  if len == 0usize { return false }
  let mut s: usize = 0usize
  if len >= 2usize && buf[0usize] == 48u8 && (buf[1usize] == 120u8 || buf[1usize] == 88u8) {
    s = 2usize
  }
  if s >= len || (len - s) > 16usize { return false }
  let mut acc: u64 = 0u64
  let mut i: usize = s
  while i < len {
    let c: u8 = buf[i]
    let d: u64 = if c >= 48u8 && c <= 57u8 {
      (c - 48u8) as u64
    } else if c >= 97u8 && c <= 102u8 {
      (c - 87u8) as u64
    } else if c >= 65u8 && c <= 70u8 {
      (c - 55u8) as u64
    } else {
      return false
    }
    acc = (acc << 4u64) | d
    i = i + 1usize
  }
  out_val[0usize] = acc
  true
}

fn read_file_into(path_z: &[u8], out: &mut [u8], out_len: &mut [usize]) -> i32
  requires path_z.len() >= 1usize && out_len.len() >= 1usize
{
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 { plen = plen + 1usize }
  if plen == 0usize || plen == path_z.len() { return ERR_IO }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let usz: usize = sz as usize
  if usz > out.len() {
    let _c: i32 = close_fd(fd)
    return ERR_CAP_OVERFLOW
  }
  let mut got: usize = 0usize
  while got < usz && usz <= out.len() {
    let n: i64 = read_fd_range(fd, &mut out[got..usz], usz - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  out_len[0usize] = got
  OK
}

// ============================================================================
// 3. Little-Endian Readers & Overflow-Safe ULEB128 / SLEB128 Decoders
// ============================================================================

fn rd_u16(b: &[u8], p: usize) -> u16
  requires p + 2usize <= b.len()
{
  (b[p] as u16) | ((b[p + 1usize] as u16) << 8u16)
}

fn rd_u32(b: &[u8], p: usize) -> u32
  requires p + 4usize <= b.len()
{
  (b[p] as u32) | ((b[p + 1usize] as u32) << 8u32) | ((b[p + 2usize] as u32) << 16u32) | ((b[p + 3usize] as u32) << 24u32)
}

fn rd_u64(b: &[u8], p: usize) -> u64
  requires p + 8usize <= b.len()
{
  let lo: u64 = (b[p] as u64) | ((b[p + 1usize] as u64) << 8u64) | ((b[p + 2usize] as u64) << 16u64) | ((b[p + 3usize] as u64) << 24u64)
  let hi: u64 = (b[p + 4usize] as u64) | ((b[p + 5usize] as u64) << 8u64) | ((b[p + 6usize] as u64) << 16u64) | ((b[p + 7usize] as u64) << 24u64)
  lo | (hi << 32u64)
}

fn wr_u8(b: &mut [u8], p: usize, v: u8) -> usize
  requires p < b.len()
{
  b[p] = v
  p + 1usize
}

fn wr_u16(b: &mut [u8], p: usize, v: u16) -> ()
  requires p + 2usize <= b.len()
{
  b[p] = (v & 255u16) as u8
  b[p + 1usize] = ((v >> 8u16) & 255u16) as u8
}

fn wr_u32(b: &mut [u8], p: usize, v: u32) -> ()
  requires p + 4usize <= b.len()
{
  b[p] = (v & 255u32) as u8
  b[p + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[p + 2usize] = ((v >> 16u32) & 255u32) as u8
  b[p + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn wr_u64(b: &mut [u8], p: usize, v: u64) -> ()
  requires p + 8usize <= b.len()
{
  b[p] = (v & 255u64) as u8
  b[p + 1usize] = ((v >> 8u64) & 255u64) as u8
  b[p + 2usize] = ((v >> 16u64) & 255u64) as u8
  b[p + 3usize] = ((v >> 24u64) & 255u64) as u8
  b[p + 4usize] = ((v >> 32u64) & 255u64) as u8
  b[p + 5usize] = ((v >> 40u64) & 255u64) as u8
  b[p + 6usize] = ((v >> 48u64) & 255u64) as u8
  b[p + 7usize] = ((v >> 56u64) & 255u64) as u8
}

fn wr_uleb128(b: &mut [u8], p_in: usize, v_in: u64) -> usize
  requires p_in + 10usize <= b.len()
{
  let mut p: usize = p_in
  let mut v: u64 = v_in
  while p < b.len() {
    let mut byte: u8 = (v & 127u64) as u8
    v = v >> 7u64
    if v != 0u64 { byte = byte | 128u8 }
    b[p] = byte
    p = p + 1usize
    if v == 0u64 { break }
  }
  p
}

fn wr_sleb128(b: &mut [u8], p_in: usize, v_in: i64) -> usize
  requires p_in + 10usize <= b.len()
{
  let mut p: usize = p_in
  let mut v: i64 = v_in
  while p < b.len() {
    let mut byte: u8 = ((v as u64) & 127u64) as u8
    v = v >> 7i64
    let sign_bit: bool = (byte & 64u8) != 0u8
    let done: bool = (v == 0i64 && !sign_bit) || (v == -1i64 && sign_bit)
    if !done { byte = byte | 128u8 }
    b[p] = byte
    p = p + 1usize
    if done { break }
  }
  p
}

// Overflow-safe ULEB128 decoder with 1-byte fast path.
// Writes decoded value to out_val[0] and next offset to pos_io[0].
fn read_uleb128(buf: &[u8], end: usize, pos_io: &mut [usize], out_val: &mut [u64]) -> i32
  requires end <= buf.len() && pos_io.len() >= 1usize && out_val.len() >= 1usize
{
  let mut p: usize = pos_io[0usize]
  if p >= end { return ERR_TRUNCATED }
  let b0: u8 = buf[p]
  if b0 < 128u8 {
    out_val[0usize] = b0 as u64
    pos_io[0usize] = p + 1usize
    return OK
  }
  let mut res: u64 = (b0 & 127u8) as u64
  p = p + 1usize
  let mut shift: u64 = 7u64
  let mut cnt: usize = 1usize
  while p < end {
    let b: u8 = buf[p]
    p = p + 1usize
    cnt = cnt + 1usize
    if cnt == 10usize {
      // 10th byte can only hold bit 63 (0x00 or 0x01) with continuation bit 0
      if b > 1u8 { return ERR_LEB_OVERFLOW }
      res = res | ((b as u64) << 63u64)
      out_val[0usize] = res
      pos_io[0usize] = p
      return OK
    }
    res = res | (((b & 127u8) as u64) << shift)
    if b < 128u8 {
      out_val[0usize] = res
      pos_io[0usize] = p
      return OK
    }
    shift = shift + 7u64
  }
  ERR_TRUNCATED
}

// Overflow-safe SLEB128 decoder with 1-byte fast path.
fn read_sleb128(buf: &[u8], end: usize, pos_io: &mut [usize], out_val: &mut [i64]) -> i32
  requires end <= buf.len() && pos_io.len() >= 1usize && out_val.len() >= 1usize
{
  let mut p: usize = pos_io[0usize]
  if p >= end { return ERR_TRUNCATED }
  let b0: u8 = buf[p]
  if b0 < 128u8 {
    let v: i64 = if (b0 & 64u8) != 0u8 {
      ((b0 as u64) | 18446744073709551488u64) as i64
    } else {
      b0 as i64
    }
    out_val[0usize] = v
    pos_io[0usize] = p + 1usize
    return OK
  }
  let mut res: u64 = (b0 & 127u8) as u64
  p = p + 1usize
  let mut shift: u64 = 7u64
  let mut cnt: usize = 1usize
  while p < end {
    let b: u8 = buf[p]
    p = p + 1usize
    cnt = cnt + 1usize
    if cnt == 10usize {
      // 10th byte for signed 64-bit: must be 0x00 (non-neg) or 0x7f (neg), continuation=0
      if b != 0u8 && b != 127u8 { return ERR_LEB_OVERFLOW }
      res = res | (((b & 1u8) as u64) << 63u64)
      out_val[0usize] = res as i64
      pos_io[0usize] = p
      return OK
    }
    res = res | (((b & 127u8) as u64) << shift)
    shift = shift + 7u64
    if b < 128u8 {
      if (b & 64u8) != 0u8 && shift < 64u64 {
        let mask: u64 = (18446744073709551615u64) << shift
        res = res | mask
      }
      out_val[0usize] = res as i64
      pos_io[0usize] = p
      return OK
    }
  }
  ERR_TRUNCATED
}

fn read_cstr_end(buf: &[u8], start: usize, end: usize) -> i64
  requires start <= end && end <= buf.len()
{
  let mut p: usize = start
  while p < end {
    if buf[p] == 0u8 { return p as i64 }
    p = p + 1usize
  }
  -1i64
}

// ============================================================================
// 4. Container Section Extractor: DW5B Bundle, Mach-O 64-bit, ELF64
// ============================================================================

fn map_dwarf_sec_name(buf: &[u8], off: usize, len: usize) -> i32
  requires off <= buf.len() && len <= buf.len() - off
{
  if slice_eq_str(buf, off, len, ".debug_info") || slice_eq_str(buf, off, len, "__debug_info") {
    return SEC_DEBUG_INFO as i32
  }
  if slice_eq_str(buf, off, len, ".debug_abbrev") || slice_eq_str(buf, off, len, "__debug_abbrev") {
    return SEC_DEBUG_ABBREV as i32
  }
  if slice_eq_str(buf, off, len, ".debug_line") || slice_eq_str(buf, off, len, "__debug_line") {
    return SEC_DEBUG_LINE as i32
  }
  if slice_eq_str(buf, off, len, ".debug_str") || slice_eq_str(buf, off, len, "__debug_str") {
    return SEC_DEBUG_STR as i32
  }
  if slice_eq_str(buf, off, len, ".eh_frame") || slice_eq_str(buf, off, len, "__eh_frame") {
    return SEC_EH_FRAME as i32
  }
  if slice_eq_str(buf, off, len, ".debug_frame") || slice_eq_str(buf, off, len, "__debug_frame") {
    return SEC_DEBUG_FRAME as i32
  }
  if slice_eq_str(buf, off, len, ".debug_str_offsets") || slice_eq_str(buf, off, len, "__debug_str_offs") {
    return SEC_DEBUG_STR_OFFS as i32
  }
  if slice_eq_str(buf, off, len, ".debug_addr") || slice_eq_str(buf, off, len, "__debug_addr") {
    return SEC_DEBUG_ADDR as i32
  }
  if slice_eq_str(buf, off, len, ".debug_line_str") || slice_eq_str(buf, off, len, "__debug_line_str") {
    return SEC_DEBUG_LINE_STR as i32
  }
  -1i32
}

fn parse_dw5b_sections(
  buf: &[u8],
  nbytes: usize,
  sec_off: &mut [usize],
  sec_len: &mut [usize]
) -> i32
  requires nbytes <= buf.len() && sec_off.len() >= NUM_SECS && sec_len.len() >= NUM_SECS
{
  for i in 0usize..NUM_SECS { sec_off[i] = 0usize; sec_len[i] = 0usize }
  if nbytes < 12usize { return ERR_TRUNCATED }
  if buf[0usize] != 68u8 || buf[1usize] != 87u8 || buf[2usize] != 53u8 || buf[3usize] != 66u8 {
    return ERR_BAD_MAGIC
  }
  let ver: u16 = rd_u16(buf, 4usize)
  if ver != 5u16 { return ERR_BAD_VERSION }
  let n_sec: usize = rd_u32(buf, 8usize) as usize
  if n_sec == 0usize || n_sec > 32usize { return ERR_BAD_MAGIC }
  if 12usize + n_sec * 12usize > nbytes { return ERR_TRUNCATED }
  let mut i: usize = 0usize
  while i < n_sec {
    let ep: usize = 12usize + i * 12usize
    if ep + 4usize > buf.len() { return ERR_TRUNCATED }
    if (ep + 4usize) + 4usize > buf.len() { return ERR_TRUNCATED }
    if (ep + 8usize) + 4usize > buf.len() { return ERR_TRUNCATED }
    let sid: usize = rd_u32(buf, ep) as usize
    let soff: usize = rd_u32(buf, ep + 4usize) as usize
    let slen: usize = rd_u32(buf, ep + 8usize) as usize
    if sid >= NUM_SECS { return ERR_BAD_MAGIC }
    if soff > nbytes || slen > nbytes - soff { return ERR_TRUNCATED }
    sec_off[sid] = soff
    sec_len[sid] = slen
    i = i + 1usize
  }
  OK
}

// Extracts section byte ranges into sec_off[NUM_SECS], sec_len[NUM_SECS].
fn parse_container_sections(
  buf: &[u8],
  nbytes: usize,
  sec_off: &mut [usize],
  sec_len: &mut [usize]
) -> i32
  requires nbytes <= buf.len() && sec_off.len() >= NUM_SECS && sec_len.len() >= NUM_SECS
{
  for i in 0usize..NUM_SECS { sec_off[i] = 0usize; sec_len[i] = 0usize }
  if nbytes < 4usize { return ERR_TRUNCATED }

  // 1) DW5B Bundle: "DW5B" + version:u16(=5) + flags:u16 + n_sec:u32 + n_sec*(id:u32, off:u32, len:u32)
  if buf[0usize] == 68u8 && buf[1usize] == 87u8 && buf[2usize] == 53u8 && buf[3usize] == 66u8 {
    return parse_dw5b_sections(buf, nbytes, sec_off, sec_len)
  }

  // 2) Mach-O 64-bit LE: 0xfeedfacf
  let magic32: u32 = rd_u32(buf, 0usize)
  if magic32 == 4277009103u32 {
    if nbytes < 32usize { return ERR_TRUNCATED }
    let ncmds: usize = rd_u32(buf, 16usize) as usize
    let sizeofcmds: usize = rd_u32(buf, 20usize) as usize
    if 32usize + sizeofcmds > nbytes { return ERR_TRUNCATED }
    let mut p: usize = 32usize
    let cmd_end: usize = 32usize + sizeofcmds
    let mut ci: usize = 0usize
    while ci < ncmds {
      if p + 8usize > cmd_end { return ERR_TRUNCATED }
      if p + 4usize > buf.len() { return ERR_TRUNCATED }
      if (p + 4usize) + 4usize > buf.len() { return ERR_TRUNCATED }
      let cmd: u32 = rd_u32(buf, p)
      let cmdsize: usize = rd_u32(buf, p + 4usize) as usize
      if cmdsize < 8usize || cmdsize > cmd_end - p { return ERR_TRUNCATED }
      // LC_SEGMENT_64 = 0x19 = 25
      if cmd == 25u32 {
        if cmdsize < 72usize { return ERR_TRUNCATED }
        if (p + 64usize) + 4usize > buf.len() { return ERR_TRUNCATED }
        let nsects: usize = rd_u32(buf, p + 64usize) as usize
        if 72usize + nsects * 80usize > cmdsize { return ERR_TRUNCATED }
        let mut si: usize = 0usize
        while si < nsects {
          let sp: usize = p + 72usize + si * 80usize
          if sp > buf.len() { return ERR_TRUNCATED }
          if (sp + 40usize) + 8usize > buf.len() { return ERR_TRUNCATED }
          if (sp + 48usize) + 4usize > buf.len() { return ERR_TRUNCATED }
          // sectname is 16 bytes (NUL-padded) at sp..sp+16
          let mut sln: usize = 0usize
          while sln < 16usize && buf[sp + sln] != 0u8 { sln = sln + 1usize }
          if sln > buf.len() - sp { return ERR_TRUNCATED }
          let sid: i32 = map_dwarf_sec_name(buf, sp, sln)
          if sid >= 0i32 {
            let sz: u64 = rd_u64(buf, sp + 40usize)
            let off: u64 = rd_u32(buf, sp + 48usize) as u64
            if off > (nbytes as u64) || sz > (nbytes as u64) - off { return ERR_TRUNCATED }
            sec_off[sid as usize] = off as usize
            sec_len[sid as usize] = sz as usize
          }
          si = si + 1usize
        }
      }
      p = p + cmdsize
      ci = ci + 1usize
    }
    return OK
  }

  // 3) ELF64 LE: \x7fELF
  if buf[0usize] == 127u8 && buf[1usize] == 69u8 && buf[2usize] == 76u8 && buf[3usize] == 70u8 {
    if nbytes < 64usize { return ERR_TRUNCATED }
    if buf[4usize] != 2u8 || buf[5usize] != 1u8 { return ERR_BAD_VERSION }
    let shoff: u64 = rd_u64(buf, 40usize)
    let shentsize: usize = rd_u16(buf, 58usize) as usize
    let shnum: usize = rd_u16(buf, 60usize) as usize
    let shstrndx: usize = rd_u16(buf, 62usize) as usize
    if shentsize < 64usize || shnum == 0usize || shstrndx >= shnum { return ERR_BAD_MAGIC }
    if shoff > (nbytes as u64) || ((shnum as u64) * (shentsize as u64)) > (nbytes as u64) - shoff {
      return ERR_TRUNCATED
    }
    let sh_base: usize = shoff as usize
    let str_hdr: usize = sh_base + shstrndx * shentsize
    if (str_hdr + 24usize) + 8usize > buf.len() { return ERR_TRUNCATED }
    if (str_hdr + 32usize) + 8usize > buf.len() { return ERR_TRUNCATED }
    let shstr_off: u64 = rd_u64(buf, str_hdr + 24usize)
    let shstr_sz: u64 = rd_u64(buf, str_hdr + 32usize)
    if shstr_off > (nbytes as u64) || shstr_sz > (nbytes as u64) - shstr_off { return ERR_TRUNCATED }
    let sso: usize = shstr_off as usize
    let sse: usize = sso + (shstr_sz as usize)
    if sse > buf.len() { return ERR_TRUNCATED }
    let mut si: usize = 0usize
    while si < shnum {
      let hp: usize = sh_base + si * shentsize
      if hp + 4usize > buf.len() { return ERR_TRUNCATED }
      if (hp + 24usize) + 8usize > buf.len() { return ERR_TRUNCATED }
      if (hp + 32usize) + 8usize > buf.len() { return ERR_TRUNCATED }
      let nm_off: usize = rd_u32(buf, hp) as usize
      if nm_off < (shstr_sz as usize) && sso + nm_off <= sse {
        let nm_end: i64 = read_cstr_end(buf, sso + nm_off, sse)
        if nm_end < 0i64 { return ERR_NUL_STRING }
        let nm_start: usize = sso + nm_off
        if nm_start > buf.len() { return ERR_TRUNCATED }
        let nm_end_u: usize = nm_end as usize
        if nm_end_u < nm_start || nm_end_u > buf.len() { return ERR_TRUNCATED }
        let nm_len: usize = nm_end_u - nm_start
        let sid: i32 = map_dwarf_sec_name(buf, nm_start, nm_len)
        if sid >= 0i32 {
          let soff: u64 = rd_u64(buf, hp + 24usize)
          let slen: u64 = rd_u64(buf, hp + 32usize)
          if soff > (nbytes as u64) || slen > (nbytes as u64) - soff { return ERR_TRUNCATED }
          sec_off[sid as usize] = soff as usize
          sec_len[sid as usize] = slen as usize
        }
      }
      si = si + 1usize
    }
    return OK
  }

  ERR_BAD_MAGIC
}

// ============================================================================
// 5. DWARF v5 .debug_line Prologue Parser & Bytecode State Machine
// ============================================================================

// Helper: skip a single DWARF form value in .debug_line file/dir entry tables.
// If capture_str_off is true, writes (buf_off, str_len) to out_str[0..2].
// If capture_u64 is true, writes u64 to out_u64[0].
fn parse_line_entry_form(
  buf: &[u8],
  end: usize,
  pos_io: &mut [usize],
  form: u64,
  str_off: usize,
  str_len: usize,
  lstr_off: usize,
  lstr_len: usize,
  capture_str: bool,
  out_str: &mut [usize],
  capture_u64: bool,
  out_u64: &mut [u64],
  tmp_u64: &mut [u64]
) -> i32
  requires end <= buf.len() && pos_io.len() >= 1usize && out_str.len() >= 2usize && out_u64.len() >= 1usize && tmp_u64.len() >= 1usize && str_off <= buf.len() && str_len <= buf.len() - str_off && lstr_off <= buf.len() && lstr_len <= buf.len() - lstr_off
{
  let p: usize = pos_io[0usize]
  if form == DW_FORM_STRING {
    if p >= end { return ERR_TRUNCATED }
    let z: i64 = read_cstr_end(buf, p, end)
    if z < 0i64 { return ERR_NUL_STRING }
    let zu: usize = z as usize
    if capture_str { out_str[0usize] = p; out_str[1usize] = zu - p }
    pos_io[0usize] = zu + 1usize
    return OK
  }
  if form == DW_FORM_STRP || form == DW_FORM_LINE_STRP {
    if p + 4usize > end { return ERR_TRUNCATED }
    let so: usize = rd_u32(buf, p) as usize
    pos_io[0usize] = p + 4usize
    let use_lstr: bool = form == DW_FORM_LINE_STRP && lstr_len > 0usize
    let base_o: usize = if use_lstr { lstr_off } else { str_off }
    let base_l: usize = if use_lstr { lstr_len } else { str_len }
    if capture_str {
      if so < base_l && base_o <= buf.len() && base_l <= buf.len() - base_o && base_o + so <= base_o + base_l && base_o + base_l <= buf.len() {
        let z: i64 = read_cstr_end(buf, base_o + so, base_o + base_l)
        if z < 0i64 { return ERR_NUL_STRING }
        out_str[0usize] = base_o + so
        out_str[1usize] = (z as usize) - (base_o + so)
      } else {
        out_str[0usize] = 0usize
        out_str[1usize] = 0usize
      }
    }
    return OK
  }
  if form == DW_FORM_UDATA {
    let rc: i32 = read_uleb128(buf, end, pos_io, tmp_u64)
    if rc != OK { return rc }
    if capture_u64 { out_u64[0usize] = tmp_u64[0usize] }
    return OK
  }
  if form == DW_FORM_DATA1 {
    if p + 1usize > end { return ERR_TRUNCATED }
    if capture_u64 { out_u64[0usize] = buf[p] as u64 }
    pos_io[0usize] = p + 1usize
    return OK
  }
  if form == DW_FORM_DATA2 {
    if p + 2usize > end { return ERR_TRUNCATED }
    if capture_u64 { out_u64[0usize] = rd_u16(buf, p) as u64 }
    pos_io[0usize] = p + 2usize
    return OK
  }
  if form == DW_FORM_DATA4 {
    if p + 4usize > end { return ERR_TRUNCATED }
    if capture_u64 { out_u64[0usize] = rd_u32(buf, p) as u64 }
    pos_io[0usize] = p + 4usize
    return OK
  }
  if form == DW_FORM_DATA8 {
    if p + 8usize > end { return ERR_TRUNCATED }
    if capture_u64 { out_u64[0usize] = rd_u64(buf, p) }
    pos_io[0usize] = p + 8usize
    return OK
  }
  if form == DW_FORM_DATA16 {
    if p + 16usize > end { return ERR_TRUNCATED }
    pos_io[0usize] = p + 16usize
    return OK
  }
  ERR_BAD_FORM
}

// Full DWARF v5 .debug_line parser & VM.
// Populates flat SoA line table rows + file name offsets/lengths.
// out_counts[0]=n_rows, out_counts[1]=n_files, out_counts[2]=n_dirs, out_counts[3]=n_seqs
fn parse_debug_line_v5(
  buf: &[u8],
  sec_off: usize,
  sec_len: usize,
  str_off: usize,
  str_len: usize,
  lstr_off: usize,
  lstr_len: usize,
  row_addr: &mut [u64],
  row_file: &mut [u32],
  row_line: &mut [u32],
  row_col: &mut [u16],
  row_flags: &mut [u8],
  file_name_off: &mut [usize],
  file_name_len: &mut [usize],
  out_counts: &mut [usize],
  pos: &mut [usize],
  uval: &mut [u64],
  utmp: &mut [u64],
  sval: &mut [i64],
  str_res: &mut [usize],
  fmt_ct: &mut [u64],
  fmt_fm: &mut [u64]
) -> i32
  requires sec_off <= buf.len() && sec_len <= buf.len() - sec_off && str_off <= buf.len() && str_len <= buf.len() - str_off && lstr_off <= buf.len() && lstr_len <= buf.len() - lstr_off && row_addr.len() == row_file.len() && row_addr.len() == row_line.len() && row_addr.len() == row_col.len() && row_addr.len() == row_flags.len() && file_name_off.len() == file_name_len.len() && out_counts.len() >= 4usize && pos.len() >= 1usize && uval.len() >= 1usize && utmp.len() >= 1usize && sval.len() >= 1usize && str_res.len() >= 2usize && fmt_ct.len() >= 16usize && fmt_fm.len() >= 16usize
{
  let end: usize = sec_off + sec_len
  if sec_len < 16usize { return ERR_TRUNCATED }
  if end > buf.len() { return ERR_TRUNCATED }
  if sec_off + 4usize > buf.len() { return ERR_TRUNCATED }
  if (sec_off + 4usize) + 2usize > buf.len() { return ERR_TRUNCATED }
  if (sec_off + 8usize) + 4usize > buf.len() { return ERR_TRUNCATED }
  let unit_len: u32 = rd_u32(buf, sec_off)
  if unit_len == 4294967295u32 { return ERR_BAD_VERSION }
  let unit_end: usize = sec_off + 4usize + (unit_len as usize)
  if unit_end > end || unit_end > buf.len() || unit_len < 12u32 { return ERR_TRUNCATED }

  let version: u16 = rd_u16(buf, sec_off + 4usize)
  if version != 5u16 { return ERR_BAD_VERSION }
  let addr_size: u8 = buf[sec_off + 6usize]
  let seg_size: u8 = buf[sec_off + 7usize]
  if (addr_size != 4u8 && addr_size != 8u8) || seg_size != 0u8 { return ERR_BAD_VERSION }

  let header_len: usize = rd_u32(buf, sec_off + 8usize) as usize
  let prog_start: usize = sec_off + 12usize + header_len
  if prog_start > unit_end || prog_start > buf.len() || header_len < 6usize { return ERR_TRUNCATED }

  let min_inst_len: u64 = buf[sec_off + 12usize] as u64
  let max_ops_per_inst: u64 = buf[sec_off + 13usize] as u64
  let default_is_stmt: u8 = buf[sec_off + 14usize]
  let line_base_u: u8 = buf[sec_off + 15usize]
  let line_base: i64 = if line_base_u >= 128u8 { (line_base_u as i64) - 256i64 } else { line_base_u as i64 }
  let line_range: u64 = buf[sec_off + 16usize] as u64
  let opcode_base: u8 = buf[sec_off + 17usize]
  if min_inst_len == 0u64 || max_ops_per_inst == 0u64 || line_range == 0u64 || opcode_base == 0u8 || default_is_stmt > 1u8 {
    return ERR_LINE_OP
  }
  let std_cnt: usize = (opcode_base as usize) - 1usize
  if sec_off + 18usize + std_cnt > prog_start { return ERR_TRUNCATED }
  let std_len_off: usize = sec_off + 18usize

  pos[0usize] = sec_off + 18usize + std_cnt

  // Directory table
  let p_dt: usize = pos[0usize]
  if p_dt >= prog_start || p_dt >= buf.len() { return ERR_TRUNCATED }
  let dir_fmt_cnt: usize = buf[p_dt] as usize
  pos[0usize] = p_dt + 1usize
  if dir_fmt_cnt > 16usize { return ERR_CAP_OVERFLOW }
  let mut fi: usize = 0usize
  while fi < dir_fmt_cnt {
    let rc1: i32 = read_uleb128(buf, prog_start, pos, uval)
    if rc1 != OK { return rc1 }
    fmt_ct[fi] = uval[0usize]
    let rc2: i32 = read_uleb128(buf, prog_start, pos, uval)
    if rc2 != OK { return rc2 }
    fmt_fm[fi] = uval[0usize]
    fi = fi + 1usize
  }
  let rc_dc: i32 = read_uleb128(buf, prog_start, pos, uval)
  if rc_dc != OK { return rc_dc }
  let n_dirs: usize = uval[0usize] as usize
  let mut di: usize = 0usize
  while di < n_dirs {
    let mut k: usize = 0usize
    while k < dir_fmt_cnt {
      let rc: i32 = parse_line_entry_form(buf, prog_start, pos, fmt_fm[k], str_off, str_len, lstr_off, lstr_len, false, str_res, false, uval, utmp)
      if rc != OK { return rc }
      k = k + 1usize
    }
    di = di + 1usize
  }

  // File name table
  let p_ft: usize = pos[0usize]
  if p_ft >= prog_start || p_ft >= buf.len() { return ERR_TRUNCATED }
  let file_fmt_cnt: usize = buf[p_ft] as usize
  pos[0usize] = p_ft + 1usize
  if file_fmt_cnt > 16usize { return ERR_CAP_OVERFLOW }
  fi = 0usize
  while fi < file_fmt_cnt {
    let rc1: i32 = read_uleb128(buf, prog_start, pos, uval)
    if rc1 != OK { return rc1 }
    fmt_ct[fi] = uval[0usize]
    let rc2: i32 = read_uleb128(buf, prog_start, pos, uval)
    if rc2 != OK { return rc2 }
    fmt_fm[fi] = uval[0usize]
    fi = fi + 1usize
  }
  let rc_fc: i32 = read_uleb128(buf, prog_start, pos, uval)
  if rc_fc != OK { return rc_fc }
  let n_files: usize = uval[0usize] as usize
  if n_files > file_name_off.len() { return ERR_CAP_OVERFLOW }
  let mut fn_i: usize = 0usize
  while fn_i < n_files {
    file_name_off[fn_i] = 0usize
    file_name_len[fn_i] = 0usize
    let mut k: usize = 0usize
    while k < file_fmt_cnt {
      let is_path: bool = fmt_ct[k] == DW_LNCT_PATH
      let rc: i32 = parse_line_entry_form(buf, prog_start, pos, fmt_fm[k], str_off, str_len, lstr_off, lstr_len, is_path, str_res, false, uval, utmp)
      if rc != OK { return rc }
      if is_path {
        file_name_off[fn_i] = str_res[0usize]
        file_name_len[fn_i] = str_res[1usize]
      }
      k = k + 1usize
    }
    fn_i = fn_i + 1usize
  }

  // Execute DWARF v5 Line Number Program VM
  let max_rows: usize = row_addr.len()
  let mut n_rows: usize = 0usize
  let mut n_seqs: usize = 0usize
  pos[0usize] = prog_start

  let mut reg_addr: u64 = 0u64
  let mut reg_op_idx: u64 = 0u64
  let mut reg_file: u32 = 1u32
  let mut reg_line: i64 = 1i64
  let mut reg_col: u16 = 0u16
  let mut reg_is_stmt: u8 = default_is_stmt
  let mut reg_flags: u8 = 0u8 // bit0=is_stmt, bit1=basic_block, bit2=end_seq, bit3=pro_end, bit4=epi_beg

  while pos[0usize] < unit_end {
    let p_op: usize = pos[0usize]
    if p_op >= buf.len() { return ERR_TRUNCATED }
    let op: u8 = buf[p_op]
    pos[0usize] = p_op + 1usize

    if op >= opcode_base {
      // Special opcode (hot path!)
      let adj: u64 = (op - opcode_base) as u64
      let op_adv: u64 = adj / line_range
      let line_delta: i64 = line_base + ((adj % line_range) as i64)
      reg_addr = reg_addr + min_inst_len * ((reg_op_idx + op_adv) / max_ops_per_inst)
      reg_op_idx = (reg_op_idx + op_adv) % max_ops_per_inst
      reg_line = reg_line + line_delta
      if n_rows >= max_rows || n_rows >= row_addr.len() || n_rows >= row_file.len() || n_rows >= row_line.len() || n_rows >= row_col.len() || n_rows >= row_flags.len() { return ERR_CAP_OVERFLOW }
      row_addr[n_rows] = reg_addr
      row_file[n_rows] = reg_file
      row_line[n_rows] = if reg_line < 0i64 { 0u32 } else { reg_line as u32 }
      row_col[n_rows] = reg_col
      row_flags[n_rows] = (reg_is_stmt & 1u8) | (reg_flags & 254u8)
      n_rows = n_rows + 1usize
      reg_flags = 0u8
    } else if op == 0u8 {
      // Extended opcode
      let rc_el: i32 = read_uleb128(buf, unit_end, pos, uval)
      if rc_el != OK { return rc_el }
      let ext_len: usize = uval[0usize] as usize
      let p_ex: usize = pos[0usize]
      if ext_len == 0usize || p_ex > unit_end || ext_len > unit_end - p_ex { return ERR_TRUNCATED }
      let ext_end: usize = p_ex + ext_len
      if ext_end > buf.len() || p_ex >= buf.len() { return ERR_TRUNCATED }
      let ext_op: u8 = buf[p_ex]
      pos[0usize] = p_ex + 1usize
      if ext_op == 1u8 {
        // DW_LNE_end_sequence
        if n_rows >= max_rows || n_rows >= row_addr.len() || n_rows >= row_file.len() || n_rows >= row_line.len() || n_rows >= row_col.len() || n_rows >= row_flags.len() { return ERR_CAP_OVERFLOW }
        row_addr[n_rows] = reg_addr
        row_file[n_rows] = reg_file
        row_line[n_rows] = if reg_line < 0i64 { 0u32 } else { reg_line as u32 }
        row_col[n_rows] = reg_col
        row_flags[n_rows] = (reg_is_stmt & 1u8) | 4u8
        n_rows = n_rows + 1usize
        n_seqs = n_seqs + 1usize
        reg_addr = 0u64
        reg_op_idx = 0u64
        reg_file = 1u32
        reg_line = 1i64
        reg_col = 0u16
        reg_is_stmt = default_is_stmt
        reg_flags = 0u8
      } else if ext_op == 2u8 {
        // DW_LNE_set_address
        let p_ea: usize = pos[0usize]
        if addr_size == 8u8 {
          if p_ea + 8usize > ext_end { return ERR_TRUNCATED }
          if p_ea + 8usize > buf.len() { return ERR_TRUNCATED }
          reg_addr = rd_u64(buf, p_ea)
          pos[0usize] = p_ea + 8usize
        } else {
          if p_ea + 4usize > ext_end { return ERR_TRUNCATED }
          if p_ea + 4usize > buf.len() { return ERR_TRUNCATED }
          reg_addr = rd_u32(buf, p_ea) as u64
          pos[0usize] = p_ea + 4usize
        }
        reg_op_idx = 0u64
      } else if ext_op == 4u8 {
        // DW_LNE_set_discriminator
        let rc_d: i32 = read_uleb128(buf, ext_end, pos, uval)
        if rc_d != OK { return rc_d }
      } else {
        return ERR_LINE_OP
      }
      pos[0usize] = ext_end
    } else if op == 1u8 {
      // DW_LNS_copy
      if n_rows >= max_rows || n_rows >= row_addr.len() || n_rows >= row_file.len() || n_rows >= row_line.len() || n_rows >= row_col.len() || n_rows >= row_flags.len() { return ERR_CAP_OVERFLOW }
      row_addr[n_rows] = reg_addr
      row_file[n_rows] = reg_file
      row_line[n_rows] = if reg_line < 0i64 { 0u32 } else { reg_line as u32 }
      row_col[n_rows] = reg_col
      row_flags[n_rows] = (reg_is_stmt & 1u8) | (reg_flags & 254u8)
      n_rows = n_rows + 1usize
      reg_flags = 0u8
    } else if op == 2u8 {
      // DW_LNS_advance_pc
      let rc_a: i32 = read_uleb128(buf, unit_end, pos, uval)
      if rc_a != OK { return rc_a }
      let op_adv: u64 = uval[0usize]
      reg_addr = reg_addr + min_inst_len * ((reg_op_idx + op_adv) / max_ops_per_inst)
      reg_op_idx = (reg_op_idx + op_adv) % max_ops_per_inst
    } else if op == 3u8 {
      // DW_LNS_advance_line
      let rc_l: i32 = read_sleb128(buf, unit_end, pos, sval)
      if rc_l != OK { return rc_l }
      reg_line = reg_line + sval[0usize]
    } else if op == 4u8 {
      // DW_LNS_set_file
      let rc_f: i32 = read_uleb128(buf, unit_end, pos, uval)
      if rc_f != OK { return rc_f }
      reg_file = uval[0usize] as u32
    } else if op == 5u8 {
      // DW_LNS_set_column
      let rc_c: i32 = read_uleb128(buf, unit_end, pos, uval)
      if rc_c != OK { return rc_c }
      reg_col = uval[0usize] as u16
    } else if op == 6u8 {
      // DW_LNS_negate_stmt
      reg_is_stmt = reg_is_stmt ^ 1u8
    } else if op == 7u8 {
      // DW_LNS_set_basic_block
      reg_flags = reg_flags | 2u8
    } else if op == 8u8 {
      // DW_LNS_const_add_pc
      let adj: u64 = (255u8 - opcode_base) as u64
      let op_adv: u64 = adj / line_range
      reg_addr = reg_addr + min_inst_len * ((reg_op_idx + op_adv) / max_ops_per_inst)
      reg_op_idx = (reg_op_idx + op_adv) % max_ops_per_inst
    } else if op == 9u8 {
      // DW_LNS_fixed_advance_pc
      let p_fa: usize = pos[0usize]
      if p_fa + 2usize > unit_end { return ERR_TRUNCATED }
      if p_fa + 2usize > buf.len() { return ERR_TRUNCATED }
      reg_addr = reg_addr + (rd_u16(buf, p_fa) as u64)
      pos[0usize] = p_fa + 2usize
      reg_op_idx = 0u64
    } else if op == 10u8 {
      // DW_LNS_set_prologue_end
      reg_flags = reg_flags | 8u8
    } else if op == 11u8 {
      // DW_LNS_set_epilogue_begin
      reg_flags = reg_flags | 16u8
    } else if op == 12u8 {
      // DW_LNS_set_isa
      let rc_i: i32 = read_uleb128(buf, unit_end, pos, uval)
      if rc_i != OK { return rc_i }
    } else {
      // Unknown standard opcode within opcode_base: skip its declared ULEB operands
      let idx: usize = (op as usize) - 1usize
      if idx >= std_cnt { return ERR_LINE_OP }
      let nargs: usize = buf[std_len_off + idx] as usize
      let mut ai: usize = 0usize
      while ai < nargs {
        let rc_s: i32 = read_uleb128(buf, unit_end, pos, uval)
        if rc_s != OK { return rc_s }
        ai = ai + 1usize
      }
    }
  }

  out_counts[0usize] = n_rows
  out_counts[1usize] = n_files
  out_counts[2usize] = n_dirs
  out_counts[3usize] = n_seqs
  OK
}

// Fast O(log N) binary-search PC -> line table row index.
// Assumes rows are monotonically non-decreasing within each sequence.
// Returns row index >= 0, or -1 if PC is outside all sequences.
fn lookup_pc_line(
  row_addr: &[u64],
  row_flags: &[u8],
  n_rows: usize,
  pc: u64
) -> i32
  requires n_rows <= row_addr.len() && n_rows <= row_flags.len()
{
  if n_rows == 0usize { return -1i32 }
  let mut lo: usize = 0usize
  let mut hi: usize = n_rows
  while lo < hi {
    let mid: usize = lo + ((hi - lo) >> 1usize)
    if row_addr[mid] <= pc {
      lo = mid + 1usize
    } else {
      hi = mid
    }
  }
  if lo == 0usize { return -1i32 }
  let idx: usize = lo - 1usize
  // If the matched row is an end_sequence marker, pc is past the sequence end
  if (row_flags[idx] & 4u8) != 0u8 { return -1i32 }
  // Ensure there is a subsequent row or end_sequence bounding this sequence
  if idx + 1usize < n_rows && pc >= row_addr[idx + 1usize] { return -1i32 }
  idx as i32
}

// ============================================================================
// 6. DWARF v5 .debug_abbrev + .debug_info DIE Tree Traversal
// ============================================================================

// Parses a .debug_abbrev table starting at abbrev_off into flat arenas:
// ab_code[a], ab_tag[a], ab_has_ch[a], ab_attr_start[a], ab_attr_cnt[a]
// attr_name[k], attr_form[k], attr_const[k]
// out_counts[0] = n_abbrevs, out_counts[1] = n_attrs
fn parse_debug_abbrev(
  buf: &[u8],
  sec_off: usize,
  sec_len: usize,
  ab_code: &mut [u32],
  ab_tag: &mut [u32],
  ab_has_ch: &mut [u8],
  ab_attr_start: &mut [u32],
  ab_attr_cnt: &mut [u16],
  attr_name: &mut [u16],
  attr_form: &mut [u16],
  attr_const: &mut [i64],
  out_counts: &mut [usize],
  pos: &mut [usize],
  uval: &mut [u64],
  sval: &mut [i64]
) -> i32
  requires sec_off <= buf.len() && sec_len <= buf.len() - sec_off && ab_code.len() == ab_tag.len() && ab_code.len() == ab_has_ch.len() && ab_code.len() == ab_attr_start.len() && ab_code.len() == ab_attr_cnt.len() && attr_name.len() == attr_form.len() && attr_name.len() == attr_const.len() && out_counts.len() >= 2usize && pos.len() >= 1usize && uval.len() >= 1usize && sval.len() >= 1usize
{
  let end: usize = sec_off + sec_len
  if end > buf.len() { return ERR_TRUNCATED }
  pos[0usize] = sec_off
  let max_ab: usize = ab_code.len()
  let max_at: usize = attr_name.len()
  let mut n_ab: usize = 0usize
  let mut n_at: usize = 0usize

  while pos[0usize] < end {
    let rc_c: i32 = read_uleb128(buf, end, pos, uval)
    if rc_c != OK { return rc_c }
    let code: u64 = uval[0usize]
    if code == 0u64 { break }
    if n_ab >= max_ab { return ERR_CAP_OVERFLOW }

    let rc_t: i32 = read_uleb128(buf, end, pos, uval)
    if rc_t != OK { return rc_t }
    let tag: u64 = uval[0usize]
    if pos[0usize] >= end { return ERR_TRUNCATED }
    let p_hc: usize = pos[0usize]
    if p_hc >= buf.len() { return ERR_TRUNCATED }
    let has_ch: u8 = buf[p_hc]
    pos[0usize] = p_hc + 1usize
    if has_ch > 1u8 { return ERR_BAD_ABBREV }

    let at_start: usize = n_at
    let mut at_cnt: usize = 0usize
    while true {
      let rc_an: i32 = read_uleb128(buf, end, pos, uval)
      if rc_an != OK { return rc_an }
      let aname: u64 = uval[0usize]
      let rc_af: i32 = read_uleb128(buf, end, pos, uval)
      if rc_af != OK { return rc_af }
      let aform: u64 = uval[0usize]
      if aname == 0u64 && aform == 0u64 { break }
      if aname == 0u64 || aform == 0u64 { return ERR_BAD_ABBREV }
      if n_at >= max_at || n_at >= attr_name.len() || n_at >= attr_form.len() || n_at >= attr_const.len() { return ERR_CAP_OVERFLOW }
      let mut ic: i64 = 0i64
      if aform == DW_FORM_IMPLICIT_CONST {
        let rc_ic: i32 = read_sleb128(buf, end, pos, sval)
        if rc_ic != OK { return rc_ic }
        ic = sval[0usize]
      }
      attr_name[n_at] = aname as u16
      attr_form[n_at] = aform as u16
      attr_const[n_at] = ic
      n_at = n_at + 1usize
      at_cnt = at_cnt + 1usize
    }

    if n_ab >= ab_code.len() || n_ab >= ab_tag.len() || n_ab >= ab_has_ch.len() || n_ab >= ab_attr_start.len() || n_ab >= ab_attr_cnt.len() { return ERR_CAP_OVERFLOW }
    ab_code[n_ab] = code as u32
    ab_tag[n_ab] = tag as u32
    ab_has_ch[n_ab] = has_ch
    ab_attr_start[n_ab] = at_start as u32
    ab_attr_cnt[n_ab] = at_cnt as u16
    n_ab = n_ab + 1usize
  }

  out_counts[0usize] = n_ab
  out_counts[1usize] = n_at
  OK
}

// Decode/skip one DWARF v5 attribute form value.
// Writes integer value to out_u64[0], string (off, len) to out_str[0..2], and sets out_is_u64[0].
fn decode_die_form(
  buf: &[u8],
  end: usize,
  pos_io: &mut [usize],
  form: u64,
  imp_const: i64,
  addr_size: u8,
  str_off: usize,
  str_len: usize,
  str_offs_off: usize,
  str_offs_len: usize,
  addr_sec_off: usize,
  addr_sec_len: usize,
  out_u64: &mut [u64],
  out_str: &mut [usize],
  out_kind: &mut [u8],
  tmp_sval: &mut [i64]
) -> i32
  requires end <= buf.len() && pos_io.len() >= 1usize && str_off <= buf.len() && str_len <= buf.len() - str_off && str_offs_off <= buf.len() && str_offs_len <= buf.len() - str_offs_off && addr_sec_off <= buf.len() && addr_sec_len <= buf.len() - addr_sec_off && out_u64.len() >= 1usize && out_str.len() >= 2usize && out_kind.len() >= 1usize && tmp_sval.len() >= 1usize
{
  let p: usize = pos_io[0usize]
  out_u64[0usize] = 0u64
  out_str[0usize] = 0usize
  out_str[1usize] = 0usize
  out_kind[0usize] = 0u8 // 0=none, 1=u64, 2=str

  if form == DW_FORM_ADDR {
    let asz: usize = addr_size as usize
    if p + asz > end || p + asz > buf.len() { return ERR_TRUNCATED }
    if asz == 8usize {
      if p + 8usize > buf.len() { return ERR_TRUNCATED }
      out_u64[0usize] = rd_u64(buf, p)
    } else {
      if p + 4usize > buf.len() { return ERR_TRUNCATED }
      out_u64[0usize] = rd_u32(buf, p) as u64
    }
    pos_io[0usize] = p + asz
    out_kind[0usize] = 1u8
    return OK
  }
  if form == DW_FORM_DATA1 || form == DW_FORM_FLAG || form == DW_FORM_REF1 {
    if p + 1usize > end { return ERR_TRUNCATED }
    out_u64[0usize] = buf[p] as u64
    pos_io[0usize] = p + 1usize
    out_kind[0usize] = 1u8
    return OK
  }
  if form == DW_FORM_DATA2 || form == DW_FORM_REF2 {
    if p + 2usize > end { return ERR_TRUNCATED }
    out_u64[0usize] = rd_u16(buf, p) as u64
    pos_io[0usize] = p + 2usize
    out_kind[0usize] = 1u8
    return OK
  }
  if form == DW_FORM_DATA4 || form == DW_FORM_REF4 || form == DW_FORM_SEC_OFFSET || form == DW_FORM_REF_ADDR {
    if p + 4usize > end { return ERR_TRUNCATED }
    out_u64[0usize] = rd_u32(buf, p) as u64
    pos_io[0usize] = p + 4usize
    out_kind[0usize] = 1u8
    return OK
  }
  if form == DW_FORM_DATA8 || form == DW_FORM_REF8 {
    if p + 8usize > end { return ERR_TRUNCATED }
    out_u64[0usize] = rd_u64(buf, p)
    pos_io[0usize] = p + 8usize
    out_kind[0usize] = 1u8
    return OK
  }
  if form == DW_FORM_DATA16 {
    if p + 16usize > end { return ERR_TRUNCATED }
    pos_io[0usize] = p + 16usize
    return OK
  }
  if form == DW_FORM_UDATA || form == DW_FORM_REF_UDATA {
    let rc: i32 = read_uleb128(buf, end, pos_io, out_u64)
    if rc != OK { return rc }
    out_kind[0usize] = 1u8
    return OK
  }
  if form == DW_FORM_SDATA {
    let rc: i32 = read_sleb128(buf, end, pos_io, tmp_sval)
    if rc != OK { return rc }
    out_u64[0usize] = tmp_sval[0usize] as u64
    out_kind[0usize] = 1u8
    return OK
  }
  if form == DW_FORM_STRING {
    if p >= end { return ERR_TRUNCATED }
    let z: i64 = read_cstr_end(buf, p, end)
    if z < 0i64 { return ERR_NUL_STRING }
    let zu: usize = z as usize
    out_str[0usize] = p
    out_str[1usize] = zu - p
    pos_io[0usize] = zu + 1usize
    out_kind[0usize] = 2u8
    return OK
  }
  if form == DW_FORM_STRP || form == DW_FORM_LINE_STRP {
    if p + 4usize > end { return ERR_TRUNCATED }
    let so: usize = rd_u32(buf, p) as usize
    pos_io[0usize] = p + 4usize
    if so < str_len && str_off + so <= str_off + str_len && str_off + str_len <= buf.len() {
      let z: i64 = read_cstr_end(buf, str_off + so, str_off + str_len)
      if z < 0i64 { return ERR_NUL_STRING }
      out_str[0usize] = str_off + so
      out_str[1usize] = (z as usize) - (str_off + so)
      out_kind[0usize] = 2u8
    }
    return OK
  }
  if form == DW_FORM_STRX || form == DW_FORM_STRX1 || form == DW_FORM_STRX2 || form == DW_FORM_STRX4 {
    let mut idx: usize = 0usize
    if form == DW_FORM_STRX1 {
      if p + 1usize > end { return ERR_TRUNCATED }
      idx = buf[p] as usize
      pos_io[0usize] = p + 1usize
    } else if form == DW_FORM_STRX2 {
      if p + 2usize > end { return ERR_TRUNCATED }
      idx = rd_u16(buf, p) as usize
      pos_io[0usize] = p + 2usize
    } else if form == DW_FORM_STRX4 {
      if p + 4usize > end { return ERR_TRUNCATED }
      idx = rd_u32(buf, p) as usize
      pos_io[0usize] = p + 4usize
    } else {
      let rc: i32 = read_uleb128(buf, end, pos_io, out_u64)
      if rc != OK { return rc }
      idx = out_u64[0usize] as usize
    }
    // DWARF v5 .debug_str_offsets header is 8 bytes (len:4, ver:2, pad:2)
    let entry_off: usize = 8usize + idx * 4usize
    if entry_off + 4usize <= str_offs_len && str_offs_off + entry_off + 4usize <= buf.len() {
      let so: usize = rd_u32(buf, str_offs_off + entry_off) as usize
      if so < str_len && str_off + so <= str_off + str_len && str_off + str_len <= buf.len() {
        let z: i64 = read_cstr_end(buf, str_off + so, str_off + str_len)
        if z < 0i64 { return ERR_NUL_STRING }
        out_str[0usize] = str_off + so
        out_str[1usize] = (z as usize) - (str_off + so)
        out_kind[0usize] = 2u8
      }
    }
    return OK
  }
  if form == DW_FORM_ADDRX || form == DW_FORM_ADDRX1 || form == DW_FORM_ADDRX2 || form == DW_FORM_ADDRX4 {
    let mut idx: usize = 0usize
    if form == DW_FORM_ADDRX1 {
      if p + 1usize > end { return ERR_TRUNCATED }
      idx = buf[p] as usize
      pos_io[0usize] = p + 1usize
    } else if form == DW_FORM_ADDRX2 {
      if p + 2usize > end { return ERR_TRUNCATED }
      idx = rd_u16(buf, p) as usize
      pos_io[0usize] = p + 2usize
    } else if form == DW_FORM_ADDRX4 {
      if p + 4usize > end { return ERR_TRUNCATED }
      idx = rd_u32(buf, p) as usize
      pos_io[0usize] = p + 4usize
    } else {
      let rc: i32 = read_uleb128(buf, end, pos_io, out_u64)
      if rc != OK { return rc }
      idx = out_u64[0usize] as usize
    }
    let asz: usize = addr_size as usize
    // DWARF v5 .debug_addr header is 8 bytes (len:4, ver:2, addr_sz:1, seg_sz:1)
    let entry_off: usize = 8usize + idx * asz
    if entry_off + asz <= addr_sec_len {
      if asz == 8usize {
        if addr_sec_off + entry_off + 8usize > buf.len() { return ERR_TRUNCATED }
        out_u64[0usize] = rd_u64(buf, addr_sec_off + entry_off)
      } else {
        if addr_sec_off + entry_off + 4usize > buf.len() { return ERR_TRUNCATED }
        out_u64[0usize] = rd_u32(buf, addr_sec_off + entry_off) as u64
      }
      out_kind[0usize] = 1u8
    }
    return OK
  }
  if form == DW_FORM_BLOCK1 {
    if p + 1usize > end { return ERR_TRUNCATED }
    let blen: usize = buf[p] as usize
    if p + 1usize + blen > end { return ERR_TRUNCATED }
    pos_io[0usize] = p + 1usize + blen
    return OK
  }
  if form == DW_FORM_BLOCK2 {
    if p + 2usize > end { return ERR_TRUNCATED }
    let blen: usize = rd_u16(buf, p) as usize
    if p + 2usize + blen > end { return ERR_TRUNCATED }
    pos_io[0usize] = p + 2usize + blen
    return OK
  }
  if form == DW_FORM_BLOCK4 {
    if p + 4usize > end { return ERR_TRUNCATED }
    let blen: usize = rd_u32(buf, p) as usize
    if p + 4usize + blen > end { return ERR_TRUNCATED }
    pos_io[0usize] = p + 4usize + blen
    return OK
  }
  if form == DW_FORM_BLOCK || form == DW_FORM_EXPRLOC {
    let rc: i32 = read_uleb128(buf, end, pos_io, out_u64)
    if rc != OK { return rc }
    let blen: usize = out_u64[0usize] as usize
    if blen > end - pos_io[0usize] { return ERR_TRUNCATED }
    pos_io[0usize] = pos_io[0usize] + blen
    return OK
  }
  if form == DW_FORM_FLAG_PRESENT {
    out_u64[0usize] = 1u64
    out_kind[0usize] = 1u8
    return OK
  }
  if form == DW_FORM_IMPLICIT_CONST {
    out_u64[0usize] = imp_const as u64
    out_kind[0usize] = 1u8
    return OK
  }
  ERR_BAD_FORM
}

// Parses DWARF v5 .debug_info CU & traverses DIE tree into flat SoA arrays.
// out_counts[0]=n_dies, out_counts[1]=n_subprogs, out_counts[2]=max_depth
fn parse_debug_info_v5(
  buf: &[u8],
  info_off: usize,
  info_len: usize,
  str_off: usize,
  str_len: usize,
  str_offs_off: usize,
  str_offs_len: usize,
  addr_sec_off: usize,
  addr_sec_len: usize,
  ab_code: &[u32],
  ab_tag: &[u32],
  ab_has_ch: &[u8],
  ab_attr_start: &[u32],
  ab_attr_cnt: &[u16],
  n_ab: usize,
  attr_name: &[u16],
  attr_form: &[u16],
  attr_const: &[i64],
  n_at: usize,
  die_tag: &mut [u32],
  die_depth: &mut [u16],
  die_low_pc: &mut [u64],
  die_high_pc: &mut [u64],
  die_name_off: &mut [usize],
  die_name_len: &mut [usize],
  die_decl_line: &mut [u32],
  out_counts: &mut [usize],
  pos: &mut [usize],
  uval: &mut [u64],
  fval: &mut [u64],
  fstr: &mut [usize],
  fkind: &mut [u8],
  sval: &mut [i64]
) -> i32
  requires info_off <= buf.len() && info_len <= buf.len() - info_off && str_off <= buf.len() && str_len <= buf.len() - str_off && str_offs_off <= buf.len() && str_offs_len <= buf.len() - str_offs_off && addr_sec_off <= buf.len() && addr_sec_len <= buf.len() - addr_sec_off && n_ab <= ab_code.len() && n_ab <= ab_tag.len() && n_ab <= ab_has_ch.len() && n_ab <= ab_attr_start.len() && n_ab <= ab_attr_cnt.len() && n_at <= attr_name.len() && n_at <= attr_form.len() && n_at <= attr_const.len() && die_tag.len() == die_depth.len() && die_tag.len() == die_low_pc.len() && die_tag.len() == die_high_pc.len() && die_tag.len() == die_name_off.len() && die_tag.len() == die_name_len.len() && die_tag.len() == die_decl_line.len() && out_counts.len() >= 3usize && pos.len() >= 1usize && uval.len() >= 1usize && fval.len() >= 1usize && fstr.len() >= 2usize && fkind.len() >= 1usize && sval.len() >= 1usize
{
  let end: usize = info_off + info_len
  if info_len < 12usize { return ERR_TRUNCATED }
  if end > buf.len() { return ERR_TRUNCATED }
  if info_off + 4usize > buf.len() { return ERR_TRUNCATED }
  if (info_off + 4usize) + 2usize > buf.len() { return ERR_TRUNCATED }
  if (info_off + 8usize) + 4usize > buf.len() { return ERR_TRUNCATED }
  let unit_len: u32 = rd_u32(buf, info_off)
  if unit_len == 4294967295u32 { return ERR_BAD_VERSION }
  let unit_end: usize = info_off + 4usize + (unit_len as usize)
  if unit_end > end || unit_end > buf.len() || unit_len < 8u32 { return ERR_TRUNCATED }

  let version: u16 = rd_u16(buf, info_off + 4usize)
  if info_off + 8usize > buf.len() { return ERR_TRUNCATED }
  if version != 5u16 { return ERR_BAD_VERSION }
  let unit_type: u8 = buf[info_off + 6usize]
  if unit_type == 0u8 || unit_type > 6u8 { return ERR_BAD_VERSION }
  let addr_size: u8 = buf[info_off + 7usize]
  if addr_size != 4u8 && addr_size != 8u8 { return ERR_BAD_VERSION }
  let _ab_off: u32 = rd_u32(buf, info_off + 8usize)

  pos[0usize] = info_off + 12usize

  let max_dies: usize = die_tag.len()
  let mut n_dies: usize = 0usize
  let mut n_sub: usize = 0usize
  let mut depth: usize = 0usize
  let mut max_depth: usize = 0usize

  while pos[0usize] < unit_end {
    let rc_c: i32 = read_uleb128(buf, unit_end, pos, uval)
    if rc_c != OK { return rc_c }
    let code: u64 = uval[0usize]
    if code == 0u64 {
      if depth == 0usize { return ERR_BAD_ABBREV }
      depth = depth - 1usize
      continue
    }

    // Lookup abbrev code (O(1) direct hit if 1-indexed sequential, else linear scan)
    let mut ab_idx: i32 = -1i32
    if code >= 1u64 && (code as usize) <= n_ab {
      let cand: usize = (code as usize) - 1usize
      if cand < ab_code.len() && ab_code[cand] == (code as u32) { ab_idx = cand as i32 }
    }
    if ab_idx < 0i32 {
      let mut ai: usize = 0usize
      while ai < n_ab && ai < ab_code.len() {
        if ab_code[ai] == (code as u32) { ab_idx = ai as i32; break }
        ai = ai + 1usize
      }
    }
    if ab_idx < 0i32 { return ERR_BAD_ABBREV }
    let au: usize = ab_idx as usize
    if au >= ab_tag.len() || au >= ab_has_ch.len() || au >= ab_attr_start.len() || au >= ab_attr_cnt.len() { return ERR_BAD_ABBREV }

    let tag: u32 = ab_tag[au]
    let has_ch: u8 = ab_has_ch[au]
    let astart: usize = ab_attr_start[au] as usize
    let acnt: usize = ab_attr_cnt[au] as usize
    if astart > n_at || acnt > n_at - astart { return ERR_BAD_ABBREV }

    let mut low_pc: u64 = 0u64
    let mut high_pc_raw: u64 = 0u64
    let mut high_pc_is_addr: bool = false
    let mut has_high_pc: bool = false
    let mut nm_off: usize = 0usize
    let mut nm_len: usize = 0usize
    let mut decl_ln: u32 = 0u32

    let mut k: usize = 0usize
    while k < acnt && k < attr_name.len() - astart && k < attr_form.len() - astart && k < attr_const.len() - astart {
      let an: u64 = attr_name[astart + k] as u64
      let af: u64 = attr_form[astart + k] as u64
      let ic: i64 = attr_const[astart + k]
      let rc_f: i32 = decode_die_form(
        buf, unit_end, pos, af, ic, addr_size,
        str_off, str_len, str_offs_off, str_offs_len, addr_sec_off, addr_sec_len,
        fval, fstr, fkind, sval
      )
      if rc_f != OK { return rc_f }
      if an == DW_AT_LOW_PC && fkind[0usize] == 1u8 {
        low_pc = fval[0usize]
      } else if an == DW_AT_HIGH_PC && fkind[0usize] == 1u8 {
        high_pc_raw = fval[0usize]
        has_high_pc = true
        high_pc_is_addr = (af == DW_FORM_ADDR || af == DW_FORM_ADDRX || af == DW_FORM_ADDRX1 || af == DW_FORM_ADDRX2 || af == DW_FORM_ADDRX4)
      } else if an == DW_AT_NAME && fkind[0usize] == 2u8 {
        nm_off = fstr[0usize]
        nm_len = fstr[1usize]
      } else if an == DW_AT_DECL_LINE && fkind[0usize] == 1u8 {
        decl_ln = fval[0usize] as u32
      }
      k = k + 1usize
    }

    let high_pc: u64 = if !has_high_pc {
      low_pc
    } else if high_pc_is_addr {
      high_pc_raw
    } else {
      low_pc + high_pc_raw
    }

    if n_dies >= max_dies || n_dies >= die_tag.len() || n_dies >= die_depth.len() || n_dies >= die_low_pc.len() || n_dies >= die_high_pc.len() || n_dies >= die_name_off.len() || n_dies >= die_name_len.len() || n_dies >= die_decl_line.len() { return ERR_CAP_OVERFLOW }
    die_tag[n_dies] = tag
    die_depth[n_dies] = depth as u16
    die_low_pc[n_dies] = low_pc
    die_high_pc[n_dies] = high_pc
    die_name_off[n_dies] = nm_off
    die_name_len[n_dies] = nm_len
    die_decl_line[n_dies] = decl_ln
    n_dies = n_dies + 1usize
    if tag == (DW_TAG_SUBPROGRAM as u32) || tag == (DW_TAG_INLINED_SUBROUTINE as u32) {
      n_sub = n_sub + 1usize
    }
    if depth > max_depth { max_depth = depth }
    if has_ch == 1u8 {
      depth = depth + 1usize
      if depth >= MAX_DIE_DEPTH { return ERR_CAP_OVERFLOW }
    }
  }

  if depth != 0usize { return ERR_TRUNCATED }
  out_counts[0usize] = n_dies
  out_counts[1usize] = n_sub
  out_counts[2usize] = max_depth
  OK
}

fn find_subprogram_for_pc(
  die_tag: &[u32],
  die_low_pc: &[u64],
  die_high_pc: &[u64],
  n_dies: usize,
  pc: u64
) -> i32
  requires n_dies <= die_tag.len() && n_dies <= die_low_pc.len() && n_dies <= die_high_pc.len()
{
  let mut best: i32 = -1i32
  let mut best_span: u64 = 18446744073709551615u64
  let mut i: usize = 0usize
  while i < n_dies {
    let t: u32 = die_tag[i]
    if t == (DW_TAG_SUBPROGRAM as u32) || t == (DW_TAG_INLINED_SUBROUTINE as u32) {
      let lo: u64 = die_low_pc[i]
      let hi: u64 = die_high_pc[i]
      if hi > lo && pc >= lo && pc < hi {
        let span: u64 = hi - lo
        if span <= best_span {
          best_span = span
          best = i as i32
        }
      }
    }
    i = i + 1usize
  }
  best
}

// ============================================================================
// 7. .eh_frame / .debug_frame CIE/FDE Parser & CFA Bytecode Unwinding VM
// ============================================================================

// Reads an encoded EH pointer (supports absptr=0x00, udata4=0x03, udata8=0x04,
// sdata4=0x0b, sdata8=0x0c, and pcrel=0x10 modifier).
fn read_eh_ptr(
  buf: &[u8],
  end: usize,
  pos_io: &mut [usize],
  enc: u8,
  sec_base: usize,
  out_val: &mut [u64],
  tmp_sval: &mut [i64]
) -> i32
  requires end <= buf.len() && pos_io.len() >= 1usize && out_val.len() >= 1usize && tmp_sval.len() >= 1usize
{
  let p: usize = pos_io[0usize]
  if enc == 255u8 { out_val[0usize] = 0u64; return OK } // DW_EH_PE_omit
  let fmt: u8 = enc & 15u8
  let rel: u8 = enc & 112u8
  let mut raw: u64 = 0u64
  if fmt == 0u8 || fmt == 4u8 || fmt == 12u8 {
    if p + 8usize > end { return ERR_TRUNCATED }
    raw = rd_u64(buf, p)
    pos_io[0usize] = p + 8usize
  } else if fmt == 3u8 || fmt == 11u8 {
    if p + 4usize > end { return ERR_TRUNCATED }
    let v32: u32 = rd_u32(buf, p)
    pos_io[0usize] = p + 4usize
    if fmt == 11u8 && (v32 & 2147483648u32) != 0u32 {
      raw = (v32 as u64) | 18446744069414584320u64
    } else {
      raw = v32 as u64
    }
  } else if fmt == 1u8 {
    let rc: i32 = read_uleb128(buf, end, pos_io, out_val)
    if rc != OK { return rc }
    raw = out_val[0usize]
  } else if fmt == 9u8 {
    let rc: i32 = read_sleb128(buf, end, pos_io, tmp_sval)
    if rc != OK { return rc }
    raw = tmp_sval[0usize] as u64
  } else {
    return ERR_BAD_CIE
  }
  if rel == 16u8 {
    out_val[0usize] = ((p - sec_base) as u64) + raw
  } else if rel == 0u8 {
    out_val[0usize] = raw
  } else {
    return ERR_BAD_CIE
  }
  OK
}

// Parses .eh_frame (is_eh=true) or .debug_frame (is_eh=false) into flat CIE & FDE tables.
// out_counts[0] = n_cies, out_counts[1] = n_fdes
fn parse_cfi_section(
  buf: &[u8],
  sec_off: usize,
  sec_len: usize,
  is_eh: bool,
  cie_rec_off: &mut [usize],
  cie_code_align: &mut [u64],
  cie_data_align: &mut [i64],
  cie_ra_reg: &mut [u8],
  cie_fde_enc: &mut [u8],
  cie_has_z: &mut [u8],
  cie_init_off: &mut [usize],
  cie_init_len: &mut [usize],
  fde_cie_idx: &mut [u16],
  fde_pc_begin: &mut [u64],
  fde_pc_range: &mut [u64],
  fde_ins_off: &mut [usize],
  fde_ins_len: &mut [usize],
  out_counts: &mut [usize],
  pos: &mut [usize],
  uval: &mut [u64],
  sval: &mut [i64]
) -> i32
  requires sec_off <= buf.len() && sec_len <= buf.len() - sec_off && cie_rec_off.len() == cie_code_align.len() && cie_rec_off.len() == cie_data_align.len() && cie_rec_off.len() == cie_ra_reg.len() && cie_rec_off.len() == cie_fde_enc.len() && cie_rec_off.len() == cie_has_z.len() && cie_rec_off.len() == cie_init_off.len() && cie_rec_off.len() == cie_init_len.len() && fde_cie_idx.len() == fde_pc_begin.len() && fde_cie_idx.len() == fde_pc_range.len() && fde_cie_idx.len() == fde_ins_off.len() && fde_cie_idx.len() == fde_ins_len.len() && out_counts.len() >= 2usize && pos.len() >= 1usize && uval.len() >= 1usize && sval.len() >= 1usize
{
  let end: usize = sec_off + sec_len
  let mut p: usize = sec_off
  let max_cie: usize = cie_rec_off.len()
  let max_fde: usize = fde_cie_idx.len()
  let mut n_cie: usize = 0usize
  let mut n_fde: usize = 0usize

  while p < end {
    if p + 4usize > end || p + 4usize > buf.len() { return ERR_TRUNCATED }
    let rec_start: usize = p
    let length: u32 = rd_u32(buf, p)
    p = p + 4usize
    if length == 0u32 { break } // Zero terminator
    if length == 4294967295u32 { return ERR_BAD_VERSION }
    let rec_end: usize = p + (length as usize)
    if rec_end > end || rec_end > buf.len() || length < 4u32 { return ERR_TRUNCATED }

    let cie_id_off: usize = p
    if p + 4usize > buf.len() { return ERR_TRUNCATED }
    let cie_id: u32 = rd_u32(buf, p)
    p = p + 4usize
    let is_cie: bool = if is_eh { cie_id == 0u32 } else { cie_id == 4294967295u32 }

    if is_cie {
      if n_cie >= max_cie { return ERR_CAP_OVERFLOW }
      if p >= rec_end { return ERR_TRUNCATED }
      let ver: u8 = buf[p]
      p = p + 1usize
      if ver != 1u8 && ver != 3u8 && ver != 4u8 { return ERR_BAD_VERSION }

      let aug_start: usize = p
      if p > rec_end || rec_end > buf.len() { return ERR_TRUNCATED }
      let aug_z: i64 = read_cstr_end(buf, p, rec_end)
      if aug_z < 0i64 { return ERR_NUL_STRING }
      let aug_end: usize = aug_z as usize
      let aug_len: usize = aug_end - aug_start
      p = aug_end + 1usize

      if ver == 4u8 {
        if p + 2usize > rec_end { return ERR_TRUNCATED }
        p = p + 2usize // address_size, segment_selector_size
      }

      pos[0usize] = p
      let rc_ca: i32 = read_uleb128(buf, rec_end, pos, uval)
      if rc_ca != OK { return rc_ca }
      let code_align: u64 = uval[0usize]
      let rc_da: i32 = read_sleb128(buf, rec_end, pos, sval)
      if rc_da != OK { return rc_da }
      let data_align: i64 = sval[0usize]

      let mut ra_reg: u8 = 0u8
    if ver == 1u8 {
        let p_ra: usize = pos[0usize]
        if p_ra >= rec_end || p_ra >= buf.len() { return ERR_TRUNCATED }
        ra_reg = buf[p_ra]
        pos[0usize] = p_ra + 1usize
      } else {
        let rc_ra: i32 = read_uleb128(buf, rec_end, pos, uval)
        if rc_ra != OK { return rc_ra }
        if uval[0usize] >= (MAX_REGS as u64) { return ERR_BAD_CIE }
        ra_reg = uval[0usize] as u8
      }
      if (ra_reg as usize) >= MAX_REGS { return ERR_BAD_CIE }

      let mut has_z: u8 = 0u8
      let mut fde_enc: u8 = 0u8 // absptr
      if aug_len > 0usize && aug_start < buf.len() && buf[aug_start] == 122u8 { // 'z'
        has_z = 1u8
        let rc_al: i32 = read_uleb128(buf, rec_end, pos, uval)
        if rc_al != OK { return rc_al }
        let adata_len: usize = uval[0usize] as usize
        if adata_len > rec_end - pos[0usize] { return ERR_TRUNCATED }
        let adata_end: usize = pos[0usize] + adata_len
        if adata_end > buf.len() { return ERR_TRUNCATED }
        let mut ai: usize = 1usize
        while ai < aug_len && ai < buf.len() - aug_start {
          let ch: u8 = buf[aug_start + ai]
          if ch == 82u8 { // 'R' - FDE pointer encoding
            let p_fe: usize = pos[0usize]
            if p_fe >= adata_end || p_fe >= buf.len() { return ERR_TRUNCATED }
            fde_enc = buf[p_fe]
            pos[0usize] = p_fe + 1usize
          } else if ch == 76u8 { // 'L' - LSDA encoding
            if pos[0usize] >= adata_end { return ERR_TRUNCATED }
            pos[0usize] = pos[0usize] + 1usize
          } else if ch == 80u8 { // 'P' - personality encoding + ptr
            let p_pe: usize = pos[0usize]
            if p_pe >= adata_end || p_pe >= buf.len() { return ERR_TRUNCATED }
            let penc: u8 = buf[p_pe]
            pos[0usize] = p_pe + 1usize
            let rc_p: i32 = read_eh_ptr(buf, adata_end, pos, penc, sec_off, uval, sval)
            if rc_p != OK { return rc_p }
          } else if ch == 83u8 { // 'S' - signal frame
            // no data byte
          } else {
            return ERR_BAD_CIE
          }
          ai = ai + 1usize
        }
        pos[0usize] = adata_end
      }

      if n_cie >= cie_rec_off.len() || n_cie >= cie_code_align.len() || n_cie >= cie_data_align.len() || n_cie >= cie_ra_reg.len() || n_cie >= cie_fde_enc.len() || n_cie >= cie_has_z.len() || n_cie >= cie_init_off.len() || n_cie >= cie_init_len.len() { return ERR_CAP_OVERFLOW }
      cie_rec_off[n_cie] = rec_start
      cie_code_align[n_cie] = code_align
      cie_data_align[n_cie] = data_align
      cie_ra_reg[n_cie] = ra_reg
      cie_fde_enc[n_cie] = fde_enc
      cie_has_z[n_cie] = has_z
      cie_init_off[n_cie] = pos[0usize]
      cie_init_len[n_cie] = rec_end - pos[0usize]
      n_cie = n_cie + 1usize
    } else {
      // FDE
      if n_fde >= max_fde { return ERR_CAP_OVERFLOW }
      let target_cie_off: usize = if is_eh {
        if (cie_id as usize) > (cie_id_off - sec_off) { return ERR_BAD_CIE }
        cie_id_off - (cie_id as usize)
      } else {
        sec_off + (cie_id as usize)
      }
      let mut ci: i32 = -1i32
      let mut k: usize = 0usize
      while k < n_cie {
        if cie_rec_off[k] == target_cie_off { ci = k as i32; break }
        k = k + 1usize
      }
      if ci < 0i32 { return ERR_BAD_CIE }
      let cu: usize = ci as usize

      pos[0usize] = p
      let fenc: u8 = cie_fde_enc[cu]
      let rc_b: i32 = read_eh_ptr(buf, rec_end, pos, fenc, sec_off, uval, sval)
      if rc_b != OK { return rc_b }
      let pc_begin: u64 = uval[0usize]
      let rc_r: i32 = read_eh_ptr(buf, rec_end, pos, fenc & 15u8, sec_off, uval, sval)
      if rc_r != OK { return rc_r }
      let pc_range: u64 = uval[0usize]

      if cie_has_z[cu] != 0u8 {
        let rc_al: i32 = read_uleb128(buf, rec_end, pos, uval)
        if rc_al != OK { return rc_al }
        let alen: usize = uval[0usize] as usize
        if alen > rec_end - pos[0usize] { return ERR_TRUNCATED }
        pos[0usize] = pos[0usize] + alen
      }

      if n_fde >= fde_cie_idx.len() || n_fde >= fde_pc_begin.len() || n_fde >= fde_pc_range.len() || n_fde >= fde_ins_off.len() || n_fde >= fde_ins_len.len() { return ERR_CAP_OVERFLOW }
      fde_cie_idx[n_fde] = cu as u16
      fde_pc_begin[n_fde] = pc_begin
      fde_pc_range[n_fde] = pc_range
      fde_ins_off[n_fde] = pos[0usize]
      fde_ins_len[n_fde] = rec_end - pos[0usize]
      n_fde = n_fde + 1usize
    }

    p = rec_end
  }

  out_counts[0usize] = n_cie
  out_counts[1usize] = n_fde
  OK
}

// Executes CFA bytecode stream [ins_off .. ins_off + ins_len) while loc <= target_pc.
// State arrays:
//   cfa_state[0]=loc, cfa_state[1]=cfa_reg, cfa_state[2]=cfa_off (as u64)
//   reg_rule[MAX_REGS], reg_arg[MAX_REGS]
//   init_rule[MAX_REGS], init_arg[MAX_REGS] (for DW_CFA_restore)
//   stk_cfa_reg[MAX_CFA_STACK], stk_cfa_off[MAX_CFA_STACK]
//   stk_rule[MAX_CFA_STACK * MAX_REGS], stk_arg[MAX_CFA_STACK * MAX_REGS]
fn exec_cfa_program(
  buf: &[u8],
  ins_off: usize,
  ins_len: usize,
  code_align: u64,
  data_align: i64,
  target_pc: u64,
  stop_at_pc: bool,
  cfa_state: &mut [u64],
  reg_rule: &mut [u8],
  reg_arg: &mut [i64],
  init_rule: &[u8],
  init_arg: &[i64],
  stk_cfa_reg: &mut [u64],
  stk_cfa_off: &mut [i64],
  stk_rule: &mut [u8],
  stk_arg: &mut [i64],
  pos: &mut [usize],
  uval: &mut [u64],
  sval: &mut [i64]
) -> i32
  requires ins_off <= buf.len() && ins_len <= buf.len() - ins_off && cfa_state.len() >= 3usize && reg_rule.len() >= 32usize && reg_arg.len() >= 32usize && init_rule.len() >= 32usize && init_arg.len() >= 32usize && stk_cfa_reg.len() >= 16usize && stk_cfa_off.len() >= 16usize && stk_rule.len() >= 512usize && stk_arg.len() >= 512usize && pos.len() >= 1usize && uval.len() >= 1usize && sval.len() >= 1usize
{
  let end: usize = ins_off + ins_len
  if end > buf.len() { return ERR_TRUNCATED }
  let mut p: usize = ins_off
  let mut loc: u64 = cfa_state[0usize]
  let mut creg: u64 = cfa_state[1usize]
  let mut coff: u64 = cfa_state[2usize]
  let mut sp: usize = 0usize

  while p < end {
    if stop_at_pc && loc > target_pc { break }
    let op: u8 = buf[p]
    p = p + 1usize
    let hi2: u8 = op & 192u8
    let lo6: u8 = op & 63u8

    if hi2 == 64u8 {
      // DW_CFA_advance_loc
      let next_loc: u64 = loc + (lo6 as u64) * code_align
      if stop_at_pc && next_loc > target_pc { break }
      loc = next_loc
    } else if hi2 == 128u8 {
      // DW_CFA_offset (1-byte ULEB fast path)
      let mut u: u64 = 0u64
      if p < end {
        let b0: u8 = buf[p]
        if b0 < 128u8 {
          u = b0 as u64
          p = p + 1usize
        } else {
          pos[0usize] = p
          let rc: i32 = read_uleb128(buf, end, pos, uval)
          if rc != OK { return rc }
          p = pos[0usize]
          u = uval[0usize]
        }
      } else {
        return ERR_TRUNCATED
      }
      let r: usize = lo6 as usize
      if r < 32usize {
        reg_rule[r] = RULE_OFFSET
        reg_arg[r] = (u as i64) * data_align
      } else {
        return ERR_CFA_OP
      }
    } else if hi2 == 192u8 {
      // DW_CFA_restore
      let r: usize = lo6 as usize
      if r < 32usize {
        reg_rule[r] = init_rule[r]
        reg_arg[r] = init_arg[r]
      } else {
        return ERR_CFA_OP
      }
    } else if op == 0u8 {
      // DW_CFA_nop
    } else if op == 12u8 {
      // DW_CFA_def_cfa (hot path)
      let mut r: u64 = 0u64
      if p < end {
        let b0: u8 = buf[p]
        if b0 < 128u8 { r = b0 as u64; p = p + 1usize } else {
          pos[0usize] = p; let rc1: i32 = read_uleb128(buf, end, pos, uval); if rc1 != OK { return rc1 }; p = pos[0usize]; r = uval[0usize]
        }
      } else { return ERR_TRUNCATED }
      if r >= 32u64 { return ERR_CFA_OP }
      let mut o: u64 = 0u64
      if p < end {
        let b0: u8 = buf[p]
        if b0 < 128u8 { o = b0 as u64; p = p + 1usize } else {
          pos[0usize] = p; let rc2: i32 = read_uleb128(buf, end, pos, uval); if rc2 != OK { return rc2 }; p = pos[0usize]; o = uval[0usize]
        }
      } else { return ERR_TRUNCATED }
      creg = r
      coff = o
    } else if op == 13u8 {
      // DW_CFA_def_cfa_register (hot path)
      let mut r: u64 = 0u64
      if p < end {
        let b0: u8 = buf[p]
        if b0 < 128u8 { r = b0 as u64; p = p + 1usize } else {
          pos[0usize] = p; let rc1: i32 = read_uleb128(buf, end, pos, uval); if rc1 != OK { return rc1 }; p = pos[0usize]; r = uval[0usize]
        }
      } else { return ERR_TRUNCATED }
      if r >= 32u64 { return ERR_CFA_OP }
      creg = r
    } else if op == 14u8 {
      // DW_CFA_def_cfa_offset (hot path)
      let mut o: u64 = 0u64
      if p < end {
        let b0: u8 = buf[p]
        if b0 < 128u8 { o = b0 as u64; p = p + 1usize } else {
          pos[0usize] = p; let rc1: i32 = read_uleb128(buf, end, pos, uval); if rc1 != OK { return rc1 }; p = pos[0usize]; o = uval[0usize]
        }
      } else { return ERR_TRUNCATED }
      coff = o
    } else if op == 10u8 {
      // DW_CFA_remember_state
      if sp < 16usize {
        stk_cfa_reg[sp] = creg
        stk_cfa_off[sp] = coff as i64
        let base: usize = sp * 32usize
        for r in 0usize..32usize {
          stk_rule[(base + r) & 511usize] = reg_rule[r]
          stk_arg[(base + r) & 511usize] = reg_arg[r]
        }
        sp = sp + 1usize
      } else {
        return ERR_CFA_STACK
      }
    } else if op == 11u8 {
      // DW_CFA_restore_state
      if sp == 0usize { return ERR_CFA_STACK }
      sp = sp - 1usize
      if sp < 16usize {
        creg = stk_cfa_reg[sp]
        coff = stk_cfa_off[sp] as u64
        let base: usize = sp * 32usize
        for r in 0usize..32usize {
          reg_rule[r] = stk_rule[(base + r) & 511usize]
          reg_arg[r] = stk_arg[(base + r) & 511usize]
        }
      } else {
        return ERR_CFA_STACK
      }
    } else if op == 1u8 {
      // DW_CFA_set_loc
      if p + 8usize > end { return ERR_TRUNCATED }
      let next_loc: u64 = rd_u64(buf, p)
      p = p + 8usize
      if stop_at_pc && next_loc > target_pc { break }
      loc = next_loc
    } else if op == 2u8 {
      // DW_CFA_advance_loc1
      if p < end {
        let d: u64 = buf[p] as u64
        p = p + 1usize
        let next_loc: u64 = loc + d * code_align
        if stop_at_pc && next_loc > target_pc { break }
        loc = next_loc
      } else {
        return ERR_TRUNCATED
      }
    } else if op == 3u8 {
      // DW_CFA_advance_loc2
      if p + 2usize > end { return ERR_TRUNCATED }
      let d: u64 = rd_u16(buf, p) as u64
      p = p + 2usize
      let next_loc: u64 = loc + d * code_align
      if stop_at_pc && next_loc > target_pc { break }
      loc = next_loc
    } else if op == 4u8 {
      // DW_CFA_advance_loc4
      if p + 4usize > end { return ERR_TRUNCATED }
      let d: u64 = rd_u32(buf, p) as u64
      p = p + 4usize
      let next_loc: u64 = loc + d * code_align
      if stop_at_pc && next_loc > target_pc { break }
      loc = next_loc
    } else if op == 5u8 {
      // DW_CFA_offset_extended
      pos[0usize] = p
      let rc1: i32 = read_uleb128(buf, end, pos, uval)
      if rc1 != OK { return rc1 }
      let r: usize = uval[0usize] as usize
      if r < 32usize {
        let rc2: i32 = read_uleb128(buf, end, pos, uval)
        if rc2 != OK { return rc2 }
        p = pos[0usize]
        reg_rule[r] = RULE_OFFSET
        reg_arg[r] = (uval[0usize] as i64) * data_align
      } else { return ERR_CFA_OP }
    } else if op == 6u8 {
      // DW_CFA_restore_extended
      pos[0usize] = p
      let rc1: i32 = read_uleb128(buf, end, pos, uval)
      if rc1 != OK { return rc1 }
      p = pos[0usize]
      let r: usize = uval[0usize] as usize
      if r < 32usize {
        reg_rule[r] = init_rule[r]
        reg_arg[r] = init_arg[r]
      } else { return ERR_CFA_OP }
    } else if op == 7u8 {
      // DW_CFA_undefined
      pos[0usize] = p
      let rc1: i32 = read_uleb128(buf, end, pos, uval)
      if rc1 != OK { return rc1 }
      p = pos[0usize]
      let r: usize = uval[0usize] as usize
      if r < 32usize {
        reg_rule[r] = RULE_UNDEF
        reg_arg[r] = 0i64
      } else { return ERR_CFA_OP }
    } else if op == 8u8 {
      // DW_CFA_same_value
      pos[0usize] = p
      let rc1: i32 = read_uleb128(buf, end, pos, uval)
      if rc1 != OK { return rc1 }
      p = pos[0usize]
      let r: usize = uval[0usize] as usize
      if r < 32usize {
        reg_rule[r] = RULE_SAME
        reg_arg[r] = 0i64
      } else { return ERR_CFA_OP }
    } else if op == 9u8 {
      // DW_CFA_register
      pos[0usize] = p
      let rc1: i32 = read_uleb128(buf, end, pos, uval)
      if rc1 != OK { return rc1 }
      let r1: usize = uval[0usize] as usize
      let rc2: i32 = read_uleb128(buf, end, pos, uval)
      if rc2 != OK { return rc2 }
      p = pos[0usize]
      let r2: usize = uval[0usize] as usize
      if r1 < 32usize && r2 < 32usize {
        reg_rule[r1] = RULE_REGISTER
        reg_arg[r1] = r2 as i64
      } else { return ERR_CFA_OP }
    } else if op == 17u8 {
      // DW_CFA_offset_extended_sf
      pos[0usize] = p
      let rc1: i32 = read_uleb128(buf, end, pos, uval)
      if rc1 != OK { return rc1 }
      let r: usize = uval[0usize] as usize
      if r < 32usize {
        let rc2: i32 = read_sleb128(buf, end, pos, sval)
        if rc2 != OK { return rc2 }
        p = pos[0usize]
        reg_rule[r] = RULE_OFFSET
        reg_arg[r] = sval[0usize] * data_align
      } else { return ERR_CFA_OP }
    } else if op == 18u8 {
      // DW_CFA_def_cfa_sf
      pos[0usize] = p
      let rc1: i32 = read_uleb128(buf, end, pos, uval)
      if rc1 != OK { return rc1 }
      let r: u64 = uval[0usize]
      if r >= 32u64 { return ERR_CFA_OP }
      let rc2: i32 = read_sleb128(buf, end, pos, sval)
      if rc2 != OK { return rc2 }
      p = pos[0usize]
      creg = r
      coff = (sval[0usize] * data_align) as u64
    } else if op == 19u8 {
      // DW_CFA_def_cfa_offset_sf
      pos[0usize] = p
      let rc1: i32 = read_sleb128(buf, end, pos, sval)
      if rc1 != OK { return rc1 }
      p = pos[0usize]
      coff = (sval[0usize] * data_align) as u64
    } else if op == 20u8 {
      // DW_CFA_val_offset
      pos[0usize] = p
      let rc1: i32 = read_uleb128(buf, end, pos, uval)
      if rc1 != OK { return rc1 }
      let r: usize = uval[0usize] as usize
      if r < 32usize {
        let rc2: i32 = read_uleb128(buf, end, pos, uval)
        if rc2 != OK { return rc2 }
        p = pos[0usize]
        reg_rule[r] = RULE_VAL_OFFSET
        reg_arg[r] = (uval[0usize] as i64) * data_align
      } else { return ERR_CFA_OP }
    } else if op == 21u8 {
      // DW_CFA_val_offset_sf
      pos[0usize] = p
      let rc1: i32 = read_uleb128(buf, end, pos, uval)
      if rc1 != OK { return rc1 }
      let r: usize = uval[0usize] as usize
      if r < 32usize {
        let rc2: i32 = read_sleb128(buf, end, pos, sval)
        if rc2 != OK { return rc2 }
        p = pos[0usize]
        reg_rule[r] = RULE_VAL_OFFSET
        reg_arg[r] = sval[0usize] * data_align
      } else { return ERR_CFA_OP }
    } else {
      return ERR_CFA_OP
    }
  }
  cfa_state[0usize] = loc
  cfa_state[1usize] = creg
  cfa_state[2usize] = coff
  OK
}

// Finds FDE covering pc and evaluates CIE initial instructions + FDE instructions up to pc.
fn eval_cfi_at_pc(
  buf: &[u8],
  pc: u64,
  cie_code_align: &[u64],
  cie_data_align: &[i64],
  cie_ra_reg: &[u8],
  cie_init_off: &[usize],
  cie_init_len: &[usize],
  fde_cie_idx: &[u16],
  fde_pc_begin: &[u64],
  fde_pc_range: &[u64],
  fde_ins_off: &[usize],
  fde_ins_len: &[usize],
  n_fde: usize,
  cfa_state: &mut [u64],
  reg_rule: &mut [u8],
  reg_arg: &mut [i64],
  init_rule: &mut [u8],
  init_arg: &mut [i64],
  stk_cfa_reg: &mut [u64],
  stk_cfa_off: &mut [i64],
  stk_rule: &mut [u8],
  stk_arg: &mut [i64],
  out_ra_reg: &mut [u8],
  pos: &mut [usize],
  uval: &mut [u64],
  sval: &mut [i64]
) -> i32
  requires n_fde <= fde_cie_idx.len() && n_fde <= fde_pc_begin.len() && n_fde <= fde_pc_range.len() && n_fde <= fde_ins_off.len() && n_fde <= fde_ins_len.len() && cie_code_align.len() == cie_data_align.len() && cie_code_align.len() == cie_ra_reg.len() && cie_code_align.len() == cie_init_off.len() && cie_code_align.len() == cie_init_len.len() && cfa_state.len() >= 3usize && reg_rule.len() >= 32usize && reg_arg.len() >= 32usize && init_rule.len() >= 32usize && init_arg.len() >= 32usize && stk_cfa_reg.len() >= 16usize && stk_cfa_off.len() >= 16usize && stk_rule.len() >= 512usize && stk_arg.len() >= 512usize && out_ra_reg.len() >= 1usize && pos.len() >= 1usize && uval.len() >= 1usize && sval.len() >= 1usize
{
  let mut found: bool = false
  let mut fu: usize = 0usize
  let mut i: usize = 0usize
  while i < n_fde {
    let b: u64 = fde_pc_begin[i]
    let r: u64 = fde_pc_range[i]
    if pc >= b && pc < b + r { fu = i; found = true; break }
    i = i + 1usize
  }
  if !found { return ERR_NOT_FOUND }
  if fu < n_fde {
    let cu: usize = fde_cie_idx[fu] as usize
    if cu < cie_code_align.len() {
      for r in 0usize..32usize {
        reg_rule[r] = RULE_SAME
        reg_arg[r] = 0i64
      }
      cfa_state[0usize] = fde_pc_begin[fu]
      cfa_state[1usize] = 0u64
      cfa_state[2usize] = 0u64

      // Execute CIE initial instructions
      let ioff: usize = cie_init_off[cu]
      let ilen: usize = cie_init_len[cu]
      if ioff > buf.len() || ilen > buf.len() - ioff { return ERR_TRUNCATED }
      let rc1: i32 = exec_cfa_program(
        buf, ioff, ilen, cie_code_align[cu], cie_data_align[cu],
        pc, false, cfa_state, reg_rule, reg_arg, init_rule, init_arg,
        stk_cfa_reg, stk_cfa_off, stk_rule, stk_arg, pos, uval, sval
      )
      if rc1 != OK { return rc1 }

      // Snapshot initial rules for DW_CFA_restore
      for r in 0usize..32usize {
        init_rule[r] = reg_rule[r]
        init_arg[r] = reg_arg[r]
      }
      cfa_state[0usize] = fde_pc_begin[fu]

      // Execute FDE instructions up to target pc
      let foff: usize = fde_ins_off[fu]
      let flen: usize = fde_ins_len[fu]
      if foff > buf.len() || flen > buf.len() - foff { return ERR_TRUNCATED }
      let rc2: i32 = exec_cfa_program(
        buf, foff, flen, cie_code_align[cu], cie_data_align[cu],
        pc, true, cfa_state, reg_rule, reg_arg, init_rule, init_arg,
        stk_cfa_reg, stk_cfa_off, stk_rule, stk_arg, pos, uval, sval
      )
      if rc2 != OK { return rc2 }
      out_ra_reg[0usize] = cie_ra_reg[cu]
      return OK
    }
    return ERR_BAD_CIE
  }
  ERR_NOT_FOUND
}

// Fast CFI evaluation using pre-evaluated CIE initial register/CFA state (exact DWARF v5 semantics).
fn eval_cfi_at_pc_cached(
  buf: &[u8],
  pc: u64,
  cie_code_align: &[u64],
  cie_data_align: &[i64],
  cie_ra_reg: &[u8],
  cie_creg: &[u64],
  cie_coff: &[u64],
  cie_rule: &[u8],
  cie_arg: &[i64],
  fde_cie_idx: &[u16],
  fde_pc_begin: &[u64],
  fde_pc_range: &[u64],
  fde_ins_off: &[usize],
  fde_ins_len: &[usize],
  n_fde: usize,
  cfa_state: &mut [u64],
  reg_rule: &mut [u8],
  reg_arg: &mut [i64],
  init_rule: &mut [u8],
  init_arg: &mut [i64],
  stk_cfa_reg: &mut [u64],
  stk_cfa_off: &mut [i64],
  stk_rule: &mut [u8],
  stk_arg: &mut [i64],
  out_ra_reg: &mut [u8],
  pos: &mut [usize],
  uval: &mut [u64],
  sval: &mut [i64]
) -> i32
  requires n_fde <= fde_cie_idx.len() && n_fde <= fde_pc_begin.len() && n_fde <= fde_pc_range.len() && n_fde <= fde_ins_off.len() && n_fde <= fde_ins_len.len() && cie_code_align.len() == cie_data_align.len() && cie_code_align.len() == cie_ra_reg.len() && cie_code_align.len() == cie_creg.len() && cie_code_align.len() == cie_coff.len() && cie_rule.len() >= 256usize && cie_arg.len() >= 256usize && cfa_state.len() >= 3usize && reg_rule.len() >= 32usize && reg_arg.len() >= 32usize && init_rule.len() >= 32usize && init_arg.len() >= 32usize && stk_cfa_reg.len() >= 16usize && stk_cfa_off.len() >= 16usize && stk_rule.len() >= 512usize && stk_arg.len() >= 512usize && out_ra_reg.len() >= 1usize && pos.len() >= 1usize && uval.len() >= 1usize && sval.len() >= 1usize
{
  let mut found: bool = false
  let mut fu: usize = 0usize
  let mut i: usize = 0usize
  while i < n_fde {
    let b: u64 = fde_pc_begin[i]
    let r: u64 = fde_pc_range[i]
    if pc >= b && pc < b + r { fu = i; found = true; break }
    i = i + 1usize
  }
  if !found { return ERR_NOT_FOUND }
  if fu < n_fde {
    let cu: usize = fde_cie_idx[fu] as usize
    if cu < cie_code_align.len() && cu < 8usize {
      let cbase: usize = cu * 32usize
      for r in 0usize..32usize {
        let rr: u8 = cie_rule[(cbase + r) & 255usize]
        let ra: i64 = cie_arg[(cbase + r) & 255usize]
        reg_rule[r] = rr
        reg_arg[r] = ra
        init_rule[r] = rr
        init_arg[r] = ra
      }
      cfa_state[0usize] = fde_pc_begin[fu]
      cfa_state[1usize] = cie_creg[cu]
      cfa_state[2usize] = cie_coff[cu]

      let foff: usize = fde_ins_off[fu]
      let flen: usize = fde_ins_len[fu]
      if foff > buf.len() || flen > buf.len() - foff { return ERR_TRUNCATED }
      let rc2: i32 = exec_cfa_program(
        buf, foff, flen, cie_code_align[cu], cie_data_align[cu],
        pc, true, cfa_state, reg_rule, reg_arg, init_rule, init_arg,
        stk_cfa_reg, stk_cfa_off, stk_rule, stk_arg, pos, uval, sval
      )
      if rc2 != OK { return rc2 }
      out_ra_reg[0usize] = cie_ra_reg[cu]
      return OK
    }
    return ERR_BAD_CIE
  }
  ERR_NOT_FOUND
}

// ============================================================================
// 8. Synthetic 6-Mode DWARF v5 Wire Generator (Identical in Phase/C++/Python)
// ============================================================================

fn emit_cstr(buf: &mut [u8], p_in: usize, s: str) -> usize
  requires p_in + s.len() + 1usize <= buf.len()
{
  let n: usize = s.len()
  for i in 0usize..n { buf[p_in + i] = str_byte(s, i) }
  buf[p_in + n] = 0u8
  p_in + n + 1usize
}

// Builds a complete, valid DWARF v5 DW5B bundle for mode m in 0..6 and seed.
// Contains: .debug_str, .debug_abbrev, .debug_info (CU + 8 subprograms),
// .debug_line (DWARF v5 header + 4 files + 64 line rows using special/std/ext ops),
// and .eh_frame (1 CIE + 8 FDEs using def_cfa, advance_loc, offset, remember/restore_state).
fn build_dwarf5_mode_bundle(buf: &mut [u8], mode: usize, seed: u64) -> usize
  requires buf.len() >= 16384usize
{
  region gr {
  // Header reserved: 12 + 5 * 12 = 72 bytes (5 sections: info, abbrev, line, str, eh_frame)
  let mut p: usize = 72usize

  // 1) .debug_str
  let str_off: usize = p
  let s_cu: u32 = (p - str_off) as u32
  let cs_1: str = "kernel_unit.c"
  if !(p + cs_1.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_1)
  let s_f0: u32 = (p - str_off) as u32
  let cs_2: str = "src/core.c"
  if !(p + cs_2.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_2)
  let s_f1: u32 = (p - str_off) as u32
  let cs_3: str = "src/sched.c"
  if !(p + cs_3.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_3)
  let s_f2: u32 = (p - str_off) as u32
  let cs_4: str = "src/net.c"
  if !(p + cs_4.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_4)
  let s_f3: u32 = (p - str_off) as u32
  let cs_5: str = "include/inline.h"
  if !(p + cs_5.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_5)
  let mut fn_str_offs = alloc<u32>(8usize) in gr
  fn_str_offs[0usize] = (p - str_off) as u32
  let cs_6: str = "entry_main"
  if !(p + cs_6.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_6)
  fn_str_offs[1usize] = (p - str_off) as u32
  let cs_7: str = "dispatch_loop"
  if !(p + cs_7.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_7)
  fn_str_offs[2usize] = (p - str_off) as u32
  let cs_8: str = "parse_packet"
  if !(p + cs_8.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_8)
  fn_str_offs[3usize] = (p - str_off) as u32
  let cs_9: str = "route_lookup"
  if !(p + cs_9.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_9)
  fn_str_offs[4usize] = (p - str_off) as u32
  let cs_10: str = "crypto_seal"
  if !(p + cs_10.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_10)
  fn_str_offs[5usize] = (p - str_off) as u32
  let cs_11: str = "flush_tx_ring"
  if !(p + cs_11.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_11)
  fn_str_offs[6usize] = (p - str_off) as u32
  let cs_12: str = "unwind_trap"
  if !(p + cs_12.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_12)
  fn_str_offs[7usize] = (p - str_off) as u32
  let cs_13: str = "leaf_checksum"
  if !(p + cs_13.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_13)
  let str_len: usize = p - str_off

  // 2) .debug_abbrev
  let ab_off: usize = p
  // Abbrev 1: DW_TAG_compile_unit (17), has_children=1
  //   DW_AT_name (3) DW_FORM_strp (14)
  //   DW_AT_low_pc (17) DW_FORM_addr (1)
  //   DW_AT_high_pc (18) DW_FORM_data4 (6)
  //   DW_AT_stmt_list (16) DW_FORM_sec_offset (23)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 1u64)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_TAG_COMPILE_UNIT)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_NAME)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_STRP)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_LOW_PC)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_ADDR)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_HIGH_PC)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_DATA4)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_STMT_LIST)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_SEC_OFFSET)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  // Abbrev 2: DW_TAG_subprogram (46), has_children=1
  //   DW_AT_name (3) DW_FORM_strp (14)
  //   DW_AT_low_pc (17) DW_FORM_addr (1)
  //   DW_AT_high_pc (18) DW_FORM_udata (15)
  //   DW_AT_decl_line (59) DW_FORM_udata (15)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 2u64)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_TAG_SUBPROGRAM)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_NAME)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_STRP)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_LOW_PC)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_ADDR)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_HIGH_PC)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_UDATA)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_DECL_LINE)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_UDATA)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  // Abbrev 3: DW_TAG_inlined_subroutine (29), has_children=0
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 3u64)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_TAG_INLINED_SUBROUTINE)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_NAME)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_STRP)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_LOW_PC)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_ADDR)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_HIGH_PC)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_UDATA)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_AT_DECL_LINE)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_IMPLICIT_CONST)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_sleb128(buf, p, 42i64)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  // End of abbrev table
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  let ab_len: usize = p - ab_off

  // Base PC for this unit
  let base_pc: u64 = 4194304u64 + ((mode as u64) * 65536u64) + ((seed & 15u64) * 4096u64)
  let fn_stride: u64 = 256u64

  // 3) .debug_info (DWARF v5 CU)
  let info_off: usize = p
  let info_len_pos: usize = p
  p = p + 4usize
  if !(p + 2usize <= buf.len()) { return dw_bundle_fail() }
  wr_u16(buf, p, 5u16)
  p = p + 2usize // version = 5
  if !(p < buf.len()) { return dw_bundle_fail() } // DW_UT_compile
  p = wr_u8(buf, p, 1u8)
  if !(p < buf.len()) { return dw_bundle_fail() } // address_size = 8
  p = wr_u8(buf, p, 8u8)
  if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, p, 0u32)
  p = p + 4usize // debug_abbrev_offset = 0
  // CU DIE (abbrev 1)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 1u64)
  if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, p, s_cu)
  p = p + 4usize
  if !(p + 8usize <= buf.len()) { return dw_bundle_fail() }
  wr_u64(buf, p, base_pc)
  p = p + 8usize
  if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, p, (8u64 * fn_stride) as u32)
  p = p + 4usize
  if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, p, 0u32)
  p = p + 4usize
  // 8 Subprograms (each with 1 inlined child)
  let mut fi: usize = 0usize
  while fi < 8usize {
    let f_pc: u64 = base_pc + (fi as u64) * fn_stride
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, 2u64)
    if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
    wr_u32(buf, p, fn_str_offs[fi])
    p = p + 4usize
    if !(p + 8usize <= buf.len()) { return dw_bundle_fail() }
    wr_u64(buf, p, f_pc)
    p = p + 8usize
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, fn_stride)
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, 10u64 + (fi as u64) * 20u64 + (mode as u64))
    // Inlined child (abbrev 3)
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, 3u64)
    if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
    wr_u32(buf, p, fn_str_offs[(fi + 3usize) & 7usize])
    p = p + 4usize
    if !(p + 8usize <= buf.len()) { return dw_bundle_fail() }
    wr_u64(buf, p, f_pc + 64u64)
    p = p + 8usize
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, 64u64)
    // End of subprogram children
    if !(p < buf.len()) { return dw_bundle_fail() }
    p = wr_u8(buf, p, 0u8)
    fi = fi + 1usize
  }
  // End of CU children
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(info_len_pos + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, info_len_pos, (p - info_len_pos - 4usize) as u32)
  let info_len: usize = p - info_off

  // 4) .debug_line (DWARF v5)
  let line_off: usize = p
  let line_len_pos: usize = p
  p = p + 4usize
  if !(p + 2usize <= buf.len()) { return dw_bundle_fail() }
  wr_u16(buf, p, 5u16)
  p = p + 2usize // version = 5
  if !(p + 25usize <= buf.len()) { return dw_bundle_fail() }
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 8u8)   // address_size = 8
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)   // segment_selector_size = 0
  let hdr_len_pos: usize = p
  p = p + 4usize
  let hdr_start: usize = p
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 4u8)   // min_inst_len = 4
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)   // max_ops_per_inst = 1
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)   // default_is_stmt = 1
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 251u8) // line_base = -5
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 14u8)  // line_range = 14
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 13u8)  // opcode_base = 13
  // standard_opcode_lengths[1..12]
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  // Directories: 1 format (DW_LNCT_path, DW_FORM_string), 1 dir
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_LNCT_PATH)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_STRING)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 1u64)
  let cs_14: str = "/work/phase"
  if !(p + cs_14.len() + 1usize <= buf.len()) { return dw_bundle_fail() }
  p = emit_cstr(buf, p, cs_14)
  // Files: 2 formats (DW_LNCT_path DW_FORM_strp, DW_LNCT_dir_index DW_FORM_udata), 4 files
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 2u8)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_LNCT_PATH)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_STRP)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_LNCT_DIR_INDEX)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, DW_FORM_UDATA)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 4u64)
  if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, p, s_f0)
  p = p + 4usize
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 0u64)
  if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, p, s_f1)
  p = p + 4usize
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 0u64)
  if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, p, s_f2)
  p = p + 4usize
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 0u64)
  if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, p, s_f3)
  p = p + 4usize
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 0u64)
  if !(hdr_len_pos + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, hdr_len_pos, (p - hdr_start) as u32)

  // Line number program: 8 functions x 8 line rows = 64 rows + end_sequence
  // Set initial address via DW_LNE_set_address (0, 9, 2, addr64)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 9u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 2u8)
  if !(p + 8usize <= buf.len()) { return dw_bundle_fail() }
  wr_u64(buf, p, base_pc)
  p = p + 8usize
  // Advance line to 10 + mode
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 3u8)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_sleb128(buf, p, 9i64 + (mode as i64))
  let mut r_fi: usize = 0usize
  while r_fi < 8usize {
    // Set file (0..3 in DWARF v5)
    if !(p < buf.len()) { return dw_bundle_fail() }
    p = wr_u8(buf, p, 4u8)
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, ((r_fi + mode) & 3usize) as u64)
    if !(p < buf.len()) { return dw_bundle_fail() } // DW_LNS_set_prologue_end
    p = wr_u8(buf, p, 10u8)
    // Emit 8 rows per function (each +32 bytes = +8 insts -> special opcode)
    let mut step: usize = 0usize
    while step < 8usize {
      if mode == 2usize && step == 4usize {
        // Exercise DW_LNE_set_discriminator
        if !(p < buf.len()) { return dw_bundle_fail() }
        p = wr_u8(buf, p, 0u8)
        if !(p < buf.len()) { return dw_bundle_fail() }
        p = wr_u8(buf, p, 2u8)
        if !(p < buf.len()) { return dw_bundle_fail() }
        p = wr_u8(buf, p, 4u8)
        if !(p < buf.len()) { return dw_bundle_fail() }
        p = wr_u8(buf, p, 2u8)
      }
      if mode == 4usize && step == 3usize {
        // Exercise negative line delta + set_column
        if !(p < buf.len()) { return dw_bundle_fail() }
        p = wr_u8(buf, p, 5u8)
        if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
        p = wr_uleb128(buf, p, 12u64)
      }
      // Special opcode: op_adv = 8 (step*32 bytes, or 0 for very first row of unit)
      let op_adv: u64 = if r_fi == 0usize && step == 0usize { 0u64 } else { 8u64 }
      let l_delta: i64 = if mode == 4usize && step == 5usize { -2i64 } else { 2i64 + ((step as i64) & 3i64) }
      let adj: u64 = ((l_delta - (-5i64)) as u64) + 14u64 * op_adv
      if !(p < buf.len()) { return dw_bundle_fail() }
      p = wr_u8(buf, p, (13u64 + adj) as u8)
      step = step + 1usize
    }
    r_fi = r_fi + 1usize
  }
  // Advance PC by 32 bytes (8 insts) and emit DW_LNE_end_sequence
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 2u8)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 8u64)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 0u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 1u8)
  if !(line_len_pos + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, line_len_pos, (p - line_len_pos - 4usize) as u32)
  let line_len: usize = p - line_off

  // 5) .eh_frame (1 CIE + 8 FDEs)
  let eh_off: usize = p
  let cie_start: usize = p
  let cie_len_pos: usize = p
  p = p + 4usize
  if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, p, 0u32)
  p = p + 4usize // CIE_id = 0 (.eh_frame)
  if !(p < buf.len()) { return dw_bundle_fail() } // version = 1
  p = wr_u8(buf, p, 1u8)
  let cs_15: str = "zR"
  if !(p + cs_15.len() + 1usize <= buf.len()) { return dw_bundle_fail() } // augmentation = "zR"
  p = emit_cstr(buf, p, cs_15)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 4u64) // code_alignment_factor = 4
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_sleb128(buf, p, -8i64) // data_alignment_factor = -8
  let ra_reg: u8 = if mode == 1usize { 16u8 } else { 30u8 } // x86_64 RIP=16, ARM64 LR=30
  let sp_reg: u8 = if mode == 1usize { 7u8 } else { 31u8 }  // x86_64 RSP=7, ARM64 SP=31
  let fp_reg: u8 = if mode == 1usize { 6u8 } else { 29u8 }  // x86_64 RBP=6, ARM64 FP=29
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, ra_reg)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 1u64) // aug_data_len = 1
  if !(p < buf.len()) { return dw_bundle_fail() } // DW_EH_PE_udata8 (0x04)
  p = wr_u8(buf, p, 4u8)
  // CIE initial instructions: DW_CFA_def_cfa(sp_reg, 16) + DW_CFA_offset(ra_reg, 1)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 12u8)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, sp_reg as u64)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 16u64)
  if !(p < buf.len()) { return dw_bundle_fail() }
  p = wr_u8(buf, p, 128u8 | ra_reg)
  if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
  p = wr_uleb128(buf, p, 1u64)
  if !(cie_len_pos + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, cie_len_pos, (p - cie_len_pos - 4usize) as u32)

  // 8 FDEs covering base_pc + i * 256
  let mut ef: usize = 0usize
  while ef < 8usize {
    let fde_len_pos: usize = p
    p = p + 4usize
    let cie_ptr_pos: usize = p
    if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
    wr_u32(buf, p, (cie_ptr_pos - cie_start) as u32)
    p = p + 4usize
    if !(p + 8usize <= buf.len()) { return dw_bundle_fail() }
    wr_u64(buf, p, base_pc + (ef as u64) * fn_stride)
    p = p + 8usize
    if !(p + 8usize <= buf.len()) { return dw_bundle_fail() }
    wr_u64(buf, p, fn_stride)
    p = p + 8usize
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, 0u64) // FDE aug_data_len = 0
    // Prologue CFA ops:
    // +16 bytes (advance_loc 4): def_cfa_offset 48 + (ef*16), save fp_reg at -16, ra_reg at -8
    if !(p < buf.len()) { return dw_bundle_fail() }
    p = wr_u8(buf, p, 64u8 | 4u8)
    if !(p < buf.len()) { return dw_bundle_fail() }
    p = wr_u8(buf, p, 14u8)
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, 48u64 + (ef as u64) * 16u64)
    if !(p < buf.len()) { return dw_bundle_fail() }
    p = wr_u8(buf, p, 128u8 | fp_reg)
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, 2u64)
    if !(p < buf.len()) { return dw_bundle_fail() }
    p = wr_u8(buf, p, 128u8 | ra_reg)
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, 1u64)
    // +16 bytes (advance_loc 4): def_cfa_register fp_reg
    if !(p < buf.len()) { return dw_bundle_fail() }
    p = wr_u8(buf, p, 64u8 | 4u8)
    if !(p < buf.len()) { return dw_bundle_fail() }
    p = wr_u8(buf, p, 13u8)
    if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
    p = wr_uleb128(buf, p, fp_reg as u64)
    if mode == 3usize || mode == 5usize {
      // Shrink-wrapped epilogue test: remember_state, +64 bytes, restore fp & def_cfa(sp, 16), +32 bytes, restore_state
      if !(p < buf.len()) { return dw_bundle_fail() } // DW_CFA_remember_state
      p = wr_u8(buf, p, 10u8)
      if !(p < buf.len()) { return dw_bundle_fail() }
      p = wr_u8(buf, p, 64u8 | 16u8)
      if !(p < buf.len()) { return dw_bundle_fail() }
      p = wr_u8(buf, p, 12u8)
      if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
      p = wr_uleb128(buf, p, sp_reg as u64)
      if !(p + 10usize <= buf.len()) { return dw_bundle_fail() }
      p = wr_uleb128(buf, p, 16u64)
      if !(p < buf.len()) { return dw_bundle_fail() } // DW_CFA_restore fp_reg
      p = wr_u8(buf, p, 192u8 | fp_reg)
      if !(p < buf.len()) { return dw_bundle_fail() }
      p = wr_u8(buf, p, 64u8 | 8u8)
      if !(p < buf.len()) { return dw_bundle_fail() } // DW_CFA_restore_state
      p = wr_u8(buf, p, 11u8)
    }
    if !(fde_len_pos + 4usize <= buf.len()) { return dw_bundle_fail() }
    wr_u32(buf, fde_len_pos, (p - fde_len_pos - 4usize) as u32)
    ef = ef + 1usize
  }
  // Zero terminator
  if !(p + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, p, 0u32)
  p = p + 4usize
  let eh_len: usize = p - eh_off

  // Write DW5B header at 0..72
  buf[0usize] = 68u8; buf[1usize] = 87u8; buf[2usize] = 53u8; buf[3usize] = 66u8
  if !(4usize + 2usize <= buf.len()) { return dw_bundle_fail() }
  wr_u16(buf, 4usize, 5u16)
  if !(6usize + 2usize <= buf.len()) { return dw_bundle_fail() }
  wr_u16(buf, 6usize, mode as u16)
  if !(8usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 8usize, 5u32)
  if !(12usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 12usize, SEC_DEBUG_STR as u32)
  if !(16usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 16usize, str_off as u32)
  if !(20usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 20usize, str_len as u32)
  if !(24usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 24usize, SEC_DEBUG_ABBREV as u32)
  if !(28usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 28usize, ab_off as u32)
  if !(32usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 32usize, ab_len as u32)
  if !(36usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 36usize, SEC_DEBUG_INFO as u32)
  if !(40usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 40usize, info_off as u32)
  if !(44usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 44usize, info_len as u32)
  if !(48usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 48usize, SEC_DEBUG_LINE as u32)
  if !(52usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 52usize, line_off as u32)
  if !(56usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 56usize, line_len as u32)
  if !(60usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 60usize, SEC_EH_FRAME as u32)
  if !(64usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 64usize, eh_off as u32)
  if !(68usize + 4usize <= buf.len()) { return dw_bundle_fail() }
  wr_u32(buf, 68usize, eh_len as u32)
  p
  }
}

// ============================================================================
// 9. Matched-Core 6-Mode Benchmark (600,000+ PC->file:line + CFI Unwind Ops)
// ============================================================================

// Pure chunk worker: writes 15 u64s into out15:
//   out15[0] = err (as u64)
//   out15[1] = line_ops
//   out15[2] = cfi_ops
//   out15[3..9] = mode_sum[0..6]
//   out15[9..15] = mode_xor[0..6]
fn bench_worker_chunk(
  wire_buf: &[u8],
  unit_offs: &[usize],
  unit_lens: &[usize],
  unit_bases: &[u64],
  u_start: usize,
  u_end: usize,
  ops_per_unit: usize,
  out15: &mut [u64]
) -> i32
  requires u_start <= u_end && u_end <= unit_offs.len() && u_end <= unit_lens.len() && u_end <= unit_bases.len() && out15.len() >= 15usize
{
  for k in 0usize..15usize { out15[k] = 0u64 }
  region wr {
    let mut sec_off = alloc<usize>(9usize) in wr
    let mut sec_len = alloc<usize>(9usize) in wr

    let mut row_addr = alloc<u64>(128usize) in wr
    let mut row_file = alloc<u32>(128usize) in wr
    let mut row_line = alloc<u32>(128usize) in wr
    let mut row_col = alloc<u16>(128usize) in wr
    let mut row_flags = alloc<u8>(128usize) in wr
    let mut file_off = alloc<usize>(16usize) in wr
    let mut file_len = alloc<usize>(16usize) in wr
    let mut line_cnt = alloc<usize>(4usize) in wr

    let mut ab_code = alloc<u32>(32usize) in wr
    let mut ab_tag = alloc<u32>(32usize) in wr
    let mut ab_has_ch = alloc<u8>(32usize) in wr
    let mut ab_attr_start = alloc<u32>(32usize) in wr
    let mut ab_attr_cnt = alloc<u16>(32usize) in wr
    let mut attr_name = alloc<u16>(128usize) in wr
    let mut attr_form = alloc<u16>(128usize) in wr
    let mut attr_const = alloc<i64>(128usize) in wr
    let mut ab_cnt = alloc<usize>(2usize) in wr

    let mut die_tag = alloc<u32>(64usize) in wr
    let mut die_depth = alloc<u16>(64usize) in wr
    let mut die_low = alloc<u64>(64usize) in wr
    let mut die_high = alloc<u64>(64usize) in wr
    let mut die_noff = alloc<usize>(64usize) in wr
    let mut die_nlen = alloc<usize>(64usize) in wr
    let mut die_dline = alloc<u32>(64usize) in wr
    let mut die_cnt = alloc<usize>(3usize) in wr

    let mut cie_roff = alloc<usize>(8usize) in wr
    let mut cie_ca = alloc<u64>(8usize) in wr
    let mut cie_da = alloc<i64>(8usize) in wr
    let mut cie_ra = alloc<u8>(8usize) in wr
    let mut cie_fenc = alloc<u8>(8usize) in wr
    let mut cie_hz = alloc<u8>(8usize) in wr
    let mut cie_ioff = alloc<usize>(8usize) in wr
    let mut cie_ilen = alloc<usize>(8usize) in wr
    let mut fde_ci = alloc<u16>(32usize) in wr
    let mut fde_b = alloc<u64>(32usize) in wr
    let mut fde_r = alloc<u64>(32usize) in wr
    let mut fde_ioff = alloc<usize>(32usize) in wr
    let mut fde_ilen = alloc<usize>(32usize) in wr
    let mut cfi_cnt = alloc<usize>(2usize) in wr

    let mut cfa_st = alloc<u64>(3usize) in wr
    let mut reg_rule = alloc<u8>(32usize) in wr
    let mut reg_arg = alloc<i64>(32usize) in wr
    let mut init_rule = alloc<u8>(32usize) in wr
    let mut init_arg = alloc<i64>(32usize) in wr
    let mut stk_creg = alloc<u64>(16usize) in wr
    let mut stk_coff = alloc<i64>(16usize) in wr
    let mut stk_rule = alloc<u8>(512usize) in wr
    let mut stk_arg = alloc<i64>(512usize) in wr
    let mut ra_out = alloc<u8>(1usize) in wr
    let mut cfa_pos = alloc<usize>(1usize) in wr
    let mut cfa_uval = alloc<u64>(1usize) in wr
    let mut cfa_sval = alloc<i64>(1usize) in wr
    let mut sc_utmp = alloc<u64>(1usize) in wr
    let mut sc_str = alloc<usize>(2usize) in wr
    let mut sc_fmt_ct = alloc<u64>(16usize) in wr
    let mut sc_fmt_fm = alloc<u64>(16usize) in wr
    let mut sc_fkind = alloc<u8>(1usize) in wr
    let mut cie_creg = alloc<u64>(8usize) in wr
    let mut cie_coff = alloc<u64>(8usize) in wr
    let mut cie_rule = alloc<u8>(256usize) in wr
    let mut cie_arg = alloc<i64>(256usize) in wr

    let half_ops: usize = ops_per_unit / 2usize
    let mut u: usize = u_start
    while u < u_end {
      let uo: usize = unit_offs[u]
      let ul: usize = unit_lens[u]
      let ubase: u64 = unit_bases[u]
      if uo > wire_buf.len() || ul > wire_buf.len() - uo {
        return ERR_TRUNCATED
      }
      let slice = &wire_buf[uo..(uo + ul)]
      if ul > slice.len() { return ERR_TRUNCATED }
      let rc0: i32 = parse_dw5b_sections(slice, ul, sec_off, sec_len)
      if rc0 != OK { return rc0 }

      let l_off: usize = sec_off[2usize]; let l_len: usize = sec_len[2usize]
      let s_off: usize = sec_off[3usize]; let s_len: usize = sec_len[3usize]
      let ls_off: usize = sec_off[8usize]; let ls_len: usize = sec_len[8usize]
      if l_off > slice.len() || l_len > slice.len() - l_off { return ERR_TRUNCATED }
      if s_off > slice.len() || s_len > slice.len() - s_off { return ERR_TRUNCATED }
      if ls_off > slice.len() || ls_len > slice.len() - ls_off { return ERR_TRUNCATED }
      let rc1: i32 = parse_debug_line_v5(
        slice, l_off, l_len,
        s_off, s_len,
        ls_off, ls_len,
        row_addr, row_file, row_line, row_col, row_flags, file_off, file_len, line_cnt,
        cfa_pos, cfa_uval, sc_utmp, cfa_sval, sc_str, sc_fmt_ct, sc_fmt_fm
      )
      if rc1 != OK { return rc1 }

      let ab_off: usize = sec_off[1usize]; let ab_len: usize = sec_len[1usize]
      if ab_off > slice.len() || ab_len > slice.len() - ab_off { return ERR_TRUNCATED }
      let rc2: i32 = parse_debug_abbrev(
        slice, ab_off, ab_len,
        ab_code, ab_tag, ab_has_ch, ab_attr_start, ab_attr_cnt,
        attr_name, attr_form, attr_const, ab_cnt,
        cfa_pos, cfa_uval, cfa_sval
      )
      if rc2 != OK { return rc2 }

      let i_off: usize = sec_off[0usize]; let i_len: usize = sec_len[0usize]
      let n_ab_u: usize = ab_cnt[0usize]; let n_at_u: usize = ab_cnt[1usize]
      if i_off > slice.len() || i_len > slice.len() - i_off { return ERR_TRUNCATED }
      if n_ab_u > ab_code.len() || n_ab_u > ab_tag.len() || n_ab_u > ab_has_ch.len() || n_ab_u > ab_attr_start.len() || n_ab_u > ab_attr_cnt.len() {
        return ERR_TRUNCATED
      }
      if n_at_u > attr_name.len() || n_at_u > attr_form.len() || n_at_u > attr_const.len() {
        return ERR_TRUNCATED
      }
      let rc3: i32 = parse_debug_info_v5(
        slice, i_off, i_len,
        s_off, s_len,
        0usize, 0usize, 0usize, 0usize,
        ab_code, ab_tag, ab_has_ch, ab_attr_start, ab_attr_cnt, n_ab_u,
        attr_name, attr_form, attr_const, n_at_u,
        die_tag, die_depth, die_low, die_high, die_noff, die_nlen, die_dline, die_cnt,
        cfa_pos, cfa_uval, sc_utmp, sc_str, sc_fkind, cfa_sval
      )
      if rc3 != OK { return rc3 }

      let eh_off: usize = sec_off[4usize]; let eh_len: usize = sec_len[4usize]
      if eh_off > slice.len() || eh_len > slice.len() - eh_off { return ERR_TRUNCATED }
      let rc4: i32 = parse_cfi_section(
        slice, eh_off, eh_len, true,
        cie_roff, cie_ca, cie_da, cie_ra, cie_fenc, cie_hz, cie_ioff, cie_ilen,
        fde_ci, fde_b, fde_r, fde_ioff, fde_ilen, cfi_cnt,
        cfa_pos, cfa_uval, cfa_sval
      )
      if rc4 != OK { return rc4 }

      let n_rows: usize = line_cnt[0usize]
      let n_dies: usize = die_cnt[0usize]
      let n_fdes: usize = cfi_cnt[1usize]
      if n_rows > row_addr.len() || n_rows > row_flags.len() ||
         n_dies > die_tag.len() || n_dies > die_low.len() || n_dies > die_high.len() ||
         n_fdes > fde_ci.len() || n_fdes > fde_b.len() || n_fdes > fde_r.len() ||
         n_fdes > fde_ioff.len() || n_fdes > fde_ilen.len() {
        return ERR_CAP_OVERFLOW
      }

      let mut h: u64 = FNV_OFFSET
      h = fnv1a_mix_u64(h, n_rows as u64)
      h = fnv1a_mix_u64(h, n_dies as u64)
      h = fnv1a_mix_u64(h, n_fdes as u64)

      // Half 1: PC -> file:line + DIE subprogram lookups
      let mut q: usize = 0usize
      let mut acc_line: u64 = 0u64
      while q < half_ops {
        let pc: u64 = ubase + (((q as u64) * 37u64 + (u as u64) * 13u64) & 2047u64)
        let ridx: i32 = lookup_pc_line(row_addr, row_flags, n_rows, pc)
        if ridx >= 0i32 {
          let ru: usize = ridx as usize
          acc_line = acc_line + (row_line[ru] as u64) + ((row_file[ru] as u64) << 16u64)
        }
        if (q & 7usize) == 0usize {
          let didx: i32 = find_subprogram_for_pc(die_tag, die_low, die_high, n_dies, pc)
          if didx >= 0i32 {
            acc_line = acc_line + (die_dline[didx as usize] as u64)
          }
        }
        q = q + 1usize
      }

      // Pre-evaluate CIE initial instructions once per CIE for this unit
      let n_cies: usize = cfi_cnt[0usize]
      let mut ci: usize = 0usize
      while ci < n_cies && ci < 8usize {
        for r in 0usize..32usize {
          reg_rule[r] = RULE_SAME
          reg_arg[r] = 0i64
          init_rule[r] = RULE_SAME
          init_arg[r] = 0i64
        }
        cfa_st[0usize] = 0u64
        cfa_st[1usize] = 0u64
        cfa_st[2usize] = 0u64
        let ioff: usize = cie_ioff[ci]
        let ilen: usize = cie_ilen[ci]
        if ioff > slice.len() || ilen > slice.len() - ioff { return ERR_TRUNCATED }
        let rc_c: i32 = exec_cfa_program(
          slice, ioff, ilen, cie_ca[ci], cie_da[ci],
          0u64, false, cfa_st, reg_rule, reg_arg, init_rule, init_arg,
          stk_creg, stk_coff, stk_rule, stk_arg, cfa_pos, cfa_uval, cfa_sval
        )
        if rc_c != OK { return rc_c }
        cie_creg[ci] = cfa_st[1usize]
        cie_coff[ci] = cfa_st[2usize]
        let cbase: usize = ci * 32usize
        for r in 0usize..32usize {
          cie_rule[(cbase + r) & 255usize] = reg_rule[r]
          cie_arg[(cbase + r) & 255usize] = reg_arg[r]
        }
        ci = ci + 1usize
      }

      // Half 2: CFI bytecode unwind ops
      let mut wq: usize = 0usize
      let mut acc_cfa: u64 = 0u64
      while wq < half_ops {
        let pc: u64 = ubase + (((wq as u64) * 53u64 + (u as u64) * 7u64) & 2047u64)
        let rc_u: i32 = eval_cfi_at_pc_cached(
          slice, pc, cie_ca, cie_da, cie_ra, cie_creg, cie_coff, cie_rule, cie_arg,
          fde_ci, fde_b, fde_r, fde_ioff, fde_ilen, n_fdes,
          cfa_st, reg_rule, reg_arg, init_rule, init_arg,
          stk_creg, stk_coff, stk_rule, stk_arg, ra_out,
          cfa_pos, cfa_uval, cfa_sval
        )
        if rc_u != OK { return rc_u }
        let rar: usize = ra_out[0usize] as usize
        let rarg: u64 = if rar < 32usize { (reg_arg[rar] as u64) & 255u64 } else { 0u64 }
        acc_cfa = acc_cfa + cfa_st[1usize] + cfa_st[2usize] + rarg
        wq = wq + 1usize
      }

      h = fnv1a_mix_u64(h, acc_line)
      h = fnv1a_mix_u64(h, acc_cfa)
      let mode: usize = u % 6usize
      out15[1usize] = out15[1usize] + (half_ops as u64)
      out15[2usize] = out15[2usize] + (half_ops as u64)
      out15[3usize + mode] = out15[3usize + mode] + h
      out15[9usize + mode] = out15[9usize + mode] ^ h
      u = u + 1usize
    }
    OK
  }
}

fn run_bench(target_ops: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let ops_per_unit: usize = 400usize
    let n_units_raw: usize = (target_ops + ops_per_unit - 1usize) / ops_per_unit
    // Round up to multiple of 6 so all 6 modes are balanced
    let n_units: usize = ((n_units_raw + 5usize) / 6usize) * 6usize
    let total_ops: usize = n_units * ops_per_unit

    let mut wire_buf = alloc<u8>(n_units * 2048usize) in br
    let mut unit_offs = alloc<usize>(n_units) in br
    let mut unit_lens = alloc<usize>(n_units) in br
    let mut unit_bases = alloc<u64>(n_units) in br
    let mut tmp_unit = alloc<u8>(16384usize) in br

    let mut wpos: usize = 0usize
    let mut ui: usize = 0usize
    while ui < n_units {
      let mode: usize = ui % 6usize
      let seed: u64 = ui as u64
      let ulen: usize = build_dwarf5_mode_bundle(tmp_unit, mode, seed)
      if wpos + ulen > wire_buf.len() {
        stderr_str("phase_dwarf bench: wire buffer overflow\n")
        return 1i32
      }
      for k in 0usize..ulen { wire_buf[wpos + k] = tmp_unit[k] }
      unit_offs[ui] = wpos
      unit_lens[ui] = ulen
      unit_bases[ui] = 4194304u64 + ((mode as u64) * 65536u64) + ((seed & 15u64) * 4096u64)
      wpos = wpos + ulen
      ui = ui + 1usize
    }
    let total_wire: u64 = wpos as u64

    let n_chunks: usize = if jobs <= 1usize { 1usize } else if n_units >= 150usize { 150usize } else { n_units }
    let mut c_err = alloc<i32>(n_chunks) in br
    let mut c_lops = alloc<u64>(n_chunks) in br
    let mut c_cops = alloc<u64>(n_chunks) in br
    let mut cs0 = alloc<u64>(n_chunks) in br; let mut cs1 = alloc<u64>(n_chunks) in br
    let mut cs2 = alloc<u64>(n_chunks) in br; let mut cs3 = alloc<u64>(n_chunks) in br
    let mut cs4 = alloc<u64>(n_chunks) in br; let mut cs5 = alloc<u64>(n_chunks) in br
    let mut cx0 = alloc<u64>(n_chunks) in br; let mut cx1 = alloc<u64>(n_chunks) in br
    let mut cx2 = alloc<u64>(n_chunks) in br; let mut cx3 = alloc<u64>(n_chunks) in br
    let mut cx4 = alloc<u64>(n_chunks) in br; let mut cx5 = alloc<u64>(n_chunks) in br

    let t0: u64 = now_ns()
    if n_chunks == 1usize {
      let mut r15 = alloc<u64>(15usize) in br
      c_err[0usize] = bench_worker_chunk(wire_buf, unit_offs, unit_lens, unit_bases, 0usize, n_units, ops_per_unit, r15)
      c_lops[0usize] = r15[1usize]; c_cops[0usize] = r15[2usize]
      cs0[0usize] = r15[3usize]; cs1[0usize] = r15[4usize]; cs2[0usize] = r15[5usize]
      cs3[0usize] = r15[6usize]; cs4[0usize] = r15[7usize]; cs5[0usize] = r15[8usize]
      cx0[0usize] = r15[9usize]; cx1[0usize] = r15[10usize]; cx2[0usize] = r15[11usize]
      cx3[0usize] = r15[12usize]; cx4[0usize] = r15[13usize]; cx5[0usize] = r15[14usize]
    } else {
      #tile(150)
      par for c in 0usize..n_chunks {
        region pr {
          let mut r15 = alloc<u64>(15usize) in pr
          let s: usize = (c * n_units) / n_chunks
          let e: usize = ((c + 1usize) * n_units) / n_chunks
          if s <= e && e <= unit_offs.len() && e <= unit_lens.len() && e <= unit_bases.len() {
            c_err[c] = bench_worker_chunk(wire_buf, unit_offs, unit_lens, unit_bases, s, e, ops_per_unit, r15)
          } else {
            c_err[c] = ERR_CAP_OVERFLOW
          }
          c_lops[c] = r15[1usize]; c_cops[c] = r15[2usize]
          cs0[c] = r15[3usize]; cs1[c] = r15[4usize]; cs2[c] = r15[5usize]
          cs3[c] = r15[6usize]; cs4[c] = r15[7usize]; cs5[c] = r15[8usize]
          cx0[c] = r15[9usize]; cx1[c] = r15[10usize]; cx2[c] = r15[11usize]
          cx3[c] = r15[12usize]; cx4[c] = r15[13usize]; cx5[c] = r15[14usize]
        }
      }
    }
    let t1: u64 = now_ns()

    let mut m_sum = alloc<u64>(6usize) in br
    let mut m_xor = alloc<u64>(6usize) in br
    for m in 0usize..6usize { m_sum[m] = 0u64; m_xor[m] = 0u64 }
    let mut tot_lops: u64 = 0u64
    let mut tot_cops: u64 = 0u64

    let mut c: usize = 0usize
    while c < n_chunks {
      if c_err[c] != OK {
        stderr_str("phase_dwarf bench error: ")
        stderr_str(err_name(c_err[c]))
        stderr_str("\n")
        return 1i32
      }
      tot_lops = tot_lops + c_lops[c]
      tot_cops = tot_cops + c_cops[c]
      m_sum[0usize] = m_sum[0usize] + cs0[c]; m_xor[0usize] = m_xor[0usize] ^ cx0[c]
      m_sum[1usize] = m_sum[1usize] + cs1[c]; m_xor[1usize] = m_xor[1usize] ^ cx1[c]
      m_sum[2usize] = m_sum[2usize] + cs2[c]; m_xor[2usize] = m_xor[2usize] ^ cx2[c]
      m_sum[3usize] = m_sum[3usize] + cs3[c]; m_xor[3usize] = m_xor[3usize] ^ cx3[c]
      m_sum[4usize] = m_sum[4usize] + cs4[c]; m_xor[4usize] = m_xor[4usize] ^ cx4[c]
      m_sum[5usize] = m_sum[5usize] + cs5[c]; m_xor[5usize] = m_xor[5usize] ^ cx5[c]
      c = c + 1usize
    }

    let mut d6 = alloc<u64>(6usize) in br
    let mut final_dig: u64 = FNV_OFFSET
    for m in 0usize..6usize {
      let dm: u64 = fnv1a_mix_u64(fnv1a_mix_u64(FNV_OFFSET, m_sum[m]), m_xor[m])
      d6[m] = dm
      final_dig = fnv1a_mix_u64(final_dig, dm)
    }

    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let inner_ms_x1000: u64 = dt_ns / 1000u64
    let ops_per_sec: u64 = ((total_ops as u64) * 1000000000u64) / dt_ns

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH")
    stdout_esc(color, "[0m")
    stdout_str(" units="); stdout_u64(n_units as u64)
    stdout_str(" ops="); stdout_u64(total_ops as u64)
    stdout_str(" line_ops="); stdout_u64(tot_lops)
    stdout_str(" cfi_ops="); stdout_u64(tot_cops)
    stdout_str(" wire_bytes="); stdout_u64(total_wire)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" d0="); stdout_hex64(d6[0usize])
    stdout_str(" d1="); stdout_hex64(d6[1usize])
    stdout_str(" d2="); stdout_hex64(d6[2usize])
    stdout_str(" d3="); stdout_hex64(d6[3usize])
    stdout_str(" d4="); stdout_hex64(d6[4usize])
    stdout_str(" d5="); stdout_hex64(d6[5usize])
    stdout_str(" digest="); stdout_hex64(final_dig)
    stdout_str(" inner_ms="); stdout_fixed3(inner_ms_x1000)
    stdout_str(" ops_s="); stdout_u64(ops_per_sec)
    stdout_str("\n")
    OK
  }
}

// ============================================================================
// 10. CLI Commands: inspect, addr2line, unwind, selftest
// ============================================================================

fn run_inspect(path_z: &[u8], color: bool) -> i32 {
  region ir {
    let mut fbuf = alloc<u8>(8388608usize) in ir
    let mut flen = alloc<usize>(1usize) in ir
    if path_z.len() < 1usize { return 1i32 }
    let rc_io: i32 = read_file_into(path_z, fbuf, flen)
    if rc_io != OK {
      stderr_str("phase_dwarf inspect error: "); stderr_str(err_name(rc_io)); stderr_str("\n")
      return 1i32
    }
    let nbytes: usize = flen[0usize]
    if nbytes == 0usize { stderr_str("phase_dwarf inspect error: ERR_EMPTY\n"); return 1i32 }
    if nbytes > fbuf.len() { stderr_str("phase_dwarf inspect error: ERR_CAP_OVERFLOW\n"); return 1i32 }

    let mut sec_off = alloc<usize>(9usize) in ir
    let mut sec_len = alloc<usize>(9usize) in ir
    let rc_c: i32 = parse_container_sections(fbuf, nbytes, sec_off, sec_len)
    if rc_c != OK {
      stderr_str("phase_dwarf inspect error: "); stderr_str(err_name(rc_c)); stderr_str("\n")
      return 1i32
    }

    let mut row_addr = alloc<u64>(8192usize) in ir
    let mut row_file = alloc<u32>(8192usize) in ir
    let mut row_line = alloc<u32>(8192usize) in ir
    let mut row_col = alloc<u16>(8192usize) in ir
    let mut row_flags = alloc<u8>(8192usize) in ir
    let mut file_off = alloc<usize>(256usize) in ir
    let mut file_len = alloc<usize>(256usize) in ir
    let mut line_cnt = alloc<usize>(4usize) in ir
    for k in 0usize..4usize { line_cnt[k] = 0usize }
    let mut sc_pos = alloc<usize>(1usize) in ir
    let mut sc_uval = alloc<u64>(1usize) in ir
    let mut sc_utmp = alloc<u64>(1usize) in ir
    let mut sc_sval = alloc<i64>(1usize) in ir
    let mut sc_str = alloc<usize>(2usize) in ir
    let mut sc_fmt_ct = alloc<u64>(16usize) in ir
    let mut sc_fmt_fm = alloc<u64>(16usize) in ir
    let mut sc_fkind = alloc<u8>(1usize) in ir

    if sec_len[2usize] > 0usize {
      let l_off: usize = sec_off[2usize]; let l_len: usize = sec_len[2usize]
      let s_off: usize = sec_off[3usize]; let s_len: usize = sec_len[3usize]
      let ls_off: usize = sec_off[8usize]; let ls_len: usize = sec_len[8usize]
      if l_off > fbuf.len() || l_len > fbuf.len() - l_off { stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32 }
      if s_off > fbuf.len() || s_len > fbuf.len() - s_off { stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32 }
      if ls_off > fbuf.len() || ls_len > fbuf.len() - ls_off { stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32 }
      let rc_l: i32 = parse_debug_line_v5(
        fbuf, l_off, l_len,
        s_off, s_len,
        ls_off, ls_len,
        row_addr, row_file, row_line, row_col, row_flags, file_off, file_len, line_cnt,
        sc_pos, sc_uval, sc_utmp, sc_sval, sc_str, sc_fmt_ct, sc_fmt_fm
      )
      if rc_l != OK {
        stderr_str("phase_dwarf inspect .debug_line error: "); stderr_str(err_name(rc_l)); stderr_str("\n")
        return 1i32
      }
    }

    let mut ab_code = alloc<u32>(512usize) in ir
    let mut ab_tag = alloc<u32>(512usize) in ir
    let mut ab_has_ch = alloc<u8>(512usize) in ir
    let mut ab_attr_start = alloc<u32>(512usize) in ir
    let mut ab_attr_cnt = alloc<u16>(512usize) in ir
    let mut attr_name = alloc<u16>(4096usize) in ir
    let mut attr_form = alloc<u16>(4096usize) in ir
    let mut attr_const = alloc<i64>(4096usize) in ir
    let mut ab_cnt = alloc<usize>(2usize) in ir
    let mut die_tag = alloc<u32>(4096usize) in ir
    let mut die_depth = alloc<u16>(4096usize) in ir
    let mut die_low = alloc<u64>(4096usize) in ir
    let mut die_high = alloc<u64>(4096usize) in ir
    let mut die_noff = alloc<usize>(4096usize) in ir
    let mut die_nlen = alloc<usize>(4096usize) in ir
    let mut die_dline = alloc<u32>(4096usize) in ir
    let mut die_cnt = alloc<usize>(3usize) in ir
    for k in 0usize..3usize { die_cnt[k] = 0usize }

    if sec_len[0usize] > 0usize {
      if sec_len[1usize] == 0usize {
        stderr_str("phase_dwarf inspect error: ERR_BAD_ABBREV\n"); return 1i32
      }
      let ab_off: usize = sec_off[1usize]; let ab_len: usize = sec_len[1usize]
      if ab_off > fbuf.len() || ab_len > fbuf.len() - ab_off { stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32 }
      let rc_a: i32 = parse_debug_abbrev(
        fbuf, ab_off, ab_len,
        ab_code, ab_tag, ab_has_ch, ab_attr_start, ab_attr_cnt,
        attr_name, attr_form, attr_const, ab_cnt,
        sc_pos, sc_uval, sc_sval
      )
      if rc_a != OK {
        stderr_str("phase_dwarf inspect .debug_abbrev error: "); stderr_str(err_name(rc_a)); stderr_str("\n")
        return 1i32
      }
      let i_off: usize = sec_off[0usize]; let i_len: usize = sec_len[0usize]
      let s_off: usize = sec_off[3usize]; let s_len: usize = sec_len[3usize]
      let so_off: usize = sec_off[6usize]; let so_len: usize = sec_len[6usize]
      let a_off: usize = sec_off[7usize]; let a_len: usize = sec_len[7usize]
      let n_ab_u: usize = ab_cnt[0usize]; let n_at_u: usize = ab_cnt[1usize]
      if i_off > fbuf.len() || i_len > fbuf.len() - i_off { stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32 }
      if s_off > fbuf.len() || s_len > fbuf.len() - s_off { stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32 }
      if so_off > fbuf.len() || so_len > fbuf.len() - so_off { stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32 }
      if a_off > fbuf.len() || a_len > fbuf.len() - a_off { stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32 }
      if n_ab_u > ab_code.len() || n_ab_u > ab_tag.len() || n_ab_u > ab_has_ch.len() || n_ab_u > ab_attr_start.len() || n_ab_u > ab_attr_cnt.len() {
        stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32
      }
      if n_at_u > attr_name.len() || n_at_u > attr_form.len() || n_at_u > attr_const.len() {
        stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32
      }
      let rc_d: i32 = parse_debug_info_v5(
        fbuf, i_off, i_len,
        s_off, s_len,
        so_off, so_len,
        a_off, a_len,
        ab_code, ab_tag, ab_has_ch, ab_attr_start, ab_attr_cnt, n_ab_u,
        attr_name, attr_form, attr_const, n_at_u,
        die_tag, die_depth, die_low, die_high, die_noff, die_nlen, die_dline, die_cnt,
        sc_pos, sc_uval, sc_utmp, sc_str, sc_fkind, sc_sval
      )
      if rc_d != OK {
        stderr_str("phase_dwarf inspect .debug_info error: "); stderr_str(err_name(rc_d)); stderr_str("\n")
        return 1i32
      }
    }

    let mut cie_roff = alloc<usize>(64usize) in ir
    let mut cie_ca = alloc<u64>(64usize) in ir
    let mut cie_da = alloc<i64>(64usize) in ir
    let mut cie_ra = alloc<u8>(64usize) in ir
    let mut cie_fenc = alloc<u8>(64usize) in ir
    let mut cie_hz = alloc<u8>(64usize) in ir
    let mut cie_ioff = alloc<usize>(64usize) in ir
    let mut cie_ilen = alloc<usize>(64usize) in ir
    let mut fde_ci = alloc<u16>(1024usize) in ir
    let mut fde_b = alloc<u64>(1024usize) in ir
    let mut fde_r = alloc<u64>(1024usize) in ir
    let mut fde_ioff = alloc<usize>(1024usize) in ir
    let mut fde_ilen = alloc<usize>(1024usize) in ir
    let mut cfi_cnt = alloc<usize>(2usize) in ir
    cfi_cnt[0usize] = 0usize; cfi_cnt[1usize] = 0usize

    let use_eh: bool = sec_len[4usize] > 0usize
    let cfi_sec: usize = if use_eh { 4usize } else { 5usize }
    if sec_len[cfi_sec] > 0usize {
      let c_off: usize = sec_off[cfi_sec]; let c_len: usize = sec_len[cfi_sec]
      if c_off > fbuf.len() || c_len > fbuf.len() - c_off { stderr_str("phase_dwarf inspect error: ERR_TRUNCATED\n"); return 1i32 }
      let rc_f: i32 = parse_cfi_section(
        fbuf, c_off, c_len, use_eh,
        cie_roff, cie_ca, cie_da, cie_ra, cie_fenc, cie_hz, cie_ioff, cie_ilen,
        fde_ci, fde_b, fde_r, fde_ioff, fde_ilen, cfi_cnt,
        sc_pos, sc_uval, sc_sval
      )
      if rc_f != OK {
        stderr_str("phase_dwarf inspect cfi error: "); stderr_str(err_name(rc_f)); stderr_str("\n")
        return 1i32
      }
    }

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("INSPECT")
    stdout_esc(color, "[0m")
    stdout_str(" bytes="); stdout_u64(nbytes as u64)
    stdout_str(" dies="); stdout_u64(die_cnt[0usize] as u64)
    stdout_str(" subprograms="); stdout_u64(die_cnt[1usize] as u64)
    stdout_str(" line_rows="); stdout_u64(line_cnt[0usize] as u64)
    stdout_str(" files="); stdout_u64(line_cnt[1usize] as u64)
    stdout_str(" cies="); stdout_u64(cfi_cnt[0usize] as u64)
    stdout_str(" fdes="); stdout_u64(cfi_cnt[1usize] as u64)
    stdout_str("\n")
    OK
  }
}

fn run_addr2line(path_z: &[u8], pc: u64, color: bool) -> i32 {
  region ar {
    let mut fbuf = alloc<u8>(8388608usize) in ar
    let mut flen = alloc<usize>(1usize) in ar
    if path_z.len() < 1usize { return 1i32 }
    let rc_io: i32 = read_file_into(path_z, fbuf, flen)
    if rc_io != OK {
      stderr_str("phase_dwarf addr2line error: "); stderr_str(err_name(rc_io)); stderr_str("\n")
      return 1i32
    }
    let nbytes: usize = flen[0usize]
    if nbytes > fbuf.len() { stderr_str("phase_dwarf addr2line error: ERR_CAP_OVERFLOW\n"); return 1i32 }
    let mut sec_off = alloc<usize>(9usize) in ar
    let mut sec_len = alloc<usize>(9usize) in ar
    let rc_c: i32 = parse_container_sections(fbuf, nbytes, sec_off, sec_len)
    if rc_c != OK {
      stderr_str("phase_dwarf addr2line error: "); stderr_str(err_name(rc_c)); stderr_str("\n")
      return 1i32
    }
    if sec_len[2usize] == 0usize {
      stderr_str("phase_dwarf addr2line error: ERR_NOT_FOUND\n"); return 1i32
    }

    let mut row_addr = alloc<u64>(8192usize) in ar
    let mut row_file = alloc<u32>(8192usize) in ar
    let mut row_line = alloc<u32>(8192usize) in ar
    let mut row_col = alloc<u16>(8192usize) in ar
    let mut row_flags = alloc<u8>(8192usize) in ar
    let mut file_off = alloc<usize>(256usize) in ar
    let mut file_len = alloc<usize>(256usize) in ar
    let mut line_cnt = alloc<usize>(4usize) in ar
    let mut sc_pos = alloc<usize>(1usize) in ar
    let mut sc_uval = alloc<u64>(1usize) in ar
    let mut sc_utmp = alloc<u64>(1usize) in ar
    let mut sc_sval = alloc<i64>(1usize) in ar
    let mut sc_str = alloc<usize>(2usize) in ar
    let mut sc_fmt_ct = alloc<u64>(16usize) in ar
    let mut sc_fmt_fm = alloc<u64>(16usize) in ar
    let mut sc_fkind = alloc<u8>(1usize) in ar
    let l_off: usize = sec_off[2usize]; let l_len: usize = sec_len[2usize]
    let s_off: usize = sec_off[3usize]; let s_len: usize = sec_len[3usize]
    let ls_off: usize = sec_off[8usize]; let ls_len: usize = sec_len[8usize]
    if l_off > fbuf.len() || l_len > fbuf.len() - l_off { stderr_str("phase_dwarf addr2line error: ERR_TRUNCATED\n"); return 1i32 }
    if s_off > fbuf.len() || s_len > fbuf.len() - s_off { stderr_str("phase_dwarf addr2line error: ERR_TRUNCATED\n"); return 1i32 }
    if ls_off > fbuf.len() || ls_len > fbuf.len() - ls_off { stderr_str("phase_dwarf addr2line error: ERR_TRUNCATED\n"); return 1i32 }
    let rc_l: i32 = parse_debug_line_v5(
      fbuf, l_off, l_len,
      s_off, s_len,
      ls_off, ls_len,
      row_addr, row_file, row_line, row_col, row_flags, file_off, file_len, line_cnt,
      sc_pos, sc_uval, sc_utmp, sc_sval, sc_str, sc_fmt_ct, sc_fmt_fm
    )
    if rc_l != OK {
      stderr_str("phase_dwarf addr2line error: "); stderr_str(err_name(rc_l)); stderr_str("\n")
      return 1i32
    }
    let n_rows_a: usize = line_cnt[0usize]
    if n_rows_a > row_addr.len() || n_rows_a > row_flags.len() {
      stderr_str("phase_dwarf addr2line error: ERR_CAP_OVERFLOW\n"); return 1i32
    }
    let ridx: i32 = lookup_pc_line(row_addr, row_flags, n_rows_a, pc)
    if ridx < 0i32 {
      stderr_str("phase_dwarf addr2line error: ERR_NOT_FOUND\n"); return 1i32
    }
    let ru: usize = ridx as usize
    let raw_fidx: usize = row_file[ru] as usize
    let fidx: usize = if raw_fidx < line_cnt[1usize] { raw_fidx } else if raw_fidx > 0usize && (raw_fidx - 1usize) < line_cnt[1usize] { raw_fidx - 1usize } else { raw_fidx }

    // Optional DIE subprogram lookup
    let mut fn_off: usize = 0usize
    let mut fn_len: usize = 0usize
    if sec_len[0usize] > 0usize && sec_len[1usize] > 0usize {
      let mut ab_code = alloc<u32>(512usize) in ar
      let mut ab_tag = alloc<u32>(512usize) in ar
      let mut ab_has_ch = alloc<u8>(512usize) in ar
      let mut ab_attr_start = alloc<u32>(512usize) in ar
      let mut ab_attr_cnt = alloc<u16>(512usize) in ar
      let mut attr_name = alloc<u16>(4096usize) in ar
      let mut attr_form = alloc<u16>(4096usize) in ar
      let mut attr_const = alloc<i64>(4096usize) in ar
      let mut ab_cnt = alloc<usize>(2usize) in ar
      let mut die_tag = alloc<u32>(4096usize) in ar
      let mut die_depth = alloc<u16>(4096usize) in ar
      let mut die_low = alloc<u64>(4096usize) in ar
      let mut die_high = alloc<u64>(4096usize) in ar
      let mut die_noff = alloc<usize>(4096usize) in ar
      let mut die_nlen = alloc<usize>(4096usize) in ar
      let mut die_dline = alloc<u32>(4096usize) in ar
      let mut die_cnt = alloc<usize>(3usize) in ar
      let ab_off: usize = sec_off[1usize]; let ab_len: usize = sec_len[1usize]
      if ab_off <= fbuf.len() && ab_len <= fbuf.len() - ab_off {
        if parse_debug_abbrev(fbuf, ab_off, ab_len,
            ab_code, ab_tag, ab_has_ch, ab_attr_start, ab_attr_cnt,
            attr_name, attr_form, attr_const, ab_cnt,
            sc_pos, sc_uval, sc_sval) == OK {
          let i_off: usize = sec_off[0usize]; let i_len: usize = sec_len[0usize]
          let so_off: usize = sec_off[6usize]; let so_len: usize = sec_len[6usize]
          let a_off: usize = sec_off[7usize]; let a_len: usize = sec_len[7usize]
          let n_ab_u: usize = ab_cnt[0usize]; let n_at_u: usize = ab_cnt[1usize]
          if i_off <= fbuf.len() && i_len <= fbuf.len() - i_off &&
             s_off <= fbuf.len() && s_len <= fbuf.len() - s_off &&
             so_off <= fbuf.len() && so_len <= fbuf.len() - so_off &&
             a_off <= fbuf.len() && a_len <= fbuf.len() - a_off &&
             n_ab_u <= ab_code.len() && n_ab_u <= ab_tag.len() && n_ab_u <= ab_has_ch.len() &&
             n_ab_u <= ab_attr_start.len() && n_ab_u <= ab_attr_cnt.len() &&
             n_at_u <= attr_name.len() && n_at_u <= attr_form.len() && n_at_u <= attr_const.len() {
            if parse_debug_info_v5(fbuf, i_off, i_len,
                s_off, s_len,
                so_off, so_len,
                a_off, a_len,
                ab_code, ab_tag, ab_has_ch, ab_attr_start, ab_attr_cnt, n_ab_u,
                attr_name, attr_form, attr_const, n_at_u,
                die_tag, die_depth, die_low, die_high, die_noff, die_nlen, die_dline, die_cnt,
                sc_pos, sc_uval, sc_utmp, sc_str, sc_fkind, sc_sval) == OK {
              let n_dies_a: usize = die_cnt[0usize]
              if n_dies_a <= die_tag.len() && n_dies_a <= die_low.len() && n_dies_a <= die_high.len() {
                let didx: i32 = find_subprogram_for_pc(die_tag, die_low, die_high, n_dies_a, pc)
                if didx >= 0i32 {
                  fn_off = die_noff[didx as usize]
                  fn_len = die_nlen[didx as usize]
                }
              }
            }
          }
        }
      }
    }

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("ADDR2LINE")
    stdout_esc(color, "[0m")
    stdout_str(" pc=0x"); stdout_hex64(pc)
    stdout_str(" file=")
    if fidx < line_cnt[1usize] {
      let fo: usize = file_off[fidx]; let fl: usize = file_len[fidx]
      if fl > 0usize && fo <= fbuf.len() && fl <= fbuf.len() - fo {
        stdout_bytes_slice(fbuf, fo, fl)
      } else {
        stdout_str("?")
      }
    } else {
      stdout_str("?")
    }
    stdout_str(":"); stdout_u64(row_line[ru] as u64)
    stdout_str(":"); stdout_u64(row_col[ru] as u64)
    stdout_str(" func=")
    if fn_len > 0usize && fn_off <= fbuf.len() && fn_len <= fbuf.len() - fn_off {
      stdout_bytes_slice(fbuf, fn_off, fn_len)
    } else {
      stdout_str("?")
    }
    stdout_str("\n")
    OK
  }
}

fn run_unwind(path_z: &[u8], pc: u64, sp_val: u64, fp_val: u64, color: bool) -> i32 {
  region ur {
    let mut fbuf = alloc<u8>(8388608usize) in ur
    let mut flen = alloc<usize>(1usize) in ur
    if path_z.len() < 1usize { return 1i32 }
    let rc_io: i32 = read_file_into(path_z, fbuf, flen)
    if rc_io != OK {
      stderr_str("phase_dwarf unwind error: "); stderr_str(err_name(rc_io)); stderr_str("\n")
      return 1i32
    }
    let nbytes: usize = flen[0usize]
    if nbytes > fbuf.len() { stderr_str("phase_dwarf unwind error: ERR_CAP_OVERFLOW\n"); return 1i32 }
    let mut sec_off = alloc<usize>(9usize) in ur
    let mut sec_len = alloc<usize>(9usize) in ur
    let rc_c: i32 = parse_container_sections(fbuf, nbytes, sec_off, sec_len)
    if rc_c != OK {
      stderr_str("phase_dwarf unwind error: "); stderr_str(err_name(rc_c)); stderr_str("\n")
      return 1i32
    }
    let use_eh: bool = sec_len[4usize] > 0usize
    let cfi_sec: usize = if use_eh { 4usize } else { 5usize }
    if sec_len[cfi_sec] == 0usize {
      stderr_str("phase_dwarf unwind error: ERR_NOT_FOUND\n"); return 1i32
    }

    let mut cie_roff = alloc<usize>(64usize) in ur
    let mut cie_ca = alloc<u64>(64usize) in ur
    let mut cie_da = alloc<i64>(64usize) in ur
    let mut cie_ra = alloc<u8>(64usize) in ur
    let mut cie_fenc = alloc<u8>(64usize) in ur
    let mut cie_hz = alloc<u8>(64usize) in ur
    let mut cie_ioff = alloc<usize>(64usize) in ur
    let mut cie_ilen = alloc<usize>(64usize) in ur
    let mut fde_ci = alloc<u16>(1024usize) in ur
    let mut fde_b = alloc<u64>(1024usize) in ur
    let mut fde_r = alloc<u64>(1024usize) in ur
    let mut fde_ioff = alloc<usize>(1024usize) in ur
    let mut fde_ilen = alloc<usize>(1024usize) in ur
    let mut cfi_cnt = alloc<usize>(2usize) in ur
    let mut cfa_pos = alloc<usize>(1usize) in ur
    let mut cfa_uval = alloc<u64>(1usize) in ur
    let mut cfa_sval = alloc<i64>(1usize) in ur
    let c_off: usize = sec_off[cfi_sec]; let c_len: usize = sec_len[cfi_sec]
    if c_off > fbuf.len() || c_len > fbuf.len() - c_off { stderr_str("phase_dwarf unwind error: ERR_TRUNCATED\n"); return 1i32 }
    let rc_p: i32 = parse_cfi_section(
      fbuf, c_off, c_len, use_eh,
      cie_roff, cie_ca, cie_da, cie_ra, cie_fenc, cie_hz, cie_ioff, cie_ilen,
      fde_ci, fde_b, fde_r, fde_ioff, fde_ilen, cfi_cnt,
      cfa_pos, cfa_uval, cfa_sval
    )
    if rc_p != OK {
      stderr_str("phase_dwarf unwind error: "); stderr_str(err_name(rc_p)); stderr_str("\n")
      return 1i32
    }
    let n_fdes_u: usize = cfi_cnt[1usize]
    if n_fdes_u > fde_ci.len() || n_fdes_u > fde_b.len() || n_fdes_u > fde_r.len() ||
       n_fdes_u > fde_ioff.len() || n_fdes_u > fde_ilen.len() {
      stderr_str("phase_dwarf unwind error: ERR_CAP_OVERFLOW\n"); return 1i32
    }

    let mut cfa_st = alloc<u64>(3usize) in ur
    let mut reg_rule = alloc<u8>(32usize) in ur
    let mut reg_arg = alloc<i64>(32usize) in ur
    let mut init_rule = alloc<u8>(32usize) in ur
    let mut init_arg = alloc<i64>(32usize) in ur
    let mut stk_creg = alloc<u64>(16usize) in ur
    let mut stk_coff = alloc<i64>(16usize) in ur
    let mut stk_rule = alloc<u8>(512usize) in ur
    let mut stk_arg = alloc<i64>(512usize) in ur
    let mut ra_out = alloc<u8>(1usize) in ur
    let rc_e: i32 = eval_cfi_at_pc(
      fbuf, pc, cie_ca, cie_da, cie_ra, cie_ioff, cie_ilen,
      fde_ci, fde_b, fde_r, fde_ioff, fde_ilen, n_fdes_u,
      cfa_st, reg_rule, reg_arg, init_rule, init_arg,
      stk_creg, stk_coff, stk_rule, stk_arg, ra_out,
      cfa_pos, cfa_uval, cfa_sval
    )
    if rc_e != OK {
      stderr_str("phase_dwarf unwind error: "); stderr_str(err_name(rc_e)); stderr_str("\n")
      return 1i32
    }

    let creg: u64 = cfa_st[1usize]
    let coff: i64 = cfa_st[2usize] as i64
    let base_reg_val: u64 = if creg == 29u64 || creg == 6u64 { fp_val } else { sp_val }
    let cfa_val: u64 = ((base_reg_val as i64) + coff) as u64
    let rar: usize = ra_out[0usize] as usize

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("UNWIND")
    stdout_esc(color, "[0m")
    stdout_str(" pc=0x"); stdout_hex64(pc)
    stdout_str(" cfa_reg="); stdout_u64(creg)
    stdout_str(" cfa_off="); stdout_i64(coff)
    stdout_str(" cfa=0x"); stdout_hex64(cfa_val)
    stdout_str(" ra_reg="); stdout_u64(rar as u64)
    stdout_str(" ra_rule="); stdout_u64(reg_rule[rar] as u64)
    stdout_str(" ra_off="); stdout_i64(reg_arg[rar])
    stdout_str("\n")
    OK
  }
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut dig: u64 = FNV_OFFSET
    let mut pass_cnt: u64 = 0u64

    // 1. ULEB128 / SLEB128 round-trip + overflow / truncation checks
    let mut lb = alloc<u8>(32usize) in sr
    let mut pos = alloc<usize>(1usize) in sr
    let mut uval = alloc<u64>(1usize) in sr
    let mut sval = alloc<i64>(1usize) in sr
    let mut u_tests = alloc<u64>(5usize) in sr
    u_tests[0usize] = 0u64; u_tests[1usize] = 127u64; u_tests[2usize] = 128u64
    u_tests[3usize] = 16384u64; u_tests[4usize] = 18446744073709551615u64
    for i in 0usize..5usize {
      let n: usize = wr_uleb128(lb, 0usize, u_tests[i])
      if n > lb.len() { stderr_str("selftest fail 1a\n"); return 1i32 }
      pos[0usize] = 0usize
      if read_uleb128(lb, n, pos, uval) != OK || uval[0usize] != u_tests[i] || pos[0usize] != n {
        stderr_str("selftest fail 1a\n"); return 1i32
      }
      dig = fnv1a_mix_u64(dig, uval[0usize])
    }
    let mut s_tests = alloc<i64>(8usize) in sr
    s_tests[0usize] = 0i64; s_tests[1usize] = 63i64; s_tests[2usize] = -64i64; s_tests[3usize] = 64i64
    s_tests[4usize] = -65i64; s_tests[5usize] = -123456i64
    s_tests[6usize] = 9223372036854775807i64; s_tests[7usize] = -9223372036854775807i64
    for i in 0usize..8usize {
      let n: usize = wr_sleb128(lb, 0usize, s_tests[i])
      if n > lb.len() { stderr_str("selftest fail 1b\n"); return 1i32 }
      pos[0usize] = 0usize
      if read_sleb128(lb, n, pos, sval) != OK || sval[0usize] != s_tests[i] || pos[0usize] != n {
        stderr_str("selftest fail 1b\n"); return 1i32
      }
      dig = fnv1a_mix_u64(dig, sval[0usize] as u64)
    }
    // ULEB overflow (10th byte = 2)
    for k in 0usize..9usize { lb[k] = 255u8 }
    lb[9usize] = 2u8
    pos[0usize] = 0usize
    if read_uleb128(lb, 10usize, pos, uval) != ERR_LEB_OVERFLOW {
      stderr_str("selftest fail 1c\n"); return 1i32
    }
    // SLEB overflow (10th byte = 1)
    lb[9usize] = 1u8
    pos[0usize] = 0usize
    if read_sleb128(lb, 10usize, pos, sval) != ERR_LEB_OVERFLOW {
      stderr_str("selftest fail 1d\n"); return 1i32
    }
    // Truncated LEB128
    pos[0usize] = 0usize
    if read_uleb128(lb, 3usize, pos, uval) != ERR_TRUNCATED {
      stderr_str("selftest fail 1e\n"); return 1i32
    }
    pass_cnt = pass_cnt + 1u64

    // 2. All 6 DWARF v5 modes: parse sections, .debug_line VM, DIE tree, .eh_frame CFI + unwind
    let mut bundle = alloc<u8>(16384usize) in sr
    let mut unit_offs = alloc<usize>(6usize) in sr
    let mut unit_lens = alloc<usize>(6usize) in sr
    let mut unit_bases = alloc<u64>(6usize) in sr
    let mut wire6 = alloc<u8>(6usize * 2048usize) in sr
    let mut wp: usize = 0usize
    for m in 0usize..6usize {
      let ul: usize = build_dwarf5_mode_bundle(bundle, m, m as u64)
      for k in 0usize..ul { wire6[wp + k] = bundle[k] }
      unit_offs[m] = wp
      unit_lens[m] = ul
      unit_bases[m] = 4194304u64 + ((m as u64) * 65536u64) + ((m as u64) * 4096u64)
      wp = wp + ul
    }
    let mut r15 = alloc<u64>(15usize) in sr
    let rc_b6: i32 = bench_worker_chunk(wire6, unit_offs, unit_lens, unit_bases, 0usize, 6usize, 64usize, r15)
    if rc_b6 != OK { stderr_str("selftest fail 2a\n"); return 1i32 }
    for m in 0usize..6usize {
      dig = fnv1a_mix_u64(dig, r15[3usize + m])
    }
    pass_cnt = pass_cnt + 1u64

    // 3. Stops with an error on: bad magic, bad version, truncated section, bad abbrev, bad CFA stack op
    let mut sec_off = alloc<usize>(NUM_SECS) in sr
    let mut sec_len = alloc<usize>(NUM_SECS) in sr
    lb[0usize] = 66u8; lb[1usize] = 65u8; lb[2usize] = 68u8; lb[3usize] = 33u8
    if parse_container_sections(lb, 16usize, sec_off, sec_len) != ERR_BAD_MAGIC {
      stderr_str("selftest fail 3a\n"); return 1i32
    }
    // Bad DW5B version (4 instead of 5)
    lb[0usize] = 68u8; lb[1usize] = 87u8; lb[2usize] = 53u8; lb[3usize] = 66u8
    wr_u16(lb, 4usize, 4u16); wr_u32(lb, 8usize, 1u32)
    if parse_container_sections(lb, 24usize, sec_off, sec_len) != ERR_BAD_VERSION {
      stderr_str("selftest fail 3b\n"); return 1i32
    }
    // Truncated bundle
    let trunc_len: usize = unit_lens[0usize] / 2usize
    if trunc_len > wire6.len() { stderr_str("selftest fail 3c\n"); return 1i32 }
    if parse_container_sections(wire6, trunc_len, sec_off, sec_len) != ERR_TRUNCATED {
      stderr_str("selftest fail 3c\n"); return 1i32
    }
    // Invalid CFA restore_state on empty stack
    let mut cfa_st = alloc<u64>(3usize) in sr
    let mut reg_rule = alloc<u8>(32usize) in sr
    let mut reg_arg = alloc<i64>(32usize) in sr
    let mut init_rule = alloc<u8>(32usize) in sr
    let mut init_arg = alloc<i64>(32usize) in sr
    let mut stk_creg = alloc<u64>(16usize) in sr
    let mut stk_coff = alloc<i64>(16usize) in sr
    let mut stk_rule = alloc<u8>(512usize) in sr
    let mut stk_arg = alloc<i64>(512usize) in sr
    lb[0usize] = 11u8 // DW_CFA_restore_state without remember_state
    if exec_cfa_program(lb, 0usize, 1usize, 4u64, -8i64, 0u64, false,
        cfa_st, reg_rule, reg_arg, init_rule, init_arg,
        stk_creg, stk_coff, stk_rule, stk_arg, pos, uval, sval) != ERR_CFA_STACK {
      stderr_str("selftest fail 3d\n"); return 1i32
    }
    // Unknown CFA opcode 0x3f
    lb[0usize] = 63u8
    if exec_cfa_program(lb, 0usize, 1usize, 4u64, -8i64, 0u64, false,
        cfa_st, reg_rule, reg_arg, init_rule, init_arg,
        stk_creg, stk_coff, stk_rule, stk_arg, pos, uval, sval) != ERR_CFA_OP {
      stderr_str("selftest fail 3e\n"); return 1i32
    }
    // Bad abbrev code in .debug_info
    let mut bad_info = alloc<u8>(32usize) in sr
    wr_u32(bad_info, 0usize, 10u32)
    wr_u16(bad_info, 4usize, 5u16)
    bad_info[6usize] = 1u8; bad_info[7usize] = 8u8
    wr_u32(bad_info, 8usize, 0u32)
    bad_info[12usize] = 99u8 // nonexistent abbrev code 99
    bad_info[13usize] = 0u8
    let mut ab_c = alloc<u32>(4usize) in sr; let mut ab_t = alloc<u32>(4usize) in sr
    let mut ab_h = alloc<u8>(4usize) in sr; let mut ab_s = alloc<u32>(4usize) in sr
    let mut ab_n = alloc<u16>(4usize) in sr; let mut at_n = alloc<u16>(4usize) in sr
    let mut at_f = alloc<u16>(4usize) in sr; let mut at_c = alloc<i64>(4usize) in sr
    let mut dt = alloc<u32>(4usize) in sr; let mut dd = alloc<u16>(4usize) in sr
    let mut dl = alloc<u64>(4usize) in sr; let mut dh = alloc<u64>(4usize) in sr
    let mut dno = alloc<usize>(4usize) in sr; let mut dnl = alloc<usize>(4usize) in sr
    let mut ddl = alloc<u32>(4usize) in sr; let mut dcnt = alloc<usize>(3usize) in sr
    let mut sc_utmp = alloc<u64>(1usize) in sr
    let mut sc_str = alloc<usize>(2usize) in sr
    let mut sc_fkind = alloc<u8>(1usize) in sr
    if parse_debug_info_v5(bad_info, 0usize, 14usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize,
        ab_c, ab_t, ab_h, ab_s, ab_n, 0usize, at_n, at_f, at_c, 0usize,
        dt, dd, dl, dh, dno, dnl, ddl, dcnt,
        pos, uval, sc_utmp, sc_str, sc_fkind, sval) != ERR_BAD_ABBREV {
      stderr_str("selftest fail 3f\n"); return 1i32
    }
    pass_cnt = pass_cnt + 1u64

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST")
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(pass_cnt)
    stdout_str("/3 digest="); stdout_hex64(dig)
    stdout_str("\n")
    OK
  }
}

// ============================================================================
// 11. CLI Entrypoint (0=OK, 1=Data/IO/DWARF Error, 2=Bad CLI)
// ============================================================================

fn print_usage() -> () {
  stdout_str("phase_dwarf - Pure-Phase DWARF v5 Parser, .debug_line VM & CFI Stack Unwinder\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_dwarf selftest [--no-color]\n")
  stdout_str("  phase_dwarf inspect <file.o|file.dw5> [--no-color]\n")
  stdout_str("  phase_dwarf addr2line <file> <hex_pc> [--no-color]\n")
  stdout_str("  phase_dwarf unwind <file> <hex_pc> [--sp <hex>] [--fp <hex>] [--no-color]\n")
  stdout_str("  phase_dwarf bench [--ops 600000] [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr; let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(2048usize) in mr; let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(128usize) in mr; let mut pos2_len: usize = 0usize

    let mut target_ops: usize = 600000usize
    let mut jobs: usize = 15usize
    let mut sp_val: u64 = 140737488347136u64 // 0x7fffffffe000
    let mut fp_val: u64 = 140737488347184u64 // 0x7fffffffe030
    let mut want_help: bool = false
    let mut htmp = alloc<u64>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if n > tmp.len() { stderr_str("phase_dwarf: arg too long\n"); return 2i32 }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--ops") {
        if ai + 1usize >= argc { stderr_str("phase_dwarf: --ops requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = if vn > 0i64 && (vn as usize) <= tmp.len() { parse_u64_arg(tmp, vn as usize) } else { -1i64 }
        if pv < 400i64 || pv > 10000000i64 { stderr_str("phase_dwarf: invalid --ops\n"); return 2i32 }
        target_ops = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_dwarf: --jobs requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = if vn > 0i64 && (vn as usize) <= tmp.len() { parse_u64_arg(tmp, vn as usize) } else { -1i64 }
        if pv <= 0i64 || pv > 64i64 { stderr_str("phase_dwarf: invalid --jobs\n"); return 2i32 }
        jobs = pv as usize
      } else if arg_eq(tmp, n, "--sp") {
        if ai + 1usize >= argc { stderr_str("phase_dwarf: --sp requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 { stderr_str("phase_dwarf: invalid --sp hex\n"); return 2i32 }
        if (vn as usize) > tmp.len() { stderr_str("phase_dwarf: invalid --sp hex\n"); return 2i32 }
        if !parse_hex_arg(tmp, vn as usize, htmp) {
          stderr_str("phase_dwarf: invalid --sp hex\n"); return 2i32
        }
        sp_val = htmp[0usize]
      } else if arg_eq(tmp, n, "--fp") {
        if ai + 1usize >= argc { stderr_str("phase_dwarf: --fp requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 { stderr_str("phase_dwarf: invalid --fp hex\n"); return 2i32 }
        if (vn as usize) > tmp.len() { stderr_str("phase_dwarf: invalid --fp hex\n"); return 2i32 }
        if !parse_hex_arg(tmp, vn as usize, htmp) {
          stderr_str("phase_dwarf: invalid --fp hex\n"); return 2i32
        }
        fp_val = htmp[0usize]
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_dwarf: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n >= 64usize { stderr_str("phase_dwarf: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if pos1_len == 0usize {
        if n >= 2047usize { stderr_str("phase_dwarf: arg too long\n"); return 2i32 }
        for k in 0usize..n { pos1[k] = tmp[k] }
        pos1_len = n
        pos1[n] = 0u8
      } else if pos2_len == 0usize {
        if n >= 127usize { stderr_str("phase_dwarf: arg too long\n"); return 2i32 }
        for k in 0usize..n { pos2[k] = tmp[k] }
        pos2_len = n
        pos2[n] = 0u8
      } else {
        stderr_str("phase_dwarf: too many positional arguments\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage()
      return 0i32
    }
    if cmd_len > cmd.len() || pos2_len > pos2.len() { return 2i32 }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len != 0usize { stderr_str("phase_dwarf selftest: unexpected arg\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len != 0usize { stderr_str("phase_dwarf bench: unexpected arg\n"); return 2i32 }
      return run_bench(target_ops, jobs, color)
    }
    if arg_eq(cmd, cmd_len, "inspect") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_dwarf inspect: requires <file>\n"); return 2i32 }
      return run_inspect(pos1, color)
    }
    if arg_eq(cmd, cmd_len, "addr2line") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_dwarf addr2line: requires <file> <hex_pc>\n"); return 2i32 }
      if !parse_hex_arg(pos2, pos2_len, htmp) { stderr_str("phase_dwarf addr2line: invalid hex pc\n"); return 2i32 }
      return run_addr2line(pos1, htmp[0usize], color)
    }
    if arg_eq(cmd, cmd_len, "unwind") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_dwarf unwind: requires <file> <hex_pc>\n"); return 2i32 }
      if !parse_hex_arg(pos2, pos2_len, htmp) { stderr_str("phase_dwarf unwind: invalid hex pc\n"); return 2i32 }
      return run_unwind(pos1, htmp[0usize], sp_val, fp_val, color)
    }

    stderr_str("phase_dwarf: unknown command\n")
    2i32
  }
}

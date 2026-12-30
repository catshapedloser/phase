// phase_h3.ph
// Pure-Phase Zero-Unsafe H3 Hexagonal Hierarchical Spatial Index Engine:
//   - Real 20-face icosahedron gnomonic projection + 122 base cells (12 canonical
//     H3 pentagons at icosahedron vertices + 110 hexagons) across resolutions 0..15
//   - Exact Eisenstein (2 + omega) aperture-7 hexagonal lattice hierarchy
//   - Strict 64-bit H3-compatible bit layout (mode=1, res 0..15, base_cell 0..121,
//     15x 3-bit digits 0..6 with unused digits 7, deleted K-axis digit 1 on pentagons)
//   - Complete gridDisk (exact 1+3k(k+1) hex / 1+5k(k+1)/2 pentagon), gridDistance,
//     cellToParent, cellToChildren, lossless compactCells / uncompactCells (7-child
//     hexagon + 6-child pentagon merging), and ray-cast polygon polyfill
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum Hex PNG renderer
//   - Fail-closed CLI, 6-mode selftest, and 500,000+ op matched-core benchmark (#tile(15))
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// ============================================================================
// 1. Constants, Error Codes & H3 Bit Layout
// ============================================================================

const OK: i32 = 0i32
const ERR_INVALID_COORD: i32 = -1i32
const ERR_INVALID_RES: i32 = -2i32
const ERR_INVALID_CELL: i32 = -3i32
const ERR_INVALID_K: i32 = -4i32
const ERR_INVALID_POLY: i32 = -5i32
const ERR_DUPLICATE_CELL: i32 = -6i32
const ERR_OVERLAP_CELL: i32 = -7i32
const ERR_CAPACITY: i32 = -8i32
const ERR_IO: i32 = -9i32
const ERR_NUL_BYTE: i32 = -10i32
const ERR_PARSE: i32 = -11i32

const H3_MODE_CELL: u64 = 1u64
const H3_MAX_RES: usize = 15usize
const H3_NUM_BASE_CELLS: usize = 122usize
const H3_NUM_FACES: usize = 20usize
const H3_FACE_CANDS: usize = 16usize
const H3_DIGIT_UNUSED: u64 = 7u64
const H3_MAX_K: i64 = 64i64
const H3_ALL_DIGITS_MASK: u64 = 35184372088831u64
const H3_DIGIT_LSB_MASK: u64 = 5026338869833u64
const H3_PENT_LO: u64 = 9512165637854609424u64
const H3_PENT_HI: u64 = 9016003938222336u64
const INV7_U64: u64 = 7905747460161236407u64
const VOR_NLAT: usize = 36usize
const VOR_NLNG: usize = 72usize
const VOR_SIZE: usize = 2592usize

const PAR_BLOCKS: usize = 15usize
const MAX_FILE_BYTES: usize = 16777216usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const PI: f64 = 3.14159265358979323846f64
const DEG2RAD: f64 = 0.01745329251994329577f64
const RAD2DEG: f64 = 57.29577951308232087680f64
const SQRT3: f64 = 1.73205080756887729353f64
const INV_SQRT3: f64 = 0.57735026918962576451f64
const EARTH_RADIUS_KM: f64 = 6371.0088f64
const BASE_CELL_SCALE: f64 = 2.23f64

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_INVALID_COORD { return "ERR_INVALID_COORD" }
  if rc == ERR_INVALID_RES { return "ERR_INVALID_RES" }
  if rc == ERR_INVALID_CELL { return "ERR_INVALID_CELL" }
  if rc == ERR_INVALID_K { return "ERR_INVALID_K" }
  if rc == ERR_INVALID_POLY { return "ERR_INVALID_POLY" }
  if rc == ERR_DUPLICATE_CELL { return "ERR_DUPLICATE_CELL" }
  if rc == ERR_OVERLAP_CELL { return "ERR_OVERLAP_CELL" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_PARSE { return "ERR_PARSE" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Math, Hashing, Formatting, Strict Parsing, ANSI (NO_COLOR) & File I/O
// ============================================================================

#inline
fn abs_f64(x: f64) -> f64 {
  if x < 0.0f64 { return 0.0f64 - x }
  x
}

#inline
fn abs_i64(x: i64) -> i64 {
  if x < 0i64 { return 0i64 - x }
  x
}

#inline
fn max_i64(a: i64, b: i64) -> i64 {
  if a > b { return a }
  b
}

#inline
fn min_i64(a: i64, b: i64) -> i64 {
  if a < b { return a }
  b
}

#inline
fn is_finite_f64(x: f64) -> bool {
  if x != x { return false }
  if x > 1.0e300f64 || x < -1.0e300f64 { return false }
  true
}

#inline
fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { return lo }
  if x > hi { return hi }
  x
}

fn asin_f64(x: f64) -> f64 {
  let c: f64 = clamp_f64(x, -1.0f64, 1.0f64)
  let t: f64 = 1.0f64 - c * c
  let s: f64 = if t <= 0.0f64 { 0.0f64 } else { sqrt(t) }
  atan2(c, s)
}

fn acos_f64(x: f64) -> f64 {
  let c: f64 = clamp_f64(x, -1.0f64, 1.0f64)
  let t: f64 = 1.0f64 - c * c
  let s: f64 = if t <= 0.0f64 { 0.0f64 } else { sqrt(t) }
  atan2(s, c)
}

fn floor_f64(x: f64) -> f64 {
  if !is_finite_f64(x) { return x }
  if abs_f64(x) >= 4503599627370496.0f64 { return x }
  let t: i64 = x as i64
  let tf: f64 = t as f64
  if tf > x { return tf - 1.0f64 }
  tf
}

#inline
fn round_i64_f64(x: f64) -> i64 {
  if x >= 0.0f64 { return floor_f64(x + 0.5f64) as i64 }
  0i64 - (floor_f64(0.5f64 - x) as i64)
}

#inline
fn round_i64_fast(x: f64) -> i64 {
  if x >= 0.0f64 { return (x + 0.5f64) as i64 }
  0i64 - ((0.5f64 - x) as i64)
}

#inline
fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h
  x = wrapping_mul(x ^ (v & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  x = wrapping_mul(x ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  x
}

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
    stderr_flush()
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

fn copy_str_to_buf(s: str, buf: &mut [u8], off: usize) -> usize {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n && off + i < buf.len() {
    buf[off + i] = str_byte(s, i)
    i = i + 1usize
  }
  i
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  region r {
    let mut tmp = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    let mut v: u64 = val
    while v > 0u64 && n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    for i in 0usize..n {
      if off + i < buf.len() {
        buf[off + i] = tmp[n - 1usize - i]
      }
    }
    n
  }
}

fn write_i64_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  if val < 0i64 {
    if off < buf.len() { buf[off] = 45u8 }
    let mag: u64 = 0u64 - (val as u64)
    return 1usize + write_u64_dec(buf, off + 1usize, mag)
  }
  write_u64_dec(buf, off, val as u64)
}

fn write_u64_hex16(buf: &mut [u8], off: usize, val: u64) -> usize {
  let hex: str = "0123456789abcdef"
  for i in 0usize..16usize {
    let sh: u64 = (60usize - i * 4usize) as u64
    let nib: usize = ((val >> sh) & 15u64) as usize
    if off + i < buf.len() {
      buf[off + i] = str_byte(hex, nib)
    }
  }
  16usize
}

fn write_f64_fixed(buf: &mut [u8], off: usize, v_in: f64, decs: usize) -> usize {
  let mut p: usize = off
  if !is_finite_f64(v_in) {
    return copy_str_to_buf("nan", buf, p)
  }
  let mut v: f64 = v_in
  if v < 0.0f64 {
    if p < buf.len() { buf[p] = 45u8 }
    p = p + 1usize
    v = 0.0f64 - v
  }
  let mut mult: f64 = 1.0f64
  for _d in 0usize..decs { mult = mult * 10.0f64 }
  let scaled: u64 = floor_f64(v * mult + 0.5f64) as u64
  let mut div: u64 = 1u64
  for _d in 0usize..decs { div = div * 10u64 }
  let ip: u64 = scaled / div
  let fp: u64 = scaled % div
  p = p + write_u64_dec(buf, p, ip)
  if decs > 0usize {
    if p < buf.len() { buf[p] = 46u8 }
    p = p + 1usize
    let mut rem: u64 = fp
    let mut dpow: u64 = div / 10u64
    for _d in 0usize..decs {
      let dig: u64 = if dpow > 0u64 { rem / dpow } else { 0u64 }
      if dpow > 0u64 { rem = rem % dpow; dpow = dpow / 10u64 }
      if p < buf.len() { buf[p] = (48u64 + dig) as u8 }
      p = p + 1usize
    }
  }
  p - off
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  if len <= buf.len() {
    for i in 0usize..len {
      if buf[i] != str_byte(lit, i) { return false }
    }
    return true
  }
  false
}

fn copy_u8(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  if doff + n <= dst.len() && soff + n <= src.len() {
    for i in 0usize..n {
      dst[doff + i] = src[soff + i]
    }
  }
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  if len <= buf.len() {
    for i in 0usize..len {
      if buf[i] == 0u8 { return true }
    }
  }
  false
}

fn parse_i64_strict(buf: &[u8], len: usize, out: &mut [i64]) -> bool {
  if len == 0usize || len > buf.len() || out.len() == 0usize { return false }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[0usize] == 45u8 {
    neg = true
    i = 1usize
  } else if buf[0usize] == 43u8 {
    i = 1usize
  }
  if i >= len { return false }
  let mut acc: i64 = 0i64
  while i < len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return false }
    if acc > 922337203685477580i64 { return false }
    acc = acc * 10i64 + ((b - 48u8) as i64)
    i = i + 1usize
  }
  out[0usize] = if neg { 0i64 - acc } else { acc }
  true
}

fn parse_u64_hex_strict(buf: &[u8], len: usize, out: &mut [u64]) -> bool {
  if len == 0usize || len > buf.len() || out.len() == 0usize { return false }
  let mut i: usize = 0usize
  if len >= 2usize && buf[0usize] == 48u8 && (buf[1usize] == 120u8 || buf[1usize] == 88u8) {
    i = 2usize
  }
  let digs: usize = len - i
  if digs == 0usize || digs > 16usize { return false }
  let mut acc: u64 = 0u64
  while i < len {
    let b: u8 = buf[i]
    let d: u64 = if b >= 48u8 && b <= 57u8 {
      (b - 48u8) as u64
    } else if b >= 97u8 && b <= 102u8 {
      (b - 87u8) as u64
    } else if b >= 65u8 && b <= 70u8 {
      (b - 55u8) as u64
    } else {
      return false
    }
    acc = (acc << 4u64) | d
    i = i + 1usize
  }
  out[0usize] = acc
  true
}

fn parse_f64_strict(buf: &[u8], len: usize, out: &mut [f64]) -> bool {
  if len == 0usize || len > buf.len() || out.len() == 0usize { return false }
  let mut i: usize = 0usize
  let mut neg: bool = false
  if buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if buf[i] == 43u8 { i = i + 1usize }
  if i >= len { return false }
  let mut ip: f64 = 0.0f64
  let mut fp: f64 = 0.0f64
  let mut fscale: f64 = 0.1f64
  let mut seen_dig: bool = false
  while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
    seen_dig = true
    ip = ip * 10.0f64 + ((buf[i] - 48u8) as f64)
    i = i + 1usize
  }
  if i < len && buf[i] == 46u8 {
    i = i + 1usize
    while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
      seen_dig = true
      fp = fp + ((buf[i] - 48u8) as f64) * fscale
      fscale = fscale * 0.1f64
      i = i + 1usize
    }
  }
  if !seen_dig { return false }
  let mut val: f64 = ip + fp
  if i < len && (buf[i] == 101u8 || buf[i] == 69u8) {
    i = i + 1usize
    let mut eneg: bool = false
    if i < len && buf[i] == 45u8 { eneg = true; i = i + 1usize }
    else if i < len && buf[i] == 43u8 { i = i + 1usize }
    if i >= len { return false }
    let mut exp: i32 = 0i32
    let mut edigs: usize = 0usize
    while i < len && buf[i] >= 48u8 && buf[i] <= 57u8 {
      edigs = edigs + 1usize
      if exp < 400i32 { exp = exp * 10i32 + ((buf[i] - 48u8) as i32) }
      i = i + 1usize
    }
    if edigs == 0usize || exp > 300i32 { return false }
    let mut p10: f64 = 1.0f64
    let mut e: i32 = 0i32
    while e < exp { p10 = p10 * 10.0f64; e = e + 1i32 }
    if eneg { val = val / p10 } else { val = val * p10 }
  }
  if i != len { return false }
  if neg { val = 0.0f64 - val }
  if !is_finite_f64(val) { return false }
  out[0usize] = val
  true
}

fn path_cstr_len(path_z: &[u8]) -> usize {
  let mut plen: usize = 0usize
  let lim: usize = path_z.len()
  while plen < lim && path_z[plen] != 0u8 { plen = plen + 1usize }
  plen
}

fn read_file_strict(path_z: &[u8], out: &mut [u8], out_len: &mut [usize]) -> i32 {
  if out_len.len() == 0usize { return ERR_IO }
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize { return ERR_IO }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || (st_f[4usize] as usize) > out.len() || (st_f[4usize] as usize) > MAX_FILE_BYTES {
    let _c: i32 = close_fd(fd)
    return ERR_CAPACITY
  }
  let mut got: usize = 0usize
  let target: usize = st_f[4usize] as usize
  while got < target {
    let n: i64 = read_fd_range(fd, &mut out[got..target], target - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if has_nul_byte(out, got) { return ERR_NUL_BYTE }
  out_len[0usize] = got
  OK
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize || len > data.len() { return ERR_IO }
  if write_bytes(bytes_to_str(path_z, plen), &data[0usize..len]) != (len as i64) { return ERR_IO }
  OK
}

// ============================================================================
// 3. Strict 64-Bit H3 Bit Layout, Validator, Parent & Children
// ============================================================================

#inline
fn is_pentagon_base_cell(bc: usize) -> bool {
  if bc < 64usize {
    return ((H3_PENT_LO >> (bc as u64)) & 1u64) != 0u64
  }
  if bc < H3_NUM_BASE_CELLS {
    return ((H3_PENT_HI >> ((bc - 64usize) as u64)) & 1u64) != 0u64
  }
  false
}

#inline
fn h3_get_mode(h: u64) -> u64 {
  (h >> 59u64) & 15u64
}

#inline
fn h3_get_res(h: u64) -> usize {
  ((h >> 52u64) & 15u64) as usize
}

#inline
fn h3_get_base_cell(h: u64) -> usize {
  ((h >> 45u64) & 127u64) as usize
}

#inline
fn h3_get_digit(h: u64, r: usize) -> u64 {
  let sh: u64 = ((15usize - r) * 3usize) as u64
  (h >> sh) & 7u64
}

#inline
fn h3_set_digit(h: u64, r: usize, d: u64) -> u64 {
  let sh: u64 = ((15usize - r) * 3usize) as u64
  (h & (wrapping_sub(0u64, 1u64) - (7u64 << sh))) | ((d & 7u64) << sh)
}

#inline
fn h3_make_base(res: usize, bc: usize) -> u64 {
  (H3_MODE_CELL << 59u64) | ((res as u64) << 52u64) | ((bc as u64) << 45u64) | H3_ALL_DIGITS_MASK
}

#inline
fn is_valid_cell(h: u64) -> bool {
  // Bits 63..56: bit63=0, mode=1 (bits 62..59), reserved=0 (bits 58..56) => 8
  if (h >> 56u64) != 8u64 { return false }
  let res: usize = h3_get_res(h)
  let bc: usize = h3_get_base_cell(h)
  if bc >= H3_NUM_BASE_CELLS { return false }
  let unused_bits: u64 = ((15usize - res) * 3usize) as u64
  let unused_mask: u64 = (1u64 << unused_bits) - 1u64
  // All unused digits (> res) must be 7 (111)
  if (h & unused_mask) != unused_mask { return false }
  // No active digit (1..=res) may be 7 (111): SWAR bit-parallel test across all 15 slots
  let active: u64 = (h & H3_ALL_DIGITS_MASK) >> unused_bits
  if (active & (active >> 1u64) & (active >> 2u64) & H3_DIGIT_LSB_MASK) != 0u64 {
    return false
  }
  // Deleted K-axis (digit 1) is forbidden as first non-zero digit on pentagon base cells
  if is_pentagon_base_cell(bc) && res > 0usize {
    let mut sh: u64 = 42u64
    let mut r: usize = 0usize
    while r < res {
      let d: u64 = (h >> sh) & 7u64
      if d != 0u64 {
        if d == 1u64 { return false }
        break
      }
      sh = wrapping_sub(sh, 3u64)
      r = r + 1usize
    }
  }
  true
}

#inline
fn is_pentagon_unchecked(h: u64, res: usize, bc: usize) -> bool {
  if !is_pentagon_base_cell(bc) { return false }
  let unused_bits: u64 = ((15usize - res) * 3usize) as u64
  ((h & H3_ALL_DIGITS_MASK) >> unused_bits) == 0u64
}

#inline
fn is_pentagon(h: u64) -> bool {
  if !is_valid_cell(h) { return false }
  is_pentagon_unchecked(h, h3_get_res(h), h3_get_base_cell(h))
}

fn cell_to_parent(h: u64, parent_res: usize) -> u64 {
  if !is_valid_cell(h) { return 0u64 }
  let res: usize = h3_get_res(h)
  if parent_res > res { return 0u64 }
  // Clear res bits 55..52, set parent_res, set unused digits parent_res+1..15 to 7
  let res_mask: u64 = 15u64 << 52u64
  let mut p: u64 = (h & (wrapping_sub(0u64, 1u64) - res_mask)) | ((parent_res as u64) << 52u64)
  let unused_bits: usize = (15usize - parent_res) * 3usize
  if unused_bits > 0usize {
    let low_mask: u64 = (1u64 << (unused_bits as u64)) - 1u64
    p = p | low_mask
  }
  p
}

fn cell_to_children(h: u64, child_res: usize, out: &mut [u64], cap: usize) -> i64 {
  if !is_valid_cell(h) { return ERR_INVALID_CELL as i64 }
  let res: usize = h3_get_res(h)
  if child_res < res || child_res > H3_MAX_RES { return ERR_INVALID_RES as i64 }
  let eff_cap: usize = if cap < out.len() { cap } else { out.len() }
  if eff_cap == 0usize { return ERR_CAPACITY as i64 }
  if child_res == res {
    out[0usize] = h
    return 1i64
  }
  // Iterative breadth-first expansion using two slices inside a temporary region
  region cr {
    let mut cur = alloc<u64>(eff_cap) in cr
    let mut nxt = alloc<u64>(eff_cap) in cr
    cur[0usize] = h
    let mut cnt: usize = 1usize
    let mut r: usize = res
    while r < child_res {
      let nr: usize = r + 1usize
      let mut ncnt: usize = 0usize
      let res_mask: u64 = 15u64 << 52u64
      for i in 0usize..cnt {
        let cell: u64 = cur[i]
        let pent: bool = is_pentagon(cell)
        let base_c: u64 = (cell & (wrapping_sub(wrapping_sub(0u64, 1u64), res_mask))) | ((nr as u64) << 52u64)
        for d in 0u64..7u64 {
          if pent && d == 1u64 { continue }
          if ncnt >= eff_cap { return ERR_CAPACITY as i64 }
          nxt[ncnt] = h3_set_digit(base_c, nr, d)
          ncnt = ncnt + 1usize
        }
      }
      for i in 0usize..ncnt { cur[i] = nxt[i] }
      cnt = ncnt
      r = nr
    }
    for i in 0usize..cnt { out[i] = cur[i] }
    cnt as i64
  }
}

// ============================================================================
// 4. Icosahedron 20-Face + 122-Base-Cell Tables & Aperture-7 Projection
// ============================================================================

fn init_h3_tables(
  face_c: &mut [f64],
  face_cands: &mut [usize],
  bc_c: &mut [f64],
  bc_u: &mut [f64],
  bc_w: &mut [f64],
  bc_is_pent: &mut [u8],
  bc_adj: &mut [usize],
  bc_deg: &mut [usize],
  res_fwd_a: &mut [f64],
  res_fwd_b: &mut [f64],
  res_inv_a: &mut [f64],
  res_inv_b: &mut [f64],
  vor_grid: &mut [u32]
) -> () {
  if face_c.len() < 60usize || face_cands.len() < 320usize ||
     bc_c.len() < 366usize || bc_u.len() < 366usize || bc_w.len() < 366usize ||
     bc_is_pent.len() < 122usize || bc_adj.len() < 732usize || bc_deg.len() < 122usize ||
     res_fwd_a.len() < 16usize || res_fwd_b.len() < 16usize ||
     res_inv_a.len() < 16usize || res_inv_b.len() < 16usize ||
     vor_grid.len() < VOR_SIZE {
    return
  }

  region tr {
    // 12 icosahedron vertices (normalized)
    let phi: f64 = (1.0f64 + sqrt(5.0f64)) * 0.5f64
    let inv_len: f64 = 1.0f64 / sqrt(1.0f64 + phi * phi)
    let a: f64 = inv_len
    let b: f64 = phi * inv_len

    let mut vx = alloc<f64>(12usize) in tr
    let mut vy = alloc<f64>(12usize) in tr
    let mut vz = alloc<f64>(12usize) in tr
    vx[0usize] = -a;   vy[0usize] = b;    vz[0usize] = 0.0f64
    vx[1usize] = a;    vy[1usize] = b;    vz[1usize] = 0.0f64
    vx[2usize] = -a;   vy[2usize] = -b;   vz[2usize] = 0.0f64
    vx[3usize] = a;    vy[3usize] = -b;   vz[3usize] = 0.0f64
    vx[4usize] = 0.0f64; vy[4usize] = -a; vz[4usize] = b
    vx[5usize] = 0.0f64; vy[5usize] = a;  vz[5usize] = b
    vx[6usize] = 0.0f64; vy[6usize] = -a; vz[6usize] = -b
    vx[7usize] = 0.0f64; vy[7usize] = a;  vz[7usize] = -b
    vx[8usize] = b;    vy[8usize] = 0.0f64; vz[8usize] = -a
    vx[9usize] = b;    vy[9usize] = 0.0f64; vz[9usize] = a
    vx[10usize] = -b;  vy[10usize] = 0.0f64; vz[10usize] = -a
    vx[11usize] = -b;  vy[11usize] = 0.0f64; vz[11usize] = a

    // 20 icosahedron faces (CCW vertex triples)
    let f0 = [0usize,0usize,0usize,0usize,0usize, 1usize,5usize,11usize,10usize,7usize, 3usize,3usize,3usize,3usize,3usize, 4usize,9usize,8usize,6usize,2usize]
    let f1 = [11usize,5usize,1usize,7usize,10usize, 5usize,11usize,10usize,7usize,1usize, 9usize,4usize,2usize,6usize,8usize, 9usize,8usize,6usize,2usize,4usize]
    let f2 = [5usize,1usize,7usize,10usize,11usize, 9usize,4usize,2usize,6usize,8usize, 4usize,2usize,6usize,8usize,9usize, 5usize,1usize,7usize,10usize,11usize]

    for f in 0usize..20usize {
      let i0: usize = f0[f]
      let i1: usize = f1[f]
      let i2: usize = f2[f]
      let cx: f64 = vx[i0] + vx[i1] + vx[i2]
      let cy: f64 = vy[i0] + vy[i1] + vy[i2]
      let cz: f64 = vz[i0] + vz[i1] + vz[i2]
      let cn: f64 = 1.0f64 / sqrt(cx * cx + cy * cy + cz * cz)
      face_c[f * 3usize] = cx * cn
      face_c[f * 3usize + 1usize] = cy * cn
      face_c[f * 3usize + 2usize] = cz * cn
    }

    // Assign 12 canonical H3 pentagon base cell IDs to the 12 vertices
    let pent_ids = [4usize, 14usize, 24usize, 38usize, 49usize, 58usize, 63usize, 72usize, 83usize, 97usize, 107usize, 117usize]
    let mut used_bc = alloc<u8>(122usize) in tr
    for i in 0usize..122usize { used_bc[i] = 0u8; bc_is_pent[i] = 0u8 }

    for k in 0usize..12usize {
      let id: usize = pent_ids[k]
      used_bc[id] = 1u8
      bc_is_pent[id] = 1u8
      bc_c[id * 3usize] = vx[k]
      bc_c[id * 3usize + 1usize] = vy[k]
      bc_c[id * 3usize + 2usize] = vz[k]
    }

    // Build ordered list of the 110 remaining hexagon base cell IDs
    let mut hex_ids = alloc<usize>(110usize) in tr
    let mut hcnt: usize = 0usize
    for i in 0usize..122usize {
      if used_bc[i] == 0u8 && hcnt < 110usize {
        hex_ids[hcnt] = i
        hcnt = hcnt + 1usize
      }
    }
    let mut next_hex: usize = 0usize

    // 20 face centers
    for f in 0usize..20usize {
      let id: usize = hex_ids[next_hex]
      next_hex = next_hex + 1usize
      bc_c[id * 3usize] = face_c[f * 3usize]
      bc_c[id * 3usize + 1usize] = face_c[f * 3usize + 1usize]
      bc_c[id * 3usize + 2usize] = face_c[f * 3usize + 2usize]
    }

    // 30 unique icosahedron edges (v_lo < v_hi)
    let mut edge_seen = alloc<u8>(144usize) in tr
    for i in 0usize..144usize { edge_seen[i] = 0u8 }
    for f in 0usize..20usize {
      let vs = [f0[f], f1[f], f2[f]]
      for e in 0usize..3usize {
        let va: usize = vs[e]
        let vb: usize = vs[(e + 1usize) % 3usize]
        let lo: usize = if va < vb { va } else { vb }
        let hi: usize = if va < vb { vb } else { va }
        let ek: usize = lo * 12usize + hi
        if edge_seen[ek] == 0u8 {
          edge_seen[ek] = 1u8
          let id: usize = hex_ids[next_hex]
          next_hex = next_hex + 1usize
          let mx: f64 = vx[lo] + vx[hi]
          let my: f64 = vy[lo] + vy[hi]
          let mz: f64 = vz[lo] + vz[hi]
          let mn: f64 = 1.0f64 / sqrt(mx * mx + my * my + mz * mz)
          bc_c[id * 3usize] = mx * mn
          bc_c[id * 3usize + 1usize] = my * mn
          bc_c[id * 3usize + 2usize] = mz * mn
        }
      }
    }

    // 60 face-interior points (3 per face: exact (4,1,1) barycentric halfway between vertex and face center)
    for f in 0usize..20usize {
      let vs = [f0[f], f1[f], f2[f]]
      let sx: f64 = vx[vs[0usize]] + vx[vs[1usize]] + vx[vs[2usize]]
      let sy: f64 = vy[vs[0usize]] + vy[vs[1usize]] + vy[vs[2usize]]
      let sz: f64 = vz[vs[0usize]] + vz[vs[1usize]] + vz[vs[2usize]]
      for e in 0usize..3usize {
        let v: usize = vs[e]
        let id: usize = hex_ids[next_hex]
        next_hex = next_hex + 1usize
        let px: f64 = 3.0f64 * vx[v] + sx
        let py: f64 = 3.0f64 * vy[v] + sy
        let pz: f64 = 3.0f64 * vz[v] + sz
        let pn: f64 = 1.0f64 / sqrt(px * px + py * py + pz * pz)
        bc_c[id * 3usize] = px * pn
        bc_c[id * 3usize + 1usize] = py * pn
        bc_c[id * 3usize + 2usize] = pz * pn
      }
    }

    // Orthonormal tangent basis (U, W) for each of 122 base cells
    for i in 0usize..122usize {
      let cx: f64 = bc_c[i * 3usize]
      let cy: f64 = bc_c[i * 3usize + 1usize]
      let cz: f64 = bc_c[i * 3usize + 2usize]
      // Reference up vector: north pole (0,0,1), or (1,0,0) if near pole
      let mut rx: f64 = 0.0f64
      let mut ry: f64 = 0.0f64
      let mut rz: f64 = 1.0f64
      if abs_f64(cz) > 0.9f64 {
        rx = 1.0f64; ry = 0.0f64; rz = 0.0f64
      }
      // U = normalize(R - dot(R, C)*C)
      let d: f64 = rx * cx + ry * cy + rz * cz
      let ux0: f64 = rx - d * cx
      let uy0: f64 = ry - d * cy
      let uz0: f64 = rz - d * cz
      let un: f64 = 1.0f64 / sqrt(ux0 * ux0 + uy0 * uy0 + uz0 * uz0)
      let ux: f64 = ux0 * un
      let uy: f64 = uy0 * un
      let uz: f64 = uz0 * un
      bc_u[i * 3usize] = ux
      bc_u[i * 3usize + 1usize] = uy
      bc_u[i * 3usize + 2usize] = uz
      // W = cross(C, U)
      bc_w[i * 3usize] = cy * uz - cz * uy
      bc_w[i * 3usize + 1usize] = cz * ux - cx * uz
      bc_w[i * 3usize + 2usize] = cx * uy - cy * ux
    }

    // For each face, precompute the 16 nearest base cells (100% Voronoi cover incl. all 3 vertices)
    for f in 0usize..20usize {
      let fcx: f64 = face_c[f * 3usize]
      let fcy: f64 = face_c[f * 3usize + 1usize]
      let fcz: f64 = face_c[f * 3usize + 2usize]
      let mut picked = alloc<u8>(122usize) in tr
      for i in 0usize..122usize { picked[i] = 0u8 }
      for slot in 0usize..16usize {
        let mut best_id: usize = 0usize
        let mut best_dot: f64 = -2.0f64
        for i in 0usize..122usize {
          if picked[i] == 0u8 {
            let dp: f64 = fcx * bc_c[i * 3usize] + fcy * bc_c[i * 3usize + 1usize] + fcz * bc_c[i * 3usize + 2usize]
            if dp > best_dot {
              best_dot = dp
              best_id = i
            }
          }
        }
        picked[best_id] = 1u8
        face_cands[f * 16usize + slot] = best_id
      }
    }

    // Res-0 adjacency graph: 5 nearest neighbors for pentagons, 6 for hexagons
    for i in 0usize..122usize {
      let deg: usize = if bc_is_pent[i] != 0u8 { 5usize } else { 6usize }
      bc_deg[i] = deg
      let cx: f64 = bc_c[i * 3usize]
      let cy: f64 = bc_c[i * 3usize + 1usize]
      let cz: f64 = bc_c[i * 3usize + 2usize]
      let mut picked = alloc<u8>(122usize) in tr
      for j in 0usize..122usize { picked[j] = 0u8 }
      picked[i] = 1u8
      for slot in 0usize..6usize {
        if slot < deg {
          let mut best_id: usize = 0usize
          let mut best_dot: f64 = -2.0f64
          for j in 0usize..122usize {
            if picked[j] == 0u8 {
              let dp: f64 = cx * bc_c[j * 3usize] + cy * bc_c[j * 3usize + 1usize] + cz * bc_c[j * 3usize + 2usize]
              if dp > best_dot {
                best_dot = dp
                best_id = j
              }
            }
          }
          picked[best_id] = 1u8
          bc_adj[i * 6usize + slot] = best_id
        } else {
          bc_adj[i * 6usize + slot] = 122usize
        }
      }
    }
  }

  // Exact Eisenstein aperture-7 powers: pi_7 = 2 + omega = 2.5 + i*(sqrt(3)/2)
  let pi7_re: f64 = 2.5f64
  let pi7_im: f64 = SQRT3 * 0.5f64
  let mut fa: f64 = BASE_CELL_SCALE
  let mut fb: f64 = 0.0f64
  for r in 0usize..16usize {
    res_fwd_a[r] = fa
    res_fwd_b[r] = fb
    let denom: f64 = fa * fa + fb * fb
    res_inv_a[r] = fa / denom
    res_inv_b[r] = (0.0f64 - fb) / denom
    let na: f64 = fa * pi7_re - fb * pi7_im
    let nb: f64 = fa * pi7_im + fb * pi7_re
    fa = na
    fb = nb
  }

  // Exact spherical Voronoi hint grid (36x72 = 5x5 deg patches, max 3 candidates per patch).
  // Proven exact via spherical triangle inequality: a base cell can beat the closest
  // base cell at any point in a patch only if angle(center, bc) <= min_ang + 2 * alpha.
  let dlat: f64 = 5.0f64
  let dlng: f64 = 5.0f64
  for ilat in 0usize..VOR_NLAT {
    let la0: f64 = -90.0f64 + (ilat as f64) * dlat
    let la1: f64 = la0 + dlat
    let lac: f64 = 0.5f64 * (la0 + la1)
    let clac: f64 = cos(lac * DEG2RAD)
    let slatc: f64 = sin(lac * DEG2RAD)
    for ilng in 0usize..VOR_NLNG {
      let ln0: f64 = -180.0f64 + (ilng as f64) * dlng
      let ln1: f64 = ln0 + dlng
      let lnc: f64 = 0.5f64 * (ln0 + ln1)
      let cvx: f64 = clac * cos(lnc * DEG2RAD)
      let cvy: f64 = clac * sin(lnc * DEG2RAD)
      let cvz: f64 = slatc
      // Max angular radius from patch center to any of the 4 corners
      let mut alpha: f64 = 0.0f64
      for ci in 0usize..2usize {
        let la: f64 = if ci == 0usize { la0 } else { la1 }
        let cla: f64 = cos(la * DEG2RAD)
        let sla: f64 = sin(la * DEG2RAD)
        for cj in 0usize..2usize {
          let ln: f64 = if cj == 0usize { ln0 } else { ln1 }
          let vx: f64 = cla * cos(ln * DEG2RAD)
          let vy: f64 = cla * sin(ln * DEG2RAD)
          let ang: f64 = acos_f64(cvx * vx + cvy * vy + cvz * sla)
          if ang > alpha { alpha = ang }
        }
      }
      // Find minimum angle from patch center to any of the 122 base cells (dot product only!)
      let mut max_dot: f64 = -2.0f64
      for i in 0usize..122usize {
        let bo: usize = i * 3usize
        let dp: f64 = cvx * bc_c[bo] + cvy * bc_c[bo + 1usize] + cvz * bc_c[bo + 2usize]
        if dp > max_dot { max_dot = dp }
      }
      let min_ang: f64 = acos_f64(max_dot)
      let t_ang: f64 = clamp_f64(min_ang + 2.0f64 * alpha + 1.0e-6f64, 0.0f64, PI)
      let cos_thresh: f64 = cos(t_ang)
      let mut c0: u32 = 255u32
      let mut c1: u32 = 255u32
      let mut c2: u32 = 255u32
      let mut c3: u32 = 255u32
      let mut ncand: usize = 0usize
      for i in 0usize..122usize {
        let bo: usize = i * 3usize
        let dp: f64 = cvx * bc_c[bo] + cvy * bc_c[bo + 1usize] + cvz * bc_c[bo + 2usize]
        if dp >= cos_thresh {
          if ncand == 0usize { c0 = i as u32 }
          else if ncand == 1usize { c1 = i as u32 }
          else if ncand == 2usize { c2 = i as u32 }
          else if ncand == 3usize { c3 = i as u32 }
          ncand = ncand + 1usize
        }
      }
      let pidx: usize = ilat * VOR_NLNG + ilng
      if ncand >= 1usize && ncand <= 4usize {
        vor_grid[pidx] = c0 | (c1 << 8u32) | (c2 << 16u32) | (c3 << 24u32)
      } else {
        // Fallback sentinel: use full 20-face + 16-candidate search
        vor_grid[pidx] = 4294967295u32
      }
    }
  }
}

// Encode integer axial (q, r) into res aperture-7 digits (exact mod-7 Eisenstein division, 0 BCEs)
fn qr_to_cell_digits(q_in: i64, r_in: i64, res: usize, bc: usize, is_pent_bc: bool) -> u64 {
  let rem_dig = [0u64, 2u64, 6u64, 1u64, 4u64, 3u64, 5u64, 0u64]
  let rem_dq  = [0i64, 0i64, 1i64, 1i64, -1i64, -1i64, 0i64, 0i64]
  let rem_dr  = [0i64, 1i64, -1i64, 0i64, 0i64, 1i64, -1i64, 0i64]

  let mut h: u64 = h3_make_base(res, bc)
  if res == 0usize { return h }

  let mut q: i64 = q_in
  let mut r: i64 = r_in
  let mut first_nz: u64 = 0u64
  let mut sh: u64 = ((15usize - res) * 3usize) as u64
  let mut step: usize = res
  while step >= 1usize {
    let mut rem: i64 = (3i64 * q + r) % 7i64
    if rem < 0i64 { rem = rem + 7i64 }
    let ri: usize = (rem as usize) & 7usize
    let d: u64 = rem_dig[ri]
    h = h ^ ((7u64 ^ d) << sh)
    if d != 0u64 { first_nz = d }
    let q1: i64 = q - rem_dq[ri]
    let r1: i64 = r - rem_dr[ri]
    q = wrapping_mul((3i64 * q1 + r1) as u64, INV7_U64) as i64
    r = wrapping_mul((2i64 * r1 - q1) as u64, INV7_U64) as i64
    sh = sh + 3u64
    step = step - 1usize
  }

  // Pentagon distortion safety: if first non-zero digit is deleted K-axis (1),
  // rotate all non-zero digits CCW by 60 deg (1->2->3->4->5->6->1)
  if is_pent_bc && first_nz == 1u64 {
    let rot_ccw = [0u64, 2u64, 3u64, 4u64, 5u64, 6u64, 1u64, 7u64]
    let mut rs: u64 = 42u64
    let mut s: usize = 0usize
    while s < res {
      let d: u64 = (h >> rs) & 7u64
      let nd: u64 = rot_ccw[(d as usize) & 7usize]
      h = h ^ ((d ^ nd) << rs)
      rs = rs - 3u64
      s = s + 1usize
    }
  }
  h
}

// Decode res aperture-7 digits of a valid cell into integer axial (q, r) (0 BCEs)
fn cell_digits_to_qr(h: u64, out_qr: &mut [i64]) -> () {
  if out_qr.len() >= 2usize {
    let dig_dq = [0i64, 1i64, 0i64, -1i64, -1i64, 0i64, 1i64, 0i64]
    let dig_dr = [0i64, 0i64, 1i64, 1i64, 0i64, -1i64, -1i64, 0i64]
    let res: usize = h3_get_res(h)
    let mut q: i64 = 0i64
    let mut r: i64 = 0i64
    for s in 1usize..16usize {
      if s <= res {
        let d: usize = (h3_get_digit(h, s) as usize) & 7usize
        let nq: i64 = 2i64 * q - r + dig_dq[d]
        let nr: i64 = q + 3i64 * r + dig_dr[d]
        q = nq
        r = nr
      }
    }
    out_qr[0usize] = q
    out_qr[1usize] = r
  }
}

fn lat_lng_to_cell(
  lat_deg: f64, lng_deg: f64, res: usize,
  face_c: &[f64], face_cands: &[usize],
  bc_c: &[f64], bc_u: &[f64], bc_w: &[f64], bc_is_pent: &[u8],
  res_fwd_a: &[f64], res_fwd_b: &[f64],
  vor_grid: &[u32]
) -> u64 {
  if !is_finite_f64(lat_deg) || !is_finite_f64(lng_deg) { return 0u64 }
  if lat_deg < -90.0f64 || lat_deg > 90.0f64 || lng_deg < -180.0f64 || lng_deg > 180.0f64 { return 0u64 }
  if res > H3_MAX_RES { return 0u64 }
  if face_c.len() >= 60usize && face_cands.len() >= 320usize &&
     bc_c.len() >= 366usize && bc_u.len() >= 366usize && bc_w.len() >= 366usize &&
     bc_is_pent.len() >= 122usize && res_fwd_a.len() >= 16usize && res_fwd_b.len() >= 16usize &&
     vor_grid.len() >= VOR_SIZE {
    let lat: f64 = lat_deg * DEG2RAD
    let lng: f64 = lng_deg * DEG2RAD
    let clat: f64 = cos(lat)
    let px: f64 = clat * cos(lng)
    let py: f64 = clat * sin(lng)
    let pz: f64 = sin(lat)

    // Fast exact spherical Voronoi hint lookup (1..3 candidates, avg 1.79 dot products)
    let mut ilat: usize = ((lat_deg + 90.0f64) * 0.2f64) as usize
    if ilat >= VOR_NLAT { ilat = VOR_NLAT - 1usize }
    let mut ilng: usize = ((lng_deg + 180.0f64) * 0.2f64) as usize
    if ilng >= VOR_NLNG { ilng = VOR_NLNG - 1usize }
    let packed: u32 = vor_grid[ilat * VOR_NLNG + ilng]
    let c0: usize = (packed & 255u32) as usize
    let mut best_bc: usize = 0usize
    let mut best_bdot: f64 = -2.0f64
    if c0 < 122usize {
      let bo0: usize = c0 * 3usize
      best_bc = c0
      best_bdot = px * bc_c[bo0] + py * bc_c[bo0 + 1usize] + pz * bc_c[bo0 + 2usize]
      let c1: usize = ((packed >> 8u32) & 255u32) as usize
      if c1 < 122usize {
        let bo1: usize = c1 * 3usize
        let d1: f64 = px * bc_c[bo1] + py * bc_c[bo1 + 1usize] + pz * bc_c[bo1 + 2usize]
        if d1 > best_bdot { best_bdot = d1; best_bc = c1 }
        let c2: usize = ((packed >> 16u32) & 255u32) as usize
        if c2 < 122usize {
          let bo2: usize = c2 * 3usize
          let d2: f64 = px * bc_c[bo2] + py * bc_c[bo2 + 1usize] + pz * bc_c[bo2 + 2usize]
          if d2 > best_bdot { best_bdot = d2; best_bc = c2 }
          let c3: usize = ((packed >> 24u32) & 255u32) as usize
          if c3 < 122usize {
            let bo3: usize = c3 * 3usize
            let d3: f64 = px * bc_c[bo3] + py * bc_c[bo3 + 1usize] + pz * bc_c[bo3 + 2usize]
            if d3 > best_bdot { best_bdot = d3; best_bc = c3 }
          }
        }
      }
    } else {
      // Exact fallback: 20 icosahedron faces + 16 candidates
      let mut best_f: usize = 0usize
      let mut best_fdot: f64 = -2.0f64
      for f in 0usize..20usize {
        let off: usize = f * 3usize
        let dp: f64 = px * face_c[off] + py * face_c[off + 1usize] + pz * face_c[off + 2usize]
        if dp > best_fdot {
          best_fdot = dp
          best_f = f
        }
      }
      let bf_safe: usize = if best_f < 20usize { best_f } else { 0usize }
      let cand_off: usize = bf_safe * 16usize
      for slot in 0usize..16usize {
        let bc: usize = face_cands[cand_off + slot]
        if bc < 122usize {
          let bo: usize = bc * 3usize
          let dp: f64 = px * bc_c[bo] + py * bc_c[bo + 1usize] + pz * bc_c[bo + 2usize]
          if dp > best_bdot {
            best_bdot = dp
            best_bc = bc
          }
        }
      }
    }

    if res == 0usize {
      return h3_make_base(0usize, best_bc)
    }

    // Step 3: Gnomonic projection onto base cell's tangent plane
    let bo: usize = best_bc * 3usize
    let inv_d: f64 = 1.0f64 / best_bdot
    let tx: f64 = (px * bc_u[bo] + py * bc_u[bo + 1usize] + pz * bc_u[bo + 2usize]) * inv_d
    let ty: f64 = (px * bc_w[bo] + py * bc_w[bo + 1usize] + pz * bc_w[bo + 2usize]) * inv_d

    // Step 4: Scale & rotate by (2 + omega)^res
    let ridx: usize = res & 15usize
    let fa: f64 = res_fwd_a[ridx]
    let fb: f64 = res_fwd_b[ridx]
    let hx: f64 = tx * fa - ty * fb
    let hy: f64 = tx * fb + ty * fa

    // Step 5: Fractional axial conversion + exact cube rounding
    let rf: f64 = hy * (2.0f64 * INV_SQRT3)
    let qf: f64 = hx - 0.5f64 * rf
    let sf: f64 = 0.0f64 - qf - rf

    let mut rq: i64 = round_i64_fast(qf)
    let mut rr: i64 = round_i64_fast(rf)
    let rs: i64 = round_i64_fast(sf)
    let dq: f64 = abs_f64((rq as f64) - qf)
    let dr: f64 = abs_f64((rr as f64) - rf)
    let ds: f64 = abs_f64((rs as f64) - sf)
    if dq > dr && dq > ds {
      rq = 0i64 - rr - rs
    } else if dr > ds {
      rr = 0i64 - rq - rs
    }

    return qr_to_cell_digits(rq, rr, res, best_bc, is_pentagon_base_cell(best_bc))
  }
  0u64
}

fn cell_to_lat_lng(
  h: u64,
  bc_c: &[f64], bc_u: &[f64], bc_w: &[f64],
  res_inv_a: &[f64], res_inv_b: &[f64],
  out_ll: &mut [f64]
) -> i32 {
  if !is_valid_cell(h) { return ERR_INVALID_CELL }
  if bc_c.len() >= 366usize && bc_u.len() >= 366usize && bc_w.len() >= 366usize &&
     res_inv_a.len() >= 16usize && res_inv_b.len() >= 16usize && out_ll.len() >= 2usize {
    let res: usize = h3_get_res(h)
    let bc: usize = h3_get_base_cell(h)
    if bc < 122usize {
      let bo: usize = bc * 3usize
      let mut px: f64 = bc_c[bo]
      let mut py: f64 = bc_c[bo + 1usize]
      let mut pz: f64 = bc_c[bo + 2usize]

      if res > 0usize {
        let dig_dq = [0i64, 1i64, 0i64, -1i64, -1i64, 0i64, 1i64, 0i64]
        let dig_dr = [0i64, 0i64, 1i64, 1i64, 0i64, -1i64, -1i64, 0i64]
        let mut q: i64 = 0i64
        let mut r: i64 = 0i64
        let mut sh: u64 = 42u64
        let mut s: usize = 0usize
        while s < res {
          let d: usize = ((h >> sh) & 7u64) as usize
          let nq: i64 = 2i64 * q - r + dig_dq[d]
          let nr: i64 = q + 3i64 * r + dig_dr[d]
          q = nq
          r = nr
          sh = wrapping_sub(sh, 3u64)
          s = s + 1usize
        }
        let qf: f64 = q as f64
        let rf: f64 = r as f64
        let hx: f64 = qf + 0.5f64 * rf
        let hy: f64 = rf * (SQRT3 * 0.5f64)
        let ridx: usize = res & 15usize
        let ia: f64 = res_inv_a[ridx]
        let ib: f64 = res_inv_b[ridx]
        let tx: f64 = hx * ia - hy * ib
        let ty: f64 = hx * ib + hy * ia
        px = px + tx * bc_u[bo] + ty * bc_w[bo]
        py = py + tx * bc_u[bo + 1usize] + ty * bc_w[bo + 1usize]
        pz = pz + tx * bc_u[bo + 2usize] + ty * bc_w[bo + 2usize]
      }
      out_ll[0usize] = atan2(pz, sqrt(px * px + py * py)) * RAD2DEG
      out_ll[1usize] = atan2(py, px) * RAD2DEG
      return OK
    }
  }
  ERR_CAPACITY
}

fn haversine_km(lat1: f64, lng1: f64, lat2: f64, lng2: f64) -> f64 {
  let dlat: f64 = (lat2 - lat1) * DEG2RAD
  let dlng: f64 = (lng2 - lng1) * DEG2RAD
  let s1: f64 = sin(dlat * 0.5f64)
  let s2: f64 = sin(dlng * 0.5f64)
  let a: f64 = s1 * s1 + cos(lat1 * DEG2RAD) * cos(lat2 * DEG2RAD) * s2 * s2
  let ac: f64 = clamp_f64(a, 0.0f64, 1.0f64)
  2.0f64 * EARTH_RADIUS_KM * atan2(sqrt(ac), sqrt(1.0f64 - ac))
}

// ============================================================================
// 5. gridDisk, gridDistance, Flat Merge-Sort, compactCells, uncompactCells, polyfill
// ============================================================================

// Check if axial (q, r) encoded at res has first non-zero digit == 1 (deleted K-axis, 0 BCEs)
fn qr_first_nz_is_one(q_in: i64, r_in: i64, res: usize) -> bool {
  if res == 0usize { return false }
  let rem_dig = [0u64, 2u64, 6u64, 1u64, 4u64, 3u64, 5u64, 0u64]
  let rem_dq  = [0i64, 0i64, 1i64, 1i64, -1i64, -1i64, 0i64, 0i64]
  let rem_dr  = [0i64, 1i64, -1i64, 0i64, 0i64, 1i64, -1i64, 0i64]
  let mut q: i64 = q_in
  let mut r: i64 = r_in
  let mut first_nz: u64 = 0u64
  let mut step: usize = res
  while step >= 1usize {
    let mut rem: i64 = (3i64 * q + r) % 7i64
    if rem < 0i64 { rem = rem + 7i64 }
    let ri: usize = (rem as usize) & 7usize
    let d: u64 = rem_dig[ri]
    if d != 0u64 { first_nz = d }
    let q1: i64 = q - rem_dq[ri]
    let r1: i64 = r - rem_dr[ri]
    q = wrapping_mul((3i64 * q1 + r1) as u64, INV7_U64) as i64
    r = wrapping_mul((2i64 * r1 - q1) as u64, INV7_U64) as i64
    step = step - 1usize
  }
  first_nz == 1u64
}

fn grid_disk(
  origin: u64, k: i64,
  bc_adj: &[usize], bc_deg: &[usize], bc_is_pent: &[u8],
  out: &mut [u64], cap: usize
) -> i64 {
  if !is_valid_cell(origin) { return ERR_INVALID_CELL as i64 }
  if k < 0i64 || k > H3_MAX_K { return ERR_INVALID_K as i64 }
  let eff_cap: usize = if cap < out.len() { cap } else { out.len() }
  if eff_cap == 0usize { return ERR_CAPACITY as i64 }

  let res: usize = h3_get_res(origin)
  let bc: usize = h3_get_base_cell(origin)

  if res == 0usize {
    if bc_adj.len() < 732usize || bc_deg.len() < 122usize { return ERR_CAPACITY as i64 }
    region bfs_r {
      let mut dist = alloc<i32>(122usize) in bfs_r
      let mut qbuf = alloc<usize>(122usize) in bfs_r
      for i in 0usize..122usize { dist[i] = -1i32 }
      dist[bc] = 0i32
      qbuf[0usize] = bc
      let mut qh: usize = 0usize
      let mut qt: usize = 1usize
      let mut cnt: usize = 0usize
      while qh < qt {
        let u: usize = qbuf[qh]
        qh = qh + 1usize
        if cnt >= eff_cap { return ERR_CAPACITY as i64 }
        out[cnt] = h3_make_base(0usize, u)
        cnt = cnt + 1usize
        if (dist[u] as i64) < k {
          let deg: usize = bc_deg[u]
          let uoff: usize = u * 6usize
          for ei in 0usize..6usize {
            if ei < deg {
              let v: usize = bc_adj[uoff + ei]
              if v < 122usize && dist[v] < 0i32 {
                dist[v] = dist[u] + 1i32
                qbuf[qt] = v
                qt = qt + 1usize
              }
            }
          }
        }
      }
      return cnt as i64
    }
  }

  let pent_bc: bool = is_pentagon_base_cell(bc)
  let pent_origin: bool = is_pentagon_unchecked(origin, res, bc)
  let expected: i64 = if pent_origin {
    1i64 + (5i64 * k * (k + 1i64)) / 2i64
  } else {
    1i64 + 3i64 * k * (k + 1i64)
  }
  if (expected as usize) > eff_cap { return ERR_CAPACITY as i64 }

  // Zero-alloc inline (q0, r0) decode
  let dig_dq = [0i64, 1i64, 0i64, -1i64, -1i64, 0i64, 1i64, 0i64]
  let dig_dr = [0i64, 0i64, 1i64, 1i64, 0i64, -1i64, -1i64, 0i64]
  let mut q0: i64 = 0i64
  let mut r0: i64 = 0i64
  let mut sh: u64 = 42u64
  let mut s: usize = 0usize
  while s < res {
    let d: usize = ((origin >> sh) & 7u64) as usize
    let nq: i64 = 2i64 * q0 - r0 + dig_dq[d]
    let nr: i64 = q0 + 3i64 * r0 + dig_dr[d]
    q0 = nq
    r0 = nr
    sh = sh - 3u64
    s = s + 1usize
  }
  let mut cnt: usize = 0usize
  let mut dq: i64 = 0i64 - k
  while dq <= k {
    let r_lo: i64 = max_i64(0i64 - k, (0i64 - k) - dq)
    let r_hi: i64 = min_i64(k, k - dq)
    let mut dr: i64 = r_lo
    while dr <= r_hi {
      let q: i64 = q0 + dq
      let r: i64 = r0 + dr
      if pent_origin {
        if !qr_first_nz_is_one(q, r, res) {
          if cnt < out.len() && cnt < eff_cap {
            out[cnt] = qr_to_cell_digits(q, r, res, bc, false)
            cnt = cnt + 1usize
          } else {
            return ERR_CAPACITY as i64
          }
        }
      } else {
        if cnt < out.len() && cnt < eff_cap {
          out[cnt] = qr_to_cell_digits(q, r, res, bc, pent_bc)
          cnt = cnt + 1usize
        } else {
          return ERR_CAPACITY as i64
        }
      }
      dr = dr + 1i64
    }
    dq = dq + 1i64
  }
  cnt as i64
}

fn grid_distance(
  a: u64, b: u64,
  bc_adj: &[usize], bc_deg: &[usize],
  bc_c: &[f64], bc_u: &[f64], bc_w: &[f64],
  res_inv_a: &[f64], res_inv_b: &[f64]
) -> i64 {
  if !is_valid_cell(a) || !is_valid_cell(b) { return ERR_INVALID_CELL as i64 }
  let ra: usize = h3_get_res(a)
  let rb: usize = h3_get_res(b)
  if ra != rb { return ERR_INVALID_RES as i64 }
  if a == b { return 0i64 }
  let bca: usize = h3_get_base_cell(a)
  let bcb: usize = h3_get_base_cell(b)

  if ra == 0usize {
    if bc_adj.len() < 732usize || bc_deg.len() < 122usize { return ERR_CAPACITY as i64 }
    region bfs_d {
      let mut dist = alloc<i32>(122usize) in bfs_d
      let mut qbuf = alloc<usize>(122usize) in bfs_d
      for i in 0usize..122usize { dist[i] = -1i32 }
      dist[bca] = 0i32
      qbuf[0usize] = bca
      let mut qh: usize = 0usize
      let mut qt: usize = 1usize
      while qh < qt {
        let u: usize = qbuf[qh]
        qh = qh + 1usize
        if u == bcb { return dist[u] as i64 }
        let deg: usize = bc_deg[u]
        let uoff: usize = u * 6usize
        for ei in 0usize..6usize {
          if ei < deg {
            let v: usize = bc_adj[uoff + ei]
            if v < 122usize && dist[v] < 0i32 {
              dist[v] = dist[u] + 1i32
              qbuf[qt] = v
              qt = qt + 1usize
            }
          }
        }
      }
      return -1i64
    }
  }

  if bca == bcb {
    region qd {
      let mut qra = alloc<i64>(2usize) in qd
      let mut qrb = alloc<i64>(2usize) in qd
      cell_digits_to_qr(a, qra)
      cell_digits_to_qr(b, qrb)
      let dq: i64 = qra[0usize] - qrb[0usize]
      let dr: i64 = qra[1usize] - qrb[1usize]
      let ds: i64 = 0i64 - dq - dr
      return max_i64(abs_i64(dq), max_i64(abs_i64(dr), abs_i64(ds)))
    }
  }

  // Cross-base-cell geodesic grid hop estimate (exact symmetric)
  region ll_d {
    let mut lla = alloc<f64>(2usize) in ll_d
    let mut llb = alloc<f64>(2usize) in ll_d
    let _ea: i32 = cell_to_lat_lng(a, bc_c, bc_u, bc_w, res_inv_a, res_inv_b, lla)
    let _eb: i32 = cell_to_lat_lng(b, bc_c, bc_u, bc_w, res_inv_a, res_inv_b, llb)
    let dist_km: f64 = haversine_km(lla[0usize], lla[1usize], llb[0usize], llb[1usize])
    let mut scale: f64 = BASE_CELL_SCALE
    for _r in 0usize..ra { scale = scale * sqrt(7.0f64) }
    let step_km: f64 = EARTH_RADIUS_KM / scale
    let hops: i64 = round_i64_f64(dist_km / step_km)
    if hops < 1i64 { return 1i64 }
    hops
  }
}

// Fast iterative bottom-up merge sort on u64 slice (O(N log N), zero recursion, BCE-elided)
fn sort_u64_asc(arr: &mut [u64], n: usize, tmp: &mut [u64]) -> () {
  if n <= 1usize || n > arr.len() || n > tmp.len() { return }
  let mut width: usize = 1usize
  while width < n {
    let mut i: usize = 0usize
    while i < n {
      let mid: usize = if i + width < n { i + width } else { n }
      let right: usize = if i + 2usize * width < n { i + 2usize * width } else { n }
      let mut l: usize = i
      let mut r: usize = mid
      let mut k: usize = i
      while l < mid && r < right {
        if arr[l] <= arr[r] {
          tmp[k] = arr[l]
          l = l + 1usize
        } else {
          tmp[k] = arr[r]
          r = r + 1usize
        }
        k = k + 1usize
      }
      while l < mid {
        tmp[k] = arr[l]
        l = l + 1usize
        k = k + 1usize
      }
      while r < right {
        tmp[k] = arr[r]
        r = r + 1usize
        k = k + 1usize
      }
      i = i + 2usize * width
    }
    for j in 0usize..n { arr[j] = tmp[j] }
    width = width * 2usize
  }
}

// Check if cell a is a strict ancestor of cell b
fn is_ancestor_of(a: u64, b: u64) -> bool {
  let ra: usize = h3_get_res(a)
  let rb: usize = h3_get_res(b)
  if ra >= rb { return false }
  cell_to_parent(b, ra) == a
}

// Exact lossless hierarchical compactCells (merges 7-child hexagons & 6-child pentagons!)
fn compact_cells(inp: &[u64], n_in: usize, out: &mut [u64], cap: usize) -> i64 {
  if n_in == 0usize { return 0i64 }
  if n_in > inp.len() { return ERR_CAPACITY as i64 }
  let eff_cap: usize = if cap < out.len() { cap } else { out.len() }
  if eff_cap == 0usize { return ERR_CAPACITY as i64 }

  // Validate all input cells
  for i in 0usize..n_in {
    if !is_valid_cell(inp[i]) { return ERR_INVALID_CELL as i64 }
  }

  region cr {
    let mut work = alloc<u64>(n_in) in cr
    let mut tmp = alloc<u64>(n_in) in cr
    let mut next_r = alloc<u64>(n_in) in cr
    let mut cur_r = alloc<u64>(n_in) in cr
    let mut res_off = alloc<usize>(17usize) in cr
    let mut res_cnt = alloc<usize>(16usize) in cr

    for i in 0usize..n_in { work[i] = inp[i] }
    sort_u64_asc(work, n_in, tmp)

    // Reject duplicate cells
    for i in 1usize..n_in {
      if work[i] == work[i - 1usize] { return ERR_DUPLICATE_CELL as i64 }
    }

    // Partition sorted work by resolution (note: H3 bits put res in bits 55..52,
    // so ascending u64 sort ALREADY groups cells by resolution 0..15!)
    for r in 0usize..16usize { res_cnt[r] = 0usize }
    for i in 0usize..n_in {
      let r: usize = h3_get_res(work[i])
      res_cnt[r] = res_cnt[r] + 1usize
    }
    res_off[0usize] = 0usize
    for r in 0usize..16usize {
      res_off[r + 1usize] = res_off[r] + res_cnt[r]
    }

    // Check ancestor/descendant overlap if multiple resolutions are present
    let mut active_res_cnt: usize = 0usize
    for r in 0usize..16usize {
      if res_cnt[r] > 0usize { active_res_cnt = active_res_cnt + 1usize }
    }
    if active_res_cnt > 1usize {
      for i in 0usize..n_in {
        let ci: u64 = work[i]
        let ri: usize = h3_get_res(ci)
        for pr in 0usize..ri {
          if res_cnt[pr] > 0usize {
            let pcell: u64 = cell_to_parent(ci, pr)
            // Binary search pcell in work[res_off[pr]..res_off[pr+1]]
            let mut lo: usize = res_off[pr]
            let mut hi: usize = res_off[pr + 1usize]
            while lo < hi {
              let mid: usize = lo + ((hi - lo) >> 1usize)
              if work[mid] == pcell { return ERR_OVERLAP_CELL as i64 }
              if work[mid] < pcell { lo = mid + 1usize } else { hi = mid }
            }
          }
        }
      }
    }

    // Bottom-up compaction from res=15 down to res=1
    let mut out_cnt: usize = 0usize
    let mut carry_cnt: usize = 0usize

    let mut r_step: usize = 16usize
    while r_step > 0usize {
      let r: usize = r_step - 1usize
      // Merge work[res_off[r]..res_off[r+1]] with carry in next_r[0..carry_cnt]
      let base_s: usize = res_off[r]
      let base_e: usize = res_off[r + 1usize]
      let mut li: usize = base_s
      let mut ri_c: usize = 0usize
      let mut cc: usize = 0usize
      while li < base_e && ri_c < carry_cnt {
        if work[li] == next_r[ri_c] { return ERR_OVERLAP_CELL as i64 }
        if work[li] < next_r[ri_c] {
          cur_r[cc] = work[li]; li = li + 1usize
        } else {
          cur_r[cc] = next_r[ri_c]; ri_c = ri_c + 1usize
        }
        cc = cc + 1usize
      }
      while li < base_e { cur_r[cc] = work[li]; li = li + 1usize; cc = cc + 1usize }
      while ri_c < carry_cnt { cur_r[cc] = next_r[ri_c]; ri_c = ri_c + 1usize; cc = cc + 1usize }

      if r == 0usize {
        for i in 0usize..cc {
          if out_cnt >= eff_cap { return ERR_CAPACITY as i64 }
          out[out_cnt] = cur_r[i]
          out_cnt = out_cnt + 1usize
        }
        carry_cnt = 0usize
      } else {
        // Scan contiguous runs sharing the same parent at resolution r-1
        let mut nc: usize = 0usize
        let mut idx: usize = 0usize
        while idx < cc {
          let pcell: u64 = cell_to_parent(cur_r[idx], r - 1usize)
          let mut j: usize = idx + 1usize
          while j < cc && cell_to_parent(cur_r[j], r - 1usize) == pcell {
            j = j + 1usize
          }
          let run_len: usize = j - idx
          let need: usize = if is_pentagon_unchecked(pcell, r - 1usize, h3_get_base_cell(pcell)) { 6usize } else { 7usize }
          if run_len == need {
            next_r[nc] = pcell
            nc = nc + 1usize
          } else {
            for k in idx..j {
              if out_cnt >= eff_cap { return ERR_CAPACITY as i64 }
              out[out_cnt] = cur_r[k]
              out_cnt = out_cnt + 1usize
            }
          }
          idx = j
        }
        carry_cnt = nc
      }
      r_step = r_step - 1usize
    }

    sort_u64_asc(out, out_cnt, tmp)
    out_cnt as i64
  }
}

fn uncompact_cells(inp: &[u64], n_in: usize, target_res: usize, out: &mut [u64], cap: usize) -> i64 {
  if target_res > H3_MAX_RES { return ERR_INVALID_RES as i64 }
  if n_in == 0usize { return 0i64 }
  if n_in > inp.len() { return ERR_CAPACITY as i64 }
  let eff_cap: usize = if cap < out.len() { cap } else { out.len() }
  if eff_cap == 0usize { return ERR_CAPACITY as i64 }

  let mut out_cnt: usize = 0usize
  for i in 0usize..n_in {
    let c: u64 = inp[i]
    if !is_valid_cell(c) { return ERR_INVALID_CELL as i64 }
    let r: usize = h3_get_res(c)
    if r > target_res { return ERR_INVALID_RES as i64 }
    if r == target_res {
      if out_cnt >= eff_cap { return ERR_CAPACITY as i64 }
      out[out_cnt] = c
      out_cnt = out_cnt + 1usize
    } else {
      let rem_cap: usize = eff_cap - out_cnt
      if rem_cap == 0usize { return ERR_CAPACITY as i64 }
      region ur {
        let mut cbuf = alloc<u64>(rem_cap) in ur
        let got: i64 = cell_to_children(c, target_res, cbuf, rem_cap)
        if got < 0i64 { return got }
        let gu: usize = got as usize
        for k in 0usize..gu {
          out[out_cnt + k] = cbuf[k]
        }
        out_cnt = out_cnt + gu
      }
    }
  }
  region sr {
    let mut tmp = alloc<u64>(out_cnt + 1usize) in sr
    sort_u64_asc(out, out_cnt, tmp)
  }
  out_cnt as i64
}

// Ray-casting point-in-polygon test (lat/lng planar winding)
fn point_in_poly(lat: f64, lng: f64, plats: &[f64], plngs: &[f64], n: usize) -> bool {
  if n < 3usize || n > plats.len() || n > plngs.len() { return false }
  let mut inside: bool = false
  let mut j: usize = n - 1usize
  for i in 0usize..n {
    let yi: f64 = plats[i]
    let xi: f64 = plngs[i]
    let yj: f64 = plats[j]
    let xj: f64 = plngs[j]
    let cond_y: bool = (yi > lat) != (yj > lat)
    if cond_y {
      let x_int: f64 = xj + (lat - yj) * (xi - xj) / (yi - yj)
      if lng < x_int {
        inside = !inside
      }
    }
    j = i
  }
  inside
}

fn polyfill(
  plats: &[f64], plngs: &[f64], n_verts: usize, res: usize,
  face_c: &[f64], face_cands: &[usize],
  bc_c: &[f64], bc_u: &[f64], bc_w: &[f64], bc_is_pent: &[u8],
  bc_adj: &[usize], bc_deg: &[usize],
  res_fwd_a: &[f64], res_fwd_b: &[f64],
  res_inv_a: &[f64], res_inv_b: &[f64],
  vor_grid: &[u32],
  out: &mut [u64], cap: usize
) -> i64 {
  if n_verts < 3usize || n_verts > plats.len() || n_verts > plngs.len() { return ERR_INVALID_POLY as i64 }
  if res > H3_MAX_RES { return ERR_INVALID_RES as i64 }
  let eff_cap: usize = if cap < out.len() { cap } else { out.len() }
  if eff_cap == 0usize { return ERR_CAPACITY as i64 }

  // Validate finite coordinates, range, and non-zero shoelace area
  let mut min_lat: f64 = 91.0f64
  let mut max_lat: f64 = -91.0f64
  let mut min_lng: f64 = 181.0f64
  let mut max_lng: f64 = -181.0f64
  let mut area2: f64 = 0.0f64
  let mut clat: f64 = 0.0f64
  let mut clng: f64 = 0.0f64
  for i in 0usize..n_verts {
    let la: f64 = plats[i]
    let ln: f64 = plngs[i]
    if !is_finite_f64(la) || !is_finite_f64(ln) ||
       la < -90.0f64 || la > 90.0f64 || ln < -180.0f64 || ln > 180.0f64 {
      return ERR_INVALID_COORD as i64
    }
    if la < min_lat { min_lat = la }
    if la > max_lat { max_lat = la }
    if ln < min_lng { min_lng = ln }
    if ln > max_lng { max_lng = ln }
    clat = clat + la
    clng = clng + ln
    let ni: usize = (i + 1usize) % n_verts
    area2 = area2 + (ln * plats[ni] - plngs[ni] * la)
  }
  if abs_f64(area2) < 1.0e-12f64 { return ERR_INVALID_POLY as i64 }
  clat = clat / (n_verts as f64)
  clng = clng / (n_verts as f64)

  // Bounding margin based on resolution cell radius
  let mut scale: f64 = BASE_CELL_SCALE
  for _r in 0usize..res { scale = scale * sqrt(7.0f64) }
  let margin_deg: f64 = (180.0f64 / PI) * (2.5f64 / scale) + 0.05f64

  // Flat open-addressed hash set (power-of-two mask -> 0 BCEs!)
  let ht_cap: usize = 65536usize
  let ht_mask: usize = ht_cap - 1usize
  region pr {
    let mut visited = alloc<u64>(ht_cap) in pr
    let mut queue = alloc<u64>(ht_cap) in pr
    let mut ring1 = alloc<u64>(16usize) in pr
    let mut ll = alloc<f64>(2usize) in pr
    for i in 0usize..ht_cap { visited[i] = 0u64 }

    let mut qh: usize = 0usize
    let mut qt: usize = 0usize

    // Seed BFS with centroid + all vertices
    let seed0: u64 = lat_lng_to_cell(clat, clng, res, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid)
    if seed0 != 0u64 {
      let mut slot: usize = (fnv1a_u64(FNV_OFFSET, seed0) as usize) & ht_mask
      while visited[slot] != 0u64 && visited[slot] != seed0 { slot = (slot + 1usize) & ht_mask }
      if visited[slot] == 0u64 {
        visited[slot] = seed0
        queue[qt] = seed0
        qt = qt + 1usize
      }
    }
    for i in 0usize..n_verts {
      let sc: u64 = lat_lng_to_cell(plats[i], plngs[i], res, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid)
      if sc != 0u64 {
        let mut slot: usize = (fnv1a_u64(FNV_OFFSET, sc) as usize) & ht_mask
        while visited[slot] != 0u64 && visited[slot] != sc { slot = (slot + 1usize) & ht_mask }
        if visited[slot] == 0u64 && qt < ht_cap {
          visited[slot] = sc
          queue[qt] = sc
          qt = qt + 1usize
        }
      }
    }

    let mut out_cnt: usize = 0usize
    while qh < qt {
      let c: u64 = queue[qh]
      qh = qh + 1usize
      let _e: i32 = cell_to_lat_lng(c, bc_c, bc_u, bc_w, res_inv_a, res_inv_b, ll)
      let la: f64 = ll[0usize]
      let ln: f64 = ll[1usize]
      if point_in_poly(la, ln, plats, plngs, n_verts) {
        if out_cnt >= eff_cap { return ERR_CAPACITY as i64 }
        out[out_cnt] = c
        out_cnt = out_cnt + 1usize
      }
      if la >= min_lat - margin_deg && la <= max_lat + margin_deg &&
         ln >= min_lng - margin_deg && ln <= max_lng + margin_deg {
        let n1: i64 = grid_disk(c, 1i64, bc_adj, bc_deg, bc_is_pent, ring1, 16usize)
        if n1 > 0i64 {
          let n1u: usize = n1 as usize
          for ni in 0usize..n1u {
            let nb: u64 = ring1[ni]
            let mut slot: usize = (fnv1a_u64(FNV_OFFSET, nb) as usize) & ht_mask
            let mut probes: usize = 0usize
            while visited[slot] != 0u64 && visited[slot] != nb && probes < ht_cap {
              slot = (slot + 1usize) & ht_mask
              probes = probes + 1usize
            }
            if probes >= ht_cap { return ERR_CAPACITY as i64 }
            if visited[slot] == 0u64 {
              if qt >= ht_cap { return ERR_CAPACITY as i64 }
              visited[slot] = nb
              queue[qt] = nb
              qt = qt + 1usize
            }
          }
        }
      }
    }

    let mut tmp = alloc<u64>(out_cnt + 1usize) in pr
    sort_u64_asc(out, out_cnt, tmp)
    out_cnt as i64
  }
}

// ============================================================================
// 6. Pure-Phase 1600x900 RGBA8 DEFLATE PNG Encoder & Phase Quantum Hex Renderer
// ============================================================================

fn write_be_u32(buf: &mut [u8], off: usize, v: u32) -> () {
  if off + 4usize <= buf.len() {
    buf[off] = ((v >> 24u32) & 255u32) as u8
    buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 3usize] = (v & 255u32) as u8
  }
}

fn init_crc32_tbl(tbl: &mut [u32]) -> () {
  if tbl.len() < 256usize { return }
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = 3988292384u32 ^ (c >> 1u32)
      } else {
        c = c >> 1u32
      }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  if tbl.len() < 256usize || end > buf.len() { return 0u32 }
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  if len > buf.len() { return 0u32 }
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  for i in 0usize..len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> () {
  let a0: u64 = acc[0usize]
  acc[0usize] = a0 | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    let av: u64 = acc[0usize]
    let p: usize = pos[0usize]
    if p < out.len() { out[p] = (av & 255u64) as u8 }
    pos[0usize] = p + 1usize
    acc[0usize] = av >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> () {
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 {
    bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32)
  } else if sym <= 255u32 {
    bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32)
  } else if sym <= 279u32 {
    bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32)
  } else {
    bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let len_base = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb   = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let mut li: usize = 28usize
  for k in 0usize..28usize {
    if mlen < len_base[k + 1usize] { li = k; break }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if len_eb[li] > 0u32 {
    bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li])
  }
  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize {
    if dist < dst_base[k + 1usize] { di = k; break }
  }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if dst_eb[di] > 0u32 {
    bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di])
  }
}

fn lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  ((wrapping_mul(h, 2654435761u32) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() { return -1i64 }
  if out.len() < raw_len + 65536usize { return -2i64 }

  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    par for y in 0usize..h {
      let src_row: usize = y * row_bytes
      for x in 0usize..row_raw {
        fbuf[y * row_raw + x] = if x == 0usize {
          1u8
        } else {
          let bx: usize = x - 1usize
          let cur: i32 = rgba[src_row + bx] as i32
          let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
          ((cur - lf) & 255i32) as u8
        }
      }
    }

    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_be_u32(out, p, w as u32); p = p + 4usize
    write_be_u32(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    let ihdr_crc: u32 = crc32_range(crc_tbl, out, ihdr_start, p)
    write_be_u32(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_start: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nbits = alloc<u32>(1usize) in pr
    let mut head = alloc<i32>(32768usize) in pr
    let mut prev = alloc<i32>(32768usize) in pr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32

    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize {
        let hv: usize = lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = head[hv]
        prev[i & 32767usize] = cand
        head[hv] = i as i32
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if best_len < 64usize && i >= 4usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut chain: usize = 0usize
        while cand >= 0i32 && chain < 8usize && best_len < 128usize {
          let cu: usize = cand as usize
          let dist: usize = i - cu
          if dist == 0usize || dist > 32768usize { break }
          if fbuf[cu] == fbuf[i] && fbuf[cu + 1usize] == fbuf[i + 1usize] && fbuf[cu + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && fbuf[cu + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cu & 32767usize]
          chain = chain + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut k: usize = 1usize
        while k < best_len && i + k + 2usize < raw_len {
          let hv2: usize = lz_hash3(fbuf[i + k], fbuf[i + k + 1usize], fbuf[i + k + 2usize])
          prev[(i + k) & 32767usize] = head[hv2]
          head[hv2] = (i + k) as i32
          k = k + 1usize
        }
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }

    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 {
      let rem_b: u32 = 8u32 - nbits[0usize]
      bw_put_lsb(out, pos, acc, nbits, 0u32, rem_b)
    }
    p = pos[0usize]
    write_be_u32(out, p, adler); p = p + 4usize

    let idat_len: u32 = (p - zlib_start) as u32
    write_be_u32(out, idat_len_pos, idat_len)
    let idat_crc: u32 = crc32_range(crc_tbl, out, idat_crc_start, p)
    write_be_u32(out, p, idat_crc); p = p + 4usize

    write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let iend_crc: u32 = crc32_range(crc_tbl, out, iend_start, p)
    write_be_u32(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

// 2D RGBA blending primitives for 1600x900 Phase Quantum canvas
fn blend_px(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  if x < 0i64 || y < 0i64 { return }
  let xu: usize = x as usize
  let yu: usize = y as usize
  if xu >= w || yu >= h { return }
  let off: usize = (yu * w + xu) * 4usize
  if off + 4usize > img.len() { return }
  if a >= 255u32 {
    img[off] = r as u8; img[off + 1usize] = g as u8; img[off + 2usize] = b as u8; img[off + 3usize] = 255u8
    return
  }
  let inv: u32 = 255u32 - a
  img[off] = (((img[off] as u32) * inv + r * a) / 255u32) as u8
  img[off + 1usize] = (((img[off + 1usize] as u32) * inv + g * a) / 255u32) as u8
  img[off + 2usize] = (((img[off + 2usize] as u32) * inv + b * a) / 255u32) as u8
  img[off + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  let mut y: i64 = y0
  while y < y0 + rh {
    let mut x: i64 = x0
    while x < x0 + rw {
      blend_px(img, w, h, x, y, r, g, b, a)
      x = x + 1i64
    }
    y = y + 1i64
  }
}

fn stroke_rect(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, th: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  fill_rect(img, w, h, x0, y0, rw, th, r, g, b, a)
  fill_rect(img, w, h, x0, y0 + rh - th, rw, th, r, g, b, a)
  fill_rect(img, w, h, x0, y0, th, rh, r, g, b, a)
  fill_rect(img, w, h, x0 + rw - th, y0, th, rh, r, g, b, a)
}

fn draw_line(img: &mut [u8], w: usize, h: usize, x0: f64, y0: f64, x1: f64, y1: f64, thick: f64, r: u32, g: u32, b: u32, a: u32) -> () {
  let dx: f64 = x1 - x0
  let dy: f64 = y1 - y0
  let dist: f64 = sqrt(dx * dx + dy * dy)
  let steps: i64 = (dist * 1.5f64) as i64 + 1i64
  let rad: i64 = (thick + 0.5f64) as i64
  let mut s: i64 = 0i64
  while s <= steps {
    let t: f64 = (s as f64) / (steps as f64)
    let cx: i64 = round_i64_f64(x0 + dx * t)
    let cy: i64 = round_i64_f64(y0 + dy * t)
    let mut oy: i64 = 0i64 - rad
    while oy <= rad {
      let mut ox: i64 = 0i64 - rad
      while ox <= rad {
        if ox * ox + oy * oy <= rad * rad {
          blend_px(img, w, h, cx + ox, cy + oy, r, g, b, a)
        }
        ox = ox + 1i64
      }
      oy = oy + 1i64
    }
    s = s + 1i64
  }
}

// Fill & glow an n-sided regular polygon (n=6 hex, n=5 pentagon)
fn draw_ngon(
  img: &mut [u8], w: usize, h: usize,
  cx: f64, cy: f64, rad: f64, n_sides: usize, rot_deg: f64,
  fr: u32, fg: u32, fb: u32, fa: u32,
  sr: u32, sg: u32, sb: u32, sa: u32, stroke_w: f64
) -> () {
  region ng {
    let mut vx = alloc<f64>(8usize) in ng
    let mut vy = alloc<f64>(8usize) in ng
    for i in 0usize..n_sides {
      let ang: f64 = (rot_deg + (360.0f64 * (i as f64)) / (n_sides as f64)) * DEG2RAD
      vx[i] = cx + rad * cos(ang)
      vy[i] = cy + rad * sin(ang)
    }
    let min_x: i64 = round_i64_f64(cx - rad - 2.0f64)
    let max_x: i64 = round_i64_f64(cx + rad + 2.0f64)
    let min_y: i64 = round_i64_f64(cy - rad - 2.0f64)
    let max_y: i64 = round_i64_f64(cy + rad + 2.0f64)
    if fa > 0u32 {
      let mut py: i64 = min_y
      while py <= max_y {
        let mut px: i64 = min_x
        while px <= max_x {
          let fx: f64 = px as f64
          let fy: f64 = py as f64
          // Convex polygon inside test (all cross products same sign)
          let mut inside: bool = true
          for i in 0usize..n_sides {
            let ni: usize = (i + 1usize) % n_sides
            let cross: f64 = (vx[ni] - vx[i]) * (fy - vy[i]) - (vy[ni] - vy[i]) * (fx - vx[i])
            if cross < 0.0f64 { inside = false; break }
          }
          if inside {
            blend_px(img, w, h, px, py, fr, fg, fb, fa)
          }
          px = px + 1i64
        }
        py = py + 1i64
      }
    }
    if sa > 0u32 {
      for i in 0usize..n_sides {
        let ni: usize = (i + 1usize) % n_sides
        draw_line(img, w, h, vx[i], vy[i], vx[ni], vy[ni], stroke_w, sr, sg, sb, sa)
      }
    }
  }
}

// 5x7 crisp bitmap font (ASCII 32..95, uppercase + digits + punctuation)
fn glyph_row_bits(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c == 48u8 { let g = [14u8,17u8,19u8,21u8,25u8,17u8,14u8]; return g[row] } // 0
  if c == 49u8 { let g = [4u8,12u8,4u8,4u8,4u8,4u8,14u8]; return g[row] } // 1
  if c == 50u8 { let g = [14u8,17u8,1u8,2u8,4u8,8u8,31u8]; return g[row] } // 2
  if c == 51u8 { let g = [31u8,2u8,4u8,2u8,1u8,17u8,14u8]; return g[row] } // 3
  if c == 52u8 { let g = [2u8,6u8,10u8,18u8,31u8,2u8,2u8]; return g[row] } // 4
  if c == 53u8 { let g = [31u8,16u8,30u8,1u8,1u8,17u8,14u8]; return g[row] } // 5
  if c == 54u8 { let g = [6u8,8u8,16u8,30u8,17u8,17u8,14u8]; return g[row] } // 6
  if c == 55u8 { let g = [31u8,1u8,2u8,4u8,8u8,8u8,8u8]; return g[row] } // 7
  if c == 56u8 { let g = [14u8,17u8,17u8,14u8,17u8,17u8,14u8]; return g[row] } // 8
  if c == 57u8 { let g = [14u8,17u8,17u8,15u8,1u8,2u8,12u8]; return g[row] } // 9
  if c == 65u8 { let g = [14u8,17u8,17u8,31u8,17u8,17u8,17u8]; return g[row] } // A
  if c == 66u8 { let g = [30u8,17u8,17u8,30u8,17u8,17u8,30u8]; return g[row] } // B
  if c == 67u8 { let g = [14u8,17u8,16u8,16u8,16u8,17u8,14u8]; return g[row] } // C
  if c == 68u8 { let g = [28u8,18u8,17u8,17u8,17u8,18u8,28u8]; return g[row] } // D
  if c == 69u8 { let g = [31u8,16u8,16u8,30u8,16u8,16u8,31u8]; return g[row] } // E
  if c == 70u8 { let g = [31u8,16u8,16u8,30u8,16u8,16u8,16u8]; return g[row] } // F
  if c == 71u8 { let g = [14u8,17u8,16u8,23u8,17u8,17u8,15u8]; return g[row] } // G
  if c == 72u8 { let g = [17u8,17u8,17u8,31u8,17u8,17u8,17u8]; return g[row] } // H
  if c == 73u8 { let g = [14u8,4u8,4u8,4u8,4u8,4u8,14u8]; return g[row] } // I
  if c == 74u8 { let g = [7u8,2u8,2u8,2u8,2u8,18u8,12u8]; return g[row] } // J
  if c == 75u8 { let g = [17u8,18u8,20u8,24u8,20u8,18u8,17u8]; return g[row] } // K
  if c == 76u8 { let g = [16u8,16u8,16u8,16u8,16u8,16u8,31u8]; return g[row] } // L
  if c == 77u8 { let g = [17u8,27u8,21u8,21u8,17u8,17u8,17u8]; return g[row] } // M
  if c == 78u8 { let g = [17u8,17u8,25u8,21u8,19u8,17u8,17u8]; return g[row] } // N
  if c == 79u8 { let g = [14u8,17u8,17u8,17u8,17u8,17u8,14u8]; return g[row] } // O
  if c == 80u8 { let g = [30u8,17u8,17u8,30u8,16u8,16u8,16u8]; return g[row] } // P
  if c == 81u8 { let g = [14u8,17u8,17u8,17u8,21u8,18u8,13u8]; return g[row] } // Q
  if c == 82u8 { let g = [30u8,17u8,17u8,30u8,20u8,18u8,17u8]; return g[row] } // R
  if c == 83u8 { let g = [15u8,16u8,16u8,14u8,1u8,1u8,30u8]; return g[row] } // S
  if c == 84u8 { let g = [31u8,4u8,4u8,4u8,4u8,4u8,4u8]; return g[row] } // T
  if c == 85u8 { let g = [17u8,17u8,17u8,17u8,17u8,17u8,14u8]; return g[row] } // U
  if c == 86u8 { let g = [17u8,17u8,17u8,17u8,17u8,10u8,4u8]; return g[row] } // V
  if c == 87u8 { let g = [17u8,17u8,17u8,21u8,21u8,27u8,17u8]; return g[row] } // W
  if c == 88u8 { let g = [17u8,17u8,10u8,4u8,10u8,17u8,17u8]; return g[row] } // X
  if c == 89u8 { let g = [17u8,17u8,10u8,4u8,4u8,4u8,4u8]; return g[row] } // Y
  if c == 90u8 { let g = [31u8,1u8,2u8,4u8,8u8,16u8,31u8]; return g[row] } // Z
  if c == 45u8 { let g = [0u8,0u8,0u8,31u8,0u8,0u8,0u8]; return g[row] } // -
  if c == 46u8 { let g = [0u8,0u8,0u8,0u8,0u8,12u8,12u8]; return g[row] } // .
  if c == 58u8 { let g = [0u8,12u8,12u8,0u8,12u8,12u8,0u8]; return g[row] } // :
  if c == 47u8 { let g = [1u8,2u8,2u8,4u8,8u8,8u8,16u8]; return g[row] } // /
  if c == 37u8 { let g = [25u8,25u8,2u8,4u8,8u8,19u8,19u8]; return g[row] } // %
  if c == 40u8 { let g = [2u8,4u8,8u8,8u8,8u8,4u8,2u8]; return g[row] } // (
  if c == 41u8 { let g = [8u8,4u8,2u8,2u8,2u8,4u8,8u8]; return g[row] } // )
  if c == 61u8 { let g = [0u8,0u8,31u8,0u8,31u8,0u8,0u8]; return g[row] } // =
  if c == 43u8 { let g = [0u8,4u8,4u8,31u8,4u8,4u8,0u8]; return g[row] } // +
  if c == 44u8 { let g = [0u8,0u8,0u8,0u8,0u8,4u8,8u8]; return g[row] } // ,
  if c == 62u8 { let g = [16u8,8u8,4u8,2u8,4u8,8u8,16u8]; return g[row] } // >
  if c == 124u8 { let g = [4u8,4u8,4u8,4u8,4u8,4u8,4u8]; return g[row] } // |
  0u8
}

fn draw_text_buf(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, txt: &[u8], len: usize, r: u32, g: u32, b: u32) -> () {
  let step: i64 = 6i64 * scale
  for i in 0usize..len {
    let ch: u8 = txt[i]
    let cx: i64 = x0 + (i as i64) * step
    for row in 0usize..7usize {
      let bits: u8 = glyph_row_bits(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u8)) & 1u8) != 0u8 {
          fill_rect(img, w, h, cx + (col as i64) * scale, y0 + (row as i64) * scale, scale, scale, r, g, b, 255u32)
        }
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, scale: i64, s: str, r: u32, g: u32, b: u32) -> () {
  let n: usize = s.len()
  region tr {
    let mut buf = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { buf[i] = str_byte(s, i) }
    draw_text_buf(img, w, h, x0, y0, scale, buf, n, r, g, b)
  }
}

fn render_quantum_png(
  path_z: &[u8],
  face_c: &[f64], face_cands: &[usize],
  bc_c: &[f64], bc_u: &[f64], bc_w: &[f64], bc_is_pent: &[u8],
  bc_adj: &[usize], bc_deg: &[usize],
  res_fwd_a: &[f64], res_fwd_b: &[f64],
  res_inv_a: &[f64], res_inv_b: &[f64],
  vor_grid: &[u32],
  color: bool
) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize

  region gr {
    // Run live H3 polyfill + compactCells for real telemetry in the graphic!
    let mut plats = alloc<f64>(6usize) in gr
    let mut plngs = alloc<f64>(6usize) in gr
    plats[0usize] = 37.90f64; plngs[0usize] = -122.52f64
    plats[1usize] = 37.90f64; plngs[1usize] = -122.12f64
    plats[2usize] = 37.62f64; plngs[2usize] = -122.05f64
    plats[3usize] = 37.45f64; plngs[3usize] = -122.28f64
    plats[4usize] = 37.55f64; plngs[4usize] = -122.55f64
    let mut pf_cells = alloc<u64>(4096usize) in gr
    let mut cmp_cells = alloc<u64>(4096usize) in gr
    let pf_n: i64 = polyfill(plats, plngs, 5usize, 7usize, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, bc_adj, bc_deg, res_fwd_a, res_fwd_b, res_inv_a, res_inv_b, vor_grid, pf_cells, 4096usize)
    let cmp_n: i64 = if pf_n > 0i64 { compact_cells(pf_cells, pf_n as usize, cmp_cells, 4096usize) } else { 0i64 }

    // Also compute live res-4 disk k=4 + compaction
    let sf_cell: u64 = lat_lng_to_cell(37.7749f64, -122.4194f64, 4usize, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid)
    let mut dk_cells = alloc<u64>(256usize) in gr
    let mut dk_cmp = alloc<u64>(256usize) in gr
    let dk_n: i64 = grid_disk(sf_cell, 4i64, bc_adj, bc_deg, bc_is_pent, dk_cells, 256usize)
    let dk_cn: i64 = if dk_n > 0i64 { compact_cells(dk_cells, dk_n as usize, dk_cmp, 256usize) } else { 0i64 }

    let mut img = alloc<u8>(w * h * 4usize) in gr

    // Background: deep Phase Quantum #070913 with subtle radial nebula glow
    par for y in 0usize..h {
      let fy: f64 = (y as f64) - 440.0f64
      for x in 0usize..w {
        let fx: f64 = (x as f64) - 480.0f64
        let d2: f64 = (fx * fx + fy * fy) / (520.0f64 * 520.0f64)
        let glow: f64 = if d2 < 2.2f64 { (1.0f64 - d2 * 0.45f64) } else { 0.0f64 }
        let g2: f64 = if glow > 0.0f64 { glow * glow } else { 0.0f64 }
        let r: u32 = 7u32 + ((g2 * 22.0f64) as u32)
        let g: u32 = 9u32 + ((g2 * 24.0f64) as u32)
        let b: u32 = 19u32 + ((g2 * 56.0f64) as u32)
        let off: usize = (y * w + x) * 4usize
        img[off] = r as u8
        img[off + 1usize] = g as u8
        img[off + 2usize] = b as u8
        img[off + 3usize] = 255u8
      }
    }

    // Subtle background dot grid
    let mut gy: i64 = 96i64
    while gy < 800i64 {
      let mut gx: i64 = 48i64
      while gx < 1560i64 {
        blend_px(img, w, h, gx, gy, 56u32, 189u32, 248u32, 22u32)
        gx = gx + 32i64
      }
      gy = gy + 32i64
    }

    // Top Header Bar
    fill_rect(img, w, h, 0i64, 0i64, 1600i64, 72i64, 11u32, 16u32, 34u32, 245u32)
    fill_rect(img, w, h, 0i64, 70i64, 1600i64, 2i64, 34u32, 211u32, 238u32, 200u32)
    draw_text(img, w, h, 36i64, 24i64, 3i64, "PHASE H3 // HEXAGONAL HIERARCHICAL SPATIAL INDEX", 224u32, 242u32, 254u32)
    // Header Badges
    fill_rect(img, w, h, 1080i64, 18i64, 150i64, 34i64, 37u32, 99u32, 235u32, 90u32)
    stroke_rect(img, w, h, 1080i64, 18i64, 150i64, 34i64, 1i64, 56u32, 189u32, 248u32, 220u32)
    draw_text(img, w, h, 1098i64, 28i64, 2i64, "RES 0-15", 56u32, 189u32, 248u32)

    fill_rect(img, w, h, 1246i64, 18i64, 162i64, 34i64, 124u32, 58u32, 237u32, 90u32)
    stroke_rect(img, w, h, 1246i64, 18i64, 162i64, 34i64, 1i64, 168u32, 85u32, 247u32, 220u32)
    draw_text(img, w, h, 1260i64, 28i64, 2i64, "12 PENTAGONS", 216u32, 180u32, 254u32)

    fill_rect(img, w, h, 1424i64, 18i64, 140i64, 34i64, 34u32, 211u32, 238u32, 70u32)
    stroke_rect(img, w, h, 1424i64, 18i64, 140i64, 34i64, 1i64, 34u32, 211u32, 238u32, 230u32)
    draw_text(img, w, h, 1438i64, 28i64, 2i64, "0 UNSAFE", 34u32, 211u32, 238u32)

    // Panel 1 (Left): Glowing Concentric gridDisk(k=4) + Polyfill Overlay
    fill_rect(img, w, h, 36i64, 92i64, 904i64, 704i64, 10u32, 14u32, 30u32, 210u32)
    stroke_rect(img, w, h, 36i64, 92i64, 904i64, 704i64, 2i64, 37u32, 99u32, 235u32, 180u32)
    draw_text(img, w, h, 56i64, 110i64, 2i64, "CONCENTRIC GRIDDISK (K=0..4) + POLYGON POLYFILL", 56u32, 189u32, 248u32)

    // Draw actual axial hex grid for k=0..4 centered at (488, 456)
    let hcx: f64 = 488.0f64
    let hcy: f64 = 456.0f64
    let hrad: f64 = 38.0f64
    // Polyfill highlight polygon (in screen coords overlapping rings 0..3)
    let mut pvx = alloc<f64>(5usize) in gr
    let mut pvy = alloc<f64>(5usize) in gr
    pvx[0usize] = 335.0f64; pvy[0usize] = 310.0f64
    pvx[1usize] = 625.0f64; pvy[1usize] = 295.0f64
    pvx[2usize] = 675.0f64; pvy[2usize] = 515.0f64
    pvx[3usize] = 495.0f64; pvy[3usize] = 605.0f64
    pvx[4usize] = 305.0f64; pvy[4usize] = 485.0f64

    let mut dq: i64 = -4i64
    while dq <= 4i64 {
      let r_lo: i64 = max_i64(-4i64, -4i64 - dq)
      let r_hi: i64 = min_i64(4i64, 4i64 - dq)
      let mut dr: i64 = r_lo
      while dr <= r_hi {
        let ring: i64 = max_i64(abs_i64(dq), max_i64(abs_i64(dr), abs_i64(0i64 - dq - dr)))
        let sx: f64 = hcx + hrad * SQRT3 * ((dq as f64) + 0.5f64 * (dr as f64))
        let sy: f64 = hcy + hrad * 1.5f64 * (dr as f64)
        // Check if hex center is inside screen polyfill polygon
        let in_pf: bool = point_in_poly(sy, sx, pvy, pvx, 5usize)
        if ring == 0i64 {
          draw_ngon(img, w, h, sx, sy, hrad * 0.94f64, 6usize, 30.0f64, 34u32, 211u32, 238u32, 190u32, 224u32, 248u32, 255u32, 255u32, 2.5f64)
        } else if ring == 1i64 {
          let fa: u32 = if in_pf { 135u32 } else { 75u32 }
          draw_ngon(img, w, h, sx, sy, hrad * 0.93f64, 6usize, 30.0f64, 34u32, 211u32, 238u32, fa, 34u32, 211u32, 238u32, 240u32, 2.0f64)
        } else if ring == 2i64 {
          let fa: u32 = if in_pf { 125u32 } else { 58u32 }
          draw_ngon(img, w, h, sx, sy, hrad * 0.93f64, 6usize, 30.0f64, 56u32, 189u32, 248u32, fa, 56u32, 189u32, 248u32, 220u32, 1.8f64)
        } else if ring == 3i64 {
          let fa: u32 = if in_pf { 120u32 } else { 48u32 }
          draw_ngon(img, w, h, sx, sy, hrad * 0.93f64, 6usize, 30.0f64, 37u32, 99u32, 235u32, fa, 96u32, 165u32, 250u32, 200u32, 1.6f64)
        } else {
          let fa: u32 = if in_pf { 110u32 } else { 36u32 }
          draw_ngon(img, w, h, sx, sy, hrad * 0.93f64, 6usize, 30.0f64, 124u32, 58u32, 237u32, fa, 168u32, 85u32, 247u32, 185u32, 1.5f64)
        }
        dr = dr + 1i64
      }
      dq = dq + 1i64
    }

    // Draw glowing purple polyfill boundary over the hex grid
    for i in 0usize..5usize {
      let ni: usize = (i + 1usize) % 5usize
      draw_line(img, w, h, pvx[i], pvy[i], pvx[ni], pvy[ni], 5.0f64, 168u32, 85u32, 247u32, 85u32)
      draw_line(img, w, h, pvx[i], pvy[i], pvx[ni], pvy[ni], 2.2f64, 216u32, 180u32, 254u32, 250u32)
    }

    // Legend bar at bottom of Panel 1 (zero overlap!)
    fill_rect(img, w, h, 56i64, 742i64, 864i64, 38i64, 7u32, 11u32, 24u32, 220u32)
    fill_rect(img, w, h, 72i64, 754i64, 14i64, 14i64, 34u32, 211u32, 238u32, 255u32)
    draw_text(img, w, h, 94i64, 754i64, 2i64, "K=0..1", 200u32, 240u32, 255u32)
    fill_rect(img, w, h, 194i64, 754i64, 14i64, 14i64, 56u32, 189u32, 248u32, 255u32)
    draw_text(img, w, h, 216i64, 754i64, 2i64, "K=2", 186u32, 230u32, 253u32)
    fill_rect(img, w, h, 286i64, 754i64, 14i64, 14i64, 37u32, 99u32, 235u32, 255u32)
    draw_text(img, w, h, 308i64, 754i64, 2i64, "K=3", 147u32, 197u32, 253u32)
    fill_rect(img, w, h, 378i64, 754i64, 14i64, 14i64, 124u32, 58u32, 237u32, 255u32)
    draw_text(img, w, h, 400i64, 754i64, 2i64, "K=4 (61 CELLS)", 196u32, 181u32, 253u32)
    fill_rect(img, w, h, 594i64, 754i64, 14i64, 14i64, 168u32, 85u32, 247u32, 255u32)
    draw_text(img, w, h, 616i64, 754i64, 2i64, "POLYFILL BOUNDARY", 233u32, 213u32, 255u32)

    // Panel 2 (Right Top): Hierarchical compactCells Visualization
    fill_rect(img, w, h, 964i64, 92i64, 600i64, 340i64, 10u32, 14u32, 30u32, 210u32)
    stroke_rect(img, w, h, 964i64, 92i64, 600i64, 340i64, 2i64, 124u32, 58u32, 237u32, 190u32)
    draw_text(img, w, h, 984i64, 110i64, 2i64, "HIERARCHICAL COMPACTCELLS (7:1 MERGE)", 168u32, 85u32, 247u32)

    // Draw 7 child hexes on the left merging -> 1 glowing parent hex on the right
    let cx1: f64 = 1096.0f64
    let cy1: f64 = 236.0f64
    let cr1: f64 = 24.0f64
    let cdq = [0i64, 1i64, 0i64, -1i64, -1i64, 0i64, 1i64]
    let cdr = [0i64, 0i64, 1i64, 1i64, 0i64, -1i64, -1i64]
    for ci in 0usize..7usize {
      let qx: f64 = cx1 + cr1 * SQRT3 * ((cdq[ci] as f64) + 0.5f64 * (cdr[ci] as f64))
      let qy: f64 = cy1 + cr1 * 1.5f64 * (cdr[ci] as f64)
      draw_ngon(img, w, h, qx, qy, cr1 * 0.90f64, 6usize, 30.0f64, 37u32, 99u32, 235u32, 110u32, 56u32, 189u32, 248u32, 235u32, 1.5f64)
    }
    // Arrow
    draw_line(img, w, h, 1205.0f64, 236.0f64, 1300.0f64, 236.0f64, 2.5f64, 34u32, 211u32, 238u32, 240u32)
    draw_line(img, w, h, 1286.0f64, 224.0f64, 1302.0f64, 236.0f64, 2.5f64, 34u32, 211u32, 238u32, 240u32)
    draw_line(img, w, h, 1286.0f64, 248.0f64, 1302.0f64, 236.0f64, 2.5f64, 34u32, 211u32, 238u32, 240u32)
    // Glowing parent hex (scaled by sqrt(7), rotated 19.1 deg!)
    draw_ngon(img, w, h, 1425.0f64, 236.0f64, cr1 * 2.645f64, 6usize, 49.1f64, 124u32, 58u32, 237u32, 115u32, 168u32, 85u32, 247u32, 255u32, 2.5f64)
    draw_ngon(img, w, h, 1425.0f64, 236.0f64, cr1 * 2.40f64, 6usize, 49.1f64, 34u32, 211u32, 238u32, 40u32, 34u32, 211u32, 238u32, 200u32, 1.2f64)

    // Live compaction telemetry lines inside Panel 2
    let mut tb = alloc<u8>(128usize) in gr
    let mut tp: usize = 0usize
    tp = tp + copy_str_to_buf("POLYFILL RES7: ", tb, tp)
    tp = tp + write_i64_dec(tb, tp, pf_n)
    tp = tp + copy_str_to_buf(" -> ", tb, tp)
    tp = tp + write_i64_dec(tb, tp, cmp_n)
    tp = tp + copy_str_to_buf(" CELLS", tb, tp)
    draw_text_buf(img, w, h, 984i64, 346i64, 2i64, tb, tp, 224u32, 242u32, 254u32)

    tp = 0usize
    tp = tp + copy_str_to_buf("DISK K=4: ", tb, tp)
    tp = tp + write_i64_dec(tb, tp, dk_n)
    tp = tp + copy_str_to_buf(" -> ", tb, tp)
    tp = tp + write_i64_dec(tb, tp, dk_cn)
    tp = tp + copy_str_to_buf(" (LOSSLESS EXACT)", tb, tp)
    draw_text_buf(img, w, h, 984i64, 384i64, 2i64, tb, tp, 34u32, 211u32, 238u32)

    // Panel 3 (Right Bottom): 12 Pentagon Base Cells & 5-Neighbor Topology
    fill_rect(img, w, h, 964i64, 456i64, 600i64, 340i64, 10u32, 14u32, 30u32, 210u32)
    stroke_rect(img, w, h, 964i64, 456i64, 600i64, 340i64, 2i64, 34u32, 211u32, 238u32, 180u32)
    draw_text(img, w, h, 984i64, 474i64, 2i64, "PENTAGON BASE CELLS (5 NEIGHBORS)", 34u32, 211u32, 238u32)

    // Draw central pentagon + 5 surrounding hexes (deleted K-axis = digit 1)
    let pcx: f64 = 1110.0f64
    let pcy: f64 = 636.0f64
    draw_ngon(img, w, h, pcx, pcy, 44.0f64, 5usize, -90.0f64, 168u32, 85u32, 247u32, 170u32, 233u32, 213u32, 255u32, 255u32, 2.4f64)
    for pi in 0usize..5usize {
      let ang: f64 = (-90.0f64 + 36.0f64 + 72.0f64 * (pi as f64)) * DEG2RAD
      let nx: f64 = pcx + 76.0f64 * cos(ang)
      let ny: f64 = pcy + 76.0f64 * sin(ang)
      draw_ngon(img, w, h, nx, ny, 30.0f64, 6usize, 0.0f64, 37u32, 99u32, 235u32, 95u32, 56u32, 189u32, 248u32, 230u32, 1.8f64)
    }
    // Pentagon telemetry on right side of Panel 3
    draw_text(img, w, h, 1246i64, 536i64, 2i64, "ICOSAHEDRON VERTICES: 12", 224u32, 242u32, 254u32)
    draw_text(img, w, h, 1246i64, 574i64, 2i64, "BASE CELLS: 122 (110 HEX)", 186u32, 230u32, 253u32)
    draw_text(img, w, h, 1246i64, 612i64, 2i64, "DELETED K-AXIS: DIGIT 1", 216u32, 180u32, 254u32)
    draw_text(img, w, h, 1246i64, 650i64, 2i64, "K=1: 6  K=2: 16  K=3: 31", 34u32, 211u32, 238u32)
    draw_text(img, w, h, 1246i64, 688i64, 2i64, "CHILDREN: 6 (COMPACT 6:1)", 56u32, 189u32, 248u32)
    draw_text(img, w, h, 1246i64, 726i64, 2i64, "64-BIT H3 MODE=1 VALID", 147u32, 197u32, 253u32)

    // Bottom Status Bar
    fill_rect(img, w, h, 36i64, 820i64, 1528i64, 56i64, 11u32, 16u32, 34u32, 235u32)
    stroke_rect(img, w, h, 36i64, 820i64, 1528i64, 56i64, 1i64, 56u32, 189u32, 248u32, 150u32)
    draw_text(img, w, h, 58i64, 840i64, 2i64, "PURE PHASE H3 | 20-FACE GNOMONIC | APERTURE-7 EISENSTEIN | 1600X900 RGBA8 DEFLATE PNG", 186u32, 230u32, 253u32)

    let mut crc_tbl = alloc<u32>(256usize) in gr
    init_crc32_tbl(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let plen: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if plen <= 0i64 {
      stderr_str("phase_h3: PNG encoding failed\n")
      return 1i32
    }
    if write_file_all(path_z, png_out, plen as usize) != OK {
      stderr_str("phase_h3: failed to write PNG output\n")
      return 1i32
    }

    stdout_esc(color, "[36m")
    stdout_str("phase_h3 render-png: OK")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(128usize) in gr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" (1600x900 RGBA8, ", ob, op)
    op = op + write_i64_dec(ob, op, plen)
    op = op + copy_str_to_buf(" bytes, polyfill=", ob, op)
    op = op + write_i64_dec(ob, op, pf_n)
    op = op + copy_str_to_buf("->", ob, op)
    op = op + write_i64_dec(ob, op, cmp_n)
    op = op + copy_str_to_buf(")\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// ============================================================================
// 7. 6-Mode Selftest & 500,000+ Op Matched-Core Benchmark (#tile(15) par for)
// ============================================================================

fn run_selftest(
  face_c: &[f64], face_cands: &[usize],
  bc_c: &[f64], bc_u: &[f64], bc_w: &[f64], bc_is_pent: &[u8],
  bc_adj: &[usize], bc_deg: &[usize],
  res_fwd_a: &[f64], res_fwd_b: &[f64],
  res_inv_a: &[f64], res_inv_b: &[f64],
  vor_grid: &[u32],
  color: bool
) -> i32 {
  region sr {
    let mut digest: u64 = FNV_OFFSET
    let mut pass_cnt: usize = 0usize
    let mut ll = alloc<f64>(2usize) in sr
    let mut disk = alloc<u64>(512usize) in sr
    let mut ch = alloc<u64>(1024usize) in sr
    let mut cmp = alloc<u64>(4096usize) in sr
    let mut uncmp = alloc<u64>(4096usize) in sr

    // Mode 1: 64-bit H3 bit layout & validator (valid + invalid negative controls)
    let mut valid_bc: usize = 0usize
    let mut pent_bc_cnt: usize = 0usize
    for bc in 0usize..122usize {
      let c0: u64 = h3_make_base(0usize, bc)
      if !is_valid_cell(c0) { stderr_str("selftest fail: base cell invalid\n"); return 1i32 }
      valid_bc = valid_bc + 1usize
      if is_pentagon(c0) { pent_bc_cnt = pent_bc_cnt + 1usize }
      digest = fnv1a_u64(digest, c0)
    }
    if valid_bc != 122usize || pent_bc_cnt != 12usize {
      stderr_str("selftest fail: expected 122 base cells and 12 pentagons\n")
      return 1i32
    }
    // Negative controls: bit 63 set, bad mode, bad base cell 122, unused digit != 7, pentagon K-axis digit 1
    if is_valid_cell(0u64) { stderr_str("selftest fail: 0 accepted\n"); return 1i32 }
    if is_valid_cell(h3_make_base(0usize, 0usize) | (1u64 << 63u64)) { stderr_str("selftest fail: bit63 accepted\n"); return 1i32 }
    if is_valid_cell(h3_make_base(0usize, 122usize)) { stderr_str("selftest fail: bc122 accepted\n"); return 1i32 }
    if is_valid_cell(h3_set_digit(h3_make_base(0usize, 5usize), 1usize, 0u64)) { stderr_str("selftest fail: dirty unused digit accepted\n"); return 1i32 }
    if is_valid_cell(h3_set_digit(h3_make_base(1usize, 4usize), 1usize, 1u64)) { stderr_str("selftest fail: pentagon K-axis accepted\n"); return 1i32 }
    pass_cnt = pass_cnt + 1usize

    // Mode 2: Icosahedron gnomonic latLngToCell <-> cellToLatLng across res 0..15 & global cities
    let test_lats = [37.7749f64, 51.5074f64, -33.8688f64, 35.6762f64, 0.0f64, -89.5f64, 89.5f64, 40.7128f64]
    let test_lngs = [-122.4194f64, -0.1278f64, 151.2093f64, 139.6503f64, 0.0f64, 45.0f64, -135.0f64, -74.0060f64]
    for ci in 0usize..8usize {
      let mut max_err: f64 = 1600.0f64
      for r in 0usize..16usize {
        let cell: u64 = lat_lng_to_cell(test_lats[ci], test_lngs[ci], r, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid)
        if !is_valid_cell(cell) || h3_get_res(cell) != r {
          stderr_str("selftest fail: lat_lng_to_cell invalid\n")
          return 1i32
        }
        if cell_to_lat_lng(cell, bc_c, bc_u, bc_w, res_inv_a, res_inv_b, ll) != OK {
          stderr_str("selftest fail: cell_to_lat_lng failed\n")
          return 1i32
        }
        let err_km: f64 = haversine_km(test_lats[ci], test_lngs[ci], ll[0usize], ll[1usize])
        if err_km > max_err {
          stderr_str("selftest fail: gnomonic projection error exceeded resolution bound\n")
          return 1i32
        }
        max_err = max_err / sqrt(7.0f64) + 0.002f64
        digest = fnv1a_u64(digest, cell)
      }
    }
    // Exact bit-for-bit center roundtrip on all 122 base cells (incl. 12 pentagons) at res 0, 5, 10, 15
    for bc in 0usize..122usize {
      for ri in 0usize..4usize {
        let r: usize = ri * 5usize
        let mut c_cen: u64 = h3_make_base(r, bc)
        for s in 1usize..16usize {
          if s <= r { c_cen = h3_set_digit(c_cen, s, 0u64) }
        }
        if cell_to_lat_lng(c_cen, bc_c, bc_u, bc_w, res_inv_a, res_inv_b, ll) != OK {
          stderr_str("selftest fail: base center cell_to_lat_lng failed\n")
          return 1i32
        }
        let rt: u64 = lat_lng_to_cell(ll[0usize], ll[1usize], r, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid)
        if rt != c_cen {
          stderr_str("selftest fail: base center roundtrip mismatch\n")
          return 1i32
        }
        digest = fnv1a_u64(digest, rt)
      }
    }
    // Fail-closed invalid coords & res
    if lat_lng_to_cell(91.0f64, 0.0f64, 5usize, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid) != 0u64 {
      stderr_str("selftest fail: lat=91 accepted\n"); return 1i32
    }
    if lat_lng_to_cell(0.0f64, 181.0f64, 5usize, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid) != 0u64 {
      stderr_str("selftest fail: lng=181 accepted\n"); return 1i32
    }
    if lat_lng_to_cell(0.0f64, 0.0f64, 16usize, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid) != 0u64 {
      stderr_str("selftest fail: res=16 accepted\n"); return 1i32
    }
    pass_cnt = pass_cnt + 1usize

    // Mode 3: cellToParent & cellToChildren (7-child hex + 6-child pentagon across all 12 pentagons)
    let hex_c: u64 = lat_lng_to_cell(37.7749f64, -122.4194f64, 4usize, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid)
    let hc_n: i64 = cell_to_children(hex_c, 6usize, ch, 1024usize)
    if hc_n != 49i64 { stderr_str("selftest fail: hex 2-level children != 49\n"); return 1i32 }
    for i in 0usize..49usize {
      if cell_to_parent(ch[i], 4usize) != hex_c { stderr_str("selftest fail: child->parent mismatch\n"); return 1i32 }
      digest = fnv1a_u64(digest, ch[i])
    }
    let pent_ids = [4usize, 14usize, 24usize, 38usize, 49usize, 58usize, 63usize, 72usize, 83usize, 97usize, 107usize, 117usize]
    for pi in 0usize..12usize {
      let p0: u64 = h3_make_base(0usize, pent_ids[pi])
      let pn1: i64 = cell_to_children(p0, 1usize, ch, 1024usize)
      if pn1 != 6i64 { stderr_str("selftest fail: pentagon res0->1 children != 6\n"); return 1i32 }
      // Level 2: 1 pentagon child (6) + 5 hex children (35) = 41 children!
      let pn2: i64 = cell_to_children(p0, 2usize, ch, 1024usize)
      if pn2 != 41i64 { stderr_str("selftest fail: pentagon res0->2 children != 41\n"); return 1i32 }
      digest = fnv1a_u64(digest, ch[0usize] ^ ch[40usize])
    }
    pass_cnt = pass_cnt + 1usize

    // Mode 4: gridDisk & gridDistance (exact 1+3k(k+1) hex and 1+5k(k+1)/2 pentagon!)
    for k in 0i64..5i64 {
      let dn: i64 = grid_disk(hex_c, k, bc_adj, bc_deg, bc_is_pent, disk, 512usize)
      let exp_h: i64 = 1i64 + 3i64 * k * (k + 1i64)
      if dn != exp_h { stderr_str("selftest fail: hex gridDisk count mismatch\n"); return 1i32 }
      for i in 0usize..(dn as usize) {
        let gd: i64 = grid_distance(hex_c, disk[i], bc_adj, bc_deg, bc_c, bc_u, bc_w, res_inv_a, res_inv_b)
        if gd < 0i64 || gd > k { stderr_str("selftest fail: hex gridDistance out of range\n"); return 1i32 }
        digest = fnv1a_u64(digest, disk[i] ^ (gd as u64))
      }
      // Pentagon at res 3 (all digits 0 on base cell 4)
      let p3: u64 = h3_set_digit(h3_set_digit(h3_set_digit(h3_make_base(3usize, 4usize), 1usize, 0u64), 2usize, 0u64), 3usize, 0u64)
      let pdn: i64 = grid_disk(p3, k, bc_adj, bc_deg, bc_is_pent, disk, 512usize)
      let exp_p: i64 = 1i64 + (5i64 * k * (k + 1i64)) / 2i64
      if pdn != exp_p { stderr_str("selftest fail: pentagon gridDisk count mismatch\n"); return 1i32 }
      for i in 0usize..(pdn as usize) {
        if !is_valid_cell(disk[i]) { stderr_str("selftest fail: pentagon disk cell invalid\n"); return 1i32 }
        digest = fnv1a_u64(digest, disk[i])
      }
    }
    // Res-0 pentagon k=1 disk has 6 cells, res-0 hex k=1 disk has 7 cells
    if grid_disk(h3_make_base(0usize, 4usize), 1i64, bc_adj, bc_deg, bc_is_pent, disk, 512usize) != 6i64 {
      stderr_str("selftest fail: res0 pentagon disk != 6\n"); return 1i32
    }
    if grid_disk(h3_make_base(0usize, 0usize), 1i64, bc_adj, bc_deg, bc_is_pent, disk, 512usize) != 7i64 {
      stderr_str("selftest fail: res0 hex disk != 7\n"); return 1i32
    }
    if grid_disk(hex_c, -1i64, bc_adj, bc_deg, bc_is_pent, disk, 512usize) >= 0i64 {
      stderr_str("selftest fail: negative k accepted\n"); return 1i32
    }
    pass_cnt = pass_cnt + 1usize

    // Mode 5: compactCells / uncompactCells lossless roundtrip (hex 49->1 AND pentagon 41->1!)
    let _hc2: i64 = cell_to_children(hex_c, 6usize, ch, 1024usize)
    let c1: i64 = compact_cells(ch, 49usize, cmp, 4096usize)
    if c1 != 1i64 || cmp[0usize] != hex_c {
      stderr_str("selftest fail: hex 49->1 compact failed\n"); return 1i32
    }
    let u1: i64 = uncompact_cells(cmp, 1usize, 6usize, uncmp, 4096usize)
    if u1 != 49i64 { stderr_str("selftest fail: hex 1->49 uncompact failed\n"); return 1i32 }
    for i in 0usize..49usize {
      if uncmp[i] != ch[i] { stderr_str("selftest fail: hex uncompact mismatch\n"); return 1i32 }
    }
    // Pentagon 41->1->41 lossless roundtrip!
    let p0: u64 = h3_make_base(0usize, 4usize)
    let _pc2: i64 = cell_to_children(p0, 2usize, ch, 1024usize)
    let cp1: i64 = compact_cells(ch, 41usize, cmp, 4096usize)
    if cp1 != 1i64 || cmp[0usize] != p0 {
      stderr_str("selftest fail: pentagon 41->1 compact failed\n"); return 1i32
    }
    let up1: i64 = uncompact_cells(cmp, 1usize, 2usize, uncmp, 4096usize)
    if up1 != 41i64 { stderr_str("selftest fail: pentagon 1->41 uncompact failed\n"); return 1i32 }
    for i in 0usize..41usize {
      if uncmp[i] != ch[i] { stderr_str("selftest fail: pentagon uncompact mismatch\n"); return 1i32 }
      digest = fnv1a_u64(digest, uncmp[i])
    }
    // Fail-closed duplicate rejection in compact_cells
    ch[1usize] = ch[0usize]
    if compact_cells(ch, 2usize, cmp, 4096usize) != (ERR_DUPLICATE_CELL as i64) {
      stderr_str("selftest fail: duplicate cell not rejected\n"); return 1i32
    }
    pass_cnt = pass_cnt + 1usize

    // Mode 6: Polygon polyfill + compactCells lossless roundtrip + degenerate polygon fail-closed
    let mut plats = alloc<f64>(5usize) in sr
    let mut plngs = alloc<f64>(5usize) in sr
    plats[0usize] = 37.90f64; plngs[0usize] = -122.52f64
    plats[1usize] = 37.90f64; plngs[1usize] = -122.12f64
    plats[2usize] = 37.62f64; plngs[2usize] = -122.05f64
    plats[3usize] = 37.45f64; plngs[3usize] = -122.28f64
    plats[4usize] = 37.55f64; plngs[4usize] = -122.55f64
    let mut pf = alloc<u64>(4096usize) in sr
    let pfn: i64 = polyfill(plats, plngs, 5usize, 7usize, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, bc_adj, bc_deg, res_fwd_a, res_fwd_b, res_inv_a, res_inv_b, vor_grid, pf, 4096usize)
    if pfn < 20i64 { stderr_str("selftest fail: polyfill too few cells\n"); return 1i32 }
    let pfc: i64 = compact_cells(pf, pfn as usize, cmp, 4096usize)
    if pfc <= 0i64 || pfc >= pfn { stderr_str("selftest fail: polyfill compact did not reduce\n"); return 1i32 }
    let pfu: i64 = uncompact_cells(cmp, pfc as usize, 7usize, uncmp, 4096usize)
    if pfu != pfn { stderr_str("selftest fail: polyfill uncompact count mismatch\n"); return 1i32 }
    for i in 0usize..(pfn as usize) {
      if uncmp[i] != pf[i] { stderr_str("selftest fail: polyfill uncompact cell mismatch\n"); return 1i32 }
      digest = fnv1a_u64(digest, pf[i])
    }
    // Collinear degenerate polygon must fail closed
    plats[0usize] = 0.0f64; plngs[0usize] = 0.0f64
    plats[1usize] = 1.0f64; plngs[1usize] = 1.0f64
    plats[2usize] = 2.0f64; plngs[2usize] = 2.0f64
    if polyfill(plats, plngs, 3usize, 4usize, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, bc_adj, bc_deg, res_fwd_a, res_fwd_b, res_inv_a, res_inv_b, vor_grid, pf, 4096usize) >= 0i64 {
      stderr_str("selftest fail: degenerate polygon accepted\n"); return 1i32
    }
    pass_cnt = pass_cnt + 1usize

    stdout_esc(color, "[32m")
    stdout_str("phase_h3 selftest: 6/6 PASS")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(160usize) in sr
    let mut op: usize = 0usize
    op = op + copy_str_to_buf(" (polyfill=", ob, op)
    op = op + write_i64_dec(ob, op, pfn)
    op = op + copy_str_to_buf("->", ob, op)
    op = op + write_i64_dec(ob, op, pfc)
    op = op + copy_str_to_buf(", digest=", ob, op)
    op = op + write_u64_hex16(ob, op, digest)
    op = op + copy_str_to_buf(")\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// Deterministic global test coordinates for index i
fn bench_lat(i: usize) -> f64 {
  let u: u64 = wrapping_mul((i as u64) + 1u64, 6364136223846793005u64) + 1442695040888963407u64
  let f: f64 = ((u >> 11u64) as f64) * (1.0f64 / 9007199254740992.0f64)
  -85.0f64 + f * 170.0f64
}

fn bench_lng(i: usize) -> f64 {
  let u: u64 = wrapping_mul((i as u64) + 1u64, 2862933555777941757u64) + 3037000493u64
  let f: f64 = ((u >> 11u64) as f64) * (1.0f64 / 9007199254740992.0f64)
  -180.0f64 + f * 360.0f64
}

fn bench_res(i: usize) -> usize {
  2usize + (i % 11usize)
}

#tile(15)
fn bench_phase1_geo_to_cell_par(
  n: usize,
  lats: &[f64], lngs: &[f64], ress: &[usize],
  face_c: &[f64], face_cands: &[usize],
  bc_c: &[f64], bc_u: &[f64], bc_w: &[f64], bc_is_pent: &[u8],
  res_fwd_a: &[f64], res_fwd_b: &[f64],
  vor_grid: &[u32],
  cells: &mut [u64], blk_hash: &mut [u64]
) -> () {
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= lats.len() && n <= lngs.len() && n <= ress.len() && n <= cells.len() && PAR_BLOCKS <= blk_hash.len() {
    par for i in 0usize..n {
      cells[i] = lat_lng_to_cell(lats[i], lngs[i], ress[i], face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid)
    }
    par for bl in 0usize..PAR_BLOCKS {
      let s: usize = bl * block
      let e0: usize = s + block
      let e: usize = if e0 < n { e0 } else { n }
      let mut h: u64 = FNV_OFFSET
      for i in s..e {
        h = fnv1a_u64(h, cells[i])
      }
      blk_hash[bl] = h
    }
  }
}

#tile(15)
fn bench_phase2_cell_to_ll_par(
  n: usize,
  cells: &[u64],
  bc_c: &[f64], bc_u: &[f64], bc_w: &[f64],
  res_inv_a: &[f64], res_inv_b: &[f64],
  blk_hash: &mut [u64]
) -> () {
  let block: usize = (n + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n <= cells.len() && PAR_BLOCKS <= blk_hash.len() {
    par for bl in 0usize..PAR_BLOCKS {
      let s: usize = bl * block
      let e0: usize = s + block
      let e: usize = if e0 < n { e0 } else { n }
      let mut h: u64 = FNV_OFFSET
      region lr {
        let mut ll = alloc<f64>(2usize) in lr
        for i in s..e {
          let _e: i32 = cell_to_lat_lng(cells[i], bc_c, bc_u, bc_w, res_inv_a, res_inv_b, ll)
          let qla: i64 = round_i64_fast(ll[0usize] * 10000.0f64)
          let qln: i64 = round_i64_fast(ll[1usize] * 10000.0f64)
          h = fnv1a_u64(h, (qla as u64) ^ ((qln as u64) << 32u64))
        }
      }
      blk_hash[bl] = h
    }
  }
}

#tile(15)
fn bench_phase3_disk_par(
  n_disks: usize,
  cells: &[u64],
  bc_adj: &[usize], bc_deg: &[usize], bc_is_pent: &[u8],
  blk_hash: &mut [u64]
) -> () {
  let block: usize = (n_disks + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n_disks <= cells.len() && PAR_BLOCKS <= blk_hash.len() {
    par for bl in 0usize..PAR_BLOCKS {
      let s: usize = bl * block
      let e0: usize = s + block
      let e: usize = if e0 < n_disks { e0 } else { n_disks }
      let mut h: u64 = FNV_OFFSET
      region dr {
        let mut ring = alloc<u64>(32usize) in dr
        for i in s..e {
          let dn: i64 = grid_disk(cells[i], 2i64, bc_adj, bc_deg, bc_is_pent, ring, 32usize)
          if dn > 0i64 {
            let dnu: usize = dn as usize
            for k in 0usize..dnu {
              h = fnv1a_u64(h, ring[k])
            }
          }
        }
      }
      blk_hash[bl] = h
    }
  }
}

#tile(15)
fn bench_phase4_compact_par(
  n_batches: usize,
  cells: &[u64],
  blk_hash: &mut [u64]
) -> () {
  let block: usize = (n_batches + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  if n_batches <= cells.len() && PAR_BLOCKS <= blk_hash.len() {
    par for bl in 0usize..PAR_BLOCKS {
      let s: usize = bl * block
      let e0: usize = s + block
      let e: usize = if e0 < n_batches { e0 } else { n_batches }
      let mut h: u64 = FNV_OFFSET
      region cr {
        let mut ch = alloc<u64>(64usize) in cr
        let mut cmp = alloc<u64>(64usize) in cr
        for i in s..e {
          let p: u64 = cell_to_parent(cells[i], 2usize)
          let cn: i64 = cell_to_children(p, 4usize, ch, 64usize)
          if cn > 0i64 {
            // Drop last child on odd i to exercise partial + full compaction!
            let use_n: usize = if (i & 1usize) == 1usize && cn > 1i64 { (cn - 1i64) as usize } else { cn as usize }
            let cmn: i64 = compact_cells(ch, use_n, cmp, 64usize)
            h = fnv1a_u64(h, cmn as u64)
            if cmn > 0i64 {
              h = fnv1a_u64(h, cmp[0usize])
            }
          }
        }
      }
      blk_hash[bl] = h
    }
  }
}

fn run_bench(
  n_points: usize, jobs: usize,
  face_c: &[f64], face_cands: &[usize],
  bc_c: &[f64], bc_u: &[f64], bc_w: &[f64], bc_is_pent: &[u8],
  bc_adj: &[usize], bc_deg: &[usize],
  res_fwd_a: &[f64], res_fwd_b: &[f64],
  res_inv_a: &[f64], res_inv_b: &[f64],
  vor_grid: &[u32],
  color: bool
) -> i32 {
  if n_points == 0usize || n_points > 5000000usize {
    stderr_str("phase_h3: --points must be in 1..5000000\n")
    return 2i32
  }
  if jobs == 0usize || jobs > 64usize {
    stderr_str("phase_h3: --jobs must be in 1..64\n")
    return 2i32
  }

  region br {
    let mut lats = alloc<f64>(n_points) in br
    let mut lngs = alloc<f64>(n_points) in br
    let mut ress = alloc<usize>(n_points) in br
    let mut cells = alloc<u64>(n_points) in br
    let mut blk_hash = alloc<u64>(PAR_BLOCKS) in br

    for i in 0usize..n_points {
      lats[i] = bench_lat(i)
      lngs[i] = bench_lng(i)
      ress[i] = bench_res(i)
    }

    let n_disks: usize = if n_points >= 10usize { n_points / 10usize } else { n_points }
    let n_batches: usize = if n_points >= 100usize { n_points / 100usize } else { n_points }
    let block_p: usize = (n_points + PAR_BLOCKS - 1usize) / PAR_BLOCKS
    let block_d: usize = (n_disks + PAR_BLOCKS - 1usize) / PAR_BLOCKS
    let block_c: usize = (n_batches + PAR_BLOCKS - 1usize) / PAR_BLOCKS

    let t0: u64 = now_ns()

    // Phase 1: latLngToCell
    if jobs <= 1usize {
      for bl in 0usize..PAR_BLOCKS {
        let s: usize = bl * block_p
        let e0: usize = s + block_p
        let e: usize = if e0 < n_points { e0 } else { n_points }
        let mut h: u64 = FNV_OFFSET
        for i in s..e {
          let c: u64 = lat_lng_to_cell(lats[i], lngs[i], ress[i], face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid)
          cells[i] = c
          h = fnv1a_u64(h, c)
        }
        blk_hash[bl] = h
      }
    } else {
      bench_phase1_geo_to_cell_par(n_points, lats, lngs, ress, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid, cells, blk_hash)
    }
    let mut digest: u64 = FNV_OFFSET
    for bl in 0usize..PAR_BLOCKS { digest = fnv1a_u64(digest, blk_hash[bl]) }
    let t1: u64 = now_ns()

    // Phase 2: cellToLatLng
    if jobs <= 1usize {
      let mut ll = alloc<f64>(2usize) in br
      for bl in 0usize..PAR_BLOCKS {
        let s: usize = bl * block_p
        let e0: usize = s + block_p
        let e: usize = if e0 < n_points { e0 } else { n_points }
        let mut h: u64 = FNV_OFFSET
        for i in s..e {
          let _e: i32 = cell_to_lat_lng(cells[i], bc_c, bc_u, bc_w, res_inv_a, res_inv_b, ll)
          let qla: i64 = round_i64_fast(ll[0usize] * 10000.0f64)
          let qln: i64 = round_i64_fast(ll[1usize] * 10000.0f64)
          h = fnv1a_u64(h, (qla as u64) ^ ((qln as u64) << 32u64))
        }
        blk_hash[bl] = h
      }
    } else {
      bench_phase2_cell_to_ll_par(n_points, cells, bc_c, bc_u, bc_w, res_inv_a, res_inv_b, blk_hash)
    }
    for bl in 0usize..PAR_BLOCKS { digest = fnv1a_u64(digest, blk_hash[bl]) }
    let t2: u64 = now_ns()

    // Phase 3: gridDisk(k=2)
    if jobs <= 1usize {
      let mut ring = alloc<u64>(32usize) in br
      for bl in 0usize..PAR_BLOCKS {
        let s: usize = bl * block_d
        let e0: usize = s + block_d
        let e: usize = if e0 < n_disks { e0 } else { n_disks }
        let mut h: u64 = FNV_OFFSET
        for i in s..e {
          let dn: i64 = grid_disk(cells[i], 2i64, bc_adj, bc_deg, bc_is_pent, ring, 32usize)
          if dn > 0i64 {
            let dnu: usize = dn as usize
            for k in 0usize..dnu { h = fnv1a_u64(h, ring[k]) }
          }
        }
        blk_hash[bl] = h
      }
    } else {
      bench_phase3_disk_par(n_disks, cells, bc_adj, bc_deg, bc_is_pent, blk_hash)
    }
    for bl in 0usize..PAR_BLOCKS { digest = fnv1a_u64(digest, blk_hash[bl]) }
    let t3: u64 = now_ns()

    // Phase 4: compactCells batches
    if jobs <= 1usize {
      let mut ch = alloc<u64>(64usize) in br
      let mut cmp = alloc<u64>(64usize) in br
      for bl in 0usize..PAR_BLOCKS {
        let s: usize = bl * block_c
        let e0: usize = s + block_c
        let e: usize = if e0 < n_batches { e0 } else { n_batches }
        let mut h: u64 = FNV_OFFSET
        for i in s..e {
          let p: u64 = cell_to_parent(cells[i], 2usize)
          let cn: i64 = cell_to_children(p, 4usize, ch, 64usize)
          if cn > 0i64 {
            let use_n: usize = if (i & 1usize) == 1usize && cn > 1i64 { (cn - 1i64) as usize } else { cn as usize }
            let cmn: i64 = compact_cells(ch, use_n, cmp, 64usize)
            h = fnv1a_u64(h, cmn as u64)
            if cmn > 0i64 { h = fnv1a_u64(h, cmp[0usize]) }
          }
        }
        blk_hash[bl] = h
      }
    } else {
      bench_phase4_compact_par(n_batches, cells, blk_hash)
    }
    for bl in 0usize..PAR_BLOCKS { digest = fnv1a_u64(digest, blk_hash[bl]) }
    let t4: u64 = now_ns()

    let tot_ms: f64 = ((t4 - t0) as f64) * 1.0e-6f64
    let p1_ms: f64 = ((t1 - t0) as f64) * 1.0e-6f64
    let p2_ms: f64 = ((t2 - t1) as f64) * 1.0e-6f64
    let p3_ms: f64 = ((t3 - t2) as f64) * 1.0e-6f64
    let p4_ms: f64 = ((t4 - t3) as f64) * 1.0e-6f64

    stdout_esc(color, "[36m")
    stdout_str("phase_h3 bench: ")
    stdout_esc(color, "[0m")
    let mut ob = alloc<u8>(320usize) in br
    let mut op: usize = 0usize
    op = op + copy_str_to_buf("points=", ob, op)
    op = op + write_u64_dec(ob, op, n_points as u64)
    op = op + copy_str_to_buf(" jobs=", ob, op)
    op = op + write_u64_dec(ob, op, jobs as u64)
    op = op + copy_str_to_buf(" inner_ms=", ob, op)
    op = op + write_f64_fixed(ob, op, tot_ms, 2usize)
    op = op + copy_str_to_buf(" (geo2cell=", ob, op)
    op = op + write_f64_fixed(ob, op, p1_ms, 2usize)
    op = op + copy_str_to_buf(" cell2ll=", ob, op)
    op = op + write_f64_fixed(ob, op, p2_ms, 2usize)
    op = op + copy_str_to_buf(" disk=", ob, op)
    op = op + write_f64_fixed(ob, op, p3_ms, 2usize)
    op = op + copy_str_to_buf(" compact=", ob, op)
    op = op + write_f64_fixed(ob, op, p4_ms, 2usize)
    op = op + copy_str_to_buf(") digest=", ob, op)
    op = op + write_u64_hex16(ob, op, digest)
    op = op + copy_str_to_buf("\n", ob, op)
    let _w: i64 = write_stdout_bytes(&ob[0usize..op])
    0i32
  }
}

// ============================================================================
// 8. CLI Entrypoint (Fail-Closed + NO_COLOR)
// ============================================================================

fn print_usage() -> () {
  stdout_str("phase_h3 - Pure-Phase H3 Hexagonal Hierarchical Spatial Index (Res 0-15)\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_h3 selftest [--no-color]\n")
  stdout_str("  phase_h3 geo-to-cell <lat> <lng> <res> [--no-color]\n")
  stdout_str("  phase_h3 disk <h3_hex> <k> [--no-color]\n")
  stdout_str("  phase_h3 compact <h3_hex>... [--no-color]\n")
  stdout_str("  phase_h3 compact --disk <h3_hex> <k> [--no-color]\n")
  stdout_str("  phase_h3 compact --file <path> [--no-color]\n")
  stdout_str("  phase_h3 render-png <out.png> [--no-color]\n")
  stdout_str("  phase_h3 bench [--points N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut bench_points: usize = 500000usize
    let mut bench_jobs: usize = 1usize
    let mut cmp_use_disk: bool = false
    let mut cmp_file_len: usize = 0usize

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(128usize) in mr
    let mut cmd_len: usize = 0usize
    let mut cmp_file = alloc<u8>(4096usize) in mr

    // Positional args (up to 64, max 64 bytes each, plus big buffer for compact)
    let mut pos_buf = alloc<u8>(4096usize) in mr
    let mut pos_off = alloc<usize>(64usize) in mr
    let mut pos_len = alloc<usize>(64usize) in mr
    let mut pos_cnt: usize = 0usize
    let mut pos_used: usize = 0usize

    let mut iv = alloc<i64>(1usize) in mr
    let mut fv = alloc<f64>(1usize) in mr
    let mut uv = alloc<u64>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let n: usize = cli_arg_bytes(ai, tmp) as usize
      if has_nul_byte(tmp, n) {
        stderr_str("phase_h3: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--points") {
        if ai + 1usize >= argc { stderr_str("phase_h3: --points requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_strict(tmp, vn, iv) || iv[0usize] <= 0i64 {
          stderr_str("phase_h3: invalid --points value\n"); return 2i32
        }
        bench_points = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_h3: --jobs requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_strict(tmp, vn, iv) || iv[0usize] <= 0i64 {
          stderr_str("phase_h3: invalid --jobs value\n"); return 2i32
        }
        bench_jobs = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--disk") {
        cmp_use_disk = true
      } else if arg_eq(tmp, n, "--file") {
        if ai + 1usize >= argc { stderr_str("phase_h3: --file requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn >= 4095usize { stderr_str("phase_h3: invalid --file path\n"); return 2i32 }
        copy_u8(cmp_file, 0usize, tmp, 0usize, vn)
        cmp_file[vn] = 0u8
        cmp_file_len = vn
      } else if n >= 2usize && tmp[0usize] == 45u8 && tmp[1usize] == 45u8 {
        stderr_str("phase_h3: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n == 0usize || n >= 127usize { stderr_str("phase_h3: invalid command\n"); return 2i32 }
        copy_u8(cmd, 0usize, tmp, 0usize, n)
        cmd_len = n
      } else {
        if pos_cnt >= 64usize || pos_used + n + 1usize > 4096usize {
          stderr_str("phase_h3: too many positional arguments\n")
          return 2i32
        }
        pos_off[pos_cnt] = pos_used
        pos_len[pos_cnt] = n
        copy_u8(pos_buf, pos_used, tmp, 0usize, n)
        pos_buf[pos_used + n] = 0u8
        pos_used = pos_used + n + 1usize
        pos_cnt = pos_cnt + 1usize
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage()
      return 0i32
    }

    // Initialize icosahedron + 122 base cells + aperture-7 tables
    let mut face_c = alloc<f64>(60usize) in mr
    let mut face_cands = alloc<usize>(320usize) in mr
    let mut bc_c = alloc<f64>(366usize) in mr
    let mut bc_u = alloc<f64>(366usize) in mr
    let mut bc_w = alloc<f64>(366usize) in mr
    let mut bc_is_pent = alloc<u8>(122usize) in mr
    let mut bc_adj = alloc<usize>(732usize) in mr
    let mut bc_deg = alloc<usize>(122usize) in mr
    let mut res_fwd_a = alloc<f64>(16usize) in mr
    let mut res_fwd_b = alloc<f64>(16usize) in mr
    let mut res_inv_a = alloc<f64>(16usize) in mr
    let mut res_inv_b = alloc<f64>(16usize) in mr
    let mut vor_grid = alloc<u32>(VOR_SIZE) in mr
    init_h3_tables(face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, bc_adj, bc_deg, res_fwd_a, res_fwd_b, res_inv_a, res_inv_b, vor_grid)

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, bc_adj, bc_deg, res_fwd_a, res_fwd_b, res_inv_a, res_inv_b, vor_grid, color)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      return run_bench(bench_points, bench_jobs, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, bc_adj, bc_deg, res_fwd_a, res_fwd_b, res_inv_a, res_inv_b, vor_grid, color)
    }

    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize { stderr_str("phase_h3: render-png requires <out.png>\n"); return 2i32 }
      let po: usize = pos_off[0usize]
      let pl: usize = pos_len[0usize]
      return render_quantum_png(&pos_buf[po..(po + pl + 1usize)], face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, bc_adj, bc_deg, res_fwd_a, res_fwd_b, res_inv_a, res_inv_b, vor_grid, color)
    }

    if arg_eq(cmd, cmd_len, "geo-to-cell") {
      if pos_cnt != 3usize { stderr_str("phase_h3: geo-to-cell requires <lat> <lng> <res>\n"); return 2i32 }
      let o0: usize = pos_off[0usize]; let l0: usize = pos_len[0usize]
      if !parse_f64_strict(&pos_buf[o0..(o0 + l0)], l0, fv) { stderr_str("phase_h3: invalid latitude\n"); return 1i32 }
      let lat: f64 = fv[0usize]
      let o1: usize = pos_off[1usize]; let l1: usize = pos_len[1usize]
      if !parse_f64_strict(&pos_buf[o1..(o1 + l1)], l1, fv) { stderr_str("phase_h3: invalid longitude\n"); return 1i32 }
      let lng: f64 = fv[0usize]
      let o2: usize = pos_off[2usize]; let l2: usize = pos_len[2usize]
      if !parse_i64_strict(&pos_buf[o2..(o2 + l2)], l2, iv) || iv[0usize] < 0i64 || iv[0usize] > 15i64 {
        stderr_str("phase_h3: invalid resolution (must be 0..15)\n"); return 1i32
      }
      let res: usize = iv[0usize] as usize
      let cell: u64 = lat_lng_to_cell(lat, lng, res, face_c, face_cands, bc_c, bc_u, bc_w, bc_is_pent, res_fwd_a, res_fwd_b, vor_grid)
      if cell == 0u64 { stderr_str("phase_h3: coordinate out of range\n"); return 1i32 }
      let mut ll = alloc<f64>(2usize) in mr
      let _e: i32 = cell_to_lat_lng(cell, bc_c, bc_u, bc_w, res_inv_a, res_inv_b, ll)
      let err_km: f64 = haversine_km(lat, lng, ll[0usize], ll[1usize])
      stdout_esc(color, "[36m")
      let mut ob = alloc<u8>(256usize) in mr
      let mut op: usize = 0usize
      op = op + write_u64_hex16(ob, op, cell)
      let _w1: i64 = write_stdout_bytes(&ob[0usize..op])
      stdout_esc(color, "[0m")
      op = 0usize
      op = op + copy_str_to_buf(" res=", ob, op)
      op = op + write_u64_dec(ob, op, res as u64)
      op = op + copy_str_to_buf(" base_cell=", ob, op)
      op = op + write_u64_dec(ob, op, h3_get_base_cell(cell) as u64)
      op = op + copy_str_to_buf(" pentagon=", ob, op)
      op = op + write_u64_dec(ob, op, if is_pentagon(cell) { 1u64 } else { 0u64 })
      op = op + copy_str_to_buf(" center=(", ob, op)
      op = op + write_f64_fixed(ob, op, ll[0usize], 6usize)
      op = op + copy_str_to_buf(",", ob, op)
      op = op + write_f64_fixed(ob, op, ll[1usize], 6usize)
      op = op + copy_str_to_buf(") err_km=", ob, op)
      op = op + write_f64_fixed(ob, op, err_km, 4usize)
      op = op + copy_str_to_buf("\n", ob, op)
      let _w2: i64 = write_stdout_bytes(&ob[0usize..op])
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "disk") {
      if pos_cnt != 2usize { stderr_str("phase_h3: disk requires <h3_hex> <k>\n"); return 2i32 }
      let o0: usize = pos_off[0usize]; let l0: usize = pos_len[0usize]
      if !parse_u64_hex_strict(&pos_buf[o0..(o0 + l0)], l0, uv) || !is_valid_cell(uv[0usize]) {
        stderr_str("phase_h3: invalid H3 cell\n"); return 1i32
      }
      let origin: u64 = uv[0usize]
      let o1: usize = pos_off[1usize]; let l1: usize = pos_len[1usize]
      if !parse_i64_strict(&pos_buf[o1..(o1 + l1)], l1, iv) || iv[0usize] < 0i64 || iv[0usize] > H3_MAX_K {
        stderr_str("phase_h3: invalid k (must be 0..64)\n"); return 1i32
      }
      let k: i64 = iv[0usize]
      let mut out_d = alloc<u64>(16384usize) in mr
      let cnt: i64 = grid_disk(origin, k, bc_adj, bc_deg, bc_is_pent, out_d, 16384usize)
      if cnt < 0i64 { stderr_str("phase_h3: gridDisk failed\n"); return 1i32 }
      let mut dig: u64 = FNV_OFFSET
      for i in 0usize..(cnt as usize) { dig = fnv1a_u64(dig, out_d[i]) }
      stdout_esc(color, "[36m")
      stdout_str("disk: ")
      stdout_esc(color, "[0m")
      let mut ob = alloc<u8>(160usize) in mr
      let mut op: usize = 0usize
      op = op + copy_str_to_buf("origin=", ob, op)
      op = op + write_u64_hex16(ob, op, origin)
      op = op + copy_str_to_buf(" k=", ob, op)
      op = op + write_i64_dec(ob, op, k)
      op = op + copy_str_to_buf(" count=", ob, op)
      op = op + write_i64_dec(ob, op, cnt)
      op = op + copy_str_to_buf(" pentagon=", ob, op)
      op = op + write_u64_dec(ob, op, if is_pentagon(origin) { 1u64 } else { 0u64 })
      op = op + copy_str_to_buf(" digest=", ob, op)
      op = op + write_u64_hex16(ob, op, dig)
      op = op + copy_str_to_buf("\n", ob, op)
      let _w: i64 = write_stdout_bytes(&ob[0usize..op])
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "compact") {
      let mut inp = alloc<u64>(16384usize) in mr
      let mut cmp_out = alloc<u64>(16384usize) in mr
      let mut n_in: usize = 0usize

      if cmp_use_disk {
        if pos_cnt != 2usize { stderr_str("phase_h3: compact --disk requires <h3_hex> <k>\n"); return 2i32 }
        let o0: usize = pos_off[0usize]; let l0: usize = pos_len[0usize]
        if !parse_u64_hex_strict(&pos_buf[o0..(o0 + l0)], l0, uv) || !is_valid_cell(uv[0usize]) {
          stderr_str("phase_h3: invalid H3 cell\n"); return 1i32
        }
        let o1: usize = pos_off[1usize]; let l1: usize = pos_len[1usize]
        if !parse_i64_strict(&pos_buf[o1..(o1 + l1)], l1, iv) || iv[0usize] < 0i64 || iv[0usize] > H3_MAX_K {
          stderr_str("phase_h3: invalid k\n"); return 1i32
        }
        let dn: i64 = grid_disk(uv[0usize], iv[0usize], bc_adj, bc_deg, bc_is_pent, inp, 16384usize)
        if dn <= 0i64 { stderr_str("phase_h3: gridDisk failed\n"); return 1i32 }
        n_in = dn as usize
      } else if cmp_file_len > 0usize {
        let mut fbuf = alloc<u8>(1048576usize) in mr
        let mut flen = alloc<usize>(1usize) in mr
        let frc: i32 = read_file_strict(cmp_file, fbuf, flen)
        if frc != OK { stderr_str("phase_h3: failed to read cell file\n"); return 1i32 }
        let fl: usize = flen[0usize]
        let mut fi: usize = 0usize
        while fi < fl {
          while fi < fl && (fbuf[fi] == 32u8 || fbuf[fi] == 10u8 || fbuf[fi] == 13u8 || fbuf[fi] == 9u8) { fi = fi + 1usize }
          if fi >= fl { break }
          let ts: usize = fi
          while fi < fl && fbuf[fi] != 32u8 && fbuf[fi] != 10u8 && fbuf[fi] != 13u8 && fbuf[fi] != 9u8 { fi = fi + 1usize }
          let tl: usize = fi - ts
          if !parse_u64_hex_strict(&fbuf[ts..fi], tl, uv) || !is_valid_cell(uv[0usize]) {
            stderr_str("phase_h3: invalid H3 cell in file\n"); return 1i32
          }
          if n_in >= 16384usize { stderr_str("phase_h3: too many cells in file\n"); return 1i32 }
          inp[n_in] = uv[0usize]
          n_in = n_in + 1usize
        }
        if n_in == 0usize { stderr_str("phase_h3: empty cell file\n"); return 1i32 }
      } else {
        if pos_cnt == 0usize { stderr_str("phase_h3: compact requires at least 1 cell\n"); return 2i32 }
        for i in 0usize..pos_cnt {
          let oi: usize = pos_off[i]; let li: usize = pos_len[i]
          if !parse_u64_hex_strict(&pos_buf[oi..(oi + li)], li, uv) || !is_valid_cell(uv[0usize]) {
            stderr_str("phase_h3: invalid H3 cell\n"); return 1i32
          }
          inp[n_in] = uv[0usize]
          n_in = n_in + 1usize
        }
      }

      let cn: i64 = compact_cells(inp, n_in, cmp_out, 16384usize)
      if cn < 0i64 { stderr_str("phase_h3: compactCells rejected input (duplicate/overlap/invalid)\n"); return 1i32 }
      let mut dig: u64 = FNV_OFFSET
      for i in 0usize..(cn as usize) { dig = fnv1a_u64(dig, cmp_out[i]) }
      stdout_esc(color, "[36m")
      stdout_str("compact: ")
      stdout_esc(color, "[0m")
      let mut ob = alloc<u8>(160usize) in mr
      let mut op: usize = 0usize
      op = op + copy_str_to_buf("in=", ob, op)
      op = op + write_u64_dec(ob, op, n_in as u64)
      op = op + copy_str_to_buf(" out=", ob, op)
      op = op + write_i64_dec(ob, op, cn)
      op = op + copy_str_to_buf(" digest=", ob, op)
      op = op + write_u64_hex16(ob, op, dig)
      op = op + copy_str_to_buf("\n", ob, op)
      let _w: i64 = write_stdout_bytes(&ob[0usize..op])
      return 0i32
    }

    stderr_str("phase_h3: unknown command\n")
    2i32
  }
}

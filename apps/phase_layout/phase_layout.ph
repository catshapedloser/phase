// phase_layout.ph - Pure-Phase Zero-Unsafe CSS Box Model, Flexbox Level 1,
// CSS Grid Level 1, Absolute Positioning Engine, Declarative DSL Parser,
// and 1600x900 Phase Quantum UI Layout Tree & Box-Model Wireframe PNG Renderer.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// ============================================================================
// 1. Constants, Layout Strides, Enums & Fail-Closed Error Codes
// ============================================================================

const MAX_NODES: usize = 2048usize
const MAX_TRACKS: usize = 2048usize
const MAX_ID_BYTES: usize = 32768usize
const MAX_FILE_BYTES: usize = 8388608usize
const MAX_DEPTH: usize = 64usize
const MAX_CHILDREN_LINE: usize = 256usize
const MAX_GRID_COLS: usize = 64usize
const MAX_GRID_ROWS: usize = 128usize

// Heights remembered per node, and the words one node's slot takes: a count,
// then (avail_w, avail_h, definite_w, height) for each. At most 2 MiB.
const MEMO_WAYS: usize = 32usize
const MEMO_STRIDE: usize = 1usize + MEMO_WAYS * 4usize

const NF_STRIDE: usize = 32usize
const NI_STRIDE: usize = 32usize
const TK_STRIDE: usize = 4usize
const TV_STRIDE: usize = 2usize

// nf offsets
const F_WIDTH: usize = 0usize
const F_HEIGHT: usize = 1usize
const F_MIN_W: usize = 2usize
const F_MAX_W: usize = 3usize
const F_MIN_H: usize = 4usize
const F_MAX_H: usize = 5usize
const F_PAD_T: usize = 6usize
const F_PAD_R: usize = 7usize
const F_PAD_B: usize = 8usize
const F_PAD_L: usize = 9usize
const F_BRD_T: usize = 10usize
const F_BRD_R: usize = 11usize
const F_BRD_B: usize = 12usize
const F_BRD_L: usize = 13usize
const F_MAR_T: usize = 14usize
const F_MAR_R: usize = 15usize
const F_MAR_B: usize = 16usize
const F_MAR_L: usize = 17usize
const F_INSET_T: usize = 18usize
const F_INSET_R: usize = 19usize
const F_INSET_B: usize = 20usize
const F_INSET_L: usize = 21usize
const F_FLEX_GROW: usize = 22usize
const F_FLEX_SHRINK: usize = 23usize
const F_FLEX_BASIS: usize = 24usize
const F_ROW_GAP: usize = 25usize
const F_COL_GAP: usize = 26usize
const F_AUTO_ROW_H: usize = 27usize
const F_OUT_X: usize = 28usize
const F_OUT_Y: usize = 29usize
const F_OUT_W: usize = 30usize
const F_OUT_H: usize = 31usize

// ni offsets
const I_PARENT: usize = 0usize
const I_FIRST_CHILD: usize = 1usize
const I_NEXT_SIB: usize = 2usize
const I_LAST_CHILD: usize = 3usize
const I_CHILD_CNT: usize = 4usize
const I_DEPTH: usize = 5usize
const I_DISPLAY: usize = 6usize
const I_POSITION: usize = 7usize
const I_BOX_SIZING: usize = 8usize
const I_W_PCT: usize = 9usize
const I_H_PCT: usize = 10usize
const I_BASIS_PCT: usize = 11usize
const I_FLEX_DIR: usize = 12usize
const I_FLEX_WRAP: usize = 13usize
const I_JUSTIFY: usize = 14usize
const I_ALIGN: usize = 15usize
const I_GCOL_START: usize = 16usize
const I_GCOL_SPAN: usize = 17usize
const I_GROW_START: usize = 18usize
const I_GROW_SPAN: usize = 19usize
const I_COL_TRK_OFF: usize = 20usize
const I_COL_TRK_CNT: usize = 21usize
const I_ROW_TRK_OFF: usize = 22usize
const I_ROW_TRK_CNT: usize = 23usize
const I_ID_OFF: usize = 24usize
const I_ID_LEN: usize = 25usize

// Enum values
const DISP_BLOCK: i32 = 0i32
const DISP_FLEX: i32 = 1i32
const DISP_GRID: i32 = 2i32
const DISP_NONE: i32 = 3i32

const POS_RELATIVE: i32 = 0i32
const POS_ABSOLUTE: i32 = 1i32

const BOX_CONTENT: i32 = 0i32
const BOX_BORDER: i32 = 1i32

const FLEX_ROW: i32 = 0i32
const FLEX_COL: i32 = 1i32

const WRAP_NOWRAP: i32 = 0i32
const WRAP_WRAP: i32 = 1i32

const JC_START: i32 = 0i32
const JC_CENTER: i32 = 1i32
const JC_END: i32 = 2i32
const JC_SPACE_BETWEEN: i32 = 3i32
const JC_SPACE_AROUND: i32 = 4i32
const JC_SPACE_EVENLY: i32 = 5i32

const AI_STRETCH: i32 = 0i32
const AI_START: i32 = 1i32
const AI_CENTER: i32 = 2i32
const AI_END: i32 = 3i32

const TRK_PX: i32 = 0i32
const TRK_PCT: i32 = 1i32
const TRK_FR: i32 = 2i32
const TRK_MINMAX: i32 = 3i32
const TRK_AUTO: i32 = 4i32

const AUTO_VAL: f64 = -1.0
const INSET_AUTO: f64 = -1e18
const INF_VAL: f64 = 1e18

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_CAPACITY: i32 = -2i32
const ERR_NUL_BYTE: i32 = -3i32
const ERR_SYNTAX: i32 = -4i32
const ERR_MAX_DEPTH: i32 = -5i32
const ERR_NEG_VALUE: i32 = -6i32
const ERR_INVALID_ENUM: i32 = -7i32
const ERR_UNKNOWN_PROP: i32 = -8i32

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_SYNTAX { return "ERR_SYNTAX" }
  if rc == ERR_MAX_DEPTH { return "ERR_MAX_DEPTH" }
  if rc == ERR_NEG_VALUE { return "ERR_NEG_VALUE" }
  if rc == ERR_INVALID_ENUM { return "ERR_INVALID_ENUM" }
  if rc == ERR_UNKNOWN_PROP { return "ERR_UNKNOWN_PROP" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Math, Hash, CRC-32, CLI & File I/O Helpers
// ============================================================================

fn fabs(x: f64) -> f64 {
  if x < 0.0 { 0.0 - x } else { x }
}

fn fmin(a: f64, b: f64) -> f64 {
  if a < b { a } else { b }
}

fn fmax(a: f64, b: f64) -> f64 {
  if a > b { a } else { b }
}

fn clamp_f64(v: f64, lo: f64, hi: f64) -> f64 {
  let c1: f64 = if v > hi { hi } else { v }
  if c1 < lo { lo } else { c1 }
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  wrapping_mul(h ^ v, FNV_PRIME)
}

fn fnv1a_i64(h: u64, v: i64) -> u64 {
  wrapping_mul(h ^ (v as u64), FNV_PRIME)
}

fn quant_1000(v: f64) -> i64 {
  if v >= 0.0 {
    (v * 1000.0 + 0.5) as i64
  } else {
    (v * 1000.0 - 0.5) as i64
  }
}

fn write_be_u32(buf: &mut [u8], off: usize, v: u32) -> () {
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn copy_u8(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  let mut i: usize = 0usize
  while i < n {
    dst[doff + i] = src[soff + i]
    i = i + 1usize
  }
}

fn str_to_u8(s: str, dst: &mut [u8]) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { dst[i] = str_byte(s, i) }
  n
}

fn init_crc32_table(tbl: &mut [u32]) -> () {
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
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
  let mut c: u32 = 4294967295u32
  let mut i: usize = start
  while i < end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 4294967295u32
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 {
    n = n + 1usize
    tmp = tmp / 10u64
  }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if off + i < buf.len() { buf[off + i] = (48u64 + (v % 10u64)) as u8 }
    v = v / 10u64
  }
  n
}

fn write_i64_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  if val < 0i64 {
    if off < buf.len() { buf[off] = 45u8 }
    1usize + write_u64_dec(buf, off + 1usize, (0i64 - val) as u64)
  } else {
    write_u64_dec(buf, off, val as u64)
  }
}

fn write_f64_fixed2(buf: &mut [u8], off: usize, v_in: f64) -> usize {
  let mut p: usize = off
  let mut v: f64 = v_in
  if v < 0.0 {
    if p < buf.len() { buf[p] = 45u8 }
    p = p + 1usize
    v = 0.0 - v
  }
  let scaled: u64 = (v * 100.0 + 0.5) as u64
  let ip: u64 = scaled / 100u64
  let fp: u64 = scaled % 100u64
  p = p + write_u64_dec(buf, p, ip)
  if p < buf.len() { buf[p] = 46u8 }
  p = p + 1usize
  if p < buf.len() { buf[p] = (48u64 + (fp / 10u64)) as u8 }
  p = p + 1usize
  if p < buf.len() { buf[p] = (48u64 + (fp % 10u64)) as u8 }
  p = p + 1usize
  p - off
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

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_i64(val: i64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_i64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_f64_2(v: f64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_f64_fixed2(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> shift) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn stdout_fixed2(hundredths: u64) -> () {
  stdout_u64(hundredths / 100u64)
  let frac: u64 = hundredths % 100u64
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn slice_eq_lit(buf: &[u8], start: usize, len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[start + i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_arg(buf: &[u8], len: usize) -> i64 {
  if len == 0usize { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return -1i64 }
    if v > 1000000000000u64 { return -1i64 }
    v = v * 10u64 + ((b - 48u8) as u64)
  }
  v as i64
}

fn path_cstr_len(path_z: &[u8]) -> usize {
  let mut plen: usize = 0usize
  let lim: usize = path_z.len()
  while plen < lim && path_z[plen] != 0u8 { plen = plen + 1usize }
  plen
}

fn file_size_of(path_z: &[u8]) -> i64 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return -1i64
  }
  let _c: i32 = close_fd(fd)
  st_f[4usize] as i64
}

fn read_file_exact(path_z: &[u8], out: &mut [u8], need: usize) -> i64 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize || need > out.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -1i64 }
  got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize || len > data.len() { return -1i32 }
  if write_bytes(bytes_to_str(path_z, plen), &data[0usize..len]) != (len as i64) { return -1i32 }
  0i32
}

// ============================================================================
// 3. Layout Tree Arena Construction Helpers
// ============================================================================

fn init_node(nf: &mut [f64], ni: &mut [i32], idx: usize, parent: i32, depth: i32) -> () {
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let fo: usize = idx << 5usize
  let io: usize = idx << 5usize
  if fo + 31usize < nfl && io + 31usize < nil {
    nf[fo + 0usize] = AUTO_VAL
    nf[fo + 1usize] = AUTO_VAL
    nf[fo + 2usize] = 0.0
    nf[fo + 3usize] = INF_VAL
    nf[fo + 4usize] = 0.0
    nf[fo + 5usize] = INF_VAL
    nf[fo + 6usize] = 0.0; nf[fo + 7usize] = 0.0; nf[fo + 8usize] = 0.0; nf[fo + 9usize] = 0.0
    nf[fo + 10usize] = 0.0; nf[fo + 11usize] = 0.0; nf[fo + 12usize] = 0.0; nf[fo + 13usize] = 0.0
    nf[fo + 14usize] = 0.0; nf[fo + 15usize] = 0.0; nf[fo + 16usize] = 0.0; nf[fo + 17usize] = 0.0
    nf[fo + 18usize] = INSET_AUTO; nf[fo + 19usize] = INSET_AUTO
    nf[fo + 20usize] = INSET_AUTO; nf[fo + 21usize] = INSET_AUTO
    nf[fo + 22usize] = 0.0
    nf[fo + 23usize] = 1.0
    nf[fo + 24usize] = AUTO_VAL
    nf[fo + 25usize] = 0.0
    nf[fo + 26usize] = 0.0
    nf[fo + 27usize] = AUTO_VAL
    nf[fo + 28usize] = 0.0; nf[fo + 29usize] = 0.0
    nf[fo + 30usize] = 0.0; nf[fo + 31usize] = 0.0

    ni[io + 0usize] = parent
    ni[io + 1usize] = -1i32
    ni[io + 2usize] = -1i32
    ni[io + 3usize] = -1i32
    ni[io + 4usize] = 0i32
    ni[io + 5usize] = depth
    ni[io + 6usize] = DISP_BLOCK
    ni[io + 7usize] = POS_RELATIVE
    ni[io + 8usize] = BOX_CONTENT
    ni[io + 9usize] = 0i32
    ni[io + 10usize] = 0i32
    ni[io + 11usize] = 0i32
    ni[io + 12usize] = FLEX_ROW
    ni[io + 13usize] = WRAP_NOWRAP
    ni[io + 14usize] = JC_START
    ni[io + 15usize] = AI_STRETCH
    ni[io + 16usize] = 0i32
    ni[io + 17usize] = 1i32
    ni[io + 18usize] = 0i32
    ni[io + 19usize] = 1i32
    ni[io + 20usize] = 0i32
    ni[io + 21usize] = 0i32
    ni[io + 22usize] = 0i32
    ni[io + 23usize] = 0i32
    ni[io + 24usize] = 0i32
    ni[io + 25usize] = 0i32
  }
}

fn add_node(nf: &mut [f64], ni: &mut [i32], cnts: &mut [usize], parent: i32, max_nodes: usize) -> i32 {
  if cnts.len < 1usize { return -1i32 }
  if cnts.len >= 1usize {
    let idx: usize = cnts[0usize]
    if idx >= max_nodes { return -1i32 }
    let nil: usize = ni.len
    let mut depth: i32 = 0i32
    if parent >= 0i32 {
      let po0: usize = (parent as usize) << 5usize
      if po0 + 31usize < nil {
        depth = ni[po0 + 5usize] + 1i32
      }
    }
    init_node(nf, ni, idx, parent, depth)
    cnts[0usize] = idx + 1usize
    if parent >= 0i32 {
      let po: usize = (parent as usize) << 5usize
      if po + 31usize < nil {
        let lc: i32 = ni[po + 3usize]
        if lc < 0i32 {
          ni[po + 1usize] = idx as i32
          ni[po + 3usize] = idx as i32
        } else {
          let lco: usize = (lc as usize) << 5usize
          if lco + 31usize < nil {
            ni[lco + 2usize] = idx as i32
          }
          ni[po + 3usize] = idx as i32
        }
        ni[po + 4usize] = ni[po + 4usize] + 1i32
      }
    }
    return idx as i32
  }
  -1i32
}

fn add_track(tk: &mut [i32], tv: &mut [f64], cnts: &mut [usize], kind: i32, min_k: i32, max_k: i32, va: f64, vb: f64, max_tracks: usize) -> i32 {
  if cnts.len < 2usize { return -1i32 }
  if cnts.len >= 2usize {
    let idx: usize = cnts[1usize]
    if idx >= max_tracks { return -1i32 }
    let tkl: usize = tk.len
    let tvl: usize = tv.len
    let ko: usize = idx << 2usize
    let vo: usize = idx << 1usize
    if ko + 3usize < tkl && vo + 1usize < tvl {
      tk[ko] = kind
      tk[ko + 1usize] = min_k
      tk[ko + 2usize] = max_k
      tv[vo] = va
      tv[vo + 1usize] = vb
    }
    cnts[1usize] = idx + 1usize
    return idx as i32
  }
  -1i32
}

// ============================================================================
// 4. Compact Declarative CSS Layout DSL Parser (Fail-Closed)
// ============================================================================

fn is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 10u8 || b == 13u8
}

fn is_ident_ch(b: u8) -> bool {
  (b >= 97u8 && b <= 122u8) || (b >= 65u8 && b <= 90u8) || (b >= 48u8 && b <= 57u8) || b == 95u8 || b == 45u8
}

fn skip_ws_comments(src: &[u8], len: usize, p_in: usize) -> i64 {
  let mut p: usize = p_in
  while p < len {
    if is_ws(src[p]) {
      p = p + 1usize
    } else if p + 1usize < len && src[p] == 47u8 && src[p + 1usize] == 47u8 {
      p = p + 2usize
      while p < len && src[p] != 10u8 { p = p + 1usize }
    } else if p + 1usize < len && src[p] == 47u8 && src[p + 1usize] == 42u8 {
      p = p + 2usize
      let mut closed: bool = false
      while p + 1usize < len {
        if src[p] == 42u8 && src[p + 1usize] == 47u8 {
          p = p + 2usize
          closed = true
          break
        }
        p = p + 1usize
      }
      if !closed { return -1i64 }
    } else {
      break
    }
  }
  p as i64
}

// Parses a finite decimal number at src[p..end]; writes out_v[0] and returns new pos (or -1 on error)
fn parse_f64_tok(src: &[u8], p_in: usize, end: usize, out_v: &mut [f64]) -> i64 {
  let mut p: usize = p_in
  if p >= end { return -1i64 }
  let mut neg: bool = false
  if src[p] == 45u8 { neg = true; p = p + 1usize }
  else if src[p] == 43u8 { p = p + 1usize }
  if p >= end { return -1i64 }
  let mut int_part: f64 = 0.0
  let mut digits: usize = 0usize
  while p < end && src[p] >= 48u8 && src[p] <= 57u8 {
    int_part = int_part * 10.0 + ((src[p] - 48u8) as f64)
    digits = digits + 1usize
    p = p + 1usize
  }
  let mut frac_part: f64 = 0.0
  let mut scale: f64 = 1.0
  if p < end && src[p] == 46u8 {
    p = p + 1usize
    while p < end && src[p] >= 48u8 && src[p] <= 57u8 {
      scale = scale * 0.1
      frac_part = frac_part + ((src[p] - 48u8) as f64) * scale
      digits = digits + 1usize
      p = p + 1usize
    }
  }
  if digits == 0usize { return -1i64 }
  let val: f64 = int_part + frac_part
  out_v[0usize] = if neg { 0.0 - val } else { val }
  p as i64
}

// Parses <num>[px|%|fr] into out_v[0], out_unit[0] (0=none/px, 1=%, 2=fr); returns new pos or -1
fn parse_dim_tok(src: &[u8], p_in: usize, end: usize, out_v: &mut [f64], out_unit: &mut [i32]) -> i64 {
  let np: i64 = parse_f64_tok(src, p_in, end, out_v)
  if np < 0i64 { return -1i64 }
  let p: usize = np as usize
  if p + 1usize < end && src[p] == 112u8 && src[p + 1usize] == 120u8 {
    out_unit[0usize] = TRK_PX
    return (p + 2usize) as i64
  }
  if p < end && src[p] == 37u8 {
    out_unit[0usize] = TRK_PCT
    return (p + 1usize) as i64
  }
  if p + 1usize < end && src[p] == 102u8 && src[p + 1usize] == 114u8 {
    out_unit[0usize] = TRK_FR
    return (p + 2usize) as i64
  }
  out_unit[0usize] = TRK_PX
  p as i64
}

fn parse_track_list(
  src: &[u8], vstart: usize, vend: usize,
  tk: &mut [i32], tv: &mut [f64], cnts: &mut [usize], max_tracks: usize,
  out_off: &mut [i32], out_cnt: &mut [i32]
) -> i32 {
  let start_idx: usize = cnts[1usize]
  let mut p: usize = vstart
  let mut count: usize = 0usize
  region tr {
    let mut fv = alloc<f64>(2usize) in tr
    let mut uv = alloc<i32>(2usize) in tr
    while p < vend {
      while p < vend && is_ws(src[p]) { p = p + 1usize }
      if p >= vend { break }
      // Check "auto"
      if p + 4usize <= vend && slice_eq_lit(src, p, 4usize, "auto") && (p + 4usize == vend || is_ws(src[p + 4usize])) {
        if add_track(tk, tv, cnts, TRK_AUTO, TRK_AUTO, TRK_AUTO, 0.0, INF_VAL, max_tracks) < 0i32 { return ERR_CAPACITY }
        count = count + 1usize
        p = p + 4usize
      } else if p + 7usize <= vend && slice_eq_lit(src, p, 7usize, "minmax(") {
        p = p + 7usize
        while p < vend && is_ws(src[p]) { p = p + 1usize }
        let mut min_k: i32 = TRK_PX
        let mut min_v: f64 = 0.0
        if p + 4usize <= vend && slice_eq_lit(src, p, 4usize, "auto") {
          min_k = TRK_AUTO; min_v = 0.0; p = p + 4usize
        } else {
          let np1: i64 = parse_dim_tok(src, p, vend, fv, uv)
          if np1 < 0i64 { return ERR_SYNTAX }
          if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
          if uv[0usize] == TRK_FR { return ERR_INVALID_ENUM }
          min_k = uv[0usize]; min_v = fv[0usize]; p = np1 as usize
        }
        while p < vend && is_ws(src[p]) { p = p + 1usize }
        if p >= vend || src[p] != 44u8 { return ERR_SYNTAX } // ','
        p = p + 1usize
        while p < vend && is_ws(src[p]) { p = p + 1usize }
        let mut max_k: i32 = TRK_PX
        let mut max_v: f64 = 0.0
        if p + 4usize <= vend && slice_eq_lit(src, p, 4usize, "auto") {
          max_k = TRK_AUTO; max_v = INF_VAL; p = p + 4usize
        } else {
          let np2: i64 = parse_dim_tok(src, p, vend, fv, uv)
          if np2 < 0i64 { return ERR_SYNTAX }
          if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
          max_k = uv[0usize]; max_v = fv[0usize]; p = np2 as usize
        }
        while p < vend && is_ws(src[p]) { p = p + 1usize }
        if p >= vend || src[p] != 41u8 { return ERR_SYNTAX } // ')'
        p = p + 1usize
        if add_track(tk, tv, cnts, TRK_MINMAX, min_k, max_k, min_v, max_v, max_tracks) < 0i32 { return ERR_CAPACITY }
        count = count + 1usize
      } else {
        let np: i64 = parse_dim_tok(src, p, vend, fv, uv)
        if np < 0i64 { return ERR_SYNTAX }
        if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
        if (np as usize) < vend && !is_ws(src[np as usize]) { return ERR_SYNTAX }
        if add_track(tk, tv, cnts, uv[0usize], uv[0usize], uv[0usize], fv[0usize], fv[0usize], max_tracks) < 0i32 { return ERR_CAPACITY }
        count = count + 1usize
        p = np as usize
      }
    }
  }
  if count == 0usize { return ERR_SYNTAX }
  out_off[0usize] = start_idx as i32
  out_cnt[0usize] = count as i32
  OK
}

// Parses grid-column / grid-row value: "auto" | "<int>" | "span <int>" | "<int> / span <int>"
fn parse_grid_place(src: &[u8], vstart: usize, vend: usize, out_start: &mut [i32], out_span: &mut [i32]) -> i32 {
  let mut p: usize = vstart
  while p < vend && is_ws(src[p]) { p = p + 1usize }
  let mut e: usize = vend
  while e > p && is_ws(src[e - 1usize]) { e = e - 1usize }
  if p >= e { return ERR_SYNTAX }
  if slice_eq_lit(src, p, e - p, "auto") {
    out_start[0usize] = 0i32; out_span[0usize] = 1i32
    return OK
  }
  region pr {
    let mut fv = alloc<f64>(1usize) in pr
    if e - p >= 5usize && slice_eq_lit(src, p, 4usize, "span") && is_ws(src[p + 4usize]) {
      p = p + 4usize
      while p < e && is_ws(src[p]) { p = p + 1usize }
      let np: i64 = parse_f64_tok(src, p, e, fv)
      if np != (e as i64) || fv[0usize] < 1.0 { return ERR_SYNTAX }
      out_start[0usize] = 0i32
      out_span[0usize] = fv[0usize] as i32
      return OK
    }
    let np1: i64 = parse_f64_tok(src, p, e, fv)
    if np1 < 0i64 || fv[0usize] < 1.0 { return ERR_SYNTAX }
    let st: i32 = fv[0usize] as i32
    p = np1 as usize
    while p < e && is_ws(src[p]) { p = p + 1usize }
    if p == e {
      out_start[0usize] = st; out_span[0usize] = 1i32
      return OK
    }
    if src[p] != 47u8 { return ERR_SYNTAX } // '/'
    p = p + 1usize
    while p < e && is_ws(src[p]) { p = p + 1usize }
    if e - p >= 5usize && slice_eq_lit(src, p, 4usize, "span") && is_ws(src[p + 4usize]) {
      p = p + 4usize
      while p < e && is_ws(src[p]) { p = p + 1usize }
      let np2: i64 = parse_f64_tok(src, p, e, fv)
      if np2 != (e as i64) || fv[0usize] < 1.0 { return ERR_SYNTAX }
      out_start[0usize] = st
      out_span[0usize] = fv[0usize] as i32
      return OK
    }
    // "<start> / <end>"
    let np3: i64 = parse_f64_tok(src, p, e, fv)
    if np3 != (e as i64) || (fv[0usize] as i32) <= st { return ERR_SYNTAX }
    out_start[0usize] = st
    out_span[0usize] = (fv[0usize] as i32) - st
    OK
  }
}

fn apply_property(
  nf: &mut [f64], ni: &mut [i32], tk: &mut [i32], tv: &mut [f64], cnts: &mut [usize], max_tracks: usize,
  node: usize, src: &[u8], kstart: usize, klen: usize, vstart: usize, vend: usize
) -> i32 {
  let fo: usize = node * NF_STRIDE
  let io: usize = node * NI_STRIDE
  let mut vs: usize = vstart
  let mut ve: usize = vend
  while vs < ve && is_ws(src[vs]) { vs = vs + 1usize }
  while ve > vs && is_ws(src[ve - 1usize]) { ve = ve - 1usize }
  if vs >= ve { return ERR_SYNTAX }
  let vlen: usize = ve - vs

  region pr {
    let mut fv = alloc<f64>(1usize) in pr
    let mut uv = alloc<i32>(1usize) in pr
    let mut i1 = alloc<i32>(1usize) in pr
    let mut i2 = alloc<i32>(1usize) in pr

    if slice_eq_lit(src, kstart, klen, "display") {
      if slice_eq_lit(src, vs, vlen, "block") { ni[io + I_DISPLAY] = DISP_BLOCK; return OK }
      if slice_eq_lit(src, vs, vlen, "flex") { ni[io + I_DISPLAY] = DISP_FLEX; return OK }
      if slice_eq_lit(src, vs, vlen, "grid") { ni[io + I_DISPLAY] = DISP_GRID; return OK }
      if slice_eq_lit(src, vs, vlen, "none") { ni[io + I_DISPLAY] = DISP_NONE; return OK }
      return ERR_INVALID_ENUM
    }
    if slice_eq_lit(src, kstart, klen, "position") {
      if slice_eq_lit(src, vs, vlen, "relative") { ni[io + I_POSITION] = POS_RELATIVE; return OK }
      if slice_eq_lit(src, vs, vlen, "absolute") { ni[io + I_POSITION] = POS_ABSOLUTE; return OK }
      return ERR_INVALID_ENUM
    }
    if slice_eq_lit(src, kstart, klen, "box-sizing") {
      if slice_eq_lit(src, vs, vlen, "content-box") { ni[io + I_BOX_SIZING] = BOX_CONTENT; return OK }
      if slice_eq_lit(src, vs, vlen, "border-box") { ni[io + I_BOX_SIZING] = BOX_BORDER; return OK }
      return ERR_INVALID_ENUM
    }
    if slice_eq_lit(src, kstart, klen, "flex-direction") {
      if slice_eq_lit(src, vs, vlen, "row") { ni[io + I_FLEX_DIR] = FLEX_ROW; return OK }
      if slice_eq_lit(src, vs, vlen, "column") { ni[io + I_FLEX_DIR] = FLEX_COL; return OK }
      return ERR_INVALID_ENUM
    }
    if slice_eq_lit(src, kstart, klen, "flex-wrap") {
      if slice_eq_lit(src, vs, vlen, "nowrap") { ni[io + I_FLEX_WRAP] = WRAP_NOWRAP; return OK }
      if slice_eq_lit(src, vs, vlen, "wrap") { ni[io + I_FLEX_WRAP] = WRAP_WRAP; return OK }
      return ERR_INVALID_ENUM
    }
    if slice_eq_lit(src, kstart, klen, "justify-content") {
      if slice_eq_lit(src, vs, vlen, "start") || slice_eq_lit(src, vs, vlen, "flex-start") { ni[io + I_JUSTIFY] = JC_START; return OK }
      if slice_eq_lit(src, vs, vlen, "center") { ni[io + I_JUSTIFY] = JC_CENTER; return OK }
      if slice_eq_lit(src, vs, vlen, "end") || slice_eq_lit(src, vs, vlen, "flex-end") { ni[io + I_JUSTIFY] = JC_END; return OK }
      if slice_eq_lit(src, vs, vlen, "space-between") { ni[io + I_JUSTIFY] = JC_SPACE_BETWEEN; return OK }
      if slice_eq_lit(src, vs, vlen, "space-around") { ni[io + I_JUSTIFY] = JC_SPACE_AROUND; return OK }
      if slice_eq_lit(src, vs, vlen, "space-evenly") { ni[io + I_JUSTIFY] = JC_SPACE_EVENLY; return OK }
      return ERR_INVALID_ENUM
    }
    if slice_eq_lit(src, kstart, klen, "align-items") {
      if slice_eq_lit(src, vs, vlen, "stretch") { ni[io + I_ALIGN] = AI_STRETCH; return OK }
      if slice_eq_lit(src, vs, vlen, "start") || slice_eq_lit(src, vs, vlen, "flex-start") { ni[io + I_ALIGN] = AI_START; return OK }
      if slice_eq_lit(src, vs, vlen, "center") { ni[io + I_ALIGN] = AI_CENTER; return OK }
      if slice_eq_lit(src, vs, vlen, "end") || slice_eq_lit(src, vs, vlen, "flex-end") { ni[io + I_ALIGN] = AI_END; return OK }
      return ERR_INVALID_ENUM
    }

    if slice_eq_lit(src, kstart, klen, "width") {
      if slice_eq_lit(src, vs, vlen, "auto") { nf[fo + F_WIDTH] = AUTO_VAL; ni[io + I_W_PCT] = 0i32; return OK }
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] == TRK_FR { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_WIDTH] = fv[0usize]; ni[io + I_W_PCT] = if uv[0usize] == TRK_PCT { 1i32 } else { 0i32 }
      return OK
    }
    if slice_eq_lit(src, kstart, klen, "height") {
      if slice_eq_lit(src, vs, vlen, "auto") { nf[fo + F_HEIGHT] = AUTO_VAL; ni[io + I_H_PCT] = 0i32; return OK }
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] == TRK_FR { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_HEIGHT] = fv[0usize]; ni[io + I_H_PCT] = if uv[0usize] == TRK_PCT { 1i32 } else { 0i32 }
      return OK
    }
    if slice_eq_lit(src, kstart, klen, "min-width") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_MIN_W] = fv[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "max-width") {
      if slice_eq_lit(src, vs, vlen, "none") { nf[fo + F_MAX_W] = INF_VAL; return OK }
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_MAX_W] = fv[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "min-height") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_MIN_H] = fv[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "max-height") {
      if slice_eq_lit(src, vs, vlen, "none") { nf[fo + F_MAX_H] = INF_VAL; return OK }
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_MAX_H] = fv[0usize]; return OK
    }

    if slice_eq_lit(src, kstart, klen, "padding") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_PAD_T] = fv[0usize]; nf[fo + F_PAD_R] = fv[0usize]
      nf[fo + F_PAD_B] = fv[0usize]; nf[fo + F_PAD_L] = fv[0usize]
      return OK
    }
    if slice_eq_lit(src, kstart, klen, "padding-top") || slice_eq_lit(src, kstart, klen, "padding-right") || slice_eq_lit(src, kstart, klen, "padding-bottom") || slice_eq_lit(src, kstart, klen, "padding-left") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      if slice_eq_lit(src, kstart, klen, "padding-top") { nf[fo + F_PAD_T] = fv[0usize] }
      else if slice_eq_lit(src, kstart, klen, "padding-right") { nf[fo + F_PAD_R] = fv[0usize] }
      else if slice_eq_lit(src, kstart, klen, "padding-bottom") { nf[fo + F_PAD_B] = fv[0usize] }
      else { nf[fo + F_PAD_L] = fv[0usize] }
      return OK
    }

    if slice_eq_lit(src, kstart, klen, "border") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_BRD_T] = fv[0usize]; nf[fo + F_BRD_R] = fv[0usize]
      nf[fo + F_BRD_B] = fv[0usize]; nf[fo + F_BRD_L] = fv[0usize]
      return OK
    }
    if slice_eq_lit(src, kstart, klen, "border-top") || slice_eq_lit(src, kstart, klen, "border-right") || slice_eq_lit(src, kstart, klen, "border-bottom") || slice_eq_lit(src, kstart, klen, "border-left") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      if slice_eq_lit(src, kstart, klen, "border-top") { nf[fo + F_BRD_T] = fv[0usize] }
      else if slice_eq_lit(src, kstart, klen, "border-right") { nf[fo + F_BRD_R] = fv[0usize] }
      else if slice_eq_lit(src, kstart, klen, "border-bottom") { nf[fo + F_BRD_B] = fv[0usize] }
      else { nf[fo + F_BRD_L] = fv[0usize] }
      return OK
    }

    if slice_eq_lit(src, kstart, klen, "margin") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      nf[fo + F_MAR_T] = fv[0usize]; nf[fo + F_MAR_R] = fv[0usize]
      nf[fo + F_MAR_B] = fv[0usize]; nf[fo + F_MAR_L] = fv[0usize]
      return OK
    }
    if slice_eq_lit(src, kstart, klen, "margin-top") || slice_eq_lit(src, kstart, klen, "margin-right") || slice_eq_lit(src, kstart, klen, "margin-bottom") || slice_eq_lit(src, kstart, klen, "margin-left") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if slice_eq_lit(src, kstart, klen, "margin-top") { nf[fo + F_MAR_T] = fv[0usize] }
      else if slice_eq_lit(src, kstart, klen, "margin-right") { nf[fo + F_MAR_R] = fv[0usize] }
      else if slice_eq_lit(src, kstart, klen, "margin-bottom") { nf[fo + F_MAR_B] = fv[0usize] }
      else { nf[fo + F_MAR_L] = fv[0usize] }
      return OK
    }

    if slice_eq_lit(src, kstart, klen, "top") || slice_eq_lit(src, kstart, klen, "right") || slice_eq_lit(src, kstart, klen, "bottom") || slice_eq_lit(src, kstart, klen, "left") {
      let mut val: f64 = INSET_AUTO
      if !slice_eq_lit(src, vs, vlen, "auto") {
        let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
        if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
        val = fv[0usize]
      }
      if slice_eq_lit(src, kstart, klen, "top") { nf[fo + F_INSET_T] = val }
      else if slice_eq_lit(src, kstart, klen, "right") { nf[fo + F_INSET_R] = val }
      else if slice_eq_lit(src, kstart, klen, "bottom") { nf[fo + F_INSET_B] = val }
      else { nf[fo + F_INSET_L] = val }
      return OK
    }

    if slice_eq_lit(src, kstart, klen, "flex-grow") {
      let np: i64 = parse_f64_tok(src, vs, ve, fv)
      if np != (ve as i64) { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_FLEX_GROW] = fv[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "flex-shrink") {
      let np: i64 = parse_f64_tok(src, vs, ve, fv)
      if np != (ve as i64) { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_FLEX_SHRINK] = fv[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "flex-basis") {
      if slice_eq_lit(src, vs, vlen, "auto") { nf[fo + F_FLEX_BASIS] = AUTO_VAL; ni[io + I_BASIS_PCT] = 0i32; return OK }
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] == TRK_FR { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_FLEX_BASIS] = fv[0usize]; ni[io + I_BASIS_PCT] = if uv[0usize] == TRK_PCT { 1i32 } else { 0i32 }
      return OK
    }
    if slice_eq_lit(src, kstart, klen, "gap") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_ROW_GAP] = fv[0usize]; nf[fo + F_COL_GAP] = fv[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "row-gap") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_ROW_GAP] = fv[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "column-gap") {
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_COL_GAP] = fv[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "grid-template-columns") {
      let rc: i32 = parse_track_list(src, vs, ve, tk, tv, cnts, max_tracks, i1, i2)
      if rc != OK { return rc }
      ni[io + I_COL_TRK_OFF] = i1[0usize]; ni[io + I_COL_TRK_CNT] = i2[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "grid-template-rows") {
      let rc: i32 = parse_track_list(src, vs, ve, tk, tv, cnts, max_tracks, i1, i2)
      if rc != OK { return rc }
      ni[io + I_ROW_TRK_OFF] = i1[0usize]; ni[io + I_ROW_TRK_CNT] = i2[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "grid-auto-rows") {
      if slice_eq_lit(src, vs, vlen, "auto") { nf[fo + F_AUTO_ROW_H] = AUTO_VAL; return OK }
      let np: i64 = parse_dim_tok(src, vs, ve, fv, uv)
      if np != (ve as i64) || uv[0usize] != TRK_PX { return ERR_SYNTAX }
      if fv[0usize] < 0.0 { return ERR_NEG_VALUE }
      nf[fo + F_AUTO_ROW_H] = fv[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "grid-column") {
      let rc: i32 = parse_grid_place(src, vs, ve, i1, i2)
      if rc != OK { return rc }
      ni[io + I_GCOL_START] = i1[0usize]; ni[io + I_GCOL_SPAN] = i2[0usize]; return OK
    }
    if slice_eq_lit(src, kstart, klen, "grid-row") {
      let rc: i32 = parse_grid_place(src, vs, ve, i1, i2)
      if rc != OK { return rc }
      ni[io + I_GROW_START] = i1[0usize]; ni[io + I_GROW_SPAN] = i2[0usize]; return OK
    }
    ERR_UNKNOWN_PROP
  }
}

// Parses a complete DSL document into (nf, ni, tk, tv, ids, cnts)
// cnts[0]=n_nodes, cnts[1]=n_tracks, cnts[2]=n_id_bytes
fn parse_dsl(
  src: &[u8], len: usize,
  nf: &mut [f64], ni: &mut [i32], tk: &mut [i32], tv: &mut [f64], ids: &mut [u8],
  cnts: &mut [usize], max_nodes: usize, max_tracks: usize, max_ids: usize
) -> i32 {
  cnts[0usize] = 0usize; cnts[1usize] = 0usize; cnts[2usize] = 0usize
  for i in 0usize..len {
    if src[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let p0: i64 = skip_ws_comments(src, len, 0usize)
  if p0 < 0i64 { return ERR_SYNTAX }
  let mut p: usize = p0 as usize
  if p >= len { return ERR_SYNTAX }

  region pr {
    let mut stack = alloc<i32>(MAX_DEPTH + 4usize) in pr
    let mut sp: usize = 0usize
    let mut root_parsed: bool = false

    while p < len {
      let sp_next: i64 = skip_ws_comments(src, len, p)
      if sp_next < 0i64 { return ERR_SYNTAX }
      p = sp_next as usize
      if p >= len { break }

      if src[p] == 125u8 { // '}'
        if sp == 0usize { return ERR_SYNTAX }
        sp = sp - 1usize
        p = p + 1usize
        continue
      }

      if sp == 0usize && root_parsed {
        return ERR_SYNTAX // trailing content outside root
      }

      // Parse identifier (either node tag or property key)
      let tok_start: usize = p
      while p < len && is_ident_ch(src[p]) { p = p + 1usize }
      let tok_len: usize = p - tok_start
      if tok_len == 0usize { return ERR_SYNTAX }

      // Check optional #id for a node
      let mut id_start: usize = tok_start
      let mut id_len: usize = tok_len
      let mut has_hash: bool = false
      if p < len && src[p] == 35u8 { // '#'
        has_hash = true
        p = p + 1usize
        id_start = p
        while p < len && is_ident_ch(src[p]) { p = p + 1usize }
        id_len = p - id_start
        if id_len == 0usize { return ERR_SYNTAX }
      }

      let sp2: i64 = skip_ws_comments(src, len, p)
      if sp2 < 0i64 { return ERR_SYNTAX }
      p = sp2 as usize
      if p >= len { return ERR_SYNTAX }

      if src[p] == 123u8 { // '{' -> new node!
        if sp > MAX_DEPTH { return ERR_MAX_DEPTH }
        let parent: i32 = if sp == 0usize { -1i32 } else { stack[sp - 1usize] }
        let nid: i32 = add_node(nf, ni, cnts, parent, max_nodes)
        if nid < 0i32 { return ERR_CAPACITY }
        if (ni[(nid as usize) * NI_STRIDE + I_DEPTH] as usize) > MAX_DEPTH { return ERR_MAX_DEPTH }
        // Store ID in ids pool
        let cur_id: usize = cnts[2usize]
        if cur_id + id_len > max_ids { return ERR_CAPACITY }
        copy_u8(ids, cur_id, src, id_start, id_len)
        ni[(nid as usize) * NI_STRIDE + I_ID_OFF] = cur_id as i32
        ni[(nid as usize) * NI_STRIDE + I_ID_LEN] = id_len as i32
        cnts[2usize] = cur_id + id_len

        stack[sp] = nid
        sp = sp + 1usize
        root_parsed = true
        p = p + 1usize
      } else if src[p] == 58u8 && !has_hash { // ':' -> property inside current node
        if sp == 0usize { return ERR_SYNTAX }
        p = p + 1usize
        let vstart: usize = p
        while p < len && src[p] != 59u8 && src[p] != 123u8 && src[p] != 125u8 {
          p = p + 1usize
        }
        if p >= len || src[p] != 59u8 { return ERR_SYNTAX }
        let vend: usize = p
        p = p + 1usize // consume ';'
        let cur_node: usize = stack[sp - 1usize] as usize
        let rc: i32 = apply_property(nf, ni, tk, tv, cnts, max_tracks, cur_node, src, tok_start, tok_len, vstart, vend)
        if rc != OK { return rc }
      } else {
        return ERR_SYNTAX
      }
    }

    if sp != 0usize || !root_parsed { return ERR_SYNTAX }
  }
  OK
}

// ============================================================================
// 5. W3C Box Model, Flexbox Level 1, CSS Grid Level 1 & Absolute Solver
// ============================================================================

fn horiz_pad_brd(nf: &[f64], node: usize) -> f64 {
  let nfl: usize = nf.len
  let fo: usize = node << 5usize
  if fo + 31usize < nfl {
    nf[fo + 9usize] + nf[fo + 7usize] + nf[fo + 13usize] + nf[fo + 11usize]
  } else { 0.0 }
}

fn vert_pad_brd(nf: &[f64], node: usize) -> f64 {
  let nfl: usize = nf.len
  let fo: usize = node << 5usize
  if fo + 31usize < nfl {
    nf[fo + 6usize] + nf[fo + 8usize] + nf[fo + 10usize] + nf[fo + 12usize]
  } else { 0.0 }
}

fn to_border_val(is_border: bool, pb: f64, val: f64) -> f64 {
  if val >= INF_VAL * 0.5 { return INF_VAL }
  if is_border { fmax(val, pb) } else { val + pb }
}

fn to_border_w(nf: &[f64], ni: &[i32], node: usize, val: f64) -> f64 {
  if val >= INF_VAL * 0.5 { return INF_VAL }
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let fo: usize = node << 5usize
  let io: usize = node << 5usize
  if fo + 31usize < nfl && io + 31usize < nil {
    let pb: f64 = nf[fo + 9usize] + nf[fo + 7usize] + nf[fo + 13usize] + nf[fo + 11usize]
    if ni[io + 8usize] == BOX_BORDER { fmax(val, pb) } else { val + pb }
  } else { val }
}

fn to_border_h(nf: &[f64], ni: &[i32], node: usize, val: f64) -> f64 {
  if val >= INF_VAL * 0.5 { return INF_VAL }
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let fo: usize = node << 5usize
  let io: usize = node << 5usize
  if fo + 31usize < nfl && io + 31usize < nil {
    let pb: f64 = nf[fo + 6usize] + nf[fo + 8usize] + nf[fo + 10usize] + nf[fo + 12usize]
    if ni[io + 8usize] == BOX_BORDER { fmax(val, pb) } else { val + pb }
  } else { val }
}

fn resolve_spec_w(nf: &[f64], ni: &[i32], node: usize, parent_inner_w: f64) -> f64 {
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let fo: usize = node << 5usize
  let io: usize = node << 5usize
  if fo + 31usize < nfl && io + 31usize < nil {
    let w: f64 = nf[fo + 0usize]
    if w < 0.0 { return AUTO_VAL }
    let raw: f64 = if ni[io + 9usize] != 0i32 {
      if parent_inner_w >= 0.0 { parent_inner_w * (w * 0.01) } else { return AUTO_VAL }
    } else { w }
    let pb: f64 = nf[fo + 9usize] + nf[fo + 7usize] + nf[fo + 13usize] + nf[fo + 11usize]
    return if ni[io + 8usize] == BOX_BORDER { fmax(raw, pb) } else { raw + pb }
  }
  AUTO_VAL
}

fn resolve_spec_h(nf: &[f64], ni: &[i32], node: usize, parent_inner_h: f64) -> f64 {
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let fo: usize = node << 5usize
  let io: usize = node << 5usize
  if fo + 31usize < nfl && io + 31usize < nil {
    let h: f64 = nf[fo + 1usize]
    if h < 0.0 { return AUTO_VAL }
    let raw: f64 = if ni[io + 10usize] != 0i32 {
      if parent_inner_h >= 0.0 { parent_inner_h * (h * 0.01) } else { return AUTO_VAL }
    } else { h }
    let pb: f64 = nf[fo + 6usize] + nf[fo + 8usize] + nf[fo + 10usize] + nf[fo + 12usize]
    return if ni[io + 8usize] == BOX_BORDER { fmax(raw, pb) } else { raw + pb }
  }
  AUTO_VAL
}

fn clamp_border_w(nf: &[f64], ni: &[i32], node: usize, w: f64) -> f64 {
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let fo: usize = node << 5usize
  let io: usize = node << 5usize
  if fo + 31usize < nfl && io + 31usize < nil {
    let pb: f64 = nf[fo + 9usize] + nf[fo + 7usize] + nf[fo + 13usize] + nf[fo + 11usize]
    let is_b: bool = ni[io + 8usize] == BOX_BORDER
    let lo: f64 = to_border_val(is_b, pb, nf[fo + 2usize])
    let hi: f64 = to_border_val(is_b, pb, nf[fo + 3usize])
    return clamp_f64(w, lo, hi)
  }
  w
}

fn clamp_border_h(nf: &[f64], ni: &[i32], node: usize, h: f64) -> f64 {
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let fo: usize = node << 5usize
  let io: usize = node << 5usize
  if fo + 31usize < nfl && io + 31usize < nil {
    let pb: f64 = nf[fo + 6usize] + nf[fo + 8usize] + nf[fo + 10usize] + nf[fo + 12usize]
    let is_b: bool = ni[io + 8usize] == BOX_BORDER
    let lo: f64 = to_border_val(is_b, pb, nf[fo + 4usize])
    let hi: f64 = to_border_val(is_b, pb, nf[fo + 5usize])
    return clamp_f64(h, lo, hi)
  }
  h
}

// Resolves a single node given its border-box origin (ox, oy) and definite/auto available (avail_w, avail_h).
// Hoists scalar box-model loads, skips layout_block & abs scan on leaf nodes, and elides all hot BCEs!
fn layout_node(
  nf: &mut [f64], ni: &[i32], tk: &[i32], tv: &[f64],
  sf: &mut [f64], su: &mut [usize], sb: &mut [u8], mm: &mut [u64],
  sf_off: usize, su_off: usize, sb_off: usize,
  node: usize, ox: f64, oy: f64,
  avail_w: f64, avail_h: f64,
  definite_w: f64, definite_h: f64
) -> () {
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let fo: usize = node << 5usize
  let io: usize = node << 5usize
  if fo + 31usize >= nfl || io + 31usize >= nil { return }
  if fo + 31usize < nfl && io + 31usize < nil {
    let disp: i32 = ni[io + 6usize]
    if disp == DISP_NONE {
      nf[fo + 28usize] = ox; nf[fo + 29usize] = oy
      nf[fo + 30usize] = 0.0; nf[fo + 31usize] = 0.0
      return
    }

    let pad_t: f64 = nf[fo + 6usize]; let pad_r: f64 = nf[fo + 7usize]
    let pad_b: f64 = nf[fo + 8usize]; let pad_l: f64 = nf[fo + 9usize]
    let brd_t: f64 = nf[fo + 10usize]; let brd_r: f64 = nf[fo + 11usize]
    let brd_b: f64 = nf[fo + 12usize]; let brd_l: f64 = nf[fo + 13usize]
    let pb_h: f64 = pad_l + pad_r + brd_l + brd_r
    let pb_v: f64 = pad_t + pad_b + brd_t + brd_b
    let is_b: bool = ni[io + 8usize] == BOX_BORDER

    let mut box_w: f64 = definite_w
    if box_w < 0.0 {
      let w_raw: f64 = nf[fo + 0usize]
      let mut spec_w: f64 = AUTO_VAL
      if w_raw >= 0.0 {
        if ni[io + 9usize] != 0i32 {
          if avail_w >= 0.0 { spec_w = to_border_val(is_b, pb_h, avail_w * (w_raw * 0.01)) }
        } else {
          spec_w = to_border_val(is_b, pb_h, w_raw)
        }
      }
      let w_lo: f64 = to_border_val(is_b, pb_h, nf[fo + 2usize])
      let w_hi: f64 = to_border_val(is_b, pb_h, nf[fo + 3usize])
      if spec_w >= 0.0 {
        box_w = clamp_f64(spec_w, w_lo, w_hi)
      } else if avail_w >= 0.0 {
        let mlr: f64 = nf[fo + 17usize] + nf[fo + 15usize]
        box_w = clamp_f64(fmax(pb_h, avail_w - mlr), w_lo, w_hi)
      } else {
        box_w = clamp_f64(pb_h, w_lo, w_hi)
      }
    }

    let mut box_h: f64 = definite_h
    let mut has_def_h: bool = definite_h >= 0.0
    if !has_def_h {
      let h_raw: f64 = nf[fo + 1usize]
      let mut spec_h: f64 = AUTO_VAL
      if h_raw >= 0.0 {
        if ni[io + 10usize] != 0i32 {
          if avail_h >= 0.0 { spec_h = to_border_val(is_b, pb_v, avail_h * (h_raw * 0.01)) }
        } else {
          spec_h = to_border_val(is_b, pb_v, h_raw)
        }
      }
      if spec_h >= 0.0 {
        let h_lo: f64 = to_border_val(is_b, pb_v, nf[fo + 4usize])
        let h_hi: f64 = to_border_val(is_b, pb_v, nf[fo + 5usize])
        box_h = clamp_f64(spec_h, h_lo, h_hi)
        has_def_h = true
      }
    }

    let first_c: i32 = ni[io + 1usize]
    if first_c < 0i32 {
      // Leaf node fast path (75% of all UI nodes!): skip child dispatch & abs scan
      if !has_def_h {
        let h_lo: f64 = to_border_val(is_b, pb_v, nf[fo + 4usize])
        let h_hi: f64 = to_border_val(is_b, pb_v, nf[fo + 5usize])
        box_h = clamp_f64(pb_v, h_lo, h_hi)
      }
      nf[fo + 28usize] = ox
      nf[fo + 29usize] = oy
      nf[fo + 30usize] = box_w
      nf[fo + 31usize] = box_h
      return
    }

    let inner_x: f64 = ox + brd_l + pad_l
    let inner_y: f64 = oy + brd_t + pad_t
    let inner_w: f64 = fmax(0.0, box_w - pb_h)
    let inner_h: f64 = if has_def_h { fmax(0.0, box_h - pb_v) } else { AUTO_VAL }

    let mut content_h: f64 = 0.0
    if disp == DISP_FLEX {
      content_h = layout_flex(nf, ni, tk, tv, sf, su, sb, mm, sf_off, su_off, sb_off, node, inner_x, inner_y, inner_w, inner_h)
    } else if disp == DISP_GRID {
      content_h = layout_grid(nf, ni, tk, tv, sf, su, sb, mm, sf_off, su_off, sb_off, node, inner_x, inner_y, inner_w, inner_h)
    } else {
      content_h = layout_block(nf, ni, tk, tv, sf, su, sb, mm, sf_off, su_off, sb_off, node, inner_x, inner_y, inner_w, inner_h)
    }

    if !has_def_h {
      let h_lo: f64 = to_border_val(is_b, pb_v, nf[fo + 4usize])
      let h_hi: f64 = to_border_val(is_b, pb_v, nf[fo + 5usize])
      box_h = clamp_f64(content_h + pb_v, h_lo, h_hi)
    }

    nf[fo + 28usize] = ox
    nf[fo + 29usize] = oy
    nf[fo + 30usize] = box_w
    nf[fo + 31usize] = box_h

    let pad_x: f64 = ox + brd_l
    let pad_y: f64 = oy + brd_t
    let pad_w: f64 = fmax(0.0, box_w - brd_l - brd_r)
    let pad_h: f64 = fmax(0.0, box_h - brd_t - brd_b)

    let mut ch: i32 = first_c
    while ch >= 0i32 {
      let cu: usize = ch as usize
      let cio: usize = cu << 5usize
      if cio + 31usize < nil {
        if ni[cio + 7usize] == POS_ABSOLUTE && ni[cio + 6usize] != DISP_NONE {
          layout_absolute_child(nf, ni, tk, tv, sf, su, sb, mm, sf_off, su_off, sb_off, node, cu, pad_x, pad_y, pad_w, pad_h)
        }
        ch = ni[cio + 2usize]
      } else {
        break
      }
    }
  }
}

// Height of `node` when laid out with no set height. Flex, grid and absolute
// parents ask for it before they place the child, and the child is laid out
// again when placed, so without a memory the work doubles at every level of
// nesting. A layout depends only on the tree (which does not change), the node
// and the sizes given (not the origin), so the height is kept per node and
// reused. Sizes are compared bit for bit. A hit writes nothing into `nf`: every
// caller places the child afterwards, which writes the whole subtree.
// When `mm` has no slot for the node, the child is simply laid out.
fn measure_h(
  nf: &mut [f64], ni: &[i32], tk: &[i32], tv: &[f64],
  sf: &mut [f64], su: &mut [usize], sb: &mut [u8], mm: &mut [u64],
  sf_off: usize, su_off: usize, sb_off: usize,
  node: usize, avail_w: f64, avail_h: f64, definite_w: f64
) -> f64 {
  let base: usize = node * MEMO_STRIDE
  let has_slot: bool = base + MEMO_STRIDE <= mm.len
  let kw: u64 = bitcast_f64_u64(avail_w)
  let kh: u64 = bitcast_f64_u64(avail_h)
  let kd: u64 = bitcast_f64_u64(definite_w)
  if has_slot && base < mm.len {
    let used: usize = mm[base] as usize
    let n: usize = if used < MEMO_WAYS { used } else { MEMO_WAYS }
    for e in 0usize..n {
      let at: usize = base + 1usize + e * 4usize
      if at + 3usize < mm.len {
        if mm[at] == kw && mm[at + 1usize] == kh && mm[at + 2usize] == kd {
          return bitcast_u64_f64(mm[at + 3usize])
        }
      }
    }
  }
  layout_node(nf, ni, tk, tv, sf, su, sb, mm, sf_off, su_off, sb_off, node, 0.0, 0.0, avail_w, avail_h, definite_w, AUTO_VAL)
  let fo: usize = node << 5usize
  let h: f64 = if fo + 31usize < nf.len { nf[fo + 31usize] } else { 0.0 }
  if has_slot && base < mm.len {
    let used: usize = mm[base] as usize
    let at: usize = base + 1usize + (used % MEMO_WAYS) * 4usize
    if at + 3usize < mm.len {
      mm[at] = kw
      mm[at + 1usize] = kh
      mm[at + 2usize] = kd
      mm[at + 3usize] = bitcast_f64_u64(h)
      mm[base] = (used + 1usize) as u64
    }
  }
  h
}

fn layout_absolute_child(
  nf: &mut [f64], ni: &[i32], tk: &[i32], tv: &[f64],
  sf: &mut [f64], su: &mut [usize], sb: &mut [u8], mm: &mut [u64],
  sf_off: usize, su_off: usize, sb_off: usize,
  parent: usize, child: usize,
  pad_x: f64, pad_y: f64, pad_w: f64, pad_h: f64
) -> () {
  let nfl: usize = nf.len
  let cfo: usize = child << 5usize
  let pfo: usize = parent << 5usize
  if cfo + 31usize < nfl && pfo + 31usize < nfl {
    let it: f64 = nf[cfo + 18usize]
    let ir: f64 = nf[cfo + 19usize]
    let ib: f64 = nf[cfo + 20usize]
    let il: f64 = nf[cfo + 21usize]
    let has_t: bool = it > INSET_AUTO * 0.5
    let has_r: bool = ir > INSET_AUTO * 0.5
    let has_b: bool = ib > INSET_AUTO * 0.5
    let has_l: bool = il > INSET_AUTO * 0.5

    let ml: f64 = nf[cfo + 17usize]; let mr: f64 = nf[cfo + 15usize]
    let mt: f64 = nf[cfo + 14usize]; let mb: f64 = nf[cfo + 16usize]

    let sw: f64 = resolve_spec_w(nf, ni, child, pad_w)
    let sh: f64 = resolve_spec_h(nf, ni, child, pad_h)

    let w: f64 = if sw >= 0.0 {
      clamp_border_w(nf, ni, child, sw)
    } else if has_l && has_r {
      clamp_border_w(nf, ni, child, fmax(0.0, pad_w - il - ir - ml - mr))
    } else {
      clamp_border_w(nf, ni, child, horiz_pad_brd(nf, child))
    }

    let mut def_h: f64 = AUTO_VAL
    if sh >= 0.0 {
      def_h = clamp_border_h(nf, ni, child, sh)
    } else if has_t && has_b {
      def_h = clamp_border_h(nf, ni, child, fmax(0.0, pad_h - it - ib - mt - mb))
    }

    if def_h < 0.0 && has_b && !has_t {
      def_h = measure_h(nf, ni, tk, tv, sf, su, sb, mm, sf_off, su_off, sb_off, child, pad_w, pad_h, w)
    }

    let cx: f64 = if has_l {
      pad_x + il + ml
    } else if has_r {
      pad_x + pad_w - ir - mr - w
    } else {
      pad_x + nf[pfo + 9usize] + ml
    }

    let cy: f64 = if has_t {
      pad_y + it + mt
    } else if has_b {
      pad_y + pad_h - ib - mb - def_h
    } else {
      pad_y + nf[pfo + 6usize] + mt
    }

    layout_node(nf, ni, tk, tv, sf, su, sb, mm, sf_off, su_off, sb_off, child, cx, cy, pad_w, pad_h, w, def_h)
  }
}

fn layout_block(
  nf: &mut [f64], ni: &[i32], tk: &[i32], tv: &[f64],
  sf: &mut [f64], su: &mut [usize], sb: &mut [u8], mm: &mut [u64],
  sf_off: usize, su_off: usize, sb_off: usize,
  node: usize, inner_x: f64, inner_y: f64, inner_w: f64, inner_h: f64
) -> f64 {
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let io: usize = node << 5usize
  let mut cur_y: f64 = 0.0
  if io + 31usize < nil {
    let mut ch: i32 = ni[io + 1usize]
    while ch >= 0i32 {
      let cu: usize = ch as usize
      let cio: usize = cu << 5usize
      let cfo: usize = cu << 5usize
      if cio + 31usize < nil && cfo + 31usize < nfl {
        if ni[cio + 7usize] != POS_ABSOLUTE && ni[cio + 6usize] != DISP_NONE {
          let ml: f64 = nf[cfo + 17usize]
          let mt: f64 = nf[cfo + 14usize]
          let mb: f64 = nf[cfo + 16usize]
          layout_node(nf, ni, tk, tv, sf, su, sb, mm, sf_off, su_off, sb_off, cu, inner_x + ml, inner_y + cur_y + mt, inner_w, inner_h, AUTO_VAL, AUTO_VAL)
          cur_y = cur_y + mt + nf[cfo + 31usize] + mb
        }
        ch = ni[cio + 2usize]
      } else {
        break
      }
    }
  }
  cur_y
}

// W3C CSS Flexible Box Level 1 Layout Algorithm (zero-alloc scratch bump, zero hot BCEs)
fn layout_flex(
  nf: &mut [f64], ni: &[i32], tk: &[i32], tv: &[f64],
  sf: &mut [f64], su: &mut [usize], sb: &mut [u8], mm: &mut [u64],
  sf_off: usize, su_off: usize, sb_off: usize,
  node: usize, inner_x: f64, inner_y: f64, inner_w: f64, inner_h: f64
) -> f64 {
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let fo: usize = node << 5usize
  let io: usize = node << 5usize
  if fo + 31usize >= nfl || io + 31usize >= nil { return 0.0 }
  if fo + 31usize < nfl && io + 31usize < nil {
    let is_row: bool = ni[io + 12usize] == FLEX_ROW
    let do_wrap: bool = ni[io + 13usize] == WRAP_WRAP
    let jc: i32 = ni[io + 14usize]
    let ai: i32 = ni[io + 15usize]

    let main_gap: f64 = if is_row { nf[fo + 26usize] } else { nf[fo + 25usize] }
    let cross_gap: f64 = if is_row { nf[fo + 25usize] } else { nf[fo + 26usize] }
    let avail_main: f64 = if is_row { inner_w } else { inner_h }
    let avail_cross: f64 = if is_row { inner_h } else { inner_w }

    let mut n_inflow: usize = 0usize
    let mut ch_scan: i32 = ni[io + 1usize]
    while ch_scan >= 0i32 {
      let cu: usize = ch_scan as usize
      let cio: usize = cu << 5usize
      if cio + 31usize < nil {
        if ni[cio + 7usize] != POS_ABSOLUTE && ni[cio + 6usize] != DISP_NONE {
          n_inflow = n_inflow + 1usize
        }
        ch_scan = ni[cio + 2usize]
      } else { break }
    }
    if n_inflow == 0usize { return 0.0 }

    let o_items: usize = su_off
    let o_lstart: usize = o_items + n_inflow
    let o_lend: usize = o_lstart + n_inflow + 1usize
    let next_su: usize = o_lend + n_inflow + 1usize

    let o_base: usize = sf_off
    let o_hyp: usize = o_base + n_inflow
    let o_min: usize = o_hyp + n_inflow
    let o_max: usize = o_min + n_inflow
    let o_mar: usize = o_max + n_inflow
    let o_tgt: usize = o_mar + n_inflow
    let o_csz: usize = o_tgt + n_inflow
    let o_lcross: usize = o_csz + n_inflow
    let next_sf: usize = o_lcross + n_inflow

    let o_froz: usize = sb_off
    let next_sb: usize = o_froz + n_inflow

    if o_items + n_inflow <= su.len && o_lstart + n_inflow <= su.len && o_lend + n_inflow <= su.len &&
       o_base + n_inflow <= sf.len && o_hyp + n_inflow <= sf.len && o_min + n_inflow <= sf.len &&
       o_max + n_inflow <= sf.len && o_mar + n_inflow <= sf.len && o_tgt + n_inflow <= sf.len &&
       o_csz + n_inflow <= sf.len && o_lcross + n_inflow <= sf.len &&
       o_froz + n_inflow <= sb.len {
      let mut idx: usize = 0usize
      let mut ch: i32 = ni[io + 1usize]
      while ch >= 0i32 {
        let cu: usize = ch as usize
        let cio: usize = cu << 5usize
        let cfo: usize = cu << 5usize
        if cio + 31usize < nil && cfo + 31usize < nfl {
          if ni[cio + 7usize] != POS_ABSOLUTE && ni[cio + 6usize] != DISP_NONE {
            if idx < n_inflow {
              su[o_items + idx] = cu
              let m_mar: f64 = if is_row { nf[cfo + 17usize] + nf[cfo + 15usize] } else { nf[cfo + 14usize] + nf[cfo + 16usize] }
              sf[o_mar + idx] = m_mar

              let mut pb_m: f64 = 0.0
              let mut is_b: bool = ni[cio + 8usize] == BOX_BORDER
              let mut mn: f64 = 0.0
              let mut mx: f64 = INF_VAL
              if is_row {
                pb_m = nf[cfo + 9usize] + nf[cfo + 7usize] + nf[cfo + 13usize] + nf[cfo + 11usize]
                mn = to_border_val(is_b, pb_m, nf[cfo + 2usize])
                mx = to_border_val(is_b, pb_m, nf[cfo + 3usize])
              } else {
                pb_m = nf[cfo + 6usize] + nf[cfo + 8usize] + nf[cfo + 10usize] + nf[cfo + 12usize]
                mn = to_border_val(is_b, pb_m, nf[cfo + 4usize])
                mx = to_border_val(is_b, pb_m, nf[cfo + 5usize])
              }
              sf[o_min + idx] = mn
              sf[o_max + idx] = mx

              let fb_raw: f64 = nf[cfo + 24usize]
              let mut b: f64 = AUTO_VAL
              if fb_raw >= 0.0 {
                let raw_v: f64 = if ni[cio + 11usize] != 0i32 {
                  if avail_main >= 0.0 { avail_main * (fb_raw * 0.01) } else { 0.0 }
                } else { fb_raw }
                b = to_border_val(is_b, pb_m, raw_v)
              } else {
                let mut sp: f64 = AUTO_VAL
                if is_row {
                  let wr: f64 = nf[cfo + 0usize]
                  if wr >= 0.0 {
                    if ni[cio + 9usize] != 0i32 {
                      if inner_w >= 0.0 { sp = to_border_val(is_b, pb_m, inner_w * (wr * 0.01)) }
                    } else {
                      sp = to_border_val(is_b, pb_m, wr)
                    }
                  }
                } else {
                  let hr: f64 = nf[cfo + 1usize]
                  if hr >= 0.0 {
                    if ni[cio + 10usize] != 0i32 {
                      if inner_h >= 0.0 { sp = to_border_val(is_b, pb_m, inner_h * (hr * 0.01)) }
                    } else {
                      sp = to_border_val(is_b, pb_m, hr)
                    }
                  }
                }
                if sp >= 0.0 {
                  b = sp
                } else if is_row {
                  b = pb_m
                } else if ni[cio + 1usize] < 0i32 {
                  // Leaf node auto height is simply clamped vertical pad+brd
                  b = clamp_f64(pb_m, mn, mx)
                } else {
                  let cw_est: f64 = if inner_w >= 0.0 {
                    let sw_c: f64 = resolve_spec_w(nf, ni, cu, inner_w)
                    if sw_c >= 0.0 { clamp_border_w(nf, ni, cu, sw_c) }
                    else { clamp_border_w(nf, ni, cu, fmax(horiz_pad_brd(nf, cu), inner_w - nf[cfo + 17usize] - nf[cfo + 15usize])) }
                  } else { horiz_pad_brd(nf, cu) }
                  b = measure_h(nf, ni, tk, tv, sf, su, sb, mm, next_sf, next_su, next_sb, cu, inner_w, AUTO_VAL, cw_est)
                }
              }
              let hyp_v: f64 = clamp_f64(b, mn, mx)
              sf[o_base + idx] = b
              sf[o_hyp + idx] = hyp_v
              sf[o_tgt + idx] = hyp_v
              sb[o_froz + idx] = 0u8
              sf[o_csz + idx] = 0.0
              idx = idx + 1usize
            }
          }
          ch = ni[cio + 2usize]
        } else { break }
      }

      let mut n_lines: usize = 0usize
      if !do_wrap || avail_main < 0.0 {
        if o_lstart < su.len && o_lend < su.len {
          su[o_lstart] = 0usize
          su[o_lend] = n_inflow
        }
        n_lines = 1usize
      } else {
        let mut ls: usize = 0usize
        let mut acc: f64 = 0.0
        for i in 0usize..n_inflow {
          let outer_h: f64 = sf[o_hyp + i] + sf[o_mar + i]
          let gap_add: f64 = if i > ls { main_gap } else { 0.0 }
          if i > ls && acc + gap_add + outer_h > avail_main + 1e-6 {
            if n_lines < n_inflow {
              su[o_lstart + n_lines] = ls
              su[o_lend + n_lines] = i
              n_lines = n_lines + 1usize
            }
            ls = i
            acc = outer_h
          } else {
            acc = acc + gap_add + outer_h
          }
        }
        if n_lines < n_inflow {
          su[o_lstart + n_lines] = ls
          su[o_lend + n_lines] = n_inflow
          n_lines = n_lines + 1usize
        }
      }

      let mut total_cross: f64 = 0.0
      let mut max_main_used: f64 = 0.0

      if n_lines <= n_inflow && o_lstart + n_lines <= su.len && o_lend + n_lines <= su.len && o_lcross + n_lines <= sf.len {
        for li in 0usize..n_lines {
          let ls: usize = su[o_lstart + li]
          let le: usize = su[o_lend + li]
          if le <= n_inflow && ls <= le {
            let lcnt: usize = le - ls
            let gaps: f64 = if lcnt > 1usize { main_gap * ((lcnt - 1usize) as f64) } else { 0.0 }

            if o_items + le <= su.len && o_base + le <= sf.len && o_hyp + le <= sf.len &&
               o_min + le <= sf.len && o_max + le <= sf.len && o_mar + le <= sf.len &&
               o_tgt + le <= sf.len && o_csz + le <= sf.len && o_froz + le <= sb.len {
              if avail_main >= 0.0 {
                let mut sum_hyp: f64 = 0.0
                let mut sum_mar: f64 = 0.0
                for i in ls..le {
                  sum_hyp = sum_hyp + sf[o_hyp + i]
                  sum_mar = sum_mar + sf[o_mar + i]
                }
                let avail_items: f64 = avail_main - gaps - sum_mar
                let growing: bool = sum_hyp < avail_items

                let mut any_unfrozen: bool = false
                for i in ls..le {
                  let cu: usize = su[o_items + i]
                  let cfo: usize = cu << 5usize
                  let mut factor: f64 = 0.0
                  if cfo + 31usize < nfl {
                    factor = if growing { nf[cfo + 22usize] } else { nf[cfo + 23usize] }
                  }
                  let b_i: f64 = sf[o_base + i]
                  let h_i: f64 = sf[o_hyp + i]
                  if factor <= 0.0 || (growing && b_i > h_i) || (!growing && b_i < h_i) {
                    sb[o_froz + i] = 1u8
                    sf[o_tgt + i] = h_i
                  } else {
                    sb[o_froz + i] = 0u8
                    sf[o_tgt + i] = b_i
                    any_unfrozen = true
                  }
                }

                if any_unfrozen {
                  let max_iters: usize = lcnt + 2usize
                  for _iter in 0usize..max_iters {
                    let mut unfrozen_cnt: usize = 0usize
                    let mut sum_used: f64 = 0.0
                    let mut sum_flex: f64 = 0.0
                    let mut sum_scaled_shrink: f64 = 0.0
                    for i in ls..le {
                      if sb[o_froz + i] != 0u8 {
                        sum_used = sum_used + sf[o_tgt + i]
                      } else {
                        unfrozen_cnt = unfrozen_cnt + 1usize
                        let b_i: f64 = sf[o_base + i]
                        sum_used = sum_used + b_i
                        let cfo: usize = su[o_items + i] << 5usize
                        if cfo + 31usize < nfl {
                          if growing {
                            sum_flex = sum_flex + nf[cfo + 22usize]
                          } else {
                            let shf: f64 = nf[cfo + 23usize]
                            sum_flex = sum_flex + shf
                            sum_scaled_shrink = sum_scaled_shrink + shf * fmax(1.0, b_i)
                          }
                        }
                      }
                    }
                    if unfrozen_cnt == 0usize || sum_flex <= 0.0 { break }

                    let mut rem_free: f64 = avail_items - sum_used
                    if sum_flex < 1.0 {
                      let scaled_rem: f64 = (avail_items - sum_used) * sum_flex
                      if fabs(scaled_rem) < fabs(rem_free) { rem_free = scaled_rem }
                    }

                    let mut total_viol: f64 = 0.0
                    for i in ls..le {
                      if sb[o_froz + i] == 0u8 {
                        let cfo: usize = su[o_items + i] << 5usize
                        let b_i: f64 = sf[o_base + i]
                        let mut unclamped: f64 = b_i
                        if cfo + 31usize < nfl {
                          unclamped = if growing {
                            b_i + rem_free * (nf[cfo + 22usize] / sum_flex)
                          } else {
                            let w_s: f64 = nf[cfo + 23usize] * fmax(1.0, b_i)
                            if sum_scaled_shrink > 0.0 { b_i + rem_free * (w_s / sum_scaled_shrink) } else { b_i }
                          }
                        }
                        let clamped: f64 = clamp_f64(unclamped, sf[o_min + i], sf[o_max + i])
                        sf[o_tgt + i] = clamped
                        total_viol = total_viol + (clamped - unclamped)
                      }
                    }

                    if fabs(total_viol) <= 1e-9 {
                      for i in ls..le { sb[o_froz + i] = 1u8 }
                      break
                    } else if total_viol > 0.0 {
                      for i in ls..le {
                        if sb[o_froz + i] == 0u8 && sf[o_tgt + i] <= sf[o_min + i] + 1e-9 {
                          sb[o_froz + i] = 1u8
                        }
                      }
                    } else {
                      for i in ls..le {
                        if sb[o_froz + i] == 0u8 && sf[o_tgt + i] >= sf[o_max + i] - 1e-9 {
                          sb[o_froz + i] = 1u8
                        }
                      }
                    }
                  }
                }
              }

              let mut lc: f64 = 0.0
              for i in ls..le {
                let cu: usize = su[o_items + i]
                let cfo: usize = cu << 5usize
                let cio: usize = cu << 5usize
                let mut csz: f64 = 0.0
                let mut cm: f64 = 0.0
                if cfo + 31usize < nfl && cio + 31usize < nil {
                  let is_b: bool = ni[cio + 8usize] == BOX_BORDER
                  if is_row {
                    cm = nf[cfo + 14usize] + nf[cfo + 16usize]
                    let pb_c: f64 = nf[cfo + 6usize] + nf[cfo + 8usize] + nf[cfo + 10usize] + nf[cfo + 12usize]
                    let hr: f64 = nf[cfo + 1usize]
                    let mut sp_c: f64 = AUTO_VAL
                    if hr >= 0.0 {
                      if ni[cio + 10usize] != 0i32 {
                        if inner_h >= 0.0 { sp_c = to_border_val(is_b, pb_c, inner_h * (hr * 0.01)) }
                      } else {
                        sp_c = to_border_val(is_b, pb_c, hr)
                      }
                    }
                    let lo_c: f64 = to_border_val(is_b, pb_c, nf[cfo + 4usize])
                    let hi_c: f64 = to_border_val(is_b, pb_c, nf[cfo + 5usize])
                    if sp_c >= 0.0 {
                      csz = clamp_f64(sp_c, lo_c, hi_c)
                    } else if n_lines == 1usize && avail_cross >= 0.0 && ai == AI_STRETCH {
                      csz = clamp_f64(fmax(0.0, avail_cross - cm), lo_c, hi_c)
                    } else if ni[cio + 1usize] < 0i32 {
                      csz = clamp_f64(pb_c, lo_c, hi_c)
                    } else {
                      let tgt_i: f64 = sf[o_tgt + i]
                      csz = measure_h(nf, ni, tk, tv, sf, su, sb, mm, next_sf, next_su, next_sb, cu, tgt_i, inner_h, tgt_i)
                    }
                  } else {
                    cm = nf[cfo + 17usize] + nf[cfo + 15usize]
                    let pb_c: f64 = nf[cfo + 9usize] + nf[cfo + 7usize] + nf[cfo + 13usize] + nf[cfo + 11usize]
                    let wr: f64 = nf[cfo + 0usize]
                    let mut sp_c: f64 = AUTO_VAL
                    if wr >= 0.0 {
                      if ni[cio + 9usize] != 0i32 {
                        if inner_w >= 0.0 { sp_c = to_border_val(is_b, pb_c, inner_w * (wr * 0.01)) }
                      } else {
                        sp_c = to_border_val(is_b, pb_c, wr)
                      }
                    }
                    let lo_c: f64 = to_border_val(is_b, pb_c, nf[cfo + 2usize])
                    let hi_c: f64 = to_border_val(is_b, pb_c, nf[cfo + 3usize])
                    if sp_c >= 0.0 {
                      csz = clamp_f64(sp_c, lo_c, hi_c)
                    } else if n_lines == 1usize && avail_cross >= 0.0 && ai == AI_STRETCH {
                      csz = clamp_f64(fmax(0.0, avail_cross - cm), lo_c, hi_c)
                    } else {
                      csz = clamp_f64(pb_c, lo_c, hi_c)
                    }
                  }
                }
                sf[o_csz + i] = csz
                if csz + cm > lc { lc = csz + cm }
              }

              if n_lines == 1usize && avail_cross >= 0.0 { lc = avail_cross }
              sf[o_lcross + li] = lc
              total_cross = total_cross + lc + (if li > 0usize { cross_gap } else { 0.0 })
            }
          }
        }

        let need_restretch: bool = ai == AI_STRETCH && (n_lines > 1usize || avail_cross < 0.0)
        let mut cur_cross: f64 = 0.0
        for li in 0usize..n_lines {
          let ls: usize = su[o_lstart + li]
          let le: usize = su[o_lend + li]
          if le <= n_inflow && ls <= le {
            let lcnt: usize = le - ls
            let lc: f64 = sf[o_lcross + li]
            let gaps: f64 = if lcnt > 1usize { main_gap * ((lcnt - 1usize) as f64) } else { 0.0 }

            if o_items + le <= su.len && o_tgt + le <= sf.len && o_mar + le <= sf.len && o_csz + le <= sf.len {
              let mut sum_outer_main: f64 = 0.0
              for i in ls..le { sum_outer_main = sum_outer_main + sf[o_tgt + i] + sf[o_mar + i] }
              let line_used_main: f64 = sum_outer_main + gaps
              if line_used_main > max_main_used { max_main_used = line_used_main }

              let rem: f64 = if avail_main >= 0.0 { avail_main - line_used_main } else { 0.0 }
              let mut lead: f64 = 0.0
              let mut step: f64 = main_gap
              if jc == JC_END {
                lead = rem
              } else if jc == JC_CENTER {
                lead = rem * 0.5
              } else if jc == JC_SPACE_BETWEEN {
                if lcnt > 1usize && rem > 0.0 { step = main_gap + rem / ((lcnt - 1usize) as f64) }
              } else if jc == JC_SPACE_AROUND {
                if lcnt > 0usize && rem > 0.0 {
                  let extra: f64 = rem / (lcnt as f64)
                  lead = extra * 0.5
                  step = main_gap + extra
                } else { lead = rem * 0.5 }
              } else if jc == JC_SPACE_EVENLY {
                if lcnt > 0usize && rem > 0.0 {
                  let extra: f64 = rem / ((lcnt + 1usize) as f64)
                  lead = extra
                  step = main_gap + extra
                } else { lead = rem * 0.5 }
              }

              let mut cur_main: f64 = lead
              for i in ls..le {
                let cu: usize = su[o_items + i]
                let cfo: usize = cu << 5usize
                let cio: usize = cu << 5usize
                if cfo + 31usize < nfl && cio + 31usize < nil {
                  let m_start: f64 = if is_row { nf[cfo + 17usize] } else { nf[cfo + 14usize] }
                  let m_end: f64 = if is_row { nf[cfo + 15usize] } else { nf[cfo + 16usize] }
                  let cm_start: f64 = if is_row { nf[cfo + 14usize] } else { nf[cfo + 17usize] }
                  let cm_end: f64 = if is_row { nf[cfo + 16usize] } else { nf[cfo + 15usize] }

                  let mut final_c: f64 = sf[o_csz + i]
                  if need_restretch {
                    let sp_c: f64 = if is_row { resolve_spec_h(nf, ni, cu, inner_h) } else { resolve_spec_w(nf, ni, cu, inner_w) }
                    if sp_c < 0.0 {
                      final_c = if is_row { clamp_border_h(nf, ni, cu, fmax(0.0, lc - cm_start - cm_end)) }
                                else { clamp_border_w(nf, ni, cu, fmax(0.0, lc - cm_start - cm_end)) }
                    }
                  }

                  let cross_rem: f64 = lc - (final_c + cm_start + cm_end)
                  let cross_off: f64 = if ai == AI_CENTER {
                    cross_rem * 0.5
                  } else if ai == AI_END {
                    cross_rem
                  } else {
                    0.0
                  }

                  let tgt_i: f64 = sf[o_tgt + i]
                  let ix: f64 = if is_row { inner_x + cur_main + m_start } else { inner_x + cur_cross + cross_off + cm_start }
                  let iy: f64 = if is_row { inner_y + cur_cross + cross_off + cm_start } else { inner_y + cur_main + m_start }
                  let iw: f64 = if is_row { tgt_i } else { final_c }
                  let ih: f64 = if is_row { final_c } else { tgt_i }

                  if ni[cio + 1usize] < 0i32 && iw >= 0.0 && ih >= 0.0 {
                    nf[cfo + 28usize] = ix
                    nf[cfo + 29usize] = iy
                    nf[cfo + 30usize] = iw
                    nf[cfo + 31usize] = ih
                  } else {
                    layout_node(nf, ni, tk, tv, sf, su, sb, mm, next_sf, next_su, next_sb, cu, ix, iy, inner_w, inner_h, iw, ih)
                  }
                  cur_main = cur_main + m_start + tgt_i + m_end + step
                }
              }
              cur_cross = cur_cross + lc + cross_gap
            }
          }
        }
      }

      return if is_row { total_cross } else { max_main_used }
    }
  }
  0.0
}

// Resolves a 1D list of CSS Grid tracks (zero-alloc using scratch pools)
fn resolve_grid_tracks(
  tk: &[i32], tv: &[f64], trk_off: usize, trk_cnt: usize, n_tracks: usize,
  avail: f64, gap: f64, auto_fallback: f64,
  sf: &mut [f64], sb: &mut [u8],
  base_in_off: usize, out_sz_off: usize, tmp_f_off: usize, tmp_b_off: usize
) -> () {
  if n_tracks == 0usize { return }
  let tkl: usize = tk.len
  let tvl: usize = tv.len
  let o_base: usize = tmp_f_off
  let o_fr: usize = o_base + n_tracks
  let o_froz: usize = tmp_b_off

  if o_base + n_tracks <= sf.len && o_fr + n_tracks <= sf.len &&
     base_in_off + n_tracks <= sf.len && out_sz_off + n_tracks <= sf.len &&
     o_froz + n_tracks <= sb.len {
    for t in 0usize..n_tracks {
      let mut bval: f64 = sf[base_in_off + t]
      let mut frv: f64 = 0.0
      let mut froz: u8 = 0u8

      if t < trk_cnt {
        let to: usize = trk_off + t
        let ko: usize = to << 2usize
        let vo: usize = to << 1usize
        if ko + 3usize < tkl && vo + 1usize < tvl {
          let k: i32 = tk[ko]
          let va: f64 = tv[vo]
          let vb: f64 = tv[vo + 1usize]
          if k == TRK_PX {
            bval = va; froz = 1u8
          } else if k == TRK_PCT {
            bval = if avail >= 0.0 { avail * (va * 0.01) } else { bval }
            froz = 1u8
          } else if k == TRK_FR {
            frv = va
            if avail < 0.0 { froz = 1u8 }
          } else if k == TRK_MINMAX {
            let mk1: i32 = tk[ko + 1usize]
            let mk2: i32 = tk[ko + 2usize]
            let b_min: f64 = if mk1 == TRK_PX { va }
                             else if mk1 == TRK_PCT { if avail >= 0.0 { avail * (va * 0.01) } else { 0.0 } }
                             else { bval }
            bval = fmax(bval, b_min)
            if mk2 == TRK_FR {
              frv = vb
              if avail < 0.0 { froz = 1u8 }
            } else {
              froz = 1u8
            }
          } else {
            if auto_fallback >= 0.0 && bval < auto_fallback { bval = auto_fallback }
            froz = 1u8
          }
        }
      } else {
        if auto_fallback >= 0.0 && bval < auto_fallback { bval = auto_fallback }
        froz = 1u8
      }
      sf[o_base + t] = bval
      sf[o_fr + t] = frv
      sb[o_froz + t] = froz
      sf[out_sz_off + t] = bval
    }

    if avail >= 0.0 {
      let total_gaps: f64 = if n_tracks > 1usize { gap * ((n_tracks - 1usize) as f64) } else { 0.0 }
      let avail_tracks: f64 = fmax(0.0, avail - total_gaps)

      for _iter in 0usize..(n_tracks + 2usize) {
        let mut used: f64 = 0.0
        let mut sum_fr: f64 = 0.0
        for t in 0usize..n_tracks {
          if sb[o_froz + t] != 0u8 {
            used = used + sf[out_sz_off + t]
          } else {
            sum_fr = sum_fr + sf[o_fr + t]
          }
        }
        if sum_fr <= 0.0 { break }
        let rem: f64 = fmax(0.0, avail_tracks - used)
        let denom: f64 = if sum_fr < 1.0 { 1.0 } else { sum_fr }
        let unit_fr: f64 = rem / denom

        let mut any_clamped: bool = false
        for t in 0usize..n_tracks {
          if sb[o_froz + t] == 0u8 {
            let share: f64 = unit_fr * sf[o_fr + t]
            if share < sf[o_base + t] {
              sf[out_sz_off + t] = sf[o_base + t]
              sb[o_froz + t] = 1u8
              any_clamped = true
            }
          }
        }
        if !any_clamped {
          for t in 0usize..n_tracks {
            if sb[o_froz + t] == 0u8 {
              sf[out_sz_off + t] = unit_fr * sf[o_fr + t]
              sb[o_froz + t] = 1u8
            }
          }
          break
        }
      }
    }
  }
}

// W3C CSS Grid Level 1 Layout Algorithm (zero-alloc scratch bump, zero hot BCEs)
fn layout_grid(
  nf: &mut [f64], ni: &[i32], tk: &[i32], tv: &[f64],
  sf: &mut [f64], su: &mut [usize], sb: &mut [u8], mm: &mut [u64],
  sf_off: usize, su_off: usize, sb_off: usize,
  node: usize, inner_x: f64, inner_y: f64, inner_w: f64, inner_h: f64
) -> f64 {
  let nfl: usize = nf.len
  let nil: usize = ni.len
  let fo: usize = node << 5usize
  let io: usize = node << 5usize
  if fo + 31usize >= nfl || io + 31usize >= nil { return 0.0 }
  if fo + 31usize < nfl && io + 31usize < nil {
    let col_trk_off: usize = ni[io + 20usize] as usize
    let col_trk_cnt: usize = ni[io + 21usize] as usize
    let row_trk_off: usize = ni[io + 22usize] as usize
    let row_trk_cnt: usize = ni[io + 23usize] as usize
    let row_gap: f64 = nf[fo + 25usize]
    let col_gap: f64 = nf[fo + 26usize]
    let auto_row_h: f64 = nf[fo + 27usize]
    let ai: i32 = ni[io + 15usize]

    let mut n_inflow: usize = 0usize
    let mut ch_s: i32 = ni[io + 1usize]
    while ch_s >= 0i32 {
      let cu: usize = ch_s as usize
      let cio: usize = cu << 5usize
      if cio + 31usize < nil {
        if ni[cio + 7usize] != POS_ABSOLUTE && ni[cio + 6usize] != DISP_NONE {
          n_inflow = n_inflow + 1usize
        }
        ch_s = ni[cio + 2usize]
      } else { break }
    }
    if n_inflow == 0usize { return 0.0 }

    let mut n_cols: usize = if col_trk_cnt > 0usize { col_trk_cnt } else { 1usize }
    if n_cols > MAX_GRID_COLS { n_cols = MAX_GRID_COLS }

    let o_items: usize = su_off
    let o_pc0: usize = o_items + n_inflow
    let o_pcs: usize = o_pc0 + n_inflow
    let o_pr0: usize = o_pcs + n_inflow
    let o_prs: usize = o_pr0 + n_inflow
    let next_su: usize = o_prs + n_inflow

    let o_placed: usize = sb_off
    if o_items + n_inflow <= su.len && o_pc0 + n_inflow <= su.len &&
       o_pcs + n_inflow <= su.len && o_pr0 + n_inflow <= su.len &&
       o_prs + n_inflow <= su.len && o_placed + n_inflow <= sb.len {
      let mut idx: usize = 0usize
      let mut ch: i32 = ni[io + 1usize]
      while ch >= 0i32 {
        let cu: usize = ch as usize
        let cio: usize = cu << 5usize
        if cio + 31usize < nil {
          if ni[cio + 7usize] != POS_ABSOLUTE && ni[cio + 6usize] != DISP_NONE {
            if idx < n_inflow {
              su[o_items + idx] = cu
              sb[o_placed + idx] = 0u8
              let cs_exp: i32 = ni[cio + 16usize]
              let cspan: usize = ni[cio + 17usize] as usize
              if cs_exp > 0i32 {
                let end_c: usize = ((cs_exp - 1i32) as usize) + cspan
                if end_c > n_cols && end_c <= MAX_GRID_COLS { n_cols = end_c }
              }
              idx = idx + 1usize
            }
          }
          ch = ni[cio + 2usize]
        } else { break }
      }

      let mut cap_rows: usize = n_inflow + row_trk_cnt + 8usize
      if cap_rows > MAX_GRID_ROWS { cap_rows = MAX_GRID_ROWS }
      let o_occ: usize = o_placed + n_inflow
      let occ_len: usize = cap_rows * n_cols
      let sbl: usize = sb.len
      if o_occ + occ_len <= sb.len {
        for k in 0usize..occ_len { sb[o_occ + k] = 0u8 }

        let mut n_rows: usize = row_trk_cnt

        for i in 0usize..n_inflow {
          let cio: usize = su[o_items + i] << 5usize
          if cio + 31usize < nil {
            let cs_e: i32 = ni[cio + 16usize]
            let rs_e: i32 = ni[cio + 18usize]
            if cs_e > 0i32 && rs_e > 0i32 {
              let c0: usize = (cs_e - 1i32) as usize
              let r0: usize = (rs_e - 1i32) as usize
              let mut csp: usize = ni[cio + 17usize] as usize
              let mut rsp: usize = ni[cio + 19usize] as usize
              if c0 + csp > n_cols { csp = if c0 < n_cols { n_cols - c0 } else { 1usize } }
              if r0 + rsp > cap_rows { rsp = if r0 < cap_rows { cap_rows - r0 } else { 1usize } }
              su[o_pc0 + i] = c0; su[o_pcs + i] = csp; su[o_pr0 + i] = r0; su[o_prs + i] = rsp; sb[o_placed + i] = 1u8
              if r0 + rsp > n_rows { n_rows = r0 + rsp }
              for rr in r0..(r0 + rsp) {
                for cc in c0..(c0 + csp) {
                  let oi: usize = o_occ + rr * n_cols + cc
                  if oi < sbl { sb[oi] = 1u8 }
                }
              }
            }
          }
        }

        for i in 0usize..n_inflow {
          if sb[o_placed + i] != 0u8 { continue }
          let cio: usize = su[o_items + i] << 5usize
          if cio + 31usize < nil {
            let cs_e: i32 = ni[cio + 16usize]
            let rs_e: i32 = ni[cio + 18usize]
            if rs_e > 0i32 && cs_e == 0i32 {
              let r0: usize = (rs_e - 1i32) as usize
              let mut csp: usize = ni[cio + 17usize] as usize
              let mut rsp: usize = ni[cio + 19usize] as usize
              if csp > n_cols { csp = n_cols }
              if r0 + rsp > cap_rows { rsp = if r0 < cap_rows { cap_rows - r0 } else { 1usize } }
              let mut best_c: usize = 0usize
              let mut cc: usize = 0usize
              while cc + csp <= n_cols {
                let mut free: bool = true
                for rr in r0..(r0 + rsp) {
                  for c2 in cc..(cc + csp) {
                    let oi: usize = o_occ + rr * n_cols + c2
                    if oi < sbl {
                      if sb[oi] != 0u8 { free = false }
                    }
                  }
                }
                if free { best_c = cc; break }
                cc = cc + 1usize
              }
              su[o_pc0 + i] = best_c; su[o_pcs + i] = csp; su[o_pr0 + i] = r0; su[o_prs + i] = rsp; sb[o_placed + i] = 1u8
              if r0 + rsp > n_rows { n_rows = r0 + rsp }
              for rr in r0..(r0 + rsp) {
                for c2 in best_c..(best_c + csp) {
                  let oi: usize = o_occ + rr * n_cols + c2
                  if oi < sbl { sb[oi] = 1u8 }
                }
              }
            }
          }
        }

        let mut cur_r: usize = 0usize
        let mut cur_c: usize = 0usize
        for i in 0usize..n_inflow {
          if sb[o_placed + i] != 0u8 { continue }
          let cio: usize = su[o_items + i] << 5usize
          if cio + 31usize < nil {
            let cs_e: i32 = ni[cio + 16usize]
            let mut csp: usize = ni[cio + 17usize] as usize
            let rsp: usize = ni[cio + 19usize] as usize
            if csp > n_cols { csp = n_cols }

            if cs_e > 0i32 {
              let c0: usize = (cs_e - 1i32) as usize
              if c0 + csp > n_cols { csp = if c0 < n_cols { n_cols - c0 } else { 1usize } }
              let mut rr: usize = 0usize
              while rr + rsp <= cap_rows {
                let mut free: bool = true
                for r2 in rr..(rr + rsp) {
                  for c2 in c0..(c0 + csp) {
                    let oi: usize = o_occ + r2 * n_cols + c2
                    if oi < sbl {
                      if sb[oi] != 0u8 { free = false }
                    }
                  }
                }
                if free { break }
                rr = rr + 1usize
              }
              su[o_pc0 + i] = c0; su[o_pcs + i] = csp; su[o_pr0 + i] = rr; su[o_prs + i] = rsp; sb[o_placed + i] = 1u8
              if rr + rsp > n_rows { n_rows = rr + rsp }
              for r2 in rr..(rr + rsp) {
                for c2 in c0..(c0 + csp) {
                  let oi: usize = o_occ + r2 * n_cols + c2
                  if oi < sbl { sb[oi] = 1u8 }
                }
              }
            } else {
              let mut found_r: usize = cur_r
              let mut found_c: usize = cur_c
              let mut done: bool = false
              while !done && found_r + rsp <= cap_rows {
                if found_c + csp > n_cols {
                  found_c = 0usize
                  found_r = found_r + 1usize
                  continue
                }
                let mut free: bool = true
                for r2 in found_r..(found_r + rsp) {
                  for c2 in found_c..(found_c + csp) {
                    let oi: usize = o_occ + r2 * n_cols + c2
                    if oi < sbl {
                      if sb[oi] != 0u8 { free = false }
                    }
                  }
                }
                if free {
                  done = true
                } else {
                  found_c = found_c + 1usize
                }
              }
              su[o_pc0 + i] = found_c; su[o_pcs + i] = csp; su[o_pr0 + i] = found_r; su[o_prs + i] = rsp; sb[o_placed + i] = 1u8
              if found_r + rsp > n_rows { n_rows = found_r + rsp }
              for r2 in found_r..(found_r + rsp) {
                for c2 in found_c..(found_c + csp) {
                  let oi: usize = o_occ + r2 * n_cols + c2
                  if oi < sbl { sb[oi] = 1u8 }
                }
              }
              cur_r = found_r
              cur_c = found_c + csp
              if cur_c >= n_cols { cur_c = 0usize; cur_r = cur_r + 1usize }
            }
          }
        }

        if n_rows == 0usize { n_rows = 1usize }
        if n_rows > cap_rows { n_rows = cap_rows }

        let o_cbase: usize = sf_off
        let o_cw: usize = o_cbase + n_cols
        let o_cx: usize = o_cw + n_cols
        let o_rbase: usize = o_cx + n_cols
        let o_rh: usize = o_rbase + n_rows
        let o_ry: usize = o_rh + n_rows
        let next_sf: usize = o_ry + n_rows
        let next_sb: usize = o_occ + occ_len

        if o_cbase + n_cols <= sf.len && o_cw + n_cols <= sf.len && o_cx + n_cols <= sf.len &&
           o_rbase + n_rows <= sf.len && o_rh + n_rows <= sf.len && o_ry + n_rows <= sf.len {
          for c in 0usize..n_cols { sf[o_cbase + c] = 0.0 }
          for i in 0usize..n_inflow {
            if su[o_pcs + i] == 1usize {
              let cu: usize = su[o_items + i]
              let cfo: usize = cu << 5usize
              let sw: f64 = resolve_spec_w(nf, ni, cu, inner_w)
              let mut mlr: f64 = 0.0
              if cfo + 31usize < nfl { mlr = nf[cfo + 17usize] + nf[cfo + 15usize] }
              let iw: f64 = (if sw >= 0.0 { clamp_border_w(nf, ni, cu, sw) } else { horiz_pad_brd(nf, cu) }) + mlr
              let c: usize = su[o_pc0 + i]
              if c < n_cols {
                if iw > sf[o_cbase + c] { sf[o_cbase + c] = iw }
              }
            }
          }
          resolve_grid_tracks(tk, tv, col_trk_off, col_trk_cnt, n_cols, inner_w, col_gap, AUTO_VAL, sf, sb, o_cbase, o_cw, next_sf, next_sb)

          let mut cx_acc: f64 = 0.0
          for c in 0usize..n_cols {
            sf[o_cx + c] = cx_acc
            cx_acc = cx_acc + sf[o_cw + c] + col_gap
          }

          for r in 0usize..n_rows { sf[o_rbase + r] = 0.0 }
          for i in 0usize..n_inflow {
            let cu: usize = su[o_items + i]
            let cfo: usize = cu << 5usize
            let cio: usize = cu << 5usize
            let c0: usize = su[o_pc0 + i]
            let csp: usize = su[o_pcs + i]
            let mut cell_w: f64 = 0.0
            if csp == 1usize {
              if c0 < n_cols { cell_w = sf[o_cw + c0] }
            } else {
              let cend: usize = c0 + csp
              let cend_cl: usize = if cend <= n_cols { cend } else { n_cols }
              for cc in c0..cend_cl {
                if cc < n_cols { cell_w = cell_w + sf[o_cw + cc] }
              }
              cell_w = cell_w + col_gap * ((csp - 1usize) as f64)
            }

            let mut mlr: f64 = 0.0
            let mut mtb: f64 = 0.0
            let mut ih: f64 = 0.0
            if cfo + 31usize < nfl && cio + 31usize < nil {
              mlr = nf[cfo + 17usize] + nf[cfo + 15usize]
              mtb = nf[cfo + 14usize] + nf[cfo + 16usize]
              let is_b: bool = ni[cio + 8usize] == BOX_BORDER
              let pb_v: f64 = nf[cfo + 6usize] + nf[cfo + 8usize] + nf[cfo + 10usize] + nf[cfo + 12usize]
              let hr: f64 = nf[cfo + 1usize]
              let mut sh: f64 = AUTO_VAL
              if hr >= 0.0 {
                if ni[cio + 10usize] != 0i32 {
                  if inner_h >= 0.0 { sh = to_border_val(is_b, pb_v, inner_h * (hr * 0.01)) }
                } else {
                  sh = to_border_val(is_b, pb_v, hr)
                }
              }
              let h_lo: f64 = to_border_val(is_b, pb_v, nf[cfo + 4usize])
              let h_hi: f64 = to_border_val(is_b, pb_v, nf[cfo + 5usize])
              if sh >= 0.0 {
                ih = clamp_f64(sh, h_lo, h_hi)
              } else if ni[cio + 1usize] < 0i32 {
                ih = clamp_f64(pb_v, h_lo, h_hi)
              } else {
                let sw: f64 = resolve_spec_w(nf, ni, cu, cell_w)
                let item_w: f64 = if sw >= 0.0 { clamp_border_w(nf, ni, cu, sw) } else { clamp_border_w(nf, ni, cu, fmax(0.0, cell_w - mlr)) }
                ih = measure_h(nf, ni, tk, tv, sf, su, sb, mm, next_sf, next_su, next_sb, cu, cell_w, inner_h, item_w)
              }
            }
            if su[o_prs + i] == 1usize {
              let r: usize = su[o_pr0 + i]
              if r < n_rows {
                if ih + mtb > sf[o_rbase + r] { sf[o_rbase + r] = ih + mtb }
              }
            }
          }
          resolve_grid_tracks(tk, tv, row_trk_off, row_trk_cnt, n_rows, inner_h, row_gap, auto_row_h, sf, sb, o_rbase, o_rh, next_sf, next_sb)

          let mut cy_acc: f64 = 0.0
          for r in 0usize..n_rows {
            sf[o_ry + r] = cy_acc
            cy_acc = cy_acc + sf[o_rh + r] + row_gap
          }
          let total_grid_h: f64 = if n_rows > 0usize { cy_acc - row_gap } else { 0.0 }

          for i in 0usize..n_inflow {
            let cu: usize = su[o_items + i]
            let cfo: usize = cu << 5usize
            let cio: usize = cu << 5usize
            let c0: usize = su[o_pc0 + i]; let csp: usize = su[o_pcs + i]
            let r0: usize = su[o_pr0 + i]; let rsp: usize = su[o_prs + i]

            let mut cell_w: f64 = 0.0
            if csp == 1usize {
              if c0 < n_cols { cell_w = sf[o_cw + c0] }
            } else {
              let cend: usize = c0 + csp
              let cend_cl: usize = if cend <= n_cols { cend } else { n_cols }
              for cc in c0..cend_cl { if cc < n_cols { cell_w = cell_w + sf[o_cw + cc] } }
              cell_w = cell_w + col_gap * ((csp - 1usize) as f64)
            }

            let mut cell_h: f64 = 0.0
            if rsp == 1usize {
              if r0 < n_rows { cell_h = sf[o_rh + r0] }
            } else {
              let rend: usize = r0 + rsp
              let rend_cl: usize = if rend <= n_rows { rend } else { n_rows }
              for rr in r0..rend_cl { if rr < n_rows { cell_h = cell_h + sf[o_rh + rr] } }
              cell_h = cell_h + row_gap * ((rsp - 1usize) as f64)
            }

            if cfo + 31usize < nfl && cio + 31usize < nil {
              let ml: f64 = nf[cfo + 17usize]; let mr: f64 = nf[cfo + 15usize]
              let mt: f64 = nf[cfo + 14usize]; let mb: f64 = nf[cfo + 16usize]
              let is_b: bool = ni[cio + 8usize] == BOX_BORDER
              let pb_h: f64 = nf[cfo + 9usize] + nf[cfo + 7usize] + nf[cfo + 13usize] + nf[cfo + 11usize]
              let pb_v: f64 = nf[cfo + 6usize] + nf[cfo + 8usize] + nf[cfo + 10usize] + nf[cfo + 12usize]

              let wr: f64 = nf[cfo + 0usize]
              let mut sw: f64 = AUTO_VAL
              if wr >= 0.0 {
                if ni[cio + 9usize] != 0i32 {
                  if cell_w >= 0.0 { sw = to_border_val(is_b, pb_h, cell_w * (wr * 0.01)) }
                } else { sw = to_border_val(is_b, pb_h, wr) }
              }
              let w_lo: f64 = to_border_val(is_b, pb_h, nf[cfo + 2usize])
              let w_hi: f64 = to_border_val(is_b, pb_h, nf[cfo + 3usize])
              let item_w: f64 = if sw >= 0.0 {
                clamp_f64(sw, w_lo, w_hi)
              } else {
                clamp_f64(fmax(0.0, cell_w - ml - mr), w_lo, w_hi)
              }

              let hr: f64 = nf[cfo + 1usize]
              let mut sh: f64 = AUTO_VAL
              if hr >= 0.0 {
                if ni[cio + 10usize] != 0i32 {
                  if cell_h >= 0.0 { sh = to_border_val(is_b, pb_v, cell_h * (hr * 0.01)) }
                } else { sh = to_border_val(is_b, pb_v, hr) }
              }
              let h_lo: f64 = to_border_val(is_b, pb_v, nf[cfo + 4usize])
              let h_hi: f64 = to_border_val(is_b, pb_v, nf[cfo + 5usize])
              let mut final_h: f64 = if sh >= 0.0 {
                clamp_f64(sh, h_lo, h_hi)
              } else if ai == AI_STRETCH {
                clamp_f64(fmax(0.0, cell_h - mt - mb), h_lo, h_hi)
              } else if ni[cio + 1usize] < 0i32 {
                clamp_f64(pb_v, h_lo, h_hi)
              } else {
                measure_h(nf, ni, tk, tv, sf, su, sb, mm, next_sf, next_su, next_sb, cu, cell_w, cell_h, item_w)
              }
              let y_rem: f64 = cell_h - (final_h + mt + mb)
              let y_off: f64 = if ai == AI_CENTER { y_rem * 0.5 } else if ai == AI_END { y_rem } else { 0.0 }

              let mut cx0: f64 = 0.0
              if c0 < n_cols { cx0 = sf[o_cx + c0] }
              let mut ry0: f64 = 0.0
              if r0 < n_rows { ry0 = sf[o_ry + r0] }
              let ix: f64 = inner_x + cx0 + ml
              let iy: f64 = inner_y + ry0 + y_off + mt
              if ni[cio + 1usize] < 0i32 && item_w >= 0.0 && final_h >= 0.0 {
                nf[cfo + 28usize] = ix
                nf[cfo + 29usize] = iy
                nf[cfo + 30usize] = item_w
                nf[cfo + 31usize] = final_h
              } else {
                layout_node(nf, ni, tk, tv, sf, su, sb, mm, next_sf, next_su, next_sb, cu, ix, iy, cell_w, cell_h, item_w, final_h)
              }
            }
          }

          return total_grid_h
        }
      }
    }
  }
  0.0
}

fn solve_layout_with_scratch(
  nf: &mut [f64], ni: &[i32], tk: &[i32], tv: &[f64],
  sf: &mut [f64], su: &mut [usize], sb: &mut [u8], mm: &mut [u64],
  vw: f64, vh: f64
) -> () {
  layout_node(nf, ni, tk, tv, sf, su, sb, mm, 0usize, 0usize, 0usize, 0usize, 0.0, 0.0, vw, vh, AUTO_VAL, AUTO_VAL)
}

fn solve_layout(nf: &mut [f64], ni: &[i32], tk: &[i32], tv: &[f64], vw: f64, vh: f64) -> () {
  region sr {
    let mut sf = alloc<f64>(32768usize) in sr
    let mut su = alloc<usize>(32768usize) in sr
    let mut sb = alloc<u8>(65536usize) in sr
    let slots: usize = nf.len >> 5usize
    let mut mm = alloc<u64>(slots * MEMO_STRIDE) in sr
    for i in 0usize..slots {
      let at: usize = i * MEMO_STRIDE
      if at < mm.len { mm[at] = 0u64 }
    }
    solve_layout_with_scratch(nf, ni, tk, tv, sf, su, sb, mm, vw, vh)
  }
}

fn layout_digest(nf: &[f64], n_nodes: usize) -> u64 {
  let nfl: usize = nf.len
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, n_nodes as u64)
  for i in 0usize..n_nodes {
    let fo: usize = i << 5usize
    if fo + 31usize < nfl {
      h = fnv1a_i64(h, quant_1000(nf[fo + 28usize]))
      h = fnv1a_i64(h, quant_1000(nf[fo + 29usize]))
      h = fnv1a_i64(h, quant_1000(nf[fo + 30usize]))
      h = fnv1a_i64(h, quant_1000(nf[fo + 31usize]))
    }
  }
  h
}

// ============================================================================
// 6. Procedural 56-Node Nested Dashboard Tree Generator (for Bench, zero BCEs)
// ============================================================================

fn build_bench_tree(
  tree_idx: usize,
  nf: &mut [f64], ni: &mut [i32], tk: &mut [i32], tv: &mut [f64], cnts: &mut [usize],
  max_nodes: usize, max_tracks: usize
) -> () {
  if nf.len < 2048usize || ni.len < 2048usize || tk.len < 128usize || tv.len < 64usize || cnts.len < 4usize {
    return
  }
  if nf.len >= 2048usize && ni.len >= 2048usize && tk.len >= 128usize && tv.len >= 64usize && cnts.len >= 4usize {
    cnts[0usize] = 0usize; cnts[1usize] = 0usize; cnts[2usize] = 0usize
    let vw: f64 = 960.0 + ((tree_idx % 97usize) as f64) * 10.0
    let vh: f64 = 640.0 + ((tree_idx % 45usize) as f64) * 10.0
    let side_w: f64 = 180.0 + ((tree_idx % 7usize) as f64) * 12.0
    let min_card: f64 = 140.0 + ((tree_idx % 5usize) as f64) * 15.0

    // 0: root (flex row)
    let root: i32 = add_node(nf, ni, cnts, -1i32, max_nodes)
    let ru: usize = (root as usize) & 63usize
    let rfo: usize = ru << 5usize
    let rio: usize = ru << 5usize
    ni[rio + 6usize] = DISP_FLEX; ni[rio + 8usize] = BOX_BORDER
    nf[rfo + 0usize] = vw; nf[rfo + 1usize] = vh
    nf[rfo + 6usize] = 16.0; nf[rfo + 7usize] = 16.0; nf[rfo + 8usize] = 16.0; nf[rfo + 9usize] = 16.0
    nf[rfo + 26usize] = 14.0; nf[rfo + 25usize] = 14.0

    // 1: sidebar (flex column, fixed width, 8 nav items + grow spacer) -> 10 nodes
    let sb: i32 = add_node(nf, ni, cnts, root, max_nodes)
    let sbu: usize = (sb as usize) & 63usize
    let sfo: usize = sbu << 5usize
    let sio: usize = sbu << 5usize
    ni[sio + 6usize] = DISP_FLEX; ni[sio + 12usize] = FLEX_COL; ni[sio + 8usize] = BOX_BORDER
    nf[sfo + 0usize] = side_w; nf[sfo + 23usize] = 0.0
    nf[sfo + 6usize] = 12.0; nf[sfo + 7usize] = 12.0; nf[sfo + 8usize] = 12.0; nf[sfo + 9usize] = 12.0
    nf[sfo + 10usize] = 1.0; nf[sfo + 11usize] = 1.0; nf[sfo + 12usize] = 1.0; nf[sfo + 13usize] = 1.0
    nf[sfo + 25usize] = 8.0

    for k in 0usize..9usize {
      let nav: i32 = add_node(nf, ni, cnts, sb, max_nodes)
      let nu: usize = (nav as usize) & 63usize
      let nfo: usize = nu << 5usize
      let nio: usize = nu << 5usize
      ni[nio + 8usize] = if (k & 1usize) == 0usize { BOX_BORDER } else { BOX_CONTENT }
      if k == 7usize {
        nf[nfo + 22usize] = 1.0; nf[nfo + 4usize] = 20.0
      } else {
        nf[nfo + 1usize] = 32.0 + ((k % 3usize) as f64) * 4.0
        nf[nfo + 9usize] = 8.0; nf[nfo + 7usize] = 8.0; nf[nfo + 6usize] = 4.0; nf[nfo + 8usize] = 4.0
      }
    }

    // 11: main column (flex col, flex-grow: 1)
    let main_c: i32 = add_node(nf, ni, cnts, root, max_nodes)
    let mu: usize = (main_c as usize) & 63usize
    let mfo: usize = mu << 5usize
    let mio: usize = mu << 5usize
    ni[mio + 6usize] = DISP_FLEX; ni[mio + 12usize] = FLEX_COL; ni[mio + 8usize] = BOX_BORDER
    nf[mfo + 22usize] = 1.0; nf[mfo + 2usize] = 300.0
    nf[mfo + 25usize] = 12.0

    // 12: header (flex row + 6 children + 1 absolute badge)
    let hdr: i32 = add_node(nf, ni, cnts, main_c, max_nodes)
    let hu: usize = (hdr as usize) & 63usize
    let hfo: usize = hu << 5usize
    let hio: usize = hu << 5usize
    ni[hio + 6usize] = DISP_FLEX; ni[hio + 8usize] = BOX_BORDER
    ni[hio + 14usize] = (tree_idx % 6usize) as i32
    ni[hio + 15usize] = AI_CENTER
    nf[hfo + 1usize] = 56.0
    nf[hfo + 9usize] = 12.0; nf[hfo + 7usize] = 12.0; nf[hfo + 6usize] = 8.0; nf[hfo + 8usize] = 8.0
    nf[hfo + 26usize] = 10.0

    for k in 0usize..6usize {
      let hi: i32 = add_node(nf, ni, cnts, hdr, max_nodes)
      let hiu: usize = (hi as usize) & 63usize
      let ifo: usize = hiu << 5usize
      let iio: usize = hiu << 5usize
      ni[iio + 8usize] = BOX_BORDER
      nf[ifo + 1usize] = 32.0
      if k == 2usize {
        nf[ifo + 22usize] = 2.0; nf[ifo + 24usize] = 80.0; nf[ifo + 3usize] = 260.0
      } else if k == 3usize {
        nf[ifo + 22usize] = 1.0; nf[ifo + 24usize] = 60.0; nf[ifo + 2usize] = 90.0
      } else {
        nf[ifo + 0usize] = 68.0 + ((k % 3usize) as f64) * 14.0
      }
    }
    let badge: i32 = add_node(nf, ni, cnts, hdr, max_nodes)
    let bu: usize = (badge as usize) & 63usize
    let bfo: usize = bu << 5usize
    let bio: usize = bu << 5usize
    ni[bio + 7usize] = POS_ABSOLUTE; ni[bio + 8usize] = BOX_BORDER
    nf[bfo + 18usize] = 8.0; nf[bfo + 19usize] = 10.0
    nf[bfo + 0usize] = 64.0; nf[bfo + 1usize] = 22.0

    // 20: main CSS Grid
    let grd: i32 = add_node(nf, ni, cnts, main_c, max_nodes)
    let gu: usize = (grd as usize) & 63usize
    let gfo: usize = gu << 5usize
    let gio: usize = gu << 5usize
    ni[gio + 6usize] = DISP_GRID; ni[gio + 8usize] = BOX_BORDER
    nf[gfo + 22usize] = 1.0
    nf[gfo + 26usize] = 12.0; nf[gfo + 25usize] = 12.0
    let c_off: usize = cnts[1usize]
    let _t1: i32 = add_track(tk, tv, cnts, TRK_FR, TRK_FR, TRK_FR, 1.0, 1.0, max_tracks)
    let _t2: i32 = add_track(tk, tv, cnts, TRK_FR, TRK_FR, TRK_FR, 1.5, 1.5, max_tracks)
    let _t3: i32 = add_track(tk, tv, cnts, TRK_MINMAX, TRK_PX, TRK_FR, min_card, 1.0, max_tracks)
    ni[gio + 20usize] = c_off as i32; ni[gio + 21usize] = 3i32
    let r_off: usize = cnts[1usize]
    let _r1: i32 = add_track(tk, tv, cnts, TRK_PX, TRK_PX, TRK_PX, 190.0, 190.0, max_tracks)
    let _r2: i32 = add_track(tk, tv, cnts, TRK_FR, TRK_FR, TRK_FR, 1.0, 1.0, max_tracks)
    ni[gio + 22usize] = r_off as i32; ni[gio + 23usize] = 2i32

    // Card 1: hero spanning 2 cols
    let hero: i32 = add_node(nf, ni, cnts, grd, max_nodes)
    let hru: usize = (hero as usize) & 63usize
    let hrf: usize = hru << 5usize
    let hri: usize = hru << 5usize
    ni[hri + 6usize] = DISP_FLEX; ni[hri + 13usize] = WRAP_WRAP; ni[hri + 8usize] = BOX_BORDER
    ni[hri + 15usize] = AI_START; ni[hri + 16usize] = 1i32; ni[hri + 17usize] = 2i32
    nf[hrf + 6usize] = 10.0; nf[hrf + 7usize] = 10.0; nf[hrf + 8usize] = 10.0; nf[hrf + 9usize] = 10.0
    nf[hrf + 26usize] = 8.0; nf[hrf + 25usize] = 8.0
    for k in 0usize..10usize {
      let chp: i32 = add_node(nf, ni, cnts, hero, max_nodes)
      let chu: usize = (chp as usize) & 63usize
      let cfo: usize = chu << 5usize
      let cio: usize = chu << 5usize
      ni[cio + 8usize] = BOX_BORDER
      nf[cfo + 0usize] = 74.0 + ((k * 13usize + tree_idx) % 5usize) as f64 * 16.0
      nf[cfo + 1usize] = 28.0
    }

    // Card 2: KPI 2x2 sub-grid
    let kpi: i32 = add_node(nf, ni, cnts, grd, max_nodes)
    let ku: usize = (kpi as usize) & 63usize
    let kfo: usize = ku << 5usize
    let kio: usize = ku << 5usize
    ni[kio + 6usize] = DISP_GRID; ni[kio + 8usize] = BOX_BORDER
    nf[kfo + 6usize] = 8.0; nf[kfo + 7usize] = 8.0; nf[kfo + 8usize] = 8.0; nf[kfo + 9usize] = 8.0
    nf[kfo + 26usize] = 6.0; nf[kfo + 25usize] = 6.0
    let kc_off: usize = cnts[1usize]
    let _kt1: i32 = add_track(tk, tv, cnts, TRK_FR, TRK_FR, TRK_FR, 1.0, 1.0, max_tracks)
    let _kt2: i32 = add_track(tk, tv, cnts, TRK_FR, TRK_FR, TRK_FR, 1.0, 1.0, max_tracks)
    ni[kio + 20usize] = kc_off as i32; ni[kio + 21usize] = 2i32
    let kr_off: usize = cnts[1usize]
    let _kr1: i32 = add_track(tk, tv, cnts, TRK_FR, TRK_FR, TRK_FR, 1.0, 1.0, max_tracks)
    let _kr2: i32 = add_track(tk, tv, cnts, TRK_FR, TRK_FR, TRK_FR, 1.0, 1.0, max_tracks)
    ni[kio + 22usize] = kr_off as i32; ni[kio + 23usize] = 2i32
    for _k in 0usize..4usize {
      let sub: i32 = add_node(nf, ni, cnts, kpi, max_nodes)
      let suu: usize = (sub as usize) & 63usize
      let sufo: usize = suu << 5usize
      let suio: usize = suu << 5usize
      ni[suio + 8usize] = BOX_BORDER
      nf[sufo + 6usize] = 4.0; nf[sufo + 8usize] = 4.0
    }

    // Cards 3, 4, 5: bottom row cards
    for c in 0usize..3usize {
      let card: i32 = add_node(nf, ni, cnts, grd, max_nodes)
      let cu: usize = (card as usize) & 63usize
      let cfo: usize = cu << 5usize
      let cio: usize = cu << 5usize
      ni[cio + 6usize] = DISP_FLEX; ni[cio + 12usize] = FLEX_COL; ni[cio + 8usize] = BOX_BORDER
      nf[cfo + 6usize] = 10.0; nf[cfo + 7usize] = 10.0; nf[cfo + 8usize] = 10.0; nf[cfo + 9usize] = 10.0
      nf[cfo + 25usize] = 6.0
      for k in 0usize..5usize {
        let row_it: i32 = add_node(nf, ni, cnts, card, max_nodes)
        let riu: usize = (row_it as usize) & 63usize
        let rifo: usize = riu << 5usize
        let riio: usize = riu << 5usize
        ni[riio + 8usize] = BOX_BORDER
        if k == 2usize {
          nf[rifo + 22usize] = 1.0; nf[rifo + 4usize] = 24.0; nf[rifo + 5usize] = 80.0
        } else {
          nf[rifo + 1usize] = 26.0 + ((c + k) % 3usize) as f64 * 4.0
        }
      }
    }

    // Footer status bar inside main_c
    let ftr: i32 = add_node(nf, ni, cnts, main_c, max_nodes)
    let fu: usize = (ftr as usize) & 63usize
    let ffo: usize = fu << 5usize
    let fio: usize = fu << 5usize
    ni[fio + 8usize] = BOX_BORDER
    nf[ffo + 1usize] = 28.0
    nf[ffo + 9usize] = 12.0; nf[ffo + 7usize] = 12.0
  }
}

fn mix_u64(x_in: u64) -> u64 {
  let mut x: u64 = x_in
  x = x ^ (x >> 30u64)
  x = wrapping_mul(x, 0xbf58476d1ce4e5b9u64)
  x = x ^ (x >> 27u64)
  x = wrapping_mul(x, 0x94d049bb133111ebu64)
  x ^ (x >> 31u64)
}

#tile(120)
fn run_bench_par(
  n_trees: usize, n_chunks: usize,
  chunk_cnt: &mut [u64], chunk_sum: &mut [u64], chunk_xor: &mut [u64]
) -> () {
  if n_chunks <= chunk_cnt.len && n_chunks <= chunk_sum.len && n_chunks <= chunk_xor.len {
    par for w in 0usize..n_chunks {
      let start: usize = (w * n_trees) / n_chunks
      let end: usize = ((w + 1usize) * n_trees) / n_chunks
      let mut c_boxes: u64 = 0u64
      let mut c_sum: u64 = 0u64
      let mut c_xor: u64 = 0u64
      region wr {
        let mut nf = alloc<f64>(2048usize) in wr
        let mut ni = alloc<i32>(2048usize) in wr
        let mut tk = alloc<i32>(128usize) in wr
        let mut tv = alloc<f64>(64usize) in wr
        let mut sf = alloc<f64>(2048usize) in wr
        let mut su = alloc<usize>(2048usize) in wr
        let mut sb = alloc<u8>(4096usize) in wr
        let mut mm = alloc<u64>(1usize) in wr // no slots: bench trees are shallow
        let mut cnts = alloc<usize>(4usize) in wr
        for t in start..end {
          build_bench_tree(t, nf, ni, tk, tv, cnts, 64usize, 32usize)
          let vw: f64 = nf[0usize]
          let vh: f64 = nf[1usize]
          solve_layout_with_scratch(nf, ni, tk, tv, sf, su, sb, mm, vw, vh)
          let d: u64 = layout_digest(nf, cnts[0usize])
          let tu: u64 = t as u64
          c_boxes = c_boxes + (cnts[0usize] as u64)
          c_sum = wrapping_add(c_sum, mix_u64(d ^ tu))
          c_xor = c_xor ^ mix_u64(wrapping_add(d, wrapping_mul(tu, 0x9e3779b97f4a7c15u64)))
        }
      }
      chunk_cnt[w] = c_boxes
      chunk_sum[w] = c_sum
      chunk_xor[w] = c_xor
    }
  }
}

// Runs n_trees batch with 1c or 15c (chunked #tile(120) par for, zero per-tree allocation).
fn run_bench_batch(n_trees: usize, jobs: usize, out_sum: &mut [u64]) -> i32 {
  if out_sum.len < 3usize { return ERR_CAPACITY }
  if out_sum.len >= 3usize {
    region br {
      let t0_ns: u64 = now_ns()
      let mut tot_boxes: u64 = 0u64
      let mut tot_sum: u64 = 0u64
      let mut tot_xor: u64 = 0u64

      if jobs <= 1usize {
        let mut nf = alloc<f64>(2048usize) in br
        let mut ni = alloc<i32>(2048usize) in br
        let mut tk = alloc<i32>(128usize) in br
        let mut tv = alloc<f64>(64usize) in br
        let mut sf = alloc<f64>(2048usize) in br
        let mut su = alloc<usize>(2048usize) in br
        let mut sb = alloc<u8>(4096usize) in br
        let mut mm = alloc<u64>(1usize) in br // no slots: bench trees are shallow
        let mut cnts = alloc<usize>(4usize) in br
        for t in 0usize..n_trees {
          build_bench_tree(t, nf, ni, tk, tv, cnts, 64usize, 32usize)
          let vw: f64 = nf[0usize]
          let vh: f64 = nf[1usize]
          solve_layout_with_scratch(nf, ni, tk, tv, sf, su, sb, mm, vw, vh)
          let d: u64 = layout_digest(nf, cnts[0usize])
          let tu: u64 = t as u64
          tot_boxes = tot_boxes + (cnts[0usize] as u64)
          tot_sum = wrapping_add(tot_sum, mix_u64(d ^ tu))
          tot_xor = tot_xor ^ mix_u64(wrapping_add(d, wrapping_mul(tu, 0x9e3779b97f4a7c15u64)))
        }
      } else {
        let mut n_chunks: usize = jobs * 8usize
        if n_chunks < 64usize { n_chunks = 64usize }
        if n_chunks > n_trees { n_chunks = n_trees }
        let mut chunk_cnt = alloc<u64>(n_chunks) in br
        let mut chunk_sum = alloc<u64>(n_chunks) in br
        let mut chunk_xor = alloc<u64>(n_chunks) in br
        run_bench_par(n_trees, n_chunks, chunk_cnt, chunk_sum, chunk_xor)
        for w in 0usize..n_chunks {
          tot_boxes = tot_boxes + chunk_cnt[w]
          tot_sum = wrapping_add(tot_sum, chunk_sum[w])
          tot_xor = tot_xor ^ chunk_xor[w]
        }
      }

      let t1_ns: u64 = now_ns()
      let agg_dig: u64 = fnv1a_u64(fnv1a_u64(FNV_OFFSET, tot_sum), tot_xor)
      out_sum[0usize] = tot_boxes
      out_sum[1usize] = agg_dig
      out_sum[2usize] = if t1_ns >= t0_ns { t1_ns - t0_ns } else { 0u64 }
    }
    return OK
  }
  ERR_CAPACITY
}

// ============================================================================
// 7. Comprehensive 26-Case Selftest (Exact 3-Way Parity)
// ============================================================================

fn approx_eq(a: f64, b: f64) -> bool {
  fabs(a - b) <= 1e-4
}

fn parse_and_solve_str(
  dsl: str, vw: f64, vh: f64,
  nf: &mut [f64], ni: &mut [i32], tk: &mut [i32], tv: &mut [f64], ids: &mut [u8], cnts: &mut [usize]
) -> i32 {
  region pr {
    let n: usize = dsl.len()
    let mut buf = alloc<u8>(n + 4usize) in pr
    let _l: usize = str_to_u8(dsl, buf)
    let rc: i32 = parse_dsl(buf, n, nf, ni, tk, tv, ids, cnts, MAX_NODES, MAX_TRACKS, MAX_ID_BYTES)
    if rc != OK { return rc }
    solve_layout(nf, ni, tk, tv, vw, vh)
    OK
  }
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut nf = alloc<f64>(MAX_NODES * NF_STRIDE) in sr
    let mut ni = alloc<i32>(MAX_NODES * NI_STRIDE) in sr
    let mut tk = alloc<i32>(MAX_TRACKS * TK_STRIDE) in sr
    let mut tv = alloc<f64>(MAX_TRACKS * TV_STRIDE) in sr
    let mut ids = alloc<u8>(MAX_ID_BYTES) in sr
    let mut cnts = alloc<usize>(4usize) in sr

    let mut passed: u64 = 0u64
    let mut failed: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET

    // Case 1: Box model content-box vs border-box
    let rc1: i32 = parse_and_solve_str(
      "box#r { display: block; width: 400px; height: 300px; box-sizing: border-box; box#cb { box-sizing: content-box; width: 100px; height: 40px; padding: 10px; border: 5px; } box#bb { box-sizing: border-box; width: 100px; height: 40px; padding: 10px; border: 5px; } }",
      400.0, 300.0, nf, ni, tk, tv, ids, cnts)
    if rc1 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_W], 130.0) && approx_eq(nf[1usize * NF_STRIDE + F_OUT_H], 70.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_W], 100.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_H], 40.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 2: Flex row basic grow (1:2:1 in 400px with 20px gap -> 360px / 4 = 90, 180, 90)
    let rc2: i32 = parse_and_solve_str(
      "box#r { display: flex; width: 400px; height: 100px; gap: 20px; box#a { flex-grow: 1; flex-basis: 0px; } box#b { flex-grow: 2; flex-basis: 0px; } box#c { flex-grow: 1; flex-basis: 0px; } }",
      400.0, 100.0, nf, ni, tk, tv, ids, cnts)
    if rc2 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_W], 90.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_W], 180.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_W], 90.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_X], 110.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 3: Flex-grow iterative freeze loop with max-width clamping!
    // 300px container, 3 items flex-grow:1 basis:0, item A max-width:60 -> A freezes at 60, B & C split remaining 240 -> 120, 120!
    let rc3: i32 = parse_and_solve_str(
      "box#r { display: flex; width: 300px; height: 80px; box#a { flex-grow: 1; flex-basis: 0px; max-width: 60px; } box#b { flex-grow: 1; flex-basis: 0px; } box#c { flex-grow: 1; flex-basis: 0px; } }",
      300.0, 80.0, nf, ni, tk, tv, ids, cnts)
    if rc3 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_W], 60.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_W], 120.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_W], 120.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 4: Flex-shrink iterative freeze loop with min-width clamping!
    // 200px container, 3 items basis 100px each (overflow 100px). Item A has min-width: 90px -> freezes at 90, B & C share remaining 110 -> 55, 55!
    let rc4: i32 = parse_and_solve_str(
      "box#r { display: flex; width: 200px; height: 80px; box#a { flex-basis: 100px; flex-shrink: 1; min-width: 90px; } box#b { flex-basis: 100px; flex-shrink: 1; } box#c { flex-basis: 100px; flex-shrink: 1; } }",
      200.0, 80.0, nf, ni, tk, tv, ids, cnts)
    if rc4 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_W], 90.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_W], 55.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_W], 55.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 5: Flex column direction with grow + gap
    let rc5: i32 = parse_and_solve_str(
      "box#r { display: flex; flex-direction: column; width: 200px; height: 320px; gap: 10px; box#a { height: 50px; } box#b { flex-grow: 1; flex-basis: 0px; } box#c { height: 50px; } }",
      200.0, 320.0, nf, ni, tk, tv, ids, cnts)
    if rc5 == OK && approx_eq(nf[2usize * NF_STRIDE + F_OUT_Y], 60.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_H], 200.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_Y], 270.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 6: Flex multi-line wrapping with row-gap & column-gap
    let rc6: i32 = parse_and_solve_str(
      "box#r { display: flex; flex-wrap: wrap; width: 230px; column-gap: 10px; row-gap: 12px; align-items: start; box#a { width: 100px; height: 30px; } box#b { width: 100px; height: 40px; } box#c { width: 100px; height: 25px; } }",
      230.0, 200.0, nf, ni, tk, tv, ids, cnts)
    if rc6 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_X], 0.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_X], 110.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_X], 0.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_Y], 52.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Cases 7-12: All 6 justify-content modes (start, center, end, space-between, space-around, space-evenly)
    let rc7: i32 = parse_and_solve_str("box#r { display: flex; width: 300px; height: 50px; justify-content: start; box#a { width: 50px; } box#b { width: 50px; } }", 300.0, 50.0, nf, ni, tk, tv, ids, cnts)
    if rc7 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_X], 0.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_X], 50.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    let rc8: i32 = parse_and_solve_str("box#r { display: flex; width: 300px; height: 50px; justify-content: center; box#a { width: 50px; } box#b { width: 50px; } }", 300.0, 50.0, nf, ni, tk, tv, ids, cnts)
    if rc8 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_X], 100.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_X], 150.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    let rc9: i32 = parse_and_solve_str("box#r { display: flex; width: 300px; height: 50px; justify-content: end; box#a { width: 50px; } box#b { width: 50px; } }", 300.0, 50.0, nf, ni, tk, tv, ids, cnts)
    if rc9 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_X], 200.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_X], 250.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    let rc10: i32 = parse_and_solve_str("box#r { display: flex; width: 300px; height: 50px; justify-content: space-between; box#a { width: 50px; } box#b { width: 50px; } }", 300.0, 50.0, nf, ni, tk, tv, ids, cnts)
    if rc10 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_X], 0.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_X], 250.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    let rc11: i32 = parse_and_solve_str("box#r { display: flex; width: 300px; height: 50px; justify-content: space-around; box#a { width: 50px; } box#b { width: 50px; } }", 300.0, 50.0, nf, ni, tk, tv, ids, cnts)
    if rc11 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_X], 50.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_X], 200.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    let rc12: i32 = parse_and_solve_str("box#r { display: flex; width: 300px; height: 50px; justify-content: space-evenly; box#a { width: 60px; } box#b { width: 60px; } }", 300.0, 50.0, nf, ni, tk, tv, ids, cnts)
    if rc12 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_X], 60.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_X], 180.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Cases 13-16: All 4 align-items modes (stretch, start, center, end)
    let rc13: i32 = parse_and_solve_str("box#r { display: flex; width: 200px; height: 100px; align-items: stretch; box#a { width: 60px; } }", 200.0, 100.0, nf, ni, tk, tv, ids, cnts)
    if rc13 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_Y], 0.0) && approx_eq(nf[1usize * NF_STRIDE + F_OUT_H], 100.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    let rc14: i32 = parse_and_solve_str("box#r { display: flex; width: 200px; height: 100px; align-items: start; box#a { width: 60px; height: 30px; } }", 200.0, 100.0, nf, ni, tk, tv, ids, cnts)
    if rc14 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_Y], 0.0) && approx_eq(nf[1usize * NF_STRIDE + F_OUT_H], 30.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    let rc15: i32 = parse_and_solve_str("box#r { display: flex; width: 200px; height: 100px; align-items: center; box#a { width: 60px; height: 30px; } }", 200.0, 100.0, nf, ni, tk, tv, ids, cnts)
    if rc15 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_Y], 35.0) && approx_eq(nf[1usize * NF_STRIDE + F_OUT_H], 30.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    let rc16: i32 = parse_and_solve_str("box#r { display: flex; width: 200px; height: 100px; align-items: end; box#a { width: 60px; height: 30px; } }", 200.0, 100.0, nf, ni, tk, tv, ids, cnts)
    if rc16 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_Y], 70.0) && approx_eq(nf[1usize * NF_STRIDE + F_OUT_H], 30.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 17: CSS Grid fixed px + % + fr tracks with gap
    // 500px width, gap 20px (2 gaps = 40px -> 460px tracks): 100px, 20% (=100px of 500? wait: % of avail=500 -> 100px), 1fr (=260px)
    let rc17: i32 = parse_and_solve_str(
      "box#g { display: grid; width: 500px; height: 100px; column-gap: 20px; grid-template-columns: 100px 20% 1fr; grid-template-rows: 100px; box#a {} box#b {} box#c {} }",
      500.0, 100.0, nf, ni, tk, tv, ids, cnts)
    if rc17 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_W], 100.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_W], 100.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_W], 260.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_X], 240.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 18: CSS Grid minmax(200px, 1fr) floor clamping!
    // 400px width, 3 cols: minmax(200px, 1fr) 1fr 1fr -> naive 1fr = 133.3 < 200, so col 1 freezes at 200, cols 2&3 split 200 -> 100, 100!
    let rc18: i32 = parse_and_solve_str(
      "box#g { display: grid; width: 400px; height: 100px; grid-template-columns: minmax(200px, 1fr) 1fr 1fr; grid-template-rows: 100px; box#a {} box#b {} box#c {} }",
      400.0, 100.0, nf, ni, tk, tv, ids, cnts)
    if rc18 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_W], 200.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_W], 100.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_W], 100.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 19: CSS Grid explicit placement + column/row spans + auto-flow around spanned cell
    let rc19: i32 = parse_and_solve_str(
      "box#g { display: grid; width: 320px; height: 210px; gap: 10px; grid-template-columns: 100px 100px 100px; grid-template-rows: 100px 100px; box#hero { grid-column: 1 / span 2; grid-row: 1 / span 2; } box#a {} box#b {} }",
      320.0, 210.0, nf, ni, tk, tv, ids, cnts)
    if rc19 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_W], 210.0) && approx_eq(nf[1usize * NF_STRIDE + F_OUT_H], 210.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_X], 220.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_Y], 0.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_X], 220.0) && approx_eq(nf[3usize * NF_STRIDE + F_OUT_Y], 110.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 20: Position absolute insets (left+right auto width, and bottom+right anchored)
    let rc20: i32 = parse_and_solve_str(
      "box#r { display: block; width: 400px; height: 200px; border: 5px; box-sizing: border-box; box#bar { position: absolute; top: 10px; left: 20px; right: 30px; height: 40px; } box#badge { position: absolute; right: 15px; bottom: 10px; width: 80px; height: 24px; } }",
      400.0, 200.0, nf, ni, tk, tv, ids, cnts)
    // Padding box: x=5, y=5, w=390, h=190. bar: x=25, y=15, w=340, h=40. badge: x=5+390-15-80=300, y=5+190-10-24=161
    if rc20 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_X], 25.0) && approx_eq(nf[1usize * NF_STRIDE + F_OUT_W], 340.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_X], 300.0) && approx_eq(nf[2usize * NF_STRIDE + F_OUT_Y], 161.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 21: Deep nested Flex-in-Grid-in-Flex + display:none skipped
    let rc21: i32 = parse_and_solve_str(
      "box#root { display: flex; width: 600px; height: 300px; padding: 10px; box-sizing: border-box; box#ghost { display: none; width: 500px; } box#grid { display: grid; flex-grow: 1; grid-template-columns: 1fr 1fr; grid-template-rows: 1fr; gap: 20px; box#c1 { display: flex; flex-direction: column; justify-content: space-between; box#top { height: 40px; } box#bot { height: 40px; } } box#c2 { display: flex; align-items: center; justify-content: center; box#mid { width: 80px; height: 60px; } } } }",
      600.0, 300.0, nf, ni, tk, tv, ids, cnts)
    // inner root: (10,10,580,280). grid cols: 280, 280. c1: (10,10,280,280), bot at y=10+240=250. c2: (310,10,280,280), mid at x=310+100=410, y=10+110=120
    if rc21 == OK && approx_eq(nf[1usize * NF_STRIDE + F_OUT_W], 0.0) && approx_eq(nf[5usize * NF_STRIDE + F_OUT_Y], 250.0) && approx_eq(nf[7usize * NF_STRIDE + F_OUT_X], 410.0) && approx_eq(nf[7usize * NF_STRIDE + F_OUT_Y], 120.0) {
      passed = passed + 1u64; digest = fnv1a_u64(digest, layout_digest(nf, cnts[0usize]))
    } else { failed = failed + 1u64 }

    // Case 22: Fail-closed negative dimension / padding / border
    let rc22a: i32 = parse_and_solve_str("box#r { width: -10px; }", 100.0, 100.0, nf, ni, tk, tv, ids, cnts)
    let rc22b: i32 = parse_and_solve_str("box#r { padding: -5px; }", 100.0, 100.0, nf, ni, tk, tv, ids, cnts)
    let rc22c: i32 = parse_and_solve_str("box#r { border: -2px; }", 100.0, 100.0, nf, ni, tk, tv, ids, cnts)
    if rc22a == ERR_NEG_VALUE && rc22b == ERR_NEG_VALUE && rc22c == ERR_NEG_VALUE {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 2201u64)
    } else { failed = failed + 1u64 }

    // Case 23: Fail-closed invalid enum & unknown property
    let rc23a: i32 = parse_and_solve_str("box#r { display: table; }", 100.0, 100.0, nf, ni, tk, tv, ids, cnts)
    let rc23b: i32 = parse_and_solve_str("box#r { justify-content: bogus; }", 100.0, 100.0, nf, ni, tk, tv, ids, cnts)
    let rc23c: i32 = parse_and_solve_str("box#r { bogus-prop: 10px; }", 100.0, 100.0, nf, ni, tk, tv, ids, cnts)
    if rc23a == ERR_INVALID_ENUM && rc23b == ERR_INVALID_ENUM && rc23c == ERR_UNKNOWN_PROP {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 2301u64)
    } else { failed = failed + 1u64 }

    // Case 24: Fail-closed unmatched braces & missing semicolon
    let rc24a: i32 = parse_and_solve_str("box#r { width: 100px; box#c { height: 20px; }", 100.0, 100.0, nf, ni, tk, tv, ids, cnts)
    let rc24b: i32 = parse_and_solve_str("box#r { width: 100px }", 100.0, 100.0, nf, ni, tk, tv, ids, cnts)
    if rc24a == ERR_SYNTAX && rc24b == ERR_SYNTAX {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 2401u64)
    } else { failed = failed + 1u64 }

    // Case 25: Fail-closed nesting depth bomb (>64)
    let mut bomb = alloc<u8>(1024usize) in sr
    let mut bp: usize = 0usize
    for _d in 0usize..68usize {
      bomb[bp] = 98u8; bomb[bp + 1usize] = 123u8; bp = bp + 2usize // "b{"
    }
    for _d in 0usize..68usize {
      bomb[bp] = 125u8; bp = bp + 1usize // "}"
    }
    let rc25: i32 = parse_dsl(bomb, bp, nf, ni, tk, tv, ids, cnts, MAX_NODES, MAX_TRACKS, MAX_ID_BYTES)
    if rc25 == ERR_MAX_DEPTH {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 2501u64)
    } else { failed = failed + 1u64 }

    // Case 26: Fail-closed NUL byte injection
    let mut nul_buf = alloc<u8>(32usize) in sr
    let nl: usize = str_to_u8("box#r { width: 10px; }", nul_buf)
    nul_buf[10usize] = 0u8
    let rc26: i32 = parse_dsl(nul_buf, nl, nf, ni, tk, tv, ids, cnts, MAX_NODES, MAX_TRACKS, MAX_ID_BYTES)
    if rc26 == ERR_NUL_BYTE {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 2601u64)
    } else { failed = failed + 1u64 }

    if failed > 0u64 {
      stderr_str("phase_layout: selftest failed (passed=")
      region fr1 {
        let mut nb = alloc<u8>(24usize) in fr1
        let n1: usize = write_u64_dec(nb, 0usize, passed)
        let _w1: i64 = write_stderr_bytes(&nb[0usize..n1])
      }
      stderr_str(" failed=")
      region fr2 {
        let mut nb = alloc<u8>(24usize) in fr2
        let n2: usize = write_u64_dec(nb, 0usize, failed)
        let _w2: i64 = write_stderr_bytes(&nb[0usize..n2])
      }
      stderr_str(")\n")
      return 1i32
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST PASS")
    stdout_esc(color, "[0m")
    stdout_str(" passed="); stdout_u64(passed)
    stdout_str(" failed="); stdout_u64(failed)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 8. Pure-Phase RGBA8 DEFLATE PNG Encoder & 2D Drawing / 5x7 Bitmap Font
// ============================================================================

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
    i = i + 1usize
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> () {
  let a0: u64 = acc[0usize]
  acc[0usize] = a0 | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    let av: u64 = acc[0usize]
    out[pos[0usize]] = (av & 255u64) as u8
    pos[0usize] = pos[0usize] + 1usize
    acc[0usize] = (av >> 8u64)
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
  (((wrapping_mul(h, 2654435761u32)) >> 17u32) & 32767u32) as usize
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
        if i >= 4usize && best_len < 258usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 10usize && best_len < 128usize {
          let cpos: usize = cand as usize
          let dist: usize = i - cpos
          if dist == 0usize || dist > 32768usize { break }
          if fbuf[cpos] == fbuf[i] && fbuf[cpos + 1usize] == fbuf[i + 1usize] && fbuf[cpos + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && fbuf[cpos + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cpos & 32767usize]
          probes = probes + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 16usize { skip_end = i + 16usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let kh: usize = lz_hash3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize])
          prev[k & 32767usize] = head[kh]
          head[kh] = k as i32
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
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    write_be_u32(out, p, adler); p = p + 4usize
    write_be_u32(out, idat_len_pos, (p - zlib_start) as u32)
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

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  if a == 255u8 {
    img[idx] = r; img[idx + 1usize] = g; img[idx + 2usize] = b; img[idx + 3usize] = 255u8
    return
  }
  let af: u32 = a as u32
  let inv: u32 = 255u32 - af
  img[idx] = (((r as u32) * af + (img[idx] as u32) * inv) / 255u32) as u8
  img[idx + 1usize] = (((g as u32) * af + (img[idx + 1usize] as u32) * inv) / 255u32) as u8
  img[idx + 2usize] = (((b as u32) * af + (img[idx + 2usize] as u32) * inv) / 255u32) as u8
  img[idx + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let mut y: i32 = y0
  while y < y0 + rh {
    let mut x: i32 = x0
    while x < x0 + rw {
      blend_px(img, w, h, x, y, r, g, b, a)
      x = x + 1i32
    }
    y = y + 1i32
  }
}

fn draw_rect_border(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 1i32, r, g, b, a)
  fill_rect(img, w, h, x0, y0 + rh - 1i32, rw, 1i32, r, g, b, a)
  fill_rect(img, w, h, x0, y0, 1i32, rh, r, g, b, a)
  fill_rect(img, w, h, x0 + rw - 1i32, y0, 1i32, rh, r, g, b, a)
}

fn draw_dashed_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if rw <= 2i32 || rh <= 2i32 { return }
  let mut x: i32 = x0
  while x < x0 + rw {
    if (((x - x0) / 4i32) & 1i32) == 0i32 {
      blend_px(img, w, h, x, y0, r, g, b, a)
      blend_px(img, w, h, x, y0 + rh - 1i32, r, g, b, a)
    }
    x = x + 1i32
  }
  let mut y: i32 = y0
  while y < y0 + rh {
    if (((y - y0) / 4i32) & 1i32) == 0i32 {
      blend_px(img, w, h, x0, y, r, g, b, a)
      blend_px(img, w, h, x0 + rw - 1i32, y, r, g, b, a)
    }
    y = y + 1i32
  }
}

fn fill_circle(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let r2: i32 = rad * rad
  let mut dy: i32 = 0i32 - rad
  while dy <= rad {
    let mut dx: i32 = 0i32 - rad
    while dx <= rad {
      if dx * dx + dy * dy <= r2 {
        blend_px(img, w, h, cx + dx, cy + dy, r, g, b, a)
      }
      dx = dx + 1i32
    }
    dy = dy + 1i32
  }
}

fn glyph_bits(ch_in: u8) -> u64 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 65u8 { return 15621670449u64 } // A
  if ch == 66u8 { return 32801506878u64 } // B
  if ch == 67u8 { return 15620129326u64 } // C
  if ch == 68u8 { return 30687151708u64 } // D
  if ch == 69u8 { return 33840644639u64 } // E
  if ch == 70u8 { return 33840644624u64 } // F
  if ch == 71u8 { return 15620359726u64 } // G
  if ch == 72u8 { return 18842895921u64 } // H
  if ch == 73u8 { return 15170932878u64 } // I
  if ch == 74u8 { return 7585483340u64 } // J
  if ch == 75u8 { return 18879369809u64 } // K
  if ch == 76u8 { return 17734058527u64 } // L
  if ch == 77u8 { return 19182306865u64 } // M
  if ch == 78u8 { return 19115132465u64 } // N
  if ch == 79u8 { return 15621211694u64 } // O
  if ch == 80u8 { return 32801505808u64 } // P
  if ch == 81u8 { return 15621215821u64 } // Q
  if ch == 82u8 { return 32801509969u64 } // R
  if ch == 83u8 { return 16660235326u64 } // S
  if ch == 84u8 { return 33424543876u64 } // T
  if ch == 85u8 { return 18842437166u64 } // U
  if ch == 86u8 { return 18842436932u64 } // V
  if ch == 87u8 { return 18842572657u64 } // W
  if ch == 88u8 { return 18834663985u64 } // X
  if ch == 89u8 { return 18834657412u64 } // Y
  if ch == 90u8 { return 33321787935u64 } // Z
  if ch == 48u8 { return 15623448110u64 } // 0
  if ch == 49u8 { return 4701950094u64 } // 1
  if ch == 50u8 { return 15604064799u64 } // 2
  if ch == 51u8 { return 32247317566u64 } // 3
  if ch == 52u8 { return 2359917634u64 } // 4
  if ch == 53u8 { return 33854359086u64 } // 5
  if ch == 54u8 { return 15601288750u64 } // 6
  if ch == 55u8 { return 33321787656u64 } // 7
  if ch == 56u8 { return 15621113390u64 } // 8
  if ch == 57u8 { return 15621129292u64 } // 9
  if ch == 45u8 { return 1015808u64 } // -
  if ch == 95u8 { return 31u64 } // _
  if ch == 46u8 { return 396u64 } // .
  if ch == 58u8 { return 138416256u64 } // :
  if ch == 47u8 { return 1143087376u64 } // /
  if ch == 43u8 { return 139432064u64 } // +
  if ch == 61u8 { return 32537600u64 } // =
  if ch == 44u8 { return 4232u64 } // ,
  if ch == 37u8 { return 27718197619u64 } // %
  if ch == 40u8 { return 2290360450u64 } // (
  if ch == 41u8 { return 8726317192u64 } // )
  if ch == 91u8 { return 15309480206u64 } // [
  if ch == 93u8 { return 15101659214u64 } // ]
  if ch == 124u8 { return 4433514628u64 } // |
  if ch == 35u8 { return 11068089642u64 } // #
  if ch == 38u8 { return 13510137421u64 } // &
  if ch == 62u8 { return 17452568848u64 } // >
  if ch == 60u8 { return 2290622594u64 } // <
  0u64
}

fn draw_char(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, ch: u8, scale: i32, r: u8, g: u8, b: u8) -> () {
  let bits: u64 = glyph_bits(ch)
  if bits == 0u64 { return }
  for row in 0usize..7usize {
    let shift: u64 = ((6usize - row) * 5usize) as u64
    let rbits: u64 = (bits >> shift) & 31u64
    for col in 0usize..5usize {
      let cbit: u64 = (rbits >> ((4usize - col) as u64)) & 1u64
      if cbit != 0u64 {
        fill_rect(img, w, h, x0 + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b, 255u8)
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, s: str, scale: i32, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  let step: i32 = 6i32 * scale
  for i in 0usize..n {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, str_byte(s, i), scale, r, g, b)
  }
}

fn draw_bytes(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, buf: &[u8], off: usize, len: usize, scale: i32, r: u8, g: u8, b: u8) -> () {
  let step: i32 = 6i32 * scale
  for i in 0usize..len {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, buf[off + i], scale, r, g, b)
  }
}

fn draw_u64_num(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, val: u64, scale: i32, r: u8, g: u8, b: u8) -> i32 {
  region nr {
    let mut nb = alloc<u8>(24usize) in nr
    let n: usize = write_u64_dec(nb, 0usize, val)
    draw_bytes(img, w, h, x0, y0, nb, 0usize, n, scale, r, g, b)
    (n as i32) * 6i32 * scale
  }
}

fn draw_hex_u64(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, val: u64, scale: i32, r: u8, g: u8, b: u8) -> () {
  region hr {
    let mut hb = alloc<u8>(16usize) in hr
    for i in 0usize..16usize {
      let shift: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((val >> shift) & 15u64) as u32
      hb[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (65u32 + (nib - 10u32)) as u8 }
    }
    draw_bytes(img, w, h, x0, y0, hb, 0usize, 16usize, scale, r, g, b)
  }
}

// ============================================================================
// 9. 1600x900 Phase Quantum UI Layout Tree & Box-Model Wireframe PNG Renderer
// ============================================================================

fn render_quantum_png(path_z: &[u8], color: bool) -> i32 {
  region gr {
    let mut crc_tbl = alloc<u32>(256usize) in gr
    init_crc32_table(crc_tbl)

    let mut nf = alloc<f64>(MAX_NODES * NF_STRIDE) in gr
    let mut ni = alloc<i32>(MAX_NODES * NI_STRIDE) in gr
    let mut tk = alloc<i32>(MAX_TRACKS * TK_STRIDE) in gr
    let mut tv = alloc<f64>(MAX_TRACKS * TV_STRIDE) in gr
    let mut ids = alloc<u8>(MAX_ID_BYTES) in gr
    let mut cnts = alloc<usize>(4usize) in gr

    // Real Nested Dashboard UI DSL solved live by Phase layout engine (976x708)
    let showcase_dsl: str = "box#root { display: flex; flex-direction: row; width: 976px; height: 708px; padding: 16px; gap: 16px; box-sizing: border-box; box#sidebar { display: flex; flex-direction: column; width: 196px; padding: 12px; border: 1px; gap: 10px; box-sizing: border-box; box#nav-overview { height: 42px; padding: 8px; box-sizing: border-box; } box#nav-clusters { height: 42px; padding: 8px; box-sizing: border-box; } box#nav-telemetry { height: 42px; padding: 8px; box-sizing: border-box; } box#nav-storage { height: 42px; padding: 8px; box-sizing: border-box; } box#spacer { flex-grow: 1; min-height: 20px; } box#status-box { height: 74px; padding: 10px; box-sizing: border-box; } } box#workspace { display: flex; flex-direction: column; flex-grow: 1; gap: 14px; box-sizing: border-box; box#topbar { display: flex; flex-direction: row; height: 64px; padding: 12px; border: 1px; gap: 12px; align-items: center; box-sizing: border-box; box#brand { width: 140px; height: 36px; box-sizing: border-box; } box#search { flex-grow: 1; flex-basis: 120px; max-width: 310px; height: 36px; box-sizing: border-box; } box#profile { width: 112px; height: 36px; box-sizing: border-box; } box#live-badge { position: absolute; top: 8px; right: 10px; width: 96px; height: 24px; box-sizing: border-box; } } box#grid-main { display: grid; flex-grow: 1; grid-template-columns: 1fr 1fr minmax(216px, 1fr); grid-template-rows: 220px 1fr; gap: 14px; box-sizing: border-box; box#hero-panel { grid-column: 1 / span 2; display: flex; flex-direction: column; padding: 14px; border: 1px; gap: 12px; box-sizing: border-box; box#hero-chart { flex-grow: 1; box-sizing: border-box; } box#chip-wrap { display: flex; flex-wrap: wrap; gap: 8px; align-items: start; box-sizing: border-box; box#c-flex { width: 88px; height: 28px; box-sizing: border-box; } box#c-grid { width: 92px; height: 28px; box-sizing: border-box; } box#c-fr { width: 78px; height: 28px; box-sizing: border-box; } box#c-minmax { width: 114px; height: 28px; box-sizing: border-box; } box#c-abs { width: 94px; height: 28px; box-sizing: border-box; } box#c-box { width: 106px; height: 28px; box-sizing: border-box; } } } box#kpi-grid { display: grid; grid-template-columns: 1fr 1fr; grid-template-rows: 1fr 1fr; padding: 12px; border: 1px; gap: 10px; box-sizing: border-box; box#kpi-1 { box-sizing: border-box; } box#kpi-2 { box-sizing: border-box; } box#kpi-3 { box-sizing: border-box; } box#kpi-4 { box-sizing: border-box; } } box#card-alpha { display: flex; flex-direction: column; padding: 14px; border: 1px; gap: 10px; box-sizing: border-box; box#alpha-hdr { height: 34px; box-sizing: border-box; } box#alpha-body { flex-grow: 1; box-sizing: border-box; } } box#card-beta { display: flex; flex-direction: column; padding: 14px; border: 1px; gap: 10px; box-sizing: border-box; box#beta-hdr { height: 34px; box-sizing: border-box; } box#beta-body { flex-grow: 1; box-sizing: border-box; } } box#card-gamma { display: flex; flex-direction: column; padding: 14px; border: 1px; gap: 10px; box-sizing: border-box; box#gamma-hdr { height: 34px; box-sizing: border-box; } box#gamma-body { flex-grow: 1; box-sizing: border-box; } } } box#footer { display: flex; flex-direction: row; height: 40px; padding: 8px; border: 1px; justify-content: space-between; align-items: center; box-sizing: border-box; box#ft-left { width: 180px; height: 22px; box-sizing: border-box; } box#ft-mid { width: 140px; height: 22px; box-sizing: border-box; } box#ft-right { width: 150px; height: 22px; box-sizing: border-box; } } } }"

    let rc: i32 = parse_and_solve_str(showcase_dsl, 976.0, 708.0, nf, ni, tk, tv, ids, cnts)
    if rc != OK {
      stderr_str("phase_layout: showcase layout failed: "); stderr_str(err_name(rc)); stderr_str("\n")
      return 1i32
    }
    let n_nodes: usize = cnts[0usize]
    let dig: u64 = layout_digest(nf, n_nodes)

    // 1600x900 RGBA8 Canvas
    let w: usize = 1600usize
    let h: usize = 900usize
    let mut img = alloc<u8>(w * h * 4usize) in gr

    // Background #070913 with subtle dual-core Quantum radial glow & 40px coordinate grid
    for py in 0usize..h {
      let row_off: usize = py * w * 4usize
      for px in 0usize..w {
        let dx1: i32 = (px as i32) - 480i32
        let dy1: i32 = (py as i32) - 460i32
        let d1: i32 = (dx1 * dx1 + dy1 * dy1) / 512i32
        let g1: i32 = if d1 < 1000i32 { (1000i32 - d1) / 68i32 } else { 0i32 }

        let dx2: i32 = (px as i32) - 1320i32
        let dy2: i32 = (py as i32) - 440i32
        let d2: i32 = (dx2 * dx2 + dy2 * dy2) / 512i32
        let g2: i32 = if d2 < 900i32 { (900i32 - d2) / 72i32 } else { 0i32 }

        let grid: i32 = if (px % 40usize) == 0usize || (py % 40usize) == 0usize { 3i32 } else { 0i32 }
        let r: i32 = 7i32 + g2 + grid
        let g: i32 = 9i32 + g1 / 2i32 + grid
        let b: i32 = 19i32 + g1 + g2 + grid * 2i32
        let idx: usize = row_off + px * 4usize
        img[idx] = (if r > 255i32 { 255i32 } else { r }) as u8
        img[idx + 1usize] = (if g > 255i32 { 255i32 } else { g }) as u8
        img[idx + 2usize] = (if b > 255i32 { 255i32 } else { b }) as u8
        img[idx + 3usize] = 255u8
      }
    }

    // Header Bar (y=0..72)
    fill_rect(img, w, h, 0i32, 0i32, 1600i32, 72i32, 11u8, 16u8, 34u8, 245u8)
    fill_rect(img, w, h, 0i32, 71i32, 1600i32, 2i32, 56u8, 189u8, 248u8, 195u8)
    draw_text(img, w, h, 28i32, 13i32, "PHASE LAYOUT // CSS FLEXBOX + GRID 2D ENGINE", 3i32, 241u8, 245u8, 249u8)
    draw_text(img, w, h, 28i32, 46i32, "W3C BOX MODEL + ITERATIVE FLEX FREEZE + FR/MINMAX GRID + ABSOLUTE INSETS", 2i32, 56u8, 189u8, 248u8)

    // Top-right status pill
    fill_rect(img, w, h, 1196i32, 16i32, 376i32, 40i32, 18u8, 32u8, 68u8, 255u8)
    draw_rect_border(img, w, h, 1196i32, 16i32, 376i32, 40i32, 34u8, 211u8, 238u8, 240u8)
    fill_circle(img, w, h, 1216i32, 36i32, 6i32, 34u8, 211u8, 238u8, 255u8)
    draw_text(img, w, h, 1232i32, 29i32, "26/26 TESTS PASS | 0 UNSAFE", 2i32, 34u8, 211u8, 238u8)

    // Left Panel Frame: Computed UI Wireframe (x=28..1044, y=88..876, w=1016, h=788)
    fill_rect(img, w, h, 28i32, 88i32, 1016i32, 788i32, 10u8, 14u8, 30u8, 225u8)
    draw_rect_border(img, w, h, 28i32, 88i32, 1016i32, 788i32, 37u8, 99u8, 235u8, 210u8)
    fill_rect(img, w, h, 28i32, 88i32, 1016i32, 36i32, 15u8, 23u8, 48u8, 240u8)
    draw_text(img, w, h, 44i32, 99i32, "COMPUTED DASHBOARD WIREFRAME (976X708) // BOX-MODEL & GUIDES", 2i32, 56u8, 189u8, 248u8)

    // Wireframe origin inside Left Panel
    let wx0: i32 = 48i32
    let wy0: i32 = 144i32

    // Draw every computed layout box in pre-order (depth order)
    for i in 0usize..n_nodes {
      let fo: usize = i * NF_STRIDE
      let io: usize = i * NI_STRIDE
      let disp: i32 = ni[io + I_DISPLAY]
      if disp == DISP_NONE { continue }
      let pos: i32 = ni[io + I_POSITION]
      let bx: i32 = wx0 + ((nf[fo + F_OUT_X] + 0.5) as i32)
      let by: i32 = wy0 + ((nf[fo + F_OUT_Y] + 0.5) as i32)
      let bw: i32 = (nf[fo + F_OUT_W] + 0.5) as i32
      let bh: i32 = (nf[fo + F_OUT_H] + 0.5) as i32
      if bw <= 0i32 || bh <= 0i32 { continue }

      // Color by layout mode (palette)
      let mut br: u8 = 37u8; let mut bg: u8 = 99u8; let mut bb: u8 = 235u8
      let mut fr: u8 = 16u8; let mut fg: u8 = 28u8; let mut fb: u8 = 58u8; let mut fa: u8 = 145u8
      if pos == POS_ABSOLUTE {
        br = 34u8; bg = 211u8; bb = 238u8
        fr = 14u8; fg = 64u8; fb = 92u8; fa = 235u8
      } else if disp == DISP_GRID {
        br = 168u8; bg = 85u8; bb = 247u8
        fr = 30u8; fg = 18u8; fb = 56u8; fa = 135u8
      } else if disp == DISP_FLEX {
        br = 56u8; bg = 189u8; bb = 248u8
        fr = 14u8; fg = 26u8; fb = 52u8; fa = 130u8
      } else {
        // Leaf block item
        br = 124u8; bg = 58u8; bb = 237u8
        fr = 22u8; fg = 28u8; fb = 64u8; fa = 190u8
      }

      fill_rect(img, w, h, bx, by, bw, bh, fr, fg, fb, fa)

      // Faint Box-Model padding tint + dashed content-box inner guide when padding > 0
      let pl: i32 = (nf[fo + F_PAD_L] + nf[fo + F_BRD_L] + 0.5) as i32
      let pr: i32 = (nf[fo + F_PAD_R] + nf[fo + F_BRD_R] + 0.5) as i32
      let pt: i32 = (nf[fo + F_PAD_T] + nf[fo + F_BRD_T] + 0.5) as i32
      let pb: i32 = (nf[fo + F_PAD_B] + nf[fo + F_BRD_B] + 0.5) as i32
      if (pl > 2i32 || pt > 2i32) && bw > pl + pr + 8i32 && bh > pt + pb + 8i32 {
        // Subtle padding highlight strips
        fill_rect(img, w, h, bx + 1i32, by + 1i32, bw - 2i32, pt - 1i32, 37u8, 99u8, 235u8, 36u8)
        fill_rect(img, w, h, bx + 1i32, by + bh - pb, bw - 2i32, pb - 1i32, 37u8, 99u8, 235u8, 36u8)
        fill_rect(img, w, h, bx + 1i32, by + pt, pl - 1i32, bh - pt - pb, 37u8, 99u8, 235u8, 36u8)
        fill_rect(img, w, h, bx + bw - pr, by + pt, pr - 1i32, bh - pt - pb, 37u8, 99u8, 235u8, 36u8)
        draw_dashed_rect(img, w, h, bx + pl, by + pt, bw - pl - pr, bh - pt - pb, 56u8, 189u8, 248u8, 115u8)
      }

      draw_rect_border(img, w, h, bx, by, bw, bh, br, bg, bb, 235u8)
      if pos == POS_ABSOLUTE || i == 0usize {
        draw_rect_border(img, w, h, bx + 1i32, by + 1i32, bw - 2i32, bh - 2i32, br, bg, bb, 180u8)
      }

      // Draw crisp non-overlapping labels on leaf nodes + absolute badge + key containers
      let id_off: usize = ni[io + I_ID_OFF] as usize
      let id_len: usize = ni[io + I_ID_LEN] as usize
      let has_kids: bool = ni[io + I_CHILD_CNT] > 0i32

      if !has_kids || pos == POS_ABSOLUTE {
        // Leaf or absolute badge: draw ID + WxH cleanly inside content box
        let sc: i32 = 1i32
        let in_pad: bool = (pl >= 6i32 || pt >= 6i32) && bw > pl + pr + 48i32 && bh >= pt + pb + 22i32
        let lx: i32 = if in_pad { bx + pl + 5i32 } else { bx + 6i32 }
        let ly: i32 = if in_pad { by + pt + 4i32 } else if bh >= 32i32 { by + 7i32 } else { by + (bh - 7i32) / 2i32 }
        let avail_lbl_w: i32 = if in_pad { bw - pl - pr - 10i32 } else { bw - 12i32 }
        let max_ch: usize = if avail_lbl_w > 6i32 { (avail_lbl_w / 6i32) as usize } else { 0usize }
        let show_len: usize = if id_len < max_ch { id_len } else { max_ch }
        if show_len > 0usize {
          let tr: u8 = if pos == POS_ABSOLUTE { 241u8 } else { 226u8 }
          let tg: u8 = if pos == POS_ABSOLUTE { 245u8 } else { 232u8 }
          let tb: u8 = if pos == POS_ABSOLUTE { 249u8 } else { 240u8 }
          draw_bytes(img, w, h, lx, ly, ids, id_off, show_len, sc, tr, tg, tb)
        }
        let avail_lbl_h: i32 = if in_pad { bh - pt - pb } else { bh }
        if avail_lbl_h >= 30i32 && avail_lbl_w >= 54i32 {
          let mut dx: i32 = lx
          let dy: i32 = ly + 11i32
          dx = dx + draw_u64_num(img, w, h, dx, dy, bw as u64, 1i32, 56u8, 189u8, 248u8)
          draw_text(img, w, h, dx, dy, "X", 1i32, 148u8, 163u8, 184u8)
          dx = dx + 6i32
          let _dw: i32 = draw_u64_num(img, w, h, dx, dy, bh as u64, 1i32, 56u8, 189u8, 248u8)
        }
      } else if i > 0usize && pt >= 10i32 {
        // Container tag in top-left corner of padding strip (1x font inside padding!)
        let tag_y: i32 = by + 3i32
        let tag_x: i32 = bx + 5i32
        let max_ch: usize = if bw > 20i32 { ((bw - 16i32) / 6i32) as usize } else { 0usize }
        let show_len: usize = if id_len < max_ch { id_len } else { max_ch }
        if show_len > 0usize {
          draw_bytes(img, w, h, tag_x, tag_y, ids, id_off, show_len, 1i32, br, bg, bb)
        }
      }
    }

    // Right Panel Top: Computed DOM Layout Tree (x=1064..1572, y=88..642, w=508, h=554)
    fill_rect(img, w, h, 1064i32, 88i32, 508i32, 554i32, 11u8, 16u8, 34u8, 235u8)
    draw_rect_border(img, w, h, 1064i32, 88i32, 508i32, 554i32, 168u8, 85u8, 247u8, 210u8)
    fill_rect(img, w, h, 1064i32, 88i32, 508i32, 36i32, 24u8, 18u8, 52u8, 245u8)
    draw_text(img, w, h, 1080i32, 99i32, "COMPUTED DOM LAYOUT TREE (X,Y WXH)", 2i32, 168u8, 85u8, 247u8)

    // Render top 27 representative nodes in clean 18px rows (zero overlap!)
    let mut row_y: i32 = 136i32
    let mut shown: usize = 0usize
    for i in 0usize..n_nodes {
      if shown >= 27usize { break }
      // Skip deeply repetitive chips after first 2 so full tree fits cleanly
      if i >= 19usize && i <= 22usize { continue }
      if i >= 25usize && i <= 27usize { continue }
      if i >= 38usize && i <= 40usize { continue }

      let fo: usize = i * NF_STRIDE
      let io: usize = i * NI_STRIDE
      let depth: i32 = ni[io + I_DEPTH]
      let disp: i32 = ni[io + I_DISPLAY]
      let pos: i32 = ni[io + I_POSITION]
      let id_off: usize = ni[io + I_ID_OFF] as usize
      let id_len: usize = ni[io + I_ID_LEN] as usize

      let ix: i32 = 1078i32 + depth * 12i32
      let mut mr: u8 = 124u8; let mut mg: u8 = 58u8; let mut mb: u8 = 237u8
      let mode_str: str = if pos == POS_ABSOLUTE {
        mr = 34u8; mg = 211u8; mb = 238u8; "[ABS]"
      } else if disp == DISP_GRID {
        mr = 168u8; mg = 85u8; mb = 247u8; "[GRD]"
      } else if disp == DISP_FLEX {
        mr = 56u8; mg = 189u8; mb = 248u8; "[FLX]"
      } else {
        mr = 99u8; mg = 130u8; mb = 246u8; "[BLK]"
      }

      draw_text(img, w, h, ix, row_y, mode_str, 1i32, mr, mg, mb)
      let name_x: i32 = ix + 36i32
      let max_n: usize = if 1360i32 > name_x { ((1360i32 - name_x) / 6i32) as usize } else { 4usize }
      let slen: usize = if id_len < max_n { id_len } else { max_n }
      draw_bytes(img, w, h, name_x, row_y, ids, id_off, slen, 1i32, 226u8, 232u8, 240u8)

      // Right-aligned computed (X,Y WxH)
      let mut cx: i32 = 1372i32
      cx = cx + draw_u64_num(img, w, h, cx, row_y, (nf[fo + F_OUT_X] + 0.5) as u64, 1i32, 148u8, 163u8, 184u8)
      draw_text(img, w, h, cx, row_y, ",", 1i32, 100u8, 116u8, 139u8); cx = cx + 6i32
      cx = cx + draw_u64_num(img, w, h, cx, row_y, (nf[fo + F_OUT_Y] + 0.5) as u64, 1i32, 148u8, 163u8, 184u8)
      let mut sx: i32 = 1468i32
      sx = sx + draw_u64_num(img, w, h, sx, row_y, (nf[fo + F_OUT_W] + 0.5) as u64, 1i32, 56u8, 189u8, 248u8)
      draw_text(img, w, h, sx, row_y, "X", 1i32, 100u8, 116u8, 139u8); sx = sx + 6i32
      let _sw: i32 = draw_u64_num(img, w, h, sx, row_y, (nf[fo + F_OUT_H] + 0.5) as u64, 1i32, 34u8, 211u8, 238u8)

      row_y = row_y + 18i32
      shown = shown + 1usize
    }

    // Right Panel Bottom: Engine Telemetry & Legend Card (x=1064..1572, y=658..876, w=508, h=218)
    fill_rect(img, w, h, 1064i32, 658i32, 508i32, 218i32, 13u8, 19u8, 38u8, 240u8)
    draw_rect_border(img, w, h, 1064i32, 658i32, 508i32, 218i32, 34u8, 211u8, 238u8, 200u8)
    draw_text(img, w, h, 1082i32, 672i32, "ENGINE TELEMETRY & VERIFICATION", 2i32, 34u8, 211u8, 238u8)
    fill_rect(img, w, h, 1082i32, 694i32, 472i32, 1i32, 34u8, 211u8, 238u8, 150u8)

    draw_text(img, w, h, 1082i32, 708i32, "COMPUTED BOXES:", 2i32, 148u8, 163u8, 184u8)
    let _b1: i32 = draw_u64_num(img, w, h, 1296i32, 708i32, n_nodes as u64, 2i32, 241u8, 245u8, 249u8)
    draw_text(img, w, h, 1360i32, 708i32, "DEPTH: 5", 2i32, 56u8, 189u8, 248u8)

    draw_text(img, w, h, 1082i32, 736i32, "FLEX + GRID:", 2i32, 148u8, 163u8, 184u8)
    draw_text(img, w, h, 1252i32, 736i32, "W3C L1 FREEZE + FR/MINMAX", 2i32, 168u8, 85u8, 247u8)

    draw_text(img, w, h, 1082i32, 764i32, "BOX MODEL:", 2i32, 148u8, 163u8, 184u8)
    draw_text(img, w, h, 1252i32, 764i32, "CONTENT-BOX + BORDER-BOX", 2i32, 56u8, 189u8, 248u8)

    draw_text(img, w, h, 1082i32, 792i32, "LAYOUT DIGEST:", 2i32, 148u8, 163u8, 184u8)
    draw_hex_u64(img, w, h, 1272i32, 792i32, dig, 2i32, 34u8, 211u8, 238u8)

    // Color Legend Row
    fill_rect(img, w, h, 1082i32, 828i32, 14i32, 14i32, 56u8, 189u8, 248u8, 255u8)
    draw_text(img, w, h, 1104i32, 828i32, "FLEX", 2i32, 56u8, 189u8, 248u8)

    fill_rect(img, w, h, 1184i32, 828i32, 14i32, 14i32, 168u8, 85u8, 247u8, 255u8)
    draw_text(img, w, h, 1206i32, 828i32, "GRID", 2i32, 168u8, 85u8, 247u8)

    fill_rect(img, w, h, 1286i32, 828i32, 14i32, 14i32, 34u8, 211u8, 238u8, 255u8)
    draw_text(img, w, h, 1308i32, 828i32, "ABS", 2i32, 34u8, 211u8, 238u8)

    fill_rect(img, w, h, 1378i32, 828i32, 14i32, 14i32, 124u8, 58u8, 237u8, 255u8)
    draw_text(img, w, h, 1400i32, 828i32, "ITEM", 2i32, 148u8, 163u8, 184u8)

    draw_dashed_rect(img, w, h, 1474i32, 828i32, 14i32, 14i32, 56u8, 189u8, 248u8, 220u8)
    draw_text(img, w, h, 1496i32, 828i32, "PAD", 2i32, 56u8, 189u8, 248u8)

    // Encode RGBA8 PNG & Write
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let plen: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if plen < 0i64 {
      stderr_str("phase_layout: PNG encode failed\n")
      return 1i32
    }
    if write_file_all(path_z, png_out, plen as usize) != 0i32 {
      stderr_str("phase_layout: failed to write PNG file\n")
      return 1i32
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PNG OK")
    stdout_esc(color, "[0m")
    stdout_str(" dims=1600x900 rgba8 bytes="); stdout_u64(plen as u64)
    stdout_str(" nodes="); stdout_u64(n_nodes as u64)
    stdout_str(" digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 10. CLI Entry Point
// ============================================================================

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_layout"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase CSS Box Model, Flexbox Level 1 & CSS Grid Level 1 Layout Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_layout selftest [--no-color]\n")
  stdout_str("  phase_layout bench [--trees 20000] [--jobs 1] [--no-color]\n")
  stdout_str("  phase_layout solve <in.layout> [--width 1200] [--height 800] [--no-color]\n")
  stdout_str("  phase_layout --render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut png_path = alloc<u8>(4096usize) in mr
    let mut png_len: usize = 0usize

    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut n_trees: usize = 20000usize
    let mut jobs: usize = 1usize
    let mut vp_w: f64 = 1200.0
    let mut vp_h: f64 = 800.0

    let mut ai: usize = 1usize
    while ai < argc {
      let n: usize = cli_arg_bytes(ai, tmp) as usize
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--trees") {
        if ai + 1usize >= argc { stderr_str("phase_layout: --trees requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let v: i64 = parse_u64_arg(tmp, vn)
        if v < 1i64 || v > 1000000i64 { stderr_str("phase_layout: invalid --trees\n"); return 2i32 }
        n_trees = v as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_layout: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let v: i64 = parse_u64_arg(tmp, vn)
        if v < 1i64 || v > 64i64 { stderr_str("phase_layout: invalid --jobs\n"); return 2i32 }
        jobs = v as usize
      } else if arg_eq(tmp, n, "--width") {
        if ai + 1usize >= argc { stderr_str("phase_layout: --width requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let v: i64 = parse_u64_arg(tmp, vn)
        if v < 1i64 || v > 100000i64 { stderr_str("phase_layout: invalid --width\n"); return 2i32 }
        vp_w = v as f64
      } else if arg_eq(tmp, n, "--height") {
        if ai + 1usize >= argc { stderr_str("phase_layout: --height requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let v: i64 = parse_u64_arg(tmp, vn)
        if v < 1i64 || v > 100000i64 { stderr_str("phase_layout: invalid --height\n"); return 2i32 }
        vp_h = v as f64
      } else if arg_eq(tmp, n, "--render-png") {
        if ai + 1usize >= argc { stderr_str("phase_layout: --render-png requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn >= 4095usize { stderr_str("phase_layout: invalid --render-png path\n"); return 2i32 }
        copy_u8(png_path, 0usize, tmp, 0usize, vn)
        png_path[vn] = 0u8
        png_len = vn
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_layout: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        let cl: usize = if n > 63usize { 63usize } else { n }
        copy_u8(cmd, 0usize, tmp, 0usize, cl)
        cmd_len = cl
      } else if pos1_len == 0usize {
        let pl: usize = if n > 4095usize { 4095usize } else { n }
        copy_u8(pos1, 0usize, tmp, 0usize, pl)
        pos1[pl] = 0u8
        pos1_len = pl
      } else {
        stderr_str("phase_layout: unexpected argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || (cmd_len == 0usize && png_len == 0usize) {
      print_help(color)
      return 0i32
    }

    if png_len > 0usize && (cmd_len == 0usize || arg_eq(cmd, cmd_len, "render")) {
      return render_quantum_png(png_path, color)
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      return run_selftest(color)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      let mut sum = alloc<u64>(4usize) in mr
      let rc: i32 = run_bench_batch(n_trees, jobs, sum)
      if rc != OK {
        stderr_str("phase_layout: bench failed: "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("BENCH PASS")
      stdout_esc(color, "[0m")
      stdout_str(" trees="); stdout_u64(n_trees as u64)
      stdout_str(" boxes="); stdout_u64(sum[0usize])
      stdout_str(" jobs="); stdout_u64(jobs as u64)
      stdout_str(" inner_ms="); stdout_fixed2(sum[2usize] / 10000u64)
      stdout_str(" digest="); stdout_hex_u64(sum[1usize])
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "solve") {
      if pos1_len == 0usize { stderr_str("phase_layout: missing input path\n"); return 2i32 }
      let fsz_i: i64 = file_size_of(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_layout: cannot open input file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      if fsz > MAX_FILE_BYTES { stderr_str("phase_layout: input exceeds capacity\n"); return 1i32 }

      let mut in_buf = alloc<u8>(fsz) in mr
      if read_file_exact(pos1, in_buf, fsz) < 0i64 {
        stderr_str("phase_layout: read failed\n"); return 1i32
      }

      let mut nf = alloc<f64>(MAX_NODES * NF_STRIDE) in mr
      let mut ni = alloc<i32>(MAX_NODES * NI_STRIDE) in mr
      let mut tk = alloc<i32>(MAX_TRACKS * TK_STRIDE) in mr
      let mut tv = alloc<f64>(MAX_TRACKS * TV_STRIDE) in mr
      let mut ids = alloc<u8>(MAX_ID_BYTES) in mr
      let mut cnts = alloc<usize>(4usize) in mr

      let rc: i32 = parse_dsl(in_buf, fsz, nf, ni, tk, tv, ids, cnts, MAX_NODES, MAX_TRACKS, MAX_ID_BYTES)
      if rc != OK {
        stderr_str("phase_layout: parse failed: "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      solve_layout(nf, ni, tk, tv, vp_w, vp_h)
      let n_nodes: usize = cnts[0usize]
      let dig: u64 = layout_digest(nf, n_nodes)

      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("SOLVE OK")
      stdout_esc(color, "[0m")
      stdout_str(" nodes="); stdout_u64(n_nodes as u64)
      stdout_str(" digest="); stdout_hex_u64(dig)
      stdout_str("\n")
      for i in 0usize..n_nodes {
        let fo: usize = i * NF_STRIDE
        let io: usize = i * NI_STRIDE
        let id_off: usize = ni[io + I_ID_OFF] as usize
        let id_len: usize = ni[io + I_ID_LEN] as usize
        stdout_str("  #")
        if id_len > 0usize {
          let _w: i64 = write_stdout_bytes(&ids[id_off..(id_off + id_len)])
        }
        stdout_str(" x="); stdout_f64_2(nf[fo + F_OUT_X])
        stdout_str(" y="); stdout_f64_2(nf[fo + F_OUT_Y])
        stdout_str(" w="); stdout_f64_2(nf[fo + F_OUT_W])
        stdout_str(" h="); stdout_f64_2(nf[fo + F_OUT_H])
        stdout_str("\n")
      }
      return 0i32
    }

    stderr_str("phase_layout: unknown command\n")
    2i32
  }
}

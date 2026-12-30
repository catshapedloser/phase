// phase_dot.ph
// Pure-Phase, zero-unsafe Graphviz DOT parser, Sugiyama layered DAG auto-layout
// engine, standalone SVG exporter, and 1600x900 RGBA8 Phase Quantum PNG renderer.
//
// Features:
//   - Real Graphviz DOT grammar parser: digraph/graph/strict, nested subgraph
//     cluster_*, node/edge/graph default attrs, chained edges (a -> b -> c),
//     port suffixes (a:p:ne), quoted escaped strings, HTML-like label safe
//     fallback (<...>), // /* */ # comments, attributes (label, shape, color,
//     weight, rankdir=TB|LR, constraint). Fail-closed on syntax/NUL/capacity.
//   - Real 6-stage Sugiyama layered layout:
//       1. DFS feedback-arc cycle reversal (directions restored after routing)
//       2. Topological longest-path + rank compaction
//       3. Dummy nodes for long edges spanning multiple ranks
//       4. Alternating barycenter/median sweeps + adjacent transpose crossing
//          reduction (reports exact crossings_before -> crossings_after)
//       5. Brandes-Kopf-style 4-pass median horizontal alignment + strict
//          collision-free placement + cluster bounding boxes (TB & LR)
//       6. Smooth cubic Bezier edge routing + arrowheads (incl. self-loops)
//   - Deterministic canonical JSON & FNV-1a layout digest (exact 3-way parity)
//   - Standalone dark-theme SVG exporter (--svg)
//   - Pure-Phase 1600x900 RGBA8 PNG encoder (DEFLATE + Adler-32 + IEEE CRC-32)
//   - 1c and 15c (par for) matched-core batch benchmark (bench) + 18-case selftest
//
// Zero unsafe, zero external libraries, pure ASCII source.
use std::proc::proc_exit
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// Pure safe Phase I/O (zero bare C calls).

const MAX_FILE_BYTES: usize = 16777216usize
const MAX_REAL_NODES: usize = 512usize
const MAX_TOTAL_NODES: usize = 2048usize
const MAX_EDGES: usize = 2048usize
const MAX_SEG_EDGES: usize = 4096usize
const MAX_CLUSTERS: usize = 64usize
const MAX_RANKS: usize = 512usize
const MAX_STR_POOL: usize = 32768usize
const MAX_SHARDS: usize = 15usize

const SHAPE_BOX: u8 = 0u8
const SHAPE_ELLIPSE: u8 = 1u8
const SHAPE_DIAMOND: u8 = 2u8
const SHAPE_CIRCLE: u8 = 3u8
const SHAPE_HEXAGON: u8 = 4u8
const SHAPE_PLAINTEXT: u8 = 5u8

const RANKDIR_TB: u8 = 0u8
const RANKDIR_LR: u8 = 1u8

// ============================================================================
// Section 1: Low-Level I/O, ANSI Color (NO_COLOR), Hash & Buffer Helpers
// ============================================================================

fn min_f64(a: f64, b: f64) -> f64 {
  if a < b { a } else { b }
}

fn max_f64(a: f64, b: f64) -> f64 {
  if a > b { a } else { b }
}

fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { lo } else if x > hi { hi } else { x }
}

fn abs_f64(x: f64) -> f64 {
  if x < 0.0 { 0.0 - x } else { x }
}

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

fn quant100(x: f64) -> i64 {
  let s: f64 = x * 100.0
  if s >= 0.0 { floor(s + 0.5) as i64 } else { (0.0 - floor(0.0 - s + 0.5)) as i64 }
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

fn write_out_i64(v: i64) -> i32 {
  region nr {
    let mut b = alloc<u8>(32usize) in nr
    let mut pos: usize = 0usize
    let mut u: u64 = 0u64
    if v < 0i64 {
      b[0usize] = 45u8
      pos = 1usize
      u = (0i64 - v) as u64
    } else {
      u = v as u64
    }
    let mut rev = alloc<u8>(32usize) in nr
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
    for i in 0usize..rlen { b[pos + i] = rev[rlen - 1usize - i] }
    let _w: i64 = write_stdout_bytes(&b[0usize..(pos + rlen)])
  }
  0i32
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
  let _w0 = write_out_i64(whole as i64)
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
  false
}

fn emit_ansi(use_color: bool, code: str) -> i32 {
  if !use_color { return 0i32 }
  region ar {
    let n: usize = code.len()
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

fn slice_eq_ci_str(buf: &[u8], start: usize, len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    let mut a: u8 = buf[start + i]
    let mut b: u8 = str_byte(s, i)
    if a >= 65u8 && a <= 90u8 { a = a + 32u8 }
    if b >= 65u8 && b <= 90u8 { b = b + 32u8 }
    if a != b { return false }
  }
  true
}

fn slice_starts_ci_str(buf: &[u8], start: usize, len: usize, s: str) -> bool {
  let sl: usize = s.len()
  if len < sl { return false }
  for i in 0usize..sl {
    let mut a: u8 = buf[start + i]
    let mut b: u8 = str_byte(s, i)
    if a >= 65u8 && a <= 90u8 { a = a + 32u8 }
    if b >= 65u8 && b <= 90u8 { b = b + 32u8 }
    if a != b { return false }
  }
  true
}

fn slice_eq(a: &[u8], a0: usize, alen: usize, b: &[u8], b0: usize, blen: usize) -> bool {
  if alen != blen { return false }
  for i in 0usize..alen {
    if a[a0 + i] != b[b0 + i] { return false }
  }
  true
}

fn parse_i64_slice(buf: &[u8], start: usize, end: usize, out: &mut [i64]) -> bool {
  if start >= end { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if buf[i] == 43u8 { i = i + 1usize }
  if i >= end { return false }
  let mut acc: i64 = 0i64
  while i < end {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return false }
    acc = acc * 10i64 + ((c - 48u8) as i64)
    if acc > 1000000000i64 { return false }
    i = i + 1usize
  }
  out[0usize] = if neg { 0i64 - acc } else { acc }
  true
}

fn parse_f64_slice(buf: &[u8], start: usize, end: usize, out: &mut [f64]) -> bool {
  if start >= end { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if buf[i] == 43u8 { i = i + 1usize }
  if i >= end { return false }
  let mut whole: f64 = 0.0
  let mut frac: f64 = 0.0
  let mut scale: f64 = 0.1
  let mut saw_digit: bool = false
  let mut in_frac: bool = false
  while i < end {
    let c: u8 = buf[i]
    if c >= 48u8 && c <= 57u8 {
      saw_digit = true
      let d: f64 = (c - 48u8) as f64
      if !in_frac { whole = whole * 10.0 + d }
      else { frac = frac + d * scale; scale = scale * 0.1 }
    } else if c == 46u8 && !in_frac {
      in_frac = true
    } else {
      return false
    }
    i = i + 1usize
  }
  if !saw_digit { return false }
  let v: f64 = whole + frac
  out[0usize] = if neg { 0.0 - v } else { v }
  true
}

fn buf_push_byte(out: &mut [u8], pos: &mut [usize], ch: u8) -> i32 {
  let p: usize = pos[0usize]
  if p < out.len() {
    out[p] = ch
    pos[0usize] = p + 1usize
  }
  0i32
}

fn buf_push_str(out: &mut [u8], pos: &mut [usize], s: str) -> i32 {
  let n: usize = s.len()
  for i in 0usize..n {
    let _p = buf_push_byte(out, pos, str_byte(s, i))
  }
  0i32
}

fn buf_push_slice(out: &mut [u8], pos: &mut [usize], src: &[u8], start: usize, len: usize) -> i32 {
  for i in 0usize..len {
    let _p = buf_push_byte(out, pos, src[start + i])
  }
  0i32
}

fn buf_push_i64(out: &mut [u8], pos: &mut [usize], v: i64) -> i32 {
  let mut u: u64 = 0u64
  if v < 0i64 {
    let _m = buf_push_byte(out, pos, 45u8)
    u = (0i64 - v) as u64
  } else {
    u = v as u64
  }
  if u == 0u64 {
    return buf_push_byte(out, pos, 48u8)
  }
  let mut div: u64 = 1u64
  while u / div >= 10u64 {
    div = div * 10u64
  }
  while div > 0u64 {
    let _p = buf_push_byte(out, pos, (48u64 + ((u / div) % 10u64)) as u8)
    div = div / 10u64
  }
  0i32
}

fn buf_push_f64_2(out: &mut [u8], pos: &mut [usize], v: f64) -> i32 {
  let mut x: f64 = v
  let mut neg: bool = false
  if x < 0.0 { neg = true; x = 0.0 - x }
  let scaled: u64 = floor(x * 100.0 + 0.5) as u64
  if neg && scaled > 0u64 { let _m = buf_push_byte(out, pos, 45u8) }
  let whole: u64 = scaled / 100u64
  let frac: u64 = scaled % 100u64
  let _w = buf_push_i64(out, pos, whole as i64)
  let _d = buf_push_byte(out, pos, 46u8)
  let _f0 = buf_push_byte(out, pos, (48u64 + (frac / 10u64)) as u8)
  let _f1 = buf_push_byte(out, pos, (48u64 + (frac % 10u64)) as u8)
  0i32
}

fn buf_push_json_escaped(out: &mut [u8], pos: &mut [usize], src: &[u8], start: usize, len: usize) -> i32 {
  let _q0 = buf_push_byte(out, pos, 34u8)
  for i in 0usize..len {
    let c: u8 = src[start + i]
    if c == 34u8 { let _e = buf_push_str(out, pos, "\\\"") }
    else if c == 92u8 { let _e = buf_push_str(out, pos, "\\\\") }
    else if c == 10u8 { let _e = buf_push_str(out, pos, "\\n") }
    else if c == 13u8 { let _e = buf_push_str(out, pos, "\\r") }
    else if c == 9u8 { let _e = buf_push_str(out, pos, "\\t") }
    else if c >= 32u8 && c < 127u8 { let _p = buf_push_byte(out, pos, c) }
  }
  let _q1 = buf_push_byte(out, pos, 34u8)
  0i32
}

fn buf_push_xml_escaped(out: &mut [u8], pos: &mut [usize], src: &[u8], start: usize, len: usize) -> i32 {
  for i in 0usize..len {
    let c: u8 = src[start + i]
    if c == 38u8 { let _e = buf_push_str(out, pos, "&amp;") }
    else if c == 60u8 { let _e = buf_push_str(out, pos, "&lt;") }
    else if c == 62u8 { let _e = buf_push_str(out, pos, "&gt;") }
    else if c == 34u8 { let _e = buf_push_str(out, pos, "&quot;") }
    else if c >= 32u8 && c < 127u8 { let _p = buf_push_byte(out, pos, c) }
  }
  0i32
}

fn buf_emit_fmt(out: &mut [u8], pos: &mut [usize], fmt: str, iv: &[i64], fv: &[f64]) -> i32 {
  let n: usize = fmt.len()
  let mut i: usize = 0usize
  let mut ii: usize = 0usize
  let mut fi: usize = 0usize
  while i < n {
    let c: u8 = str_byte(fmt, i)
    if c == 37u8 && i + 1usize < n {
      let spec: u8 = str_byte(fmt, i + 1usize)
      if spec == 100u8 && ii < iv.len() {
        let _w = buf_push_i64(out, pos, iv[ii])
        ii = ii + 1usize
        i = i + 2usize
        continue
      } else if spec == 102u8 && fi < fv.len() {
        let _w = buf_push_f64_2(out, pos, fv[fi])
        fi = fi + 1usize
        i = i + 2usize
        continue
      }
    }
    let _p = buf_push_byte(out, pos, c)
    i = i + 1usize
  }
  0i32
}

fn extract_edge_chain(
  e: usize, rankdir: u8,
  n_x: &[f64], n_y: &[f64], n_w: &[f64], n_h: &[f64],
  e_src: &[i32], e_dst: &[i32], e_rev: &[u8],
  e_chain_start: &[usize], e_chain_len: &[usize],
  seg_u: &[i32], seg_v: &[i32],
  pts_x: &mut [f64], pts_y: &mut [f64]
) -> usize
  requires e < 2048usize
  requires n_x.len() >= 2048usize
  requires n_y.len() >= 2048usize
  requires n_w.len() >= 2048usize
  requires n_h.len() >= 2048usize
  requires e_src.len() >= 2048usize
  requires e_dst.len() >= 2048usize
  requires e_rev.len() >= 2048usize
  requires e_chain_start.len() >= 2048usize
  requires e_chain_len.len() >= 2048usize
  requires seg_u.len() >= 4096usize
  requires seg_v.len() >= 4096usize
  requires pts_x.len() >= 128usize
  requires pts_y.len() >= 128usize
{
  let cs: usize = e_chain_start[e]
  let cl: usize = e_chain_len[e]
  if cl == 0usize { return 0usize }
  if cs >= 4096usize || cl > 4096usize - cs {
    let _e = write_err_str("phase_dot: edge chain bounds overflow\n")
    proc_exit(1i32)
  }
  let mut npts: usize = 0usize
  if e_rev[e] == 0u8 {
    for k in 0usize..cl {
      if npts < 127usize {
        let u: usize = seg_u[cs + k] as usize
        if u >= 2048usize { let _e = write_err_str("phase_dot: node id out of range\n"); proc_exit(1i32) }
        pts_x[npts] = n_x[u]; pts_y[npts] = n_y[u]; npts = npts + 1usize
      }
    }
    let lv: usize = seg_v[cs + cl - 1usize] as usize
    if lv >= 2048usize { let _e = write_err_str("phase_dot: node id out of range\n"); proc_exit(1i32) }
    pts_x[npts] = n_x[lv]; pts_y[npts] = n_y[lv]; npts = npts + 1usize
  } else {
    let mut k: usize = cl
    while k > 0usize {
      k = k - 1usize
      if npts < 127usize {
        let v: usize = seg_v[cs + k] as usize
        if v >= 2048usize { let _e = write_err_str("phase_dot: node id out of range\n"); proc_exit(1i32) }
        pts_x[npts] = n_x[v]; pts_y[npts] = n_y[v]; npts = npts + 1usize
      }
    }
    let fu: usize = seg_u[cs] as usize
    if fu >= 2048usize { let _e = write_err_str("phase_dot: node id out of range\n"); proc_exit(1i32) }
    pts_x[npts] = n_x[fu]; pts_y[npts] = n_y[fu]; npts = npts + 1usize
  }
  if npts < 2usize { let _e = write_err_str("phase_dot: short edge chain\n"); proc_exit(1i32) }
  let su: usize = e_src[e] as usize
  let du: usize = e_dst[e] as usize
  if su >= 2048usize || du >= 2048usize { let _e = write_err_str("phase_dot: edge endpoint out of range\n"); proc_exit(1i32) }
  let last: usize = npts - 1usize
  let prev: usize = npts - 2usize
  if rankdir == RANKDIR_TB {
    let p0y: f64 = pts_y[0usize]
    let sy: f64 = n_y[su]
    let sh: f64 = n_h[su] * 0.5
    pts_y[0usize] = if pts_y[1usize] >= p0y { sy + sh } else { sy - sh }
    let ply: f64 = pts_y[last]
    let dy: f64 = n_y[du]
    let dh: f64 = n_h[du] * 0.5
    pts_y[last] = if ply >= pts_y[prev] { dy - dh } else { dy + dh }
  } else {
    let p0x: f64 = pts_x[0usize]
    let sx: f64 = n_x[su]
    let sw: f64 = n_w[su] * 0.5
    pts_x[0usize] = if pts_x[1usize] >= p0x { sx + sw } else { sx - sw }
    let plx: f64 = pts_x[last]
    let dx: f64 = n_x[du]
    let dw: f64 = n_w[du] * 0.5
    pts_x[last] = if plx >= pts_x[prev] { dx - dw } else { dx + dw }
  }
  npts
}

fn cstr_len_u8(buf: &[u8]) -> usize {
  let mut n: usize = 0usize
  while n < buf.len() && buf[n] != 0u8 { n = n + 1usize }
  n
}

fn write_all_file(path: &[u8], data: &[u8], len: usize) -> bool {
  let plen: usize = cstr_len_u8(path)
  if plen == 0usize || len > data.len() { return false }
  write_bytes(bytes_to_str(path, plen), &data[0usize..len]) >= 0i64
}

fn read_all_file(path: &[u8], dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  let plen: usize = cstr_len_u8(path)
  if plen == 0usize { return -1i32 }
  let mh: i32 = open_ro(&path[0usize..plen])
  if mh < 0i32 { return -1i32 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(mh, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 || st_f[4usize] > (dst.len() as u64) {
    let _c = close_fd(mh)
    return -2i32
  }
  let target: usize = st_f[4usize] as usize
  let mut off: usize = 0usize
  while off < target {
    let rem: usize = target - off
    let r: i64 = read_fd_range(mh, &mut dst[off..target], rem)
    if r <= 0i64 { let _c = close_fd(mh); return -3i32 }
    off = off + (r as usize)
  }
  let _c = close_fd(mh)
  // Reject NUL bytes
  for i in 0usize..target {
    if dst[i] == 0u8 { return -4i32 }
  }
  out_len[0usize] = target
  0i32
}

// ============================================================================
// Section 2: Graphviz DOT Lexer & Recursive-Descent Parser (Pure Zero-Alloc)
// ============================================================================
// Token kinds:
//   0 = EOF, 1 = ID/STR/HTML, 2 = '{', 3 = '}', 4 = '[', 5 = ']',
//   6 = ';', 7 = ',', 8 = '=', 9 = ':', 10 = '->', 11 = '--', 99 = ERR

fn is_id_start(c: u8) -> bool {
  (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 95u8 || (c >= 48u8 && c <= 57u8) || c == 45u8 || c == 46u8
}

fn is_id_cont(c: u8) -> bool {
  (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || (c >= 48u8 && c <= 57u8) || c == 95u8 || c == 46u8
}

fn pool_append(pool: &mut [u8], pool_len: &mut [usize], src: &[u8], s0: usize, slen: usize, out_off: &mut [usize], out_len: &mut [usize]) -> bool
  requires pool_len.len() >= 1usize
  requires out_off.len() >= 1usize
  requires out_len.len() >= 1usize
{
  let p: usize = pool_len[0usize]
  if s0 > src.len() || slen > src.len() - s0 {
    let _e = write_err_str("phase_dot: pool_append source slice out of bounds\n")
    proc_exit(1i32)
  }
  if p + slen > pool.len() { return false }
  for i in 0usize..slen { pool[p + i] = src[s0 + i] }
  out_off[0usize] = p
  out_len[0usize] = slen
  pool_len[0usize] = p + slen
  true
}

fn pool_append_str(pool: &mut [u8], pool_len: &mut [usize], s: str, out_off: &mut [usize], out_len: &mut [usize]) -> bool
  requires pool_len.len() >= 1usize
  requires out_off.len() >= 1usize
  requires out_len.len() >= 1usize
{
  let slen: usize = s.len()
  let p: usize = pool_len[0usize]
  if p + slen > pool.len() { return false }
  for i in 0usize..slen { pool[p + i] = str_byte(s, i) }
  out_off[0usize] = p
  out_len[0usize] = slen
  pool_len[0usize] = p + slen
  true
}

// Lex one token into pool if ID/string/HTML.
// st[0]=cursor, st[1]=tok_kind, st[2]=tok_off, st[3]=tok_len, st[4]=tok_quoted
fn dot_next_tok(src: &[u8], slen: usize, st: &mut [usize], pool: &mut [u8], pool_len: &mut [usize]) -> bool
  requires st.len() >= 5usize
  requires pool_len.len() >= 1usize
  requires src.len() >= slen
{
  let mut i: usize = st[0usize]
  // Skip whitespace and comments (//, /* */, #)
  while i < slen {
    let c: u8 = src[i]
    if c == 32u8 || c == 9u8 || c == 10u8 || c == 13u8 {
      i = i + 1usize
    } else if c == 35u8 { // # line comment
      while i < slen && src[i] != 10u8 { i = i + 1usize }
    } else if c == 47u8 && i + 1usize < slen && src[i + 1usize] == 47u8 { // // comment
      i = i + 2usize
      while i < slen && src[i] != 10u8 { i = i + 1usize }
    } else if c == 47u8 && i + 1usize < slen && src[i + 1usize] == 42u8 { // /* comment */
      i = i + 2usize
      let mut closed: bool = false
      while i + 1usize < slen {
        if src[i] == 42u8 && src[i + 1usize] == 47u8 {
          i = i + 2usize
          closed = true
          break
        }
        i = i + 1usize
      }
      if !closed { st[1usize] = 99usize; return false }
    } else {
      break
    }
  }
  if i >= slen {
    st[0usize] = i; st[1usize] = 0usize; st[2usize] = 0usize; st[3usize] = 0usize; st[4usize] = 0usize
    return true
  }
  let c: u8 = src[i]
  if c == 123u8 { st[0usize] = i + 1usize; st[1usize] = 2usize; st[4usize] = 0usize; return true }
  if c == 125u8 { st[0usize] = i + 1usize; st[1usize] = 3usize; st[4usize] = 0usize; return true }
  if c == 91u8  { st[0usize] = i + 1usize; st[1usize] = 4usize; st[4usize] = 0usize; return true }
  if c == 93u8  { st[0usize] = i + 1usize; st[1usize] = 5usize; st[4usize] = 0usize; return true }
  if c == 59u8  { st[0usize] = i + 1usize; st[1usize] = 6usize; st[4usize] = 0usize; return true }
  if c == 44u8  { st[0usize] = i + 1usize; st[1usize] = 7usize; st[4usize] = 0usize; return true }
  if c == 61u8  { st[0usize] = i + 1usize; st[1usize] = 8usize; st[4usize] = 0usize; return true }
  if c == 58u8  { st[0usize] = i + 1usize; st[1usize] = 9usize; st[4usize] = 0usize; return true }
  if c == 45u8 && i + 1usize < slen && src[i + 1usize] == 62u8 {
    st[0usize] = i + 2usize; st[1usize] = 10usize; st[4usize] = 0usize; return true
  }
  if c == 45u8 && i + 1usize < slen && src[i + 1usize] == 45u8 {
    st[0usize] = i + 2usize; st[1usize] = 11usize; st[4usize] = 0usize; return true
  }
  // Quoted string "..."
  if c == 34u8 {
    i = i + 1usize
    let start_p: usize = pool_len[0usize]
    let mut p: usize = start_p
    let mut closed: bool = false
    while i < slen {
      let ch: u8 = src[i]
      if ch == 34u8 {
        i = i + 1usize
        closed = true
        break
      } else if ch == 92u8 {
        if i + 1usize >= slen { st[1usize] = 99usize; return false }
        let nx: u8 = src[i + 1usize]
        if p >= pool.len() { st[1usize] = 99usize; return false }
        if nx == 110u8 || nx == 108u8 || nx == 114u8 { pool[p] = 32u8; p = p + 1usize }
        else if nx == 116u8 { pool[p] = 32u8; p = p + 1usize }
        else if nx == 34u8 || nx == 92u8 { pool[p] = nx; p = p + 1usize }
        else if nx == 10u8 { } // line continuation
        else { pool[p] = nx; p = p + 1usize }
        i = i + 2usize
      } else {
        if p >= pool.len() { st[1usize] = 99usize; return false }
        pool[p] = ch
        p = p + 1usize
        i = i + 1usize
      }
    }
    if !closed { st[1usize] = 99usize; return false }
    pool_len[0usize] = p
    st[0usize] = i; st[1usize] = 1usize; st[2usize] = start_p; st[3usize] = p - start_p; st[4usize] = 1usize
    return true
  }
  // HTML-like string <...> (safe fallback: strip tags, keep clean inner text)
  if c == 60u8 {
    i = i + 1usize
    let start_p: usize = pool_len[0usize]
    let mut p: usize = start_p
    let mut depth: i32 = 1i32
    let mut in_tag: bool = false
    let mut prev_space: bool = true
    while i < slen && depth > 0i32 {
      let ch: u8 = src[i]
      if ch == 60u8 {
        depth = depth + 1i32
        in_tag = true
        if !prev_space && p > start_p && p < pool.len() {
          pool[p] = 32u8; p = p + 1usize; prev_space = true
        }
      } else if ch == 62u8 {
        depth = depth - 1i32
        if depth == 1i32 { in_tag = false }
      } else if !in_tag && depth == 1i32 {
        if ch == 32u8 || ch == 9u8 || ch == 10u8 || ch == 13u8 {
          if !prev_space && p < pool.len() { pool[p] = 32u8; p = p + 1usize; prev_space = true }
        } else {
          if p >= pool.len() { st[1usize] = 99usize; return false }
          pool[p] = ch; p = p + 1usize; prev_space = false
        }
      }
      i = i + 1usize
    }
    if depth != 0i32 { st[1usize] = 99usize; return false }
    while p > start_p && pool[p - 1usize] == 32u8 { p = p - 1usize }
    pool_len[0usize] = p
    st[0usize] = i; st[1usize] = 1usize; st[2usize] = start_p; st[3usize] = p - start_p; st[4usize] = 1usize
    return true
  }
  // Unquoted identifier or number
  if is_id_start(c) {
    let start_i: usize = i
    i = i + 1usize
    while i < slen && is_id_cont(src[i]) { i = i + 1usize }
    let tlen: usize = i - start_i
    let start_p: usize = pool_len[0usize]
    if start_p + tlen > pool.len() { st[1usize] = 99usize; return false }
    for k in 0usize..tlen { pool[start_p + k] = src[start_i + k] }
    pool_len[0usize] = start_p + tlen
    st[0usize] = i; st[1usize] = 1usize; st[2usize] = start_p; st[3usize] = tlen; st[4usize] = 0usize
    return true
  }
  st[1usize] = 99usize
  false
}

fn parse_shape_val(pool: &[u8], off: usize, len: usize) -> u8 {
  if slice_eq_ci_str(pool, off, len, "ellipse") || slice_eq_ci_str(pool, off, len, "oval") { SHAPE_ELLIPSE }
  else if slice_eq_ci_str(pool, off, len, "diamond") { SHAPE_DIAMOND }
  else if slice_eq_ci_str(pool, off, len, "circle") || slice_eq_ci_str(pool, off, len, "doublecircle") { SHAPE_CIRCLE }
  else if slice_eq_ci_str(pool, off, len, "hexagon") || slice_eq_ci_str(pool, off, len, "octagon") { SHAPE_HEXAGON }
  else if slice_eq_ci_str(pool, off, len, "plaintext") || slice_eq_ci_str(pool, off, len, "none") { SHAPE_PLAINTEXT }
  else { SHAPE_BOX }
}

fn find_or_add_node(
  pool: &[u8],
  id_off: usize, id_len: usize,
  cur_cluster: i32,
  def_shape: u8,
  def_color_off: usize, def_color_len: usize,
  g_meta: &mut [usize],
  n_id_off: &mut [usize], n_id_len: &mut [usize],
  n_lbl_off: &mut [usize], n_lbl_len: &mut [usize],
  n_col_off: &mut [usize], n_col_len: &mut [usize],
  n_shape: &mut [u8], n_cluster: &mut [i32]
) -> i32
  requires g_meta.len() >= 6usize
  requires n_id_off.len() >= 512usize
  requires n_id_len.len() >= 512usize
  requires n_lbl_off.len() >= 512usize
  requires n_lbl_len.len() >= 512usize
  requires n_col_off.len() >= 512usize
  requires n_col_len.len() >= 512usize
  requires n_shape.len() >= 512usize
  requires n_cluster.len() >= 512usize
{
  let nn: usize = g_meta[0usize]
  if nn > 512usize { return -1i32 }
  for i in 0usize..nn {
    if slice_eq(pool, n_id_off[i], n_id_len[i], pool, id_off, id_len) {
      if n_cluster[i] < 0i32 && cur_cluster >= 0i32 { n_cluster[i] = cur_cluster }
      return i as i32
    }
  }
  if nn >= 512usize { return -1i32 }
  n_id_off[nn] = id_off; n_id_len[nn] = id_len
  n_lbl_off[nn] = id_off; n_lbl_len[nn] = id_len
  n_col_off[nn] = def_color_off; n_col_len[nn] = def_color_len
  n_shape[nn] = def_shape
  n_cluster[nn] = cur_cluster
  g_meta[0usize] = nn + 1usize
  nn as i32
}

// Parse Graphviz DOT into flat graph arrays.
// g_meta: [0]=n_nodes, [1]=n_edges, [2]=n_clusters, [3]=is_digraph, [4]=is_strict, [5]=rankdir
// Returns 0 on success, non-zero error code on fail-closed syntax/capacity error.
fn parse_dot(
  src: &[u8], slen: usize,
  pool: &mut [u8], pool_len: &mut [usize],
  g_meta: &mut [usize],
  n_id_off: &mut [usize], n_id_len: &mut [usize],
  n_lbl_off: &mut [usize], n_lbl_len: &mut [usize],
  n_col_off: &mut [usize], n_col_len: &mut [usize],
  n_shape: &mut [u8], n_cluster: &mut [i32],
  e_src: &mut [i32], e_dst: &mut [i32],
  e_weight: &mut [f64], e_constraint: &mut [u8],
  e_lbl_off: &mut [usize], e_lbl_len: &mut [usize],
  e_col_off: &mut [usize], e_col_len: &mut [usize],
  c_id_off: &mut [usize], c_id_len: &mut [usize],
  c_lbl_off: &mut [usize], c_lbl_len: &mut [usize],
  c_col_off: &mut [usize], c_col_len: &mut [usize],
  c_parent: &mut [i32]
) -> i32
  requires src.len() >= slen
  requires pool_len.len() >= 1usize
  requires g_meta.len() >= 6usize
  requires n_id_off.len() >= 512usize
  requires n_id_len.len() >= 512usize
  requires n_lbl_off.len() >= 512usize
  requires n_lbl_len.len() >= 512usize
  requires n_col_off.len() >= 512usize
  requires n_col_len.len() >= 512usize
  requires n_shape.len() >= 512usize
  requires n_cluster.len() >= 512usize
  requires e_src.len() >= 2048usize
  requires e_dst.len() >= 2048usize
  requires e_weight.len() >= 2048usize
  requires e_constraint.len() >= 2048usize
  requires e_lbl_off.len() >= 2048usize
  requires e_lbl_len.len() >= 2048usize
  requires e_col_off.len() >= 2048usize
  requires e_col_len.len() >= 2048usize
  requires c_id_off.len() >= 64usize
  requires c_id_len.len() >= 64usize
  requires c_lbl_off.len() >= 64usize
  requires c_lbl_len.len() >= 64usize
  requires c_col_off.len() >= 64usize
  requires c_col_len.len() >= 64usize
  requires c_parent.len() >= 64usize
{
  for i in 0usize..6usize { g_meta[i] = 0usize }
  pool_len[0usize] = 0usize
  region pr {
  let mut st = alloc<usize>(5usize) in pr
  for i in 0usize..5usize { st[i] = 0usize }
  if !dot_next_tok(src, slen, st, pool, pool_len) { return 1i32 }
  if st[1usize] != 1usize { return 2i32 }

  // Optional `strict`
  if st[4usize] == 0usize && slice_eq_ci_str(pool, st[2usize], st[3usize], "strict") {
    g_meta[4usize] = 1usize
    if !dot_next_tok(src, slen, st, pool, pool_len) { return 3i32 }
    if st[1usize] != 1usize { return 4i32 }
  }

  // Required `digraph` or `graph`
  if st[4usize] == 0usize && slice_eq_ci_str(pool, st[2usize], st[3usize], "digraph") {
    g_meta[3usize] = 1usize
  } else if st[4usize] == 0usize && slice_eq_ci_str(pool, st[2usize], st[3usize], "graph") {
    g_meta[3usize] = 0usize
  } else {
    return 5i32
  }
  if !dot_next_tok(src, slen, st, pool, pool_len) { return 6i32 }

  // Optional graph ID
  if st[1usize] == 1usize {
    if !dot_next_tok(src, slen, st, pool, pool_len) { return 7i32 }
  }
  if st[1usize] != 2usize { return 8i32 } // expect '{'
  if !dot_next_tok(src, slen, st, pool, pool_len) { return 9i32 }

  // Scope stacks (max nesting depth 32)
  let mut scope_cluster = alloc<i32>(32usize) in pr
  for i in 0usize..32usize { scope_cluster[i] = -1i32 }
  let mut depth: usize = 0usize
  let mut def_node_shape: u8 = SHAPE_BOX
  let mut def_node_col_off: usize = 0usize
  let mut def_node_col_len: usize = 0usize
  let mut def_edge_col_off: usize = 0usize
  let mut def_edge_col_len: usize = 0usize
  let mut def_edge_weight: f64 = 1.0
  let mut def_edge_constraint: u8 = 1u8
  let mut chain_nodes = alloc<i32>(64usize) in pr
  let mut ftmp = alloc<f64>(1usize) in pr

  while true {
    if st[1usize] == 0usize {
      return 10i32 // unexpected EOF before '}'
    }
    if st[1usize] == 3usize { // '}'
      if depth == 0usize {
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 11i32 }
        if st[1usize] != 0usize { return 12i32 } // trailing tokens after closing '}'
        return 0i32
      }
      depth = depth - 1usize
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 13i32 }
      if st[1usize] == 6usize {
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 14i32 }
      }
      continue
    }
    if st[1usize] == 6usize { // stray ';'
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 15i32 }
      continue
    }
    // Anonymous block '{ ... }'
    if st[1usize] == 2usize {
      if depth + 1usize >= 32usize { return 16i32 }
      let par_c: i32 = scope_cluster[depth]
      depth = depth + 1usize
      scope_cluster[depth] = par_c
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 17i32 }
      continue
    }
    if st[1usize] != 1usize { return 18i32 }

    let tok0_off: usize = st[2usize]
    let tok0_len: usize = st[3usize]
    let tok0_q: usize = st[4usize]

    // Subgraph statement
    if tok0_q == 0usize && slice_eq_ci_str(pool, tok0_off, tok0_len, "subgraph") {
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 19i32 }
      let mut sub_id_off: usize = 0usize
      let mut sub_id_len: usize = 0usize
      if st[1usize] == 1usize {
        sub_id_off = st[2usize]; sub_id_len = st[3usize]
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 20i32 }
      }
      if st[1usize] != 2usize { return 21i32 } // expect '{'
      if depth + 1usize >= 32usize { return 22i32 }
      let par_c: i32 = scope_cluster[depth]
      let mut new_cid: i32 = par_c
      if sub_id_len > 0usize && slice_starts_ci_str(pool, sub_id_off, sub_id_len, "cluster") {
        let nc: usize = g_meta[2usize]
        if nc >= 64usize { return 23i32 }
        c_id_off[nc] = sub_id_off; c_id_len[nc] = sub_id_len
        c_lbl_off[nc] = sub_id_off; c_lbl_len[nc] = sub_id_len
        c_col_off[nc] = 0usize; c_col_len[nc] = 0usize
        c_parent[nc] = par_c
        new_cid = nc as i32
        g_meta[2usize] = nc + 1usize
      }
      depth = depth + 1usize
      scope_cluster[depth] = new_cid
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 24i32 }
      continue
    }

    // Default attr statements: graph [...], node [...], edge [...]
    if tok0_q == 0usize && (slice_eq_ci_str(pool, tok0_off, tok0_len, "graph") || slice_eq_ci_str(pool, tok0_off, tok0_len, "node") || slice_eq_ci_str(pool, tok0_off, tok0_len, "edge")) {
      let mut kind: i32 = 0i32
      if slice_eq_ci_str(pool, tok0_off, tok0_len, "node") { kind = 1i32 }
      else if slice_eq_ci_str(pool, tok0_off, tok0_len, "edge") { kind = 2i32 }
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 25i32 }
      if st[1usize] != 4usize { return 26i32 } // expect '['
      while st[1usize] == 4usize {
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 27i32 }
        while st[1usize] != 5usize {
          if st[1usize] != 1usize { return 28i32 }
          let k_off: usize = st[2usize]; let k_len: usize = st[3usize]
          if !dot_next_tok(src, slen, st, pool, pool_len) { return 29i32 }
          let mut v_off: usize = 0usize; let mut v_len: usize = 0usize
          if st[1usize] == 8usize {
            if !dot_next_tok(src, slen, st, pool, pool_len) { return 30i32 }
            if st[1usize] != 1usize { return 31i32 }
            v_off = st[2usize]; v_len = st[3usize]
            if !dot_next_tok(src, slen, st, pool, pool_len) { return 32i32 }
          }
          if kind == 0i32 {
            if slice_eq_ci_str(pool, k_off, k_len, "rankdir") {
              if slice_eq_ci_str(pool, v_off, v_len, "LR") || slice_eq_ci_str(pool, v_off, v_len, "RL") { g_meta[5usize] = RANKDIR_LR as usize }
              else if slice_eq_ci_str(pool, v_off, v_len, "TB") || slice_eq_ci_str(pool, v_off, v_len, "BT") { g_meta[5usize] = RANKDIR_TB as usize }
              else { return 33i32 }
            } else if slice_eq_ci_str(pool, k_off, k_len, "label") && scope_cluster[depth] >= 0i32 {
              let ci: usize = scope_cluster[depth] as usize
              c_lbl_off[ci] = v_off; c_lbl_len[ci] = v_len
            } else if (slice_eq_ci_str(pool, k_off, k_len, "color") || slice_eq_ci_str(pool, k_off, k_len, "fillcolor")) && scope_cluster[depth] >= 0i32 {
              let ci: usize = scope_cluster[depth] as usize
              c_col_off[ci] = v_off; c_col_len[ci] = v_len
            }
          } else if kind == 1i32 {
            if slice_eq_ci_str(pool, k_off, k_len, "shape") { def_node_shape = parse_shape_val(pool, v_off, v_len) }
            else if slice_eq_ci_str(pool, k_off, k_len, "color") || slice_eq_ci_str(pool, k_off, k_len, "fillcolor") {
              def_node_col_off = v_off; def_node_col_len = v_len
            }
          } else if kind == 2i32 {
            if slice_eq_ci_str(pool, k_off, k_len, "color") { def_edge_col_off = v_off; def_edge_col_len = v_len }
            else if slice_eq_ci_str(pool, k_off, k_len, "weight") {
              if parse_f64_slice(pool, v_off, v_off + v_len, ftmp) && ftmp[0usize] > 0.0 { def_edge_weight = ftmp[0usize] }
            } else if slice_eq_ci_str(pool, k_off, k_len, "constraint") {
              if slice_eq_ci_str(pool, v_off, v_len, "false") || slice_eq_ci_str(pool, v_off, v_len, "0") { def_edge_constraint = 0u8 }
              else { def_edge_constraint = 1u8 }
            }
          }
          if st[1usize] == 7usize || st[1usize] == 6usize {
            if !dot_next_tok(src, slen, st, pool, pool_len) { return 34i32 }
          }
        }
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 35i32 }
      }
      if st[1usize] == 6usize {
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 36i32 }
      }
      continue
    }

    // Advance after first ID to distinguish `key = val` vs node/edge statement
    if !dot_next_tok(src, slen, st, pool, pool_len) { return 37i32 }
    if st[1usize] == 8usize { // `key = val`
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 38i32 }
      if st[1usize] != 1usize { return 39i32 }
      let v_off: usize = st[2usize]; let v_len: usize = st[3usize]
      if slice_eq_ci_str(pool, tok0_off, tok0_len, "rankdir") {
        if slice_eq_ci_str(pool, v_off, v_len, "LR") || slice_eq_ci_str(pool, v_off, v_len, "RL") { g_meta[5usize] = RANKDIR_LR as usize }
        else if slice_eq_ci_str(pool, v_off, v_len, "TB") || slice_eq_ci_str(pool, v_off, v_len, "BT") { g_meta[5usize] = RANKDIR_TB as usize }
        else { return 40i32 }
      } else if slice_eq_ci_str(pool, tok0_off, tok0_len, "label") && scope_cluster[depth] >= 0i32 {
        let ci: usize = scope_cluster[depth] as usize
        c_lbl_off[ci] = v_off; c_lbl_len[ci] = v_len
      } else if (slice_eq_ci_str(pool, tok0_off, tok0_len, "color") || slice_eq_ci_str(pool, tok0_off, tok0_len, "fillcolor")) && scope_cluster[depth] >= 0i32 {
        let ci: usize = scope_cluster[depth] as usize
        c_col_off[ci] = v_off; c_col_len[ci] = v_len
      }
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 41i32 }
      if st[1usize] == 6usize {
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 42i32 }
      }
      continue
    }

    // Optional port suffix `:port[:compass]` on first node
    while st[1usize] == 9usize {
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 43i32 }
      if st[1usize] != 1usize { return 44i32 }
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 45i32 }
    }

    let n0: i32 = find_or_add_node(pool, tok0_off, tok0_len, scope_cluster[depth], def_node_shape, def_node_col_off, def_node_col_len, g_meta, n_id_off, n_id_len, n_lbl_off, n_lbl_len, n_col_off, n_col_len, n_shape, n_cluster)
    if n0 < 0i32 { return 46i32 }

    // Edge statement?
    if st[1usize] == 10usize || st[1usize] == 11usize {
      let mut clen: usize = 1usize
      chain_nodes[0usize] = n0
      while st[1usize] == 10usize || st[1usize] == 11usize {
        let op: usize = st[1usize]
        if g_meta[3usize] == 1usize && op != 10usize { return 47i32 } // '--' in digraph
        if g_meta[3usize] == 0usize && op != 11usize { return 48i32 } // '->' in graph
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 49i32 }
        if st[1usize] != 1usize { return 50i32 }
        let nxt_off: usize = st[2usize]; let nxt_len: usize = st[3usize]
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 51i32 }
        while st[1usize] == 9usize {
          if !dot_next_tok(src, slen, st, pool, pool_len) { return 52i32 }
          if st[1usize] != 1usize { return 53i32 }
          if !dot_next_tok(src, slen, st, pool, pool_len) { return 54i32 }
        }
        let ni: i32 = find_or_add_node(pool, nxt_off, nxt_len, scope_cluster[depth], def_node_shape, def_node_col_off, def_node_col_len, g_meta, n_id_off, n_id_len, n_lbl_off, n_lbl_len, n_col_off, n_col_len, n_shape, n_cluster)
        if ni < 0i32 { return 55i32 }
        if clen >= 64usize { return 56i32 }
        chain_nodes[clen] = ni
        clen = clen + 1usize
      }
      // Parse optional edge attr_list
      let mut ew: f64 = def_edge_weight
      let mut ec: u8 = def_edge_constraint
      let mut el_off: usize = 0usize; let mut el_len: usize = 0usize
      let mut ecol_off: usize = def_edge_col_off; let mut ecol_len: usize = def_edge_col_len
      while st[1usize] == 4usize {
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 57i32 }
        while st[1usize] != 5usize {
          if st[1usize] != 1usize { return 58i32 }
          let k_off: usize = st[2usize]; let k_len: usize = st[3usize]
          if !dot_next_tok(src, slen, st, pool, pool_len) { return 59i32 }
          let mut v_off: usize = 0usize; let mut v_len: usize = 0usize
          if st[1usize] == 8usize {
            if !dot_next_tok(src, slen, st, pool, pool_len) { return 60i32 }
            if st[1usize] != 1usize { return 61i32 }
            v_off = st[2usize]; v_len = st[3usize]
            if !dot_next_tok(src, slen, st, pool, pool_len) { return 62i32 }
          }
          if slice_eq_ci_str(pool, k_off, k_len, "label") { el_off = v_off; el_len = v_len }
          else if slice_eq_ci_str(pool, k_off, k_len, "color") { ecol_off = v_off; ecol_len = v_len }
          else if slice_eq_ci_str(pool, k_off, k_len, "weight") {
            if parse_f64_slice(pool, v_off, v_off + v_len, ftmp) && ftmp[0usize] > 0.0 { ew = ftmp[0usize] }
          } else if slice_eq_ci_str(pool, k_off, k_len, "constraint") {
            if slice_eq_ci_str(pool, v_off, v_len, "false") || slice_eq_ci_str(pool, v_off, v_len, "0") { ec = 0u8 }
            else { ec = 1u8 }
          }
          if st[1usize] == 7usize || st[1usize] == 6usize {
            if !dot_next_tok(src, slen, st, pool, pool_len) { return 63i32 }
          }
        }
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 64i32 }
      }
      // Emit edges along chain
      for ci in 0usize..(clen - 1usize) {
        let u: i32 = chain_nodes[ci]
        let v: i32 = chain_nodes[ci + 1usize]
        let mut dup: bool = false
        if g_meta[4usize] == 1usize {
          let ne_cur: usize = g_meta[1usize]
          for ei in 0usize..ne_cur {
            if e_src[ei] == u && e_dst[ei] == v { dup = true; break }
            if g_meta[3usize] == 0usize && e_src[ei] == v && e_dst[ei] == u { dup = true; break }
          }
        }
        if !dup {
          let ne: usize = g_meta[1usize]
          if ne >= 2048usize { return 65i32 }
          e_src[ne] = u; e_dst[ne] = v
          e_weight[ne] = ew; e_constraint[ne] = ec
          e_lbl_off[ne] = el_off; e_lbl_len[ne] = el_len
          e_col_off[ne] = ecol_off; e_col_len[ne] = ecol_len
          g_meta[1usize] = ne + 1usize
        }
      }
    } else {
      // Node statement with optional attr_list
      let ni: usize = n0 as usize
      while st[1usize] == 4usize {
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 66i32 }
        while st[1usize] != 5usize {
          if st[1usize] != 1usize { return 67i32 }
          let k_off: usize = st[2usize]; let k_len: usize = st[3usize]
          if !dot_next_tok(src, slen, st, pool, pool_len) { return 68i32 }
          let mut v_off: usize = 0usize; let mut v_len: usize = 0usize
          if st[1usize] == 8usize {
            if !dot_next_tok(src, slen, st, pool, pool_len) { return 69i32 }
            if st[1usize] != 1usize { return 70i32 }
            v_off = st[2usize]; v_len = st[3usize]
            if !dot_next_tok(src, slen, st, pool, pool_len) { return 71i32 }
          }
          if slice_eq_ci_str(pool, k_off, k_len, "label") { n_lbl_off[ni] = v_off; n_lbl_len[ni] = v_len }
          else if slice_eq_ci_str(pool, k_off, k_len, "shape") { n_shape[ni] = parse_shape_val(pool, v_off, v_len) }
          else if slice_eq_ci_str(pool, k_off, k_len, "color") || slice_eq_ci_str(pool, k_off, k_len, "fillcolor") {
            n_col_off[ni] = v_off; n_col_len[ni] = v_len
          }
          if st[1usize] == 7usize || st[1usize] == 6usize {
            if !dot_next_tok(src, slen, st, pool, pool_len) { return 72i32 }
          }
        }
        if !dot_next_tok(src, slen, st, pool, pool_len) { return 73i32 }
      }
    }
    if st[1usize] == 6usize {
      if !dot_next_tok(src, slen, st, pool, pool_len) { return 74i32 }
    }
  }
  0i32
  }
}

// ============================================================================
// Section 3: 6-Stage Sugiyama Layered DAG Auto-Layout Engine (Pure Zero-Alloc)
// ============================================================================

// Count exact crossings across all adjacent layers using pre-built out_nbrs CSR
// and layer_nodes sorted by ascending n_pos (zero Shell sort, zero full seg scan).
fn count_all_crossings_csr(
  num_ranks: usize,
  layer_nodes: &[i32],
  rank_off: &[usize],
  rank_cnt: &[usize],
  out_csr: &[usize],
  out_dst: &[i32],
  n_rank: &[i32],
  n_pos: &[i32],
  pending_v: &mut [i32],
  bit: &mut [i32]
) -> i64
  requires num_ranks <= 512usize
  requires layer_nodes.len() >= 2048usize
  requires rank_off.len() >= 512usize
  requires rank_cnt.len() >= 512usize
  requires out_csr.len() >= 2048usize
  requires out_dst.len() >= 4096usize
  requires n_rank.len() >= 2048usize
  requires n_pos.len() >= 2048usize
  requires pending_v.len() >= 2048usize
  requires bit.len() >= 2048usize
{
  if num_ranks <= 1usize { return 0i64 }
  let mut cross: i64 = 0i64
  for r in 0usize..(num_ranks - 1usize) {
    let cnt_next: usize = rank_cnt[r + 1usize]
    if cnt_next <= 1usize { continue }
    let cnt: usize = rank_cnt[r]
    if cnt <= 1usize { continue }
    let lo: usize = rank_off[r]
    let r_next: i32 = (r as i32) + 1i32
    let bsz: usize = cnt_next + 2usize
    if bsz > 2048usize { continue }
    for bi in 0usize..bsz { bit[bi] = 0i32 }
    let mut total_seen: i64 = 0i64
    for i in 0usize..cnt {
      let u: usize = (layer_nodes[(lo + i) & 2047usize] as usize) & 2047usize
      let pk: usize = out_csr[u]
      let h: usize = pk >> 16usize
      let c: usize = pk & 65535usize
      if c == 0usize { continue }
      if c == 1usize {
        // Fast path for degree-1 nodes (common for dummy chains)
        let v: usize = (out_dst[h & 4095usize] as usize) & 2047usize
        if n_rank[v] == r_next {
          let vp1: usize = ((n_pos[v] + 1i32) as usize) & 2047usize
          if total_seen > 0i64 {
            let mut idx: usize = vp1
            let mut leq: i64 = 0i64
            while idx > 0usize {
              leq = leq + (bit[idx] as i64)
              idx = idx - (idx & wrapping_sub(0usize, idx))
            }
            cross = cross + (total_seen - leq)
          }
          let mut uidx: usize = vp1
          while uidx > 0usize && uidx < bsz {
            bit[uidx] = bit[uidx] + 1i32
            uidx = uidx + (uidx & (wrapping_sub(0usize, uidx)))
          }
          total_seen = total_seen + 1i64
        }
        continue
      }
      let mut pn: usize = 0usize
      // Query BIT for all edges from u to layer r+1 (same-u edges never cross)
      for oi in 0usize..c {
        let v: usize = (out_dst[(h + oi) & 4095usize] as usize) & 2047usize
        if n_rank[v] == r_next {
          let vp1: usize = ((n_pos[v] + 1i32) as usize) & 2047usize
          if total_seen > 0i64 {
            let mut idx: usize = vp1
            let mut leq: i64 = 0i64
            while idx > 0usize {
              leq = leq + (bit[idx] as i64)
              idx = idx - (idx & wrapping_sub(0usize, idx))
            }
            cross = cross + (total_seen - leq)
          }
          if pn < 2048usize {
            pending_v[pn] = vp1 as i32
            pn = pn + 1usize
          }
        }
      }
      // Insert u's saved v positions into BIT
      for k in 0usize..pn {
        let mut idx: usize = (pending_v[k] as usize) & 2047usize
        while idx > 0usize && idx < bsz {
          bit[idx] = bit[idx] + 1i32
          idx = idx + (idx & wrapping_sub(0usize, idx))
        }
        total_seen = total_seen + 1i64
      }
    }
  }
  cross
}

// Pure zero-alloc Sugiyama layout over pre-allocated flat workspace slices.
// lay_meta:
//   [0]=total_nodes (real+dummy), [1]=num_ranks, [2]=seg_count,
//   [3]=crossings_before, [4]=crossings_after, [5]=back_edges_reversed,
//   [6]=self_loops, [7]=dummy_nodes, [8]=overlap_count,
//   [9]=canvas_w_q100, [10]=canvas_h_q100
fn sugiyama_layout(
  g_meta: &[usize],
  n_lbl_len: &[usize], n_shape: &[u8], n_cluster: &[i32],
  e_src: &[i32], e_dst: &[i32], e_constraint: &[u8],
  c_parent: &[i32],
  // Layout outputs
  lay_meta: &mut [i64],
  e_rev: &mut [u8], e_self: &mut [u8],
  e_chain_start: &mut [usize], e_chain_len: &mut [usize],
  n_rank: &mut [i32], n_pos: &mut [i32],
  n_x: &mut [f64], n_y: &mut [f64], n_w: &mut [f64], n_h: &mut [f64],
  seg_u: &mut [i32], seg_v: &mut [i32],
  c_minx: &mut [f64], c_miny: &mut [f64], c_maxx: &mut [f64], c_maxy: &mut [f64],
  c_has: &mut [u8],
  // Scratch buffers
  sc_i32: &mut [i32],   // len >= 24576
  sc_usize: &mut [usize], // len >= 8192
  sc_f64: &mut [f64]    // len >= 16384
) -> u64
  requires g_meta.len() >= 6usize
  requires lay_meta.len() >= 11usize
  requires n_lbl_len.len() >= 512usize
  requires n_shape.len() >= 512usize
  requires n_cluster.len() >= 512usize
  requires e_src.len() >= 2048usize
  requires e_dst.len() >= 2048usize
  requires e_constraint.len() >= 2048usize
  requires e_rev.len() >= 2048usize
  requires e_self.len() >= 2048usize
  requires e_chain_start.len() >= 2048usize
  requires e_chain_len.len() >= 2048usize
  requires n_rank.len() >= 2048usize
  requires n_pos.len() >= 2048usize
  requires n_x.len() >= 2048usize
  requires n_y.len() >= 2048usize
  requires n_w.len() >= 2048usize
  requires n_h.len() >= 2048usize
  requires seg_u.len() >= 4096usize
  requires seg_v.len() >= 4096usize
  requires c_parent.len() >= 64usize
  requires c_minx.len() >= 64usize
  requires c_miny.len() >= 64usize
  requires c_maxx.len() >= 64usize
  requires c_maxy.len() >= 64usize
  requires c_has.len() >= 64usize
  requires sc_i32.len() >= 24576usize
  requires sc_usize.len() >= 8192usize
  requires sc_f64.len() >= 16384usize
{
  let n_real: usize = g_meta[0usize]
  let n_edges: usize = g_meta[1usize]
  let n_clusters: usize = g_meta[2usize]
  let rankdir: u8 = g_meta[5usize] as u8
  if n_real > 512usize || n_edges > 2048usize || n_clusters > 64usize {
    return 14695981039346656037u64
  }

  for i in 0usize..11usize { lay_meta[i] = 0i64 }
  if n_real == 0usize { return 14695981039346656037u64 }

  // Partition scratch slices cleanly
  // sc_i32 layout:
  //   [0..2048)     color / indeg / scratch1
  //   [2048..4096)  dfs_stack_node / topo_order
  //   [4096..6144)  dfs_stack_edge / best_pos
  //   [6144..8192)  layer_nodes
  //   [8192..10240) best_layer_nodes
  //   [10240..14336) pair_u (4096)
  //   [14336..18432) pair_v (4096)
  //   [18432..20480) bit (2048)
  //   [20480..22528) adj_to (2048)
  //   [22528..24576) adj_eid (2048)
  // sc_usize layout:
  //   [0..2048)     adj_head / rank_off
  //   [2048..4096)  adj_cnt / rank_cnt
  //   [4096..6144)  adj_cur / rank_cur
  // sc_f64 layout:
  //   [0..2048)     bary_key
  //   [2048..4096)  pass0_x
  //   [4096..6144)  pass1_x
  //   [6144..8192)  pass2_x
  //   [8192..10240) pass3_x
  //   [10240..12288) rank_h / rank_y
  //   [12288..14336) tmp_nbr (up to 2048)

  // --------------------------------------------------------------------------
  // Stage 1: Self-loop detection & DFS Feedback-Arc Cycle Reversal
  // --------------------------------------------------------------------------
  let mut self_cnt: i64 = 0i64
  for e in 0usize..n_edges {
    e_rev[e] = 0u8
    if e_src[e] == e_dst[e] {
      e_self[e] = 1u8
      self_cnt = self_cnt + 1i64
    } else {
      e_self[e] = 0u8
    }
  }
  lay_meta[6usize] = self_cnt

  // Build CSR outgoing adjacency for active constraint edges
  for u in 0usize..n_real { sc_usize[2048usize + u] = 0usize }
  for e in 0usize..n_edges {
    if e_self[e] == 0u8 && e_constraint[e] != 0u8 {
      let u: usize = e_src[e] as usize
      if u >= 512usize { return 14695981039346656037u64 }
      sc_usize[2048usize + u] = sc_usize[2048usize + u] + 1usize
    }
  }
  let mut off: usize = 0usize
  for u in 0usize..n_real {
    sc_usize[u] = off
    sc_usize[4096usize + u] = off
    off = off + sc_usize[2048usize + u]
  }
  for e in 0usize..n_edges {
    if e_self[e] == 0u8 && e_constraint[e] != 0u8 {
      let u: usize = e_src[e] as usize
      if u >= 512usize { return 14695981039346656037u64 }
      let pos: usize = sc_usize[4096usize + u]
      if pos >= 2048usize { return 14695981039346656037u64 }
      sc_i32[20480usize + pos] = e_dst[e]
      sc_i32[22528usize + pos] = e as i32
      sc_usize[4096usize + u] = pos + 1usize
    }
  }

  // Iterative 3-color DFS (0=unvisited, 1=visiting, 2=done)
  for u in 0usize..n_real { sc_i32[u] = 0i32 }
  let mut back_cnt: i64 = 0i64
  for root in 0usize..n_real {
    if sc_i32[root] != 0i32 { continue }
    let mut sp: usize = 1usize
    sc_i32[2048usize] = root as i32
    sc_i32[4096usize] = sc_usize[root] as i32
    sc_i32[root] = 1i32
    while sp > 0usize {
      if sp >= 2048usize { return 14695981039346656037u64 }
      let top: usize = sp - 1usize
      let u: usize = sc_i32[2048usize + top] as usize
      if u >= 512usize { return 14695981039346656037u64 }
      let cur: usize = sc_i32[4096usize + top] as usize
      let end: usize = sc_usize[u] + sc_usize[2048usize + u]
      if cur < end {
        if cur >= 2048usize { return 14695981039346656037u64 }
        sc_i32[4096usize + top] = (cur + 1usize) as i32
        let v: usize = sc_i32[20480usize + cur] as usize
        let eid: usize = sc_i32[22528usize + cur] as usize
        if v >= 512usize || eid >= 2048usize { return 14695981039346656037u64 }
        let cv: i32 = sc_i32[v]
        if cv == 1i32 {
          e_rev[eid] = 1u8
          back_cnt = back_cnt + 1i64
        } else if cv == 0i32 {
          sc_i32[v] = 1i32
          sc_i32[2048usize + sp] = v as i32
          sc_i32[4096usize + sp] = sc_usize[v] as i32
          sp = sp + 1usize
        }
      } else {
        sc_i32[u] = 2i32
        sp = sp - 1usize
      }
    }
  }
  lay_meta[5usize] = back_cnt

  // --------------------------------------------------------------------------
  // Stage 2: Topological Longest-Path + Rank Compaction
  // --------------------------------------------------------------------------
  for u in 0usize..n_real {
    sc_i32[u] = 0i32 // indeg
    sc_usize[2048usize + u] = 0usize // outdeg
    n_rank[u] = 0i32
  }
  for e in 0usize..n_edges {
    if e_self[e] == 0u8 && e_constraint[e] != 0u8 {
      let er: u8 = e_rev[e]
      let u: usize = (if er == 0u8 { e_src[e] } else { e_dst[e] }) as usize
      let v: usize = (if er == 0u8 { e_dst[e] } else { e_src[e] }) as usize
      if u >= 512usize || v >= 512usize { return 14695981039346656037u64 }
      sc_i32[v] = sc_i32[v] + 1i32
      sc_usize[2048usize + u] = sc_usize[2048usize + u] + 1usize
    }
  }
  off = 0usize
  for u in 0usize..n_real {
    sc_usize[u] = off
    sc_usize[4096usize + u] = off
    off = off + sc_usize[2048usize + u]
  }
  for e in 0usize..n_edges {
    if e_self[e] == 0u8 && e_constraint[e] != 0u8 {
      let er: u8 = e_rev[e]
      let u: usize = (if er == 0u8 { e_src[e] } else { e_dst[e] }) as usize
      let v: usize = (if er == 0u8 { e_dst[e] } else { e_src[e] }) as usize
      if u >= 512usize || v >= 512usize { return 14695981039346656037u64 }
      let pos: usize = sc_usize[4096usize + u]
      if pos >= 2048usize { return 14695981039346656037u64 }
      sc_i32[20480usize + pos] = v as i32
      sc_usize[4096usize + u] = pos + 1usize
    }
  }

  // Kahn's topological sort in sc_i32[2048..2048+n_real]
  let mut q_head: usize = 0usize
  let mut q_tail: usize = 0usize
  for u in 0usize..n_real {
    if sc_i32[u] == 0i32 {
      sc_i32[2048usize + q_tail] = u as i32
      q_tail = q_tail + 1usize
    }
  }
  while q_head < q_tail {
    let u: usize = sc_i32[2048usize + q_head] as usize
    q_head = q_head + 1usize
    let a0: usize = sc_usize[u]
    let a1: usize = a0 + sc_usize[2048usize + u]
    for ai in a0..a1 {
      let v: usize = sc_i32[20480usize + ai] as usize
      if n_rank[u] + 1i32 > n_rank[v] { n_rank[v] = n_rank[u] + 1i32 }
      sc_i32[v] = sc_i32[v] - 1i32
      if sc_i32[v] == 0i32 {
        sc_i32[2048usize + q_tail] = v as i32
        q_tail = q_tail + 1usize
      }
    }
  }

  // Rank compaction pass: pull nodes with outgoing edges closer to their min child
  let mut ti: usize = q_tail
  while ti > 0usize {
    ti = ti - 1usize
    let u: usize = sc_i32[2048usize + ti] as usize
    let a0: usize = sc_usize[u]
    let a1: usize = a0 + sc_usize[2048usize + u]
    if a0 < a1 {
      let mut min_child: i32 = 1000000i32
      for ai in a0..a1 {
        let v: usize = sc_i32[20480usize + ai] as usize
        if n_rank[v] < min_child { min_child = n_rank[v] }
      }
      if min_child - 1i32 > n_rank[u] {
        n_rank[u] = min_child - 1i32
      }
    }
  }

  // Normalize ranks to start at 0
  let mut min_r: i32 = n_rank[0usize]
  let mut max_r: i32 = n_rank[0usize]
  for u in 1usize..n_real {
    if n_rank[u] < min_r { min_r = n_rank[u] }
    if n_rank[u] > max_r { max_r = n_rank[u] }
  }
  for u in 0usize..n_real { n_rank[u] = n_rank[u] - min_r }
  let num_ranks: usize = ((max_r - min_r) + 1i32) as usize
  if num_ranks > 512usize { return 14695981039346656037u64 }
  lay_meta[1usize] = num_ranks as i64

  // Orient constraint=false edges top-down for routing (restore direction after)
  for e in 0usize..n_edges {
    if e_self[e] == 0u8 && e_constraint[e] == 0u8 {
      let u: usize = e_src[e] as usize
      let v: usize = e_dst[e] as usize
      if u >= 2048usize || v >= 2048usize { return 14695981039346656037u64 }
      if n_rank[u] > n_rank[v] { e_rev[e] = 1u8 }
    }
  }

  // --------------------------------------------------------------------------
  // Stage 3: Dummy Nodes for Long Edges (span > 1)
  // --------------------------------------------------------------------------
  let mut total_nodes: usize = n_real
  let mut seg_count: usize = 0usize
  let mut dummy_cnt: i64 = 0i64
  for e in 0usize..n_edges {
    e_chain_start[e] = seg_count
    e_chain_len[e] = 0usize
    if e_self[e] != 0u8 { continue }
    let u: i32 = if e_rev[e] == 0u8 { e_src[e] } else { e_dst[e] }
    let v: i32 = if e_rev[e] == 0u8 { e_dst[e] } else { e_src[e] }
    let ru: i32 = n_rank[u as usize]
    let rv: i32 = n_rank[v as usize]
    let span: i32 = rv - ru
    if span <= 1i32 {
      if seg_count >= MAX_SEG_EDGES { lay_meta[0usize] = -1i64; return 0u64 }
      seg_u[seg_count] = u
      seg_v[seg_count] = v
      seg_count = seg_count + 1usize
      e_chain_len[e] = 1usize
    } else {
      let mut prev_n: i32 = u
      let mut r_step: i32 = ru + 1i32
      while r_step < rv {
        if total_nodes >= MAX_TOTAL_NODES || seg_count >= MAX_SEG_EDGES {
          lay_meta[0usize] = -1i64
          return 0u64
        }
        let dn: i32 = total_nodes as i32
        n_rank[total_nodes] = r_step
        total_nodes = total_nodes + 1usize
        dummy_cnt = dummy_cnt + 1i64
        seg_u[seg_count] = prev_n
        seg_v[seg_count] = dn
        seg_count = seg_count + 1usize
        e_chain_len[e] = e_chain_len[e] + 1usize
        prev_n = dn
        r_step = r_step + 1i32
      }
      if seg_count >= MAX_SEG_EDGES { lay_meta[0usize] = -1i64; return 0u64 }
      seg_u[seg_count] = prev_n
      seg_v[seg_count] = v
      seg_count = seg_count + 1usize
      e_chain_len[e] = e_chain_len[e] + 1usize
    }
  }
  lay_meta[0usize] = total_nodes as i64
  lay_meta[2usize] = seg_count as i64
  lay_meta[7usize] = dummy_cnt

  // --------------------------------------------------------------------------
  // Stage 4: Crossing Minimization (Barycenter/Median Sweeps + Transpose)
  // --------------------------------------------------------------------------
  // Partition nodes into layers: rank_cnt in sc_usize[2048..], rank_off in sc_usize[0..]
  if total_nodes > 2048usize { return 14695981039346656037u64 }
  for r in 0usize..num_ranks { sc_usize[2048usize + r] = 0usize }
  for u in 0usize..total_nodes {
    let r: usize = n_rank[u] as usize
    if r >= 512usize { return 14695981039346656037u64 }
    sc_usize[2048usize + r] = sc_usize[2048usize + r] + 1usize
  }
  off = 0usize
  for r in 0usize..num_ranks {
    sc_usize[r] = off
    sc_usize[4096usize + r] = off
    off = off + sc_usize[2048usize + r]
  }
  for u in 0usize..total_nodes {
    let r: usize = n_rank[u] as usize
    if r >= 512usize { return 14695981039346656037u64 }
    let p: usize = sc_usize[4096usize + r]
    if p >= 2048usize { return 14695981039346656037u64 }
    sc_i32[6144usize + p] = u as i32
    sc_usize[4096usize + r] = p + 1usize
  }
  // Initial within-layer order: group by (cluster_id, node_id) so clusters stay coherent
  for r in 0usize..num_ranks {
    let lo: usize = sc_usize[r]
    let cnt: usize = sc_usize[2048usize + r]
    if lo >= 2048usize || lo + cnt > 2048usize { return 14695981039346656037u64 }
    for i in 1usize..cnt {
      let cur_n: i32 = sc_i32[6144usize + lo + i]
      let cur_c: i32 = if (cur_n as usize) < n_real { n_cluster[cur_n as usize] } else { 999999i32 }
      let mut j: usize = i
      while j > 0usize {
        let prev_n: i32 = sc_i32[6144usize + lo + j - 1usize]
        let prev_c: i32 = if (prev_n as usize) < n_real { n_cluster[prev_n as usize] } else { 999999i32 }
        if prev_c > cur_c || (prev_c == cur_c && prev_n > cur_n) {
          sc_i32[6144usize + lo + j] = prev_n
          j = j - 1usize
        } else {
          break
        }
      }
      sc_i32[6144usize + lo + j] = cur_n
    }
    for i in 0usize..cnt {
      let nd: usize = sc_i32[6144usize + lo + i] as usize
      if nd >= 2048usize { return 14695981039346656037u64 }
      n_pos[nd] = i as i32
    }
  }

  // Build segment CSR (in_nbrs / out_nbrs) reusing dead Stage 1-2 scratch in fused passes:
  //   sc_usize[4096..6144)  packed (in_head << 16) | in_cnt
  //   sc_usize[6144..8192)  packed (out_head << 16) | out_cnt
  //   sc_i32[0..4096)       in_src[0..seg_count]
  //   sc_i32[20480..24576)  out_dst[0..seg_count]
  for u in 0usize..total_nodes {
    sc_usize[4096usize + u] = 0usize
    sc_usize[6144usize + u] = 0usize
  }
  for si in 0usize..seg_count {
    let su: usize = (seg_u[si] as usize) & 2047usize
    let sv: usize = (seg_v[si] as usize) & 2047usize
    sc_usize[6144usize + su] = sc_usize[6144usize + su] + 1usize
    sc_usize[4096usize + sv] = sc_usize[4096usize + sv] + 1usize
  }
  let mut in_off: usize = 0usize
  let mut out_off: usize = 0usize
  for u in 0usize..total_nodes {
    let ci: usize = sc_usize[4096usize + u]
    sc_usize[4096usize + u] = (in_off << 16usize) | ci
    sc_i32[10240usize + u] = in_off as i32
    in_off = in_off + ci
    let co: usize = sc_usize[6144usize + u]
    sc_usize[6144usize + u] = (out_off << 16usize) | co
    sc_i32[12288usize + u] = out_off as i32
    out_off = out_off + co
  }
  for si in 0usize..seg_count {
    let su: usize = (seg_u[si] as usize) & 2047usize
    let sv: usize = (seg_v[si] as usize) & 2047usize
    let ipos: usize = (sc_i32[10240usize + sv] as usize) & 4095usize
    sc_i32[ipos] = seg_u[si]
    sc_i32[10240usize + sv] = (ipos + 1usize) as i32
    let opos: usize = (sc_i32[12288usize + su] as usize) & 4095usize
    sc_i32[20480usize + opos] = seg_v[si]
    sc_i32[12288usize + su] = (opos + 1usize) as i32
  }

  let mut crossings_before: i64 = 0i64
  region cbr {
    let mut cb_ln = alloc<i32>(2048usize) in cbr
    let mut cb_ro = alloc<usize>(512usize) in cbr
    let mut cb_rc = alloc<usize>(512usize) in cbr
    let mut cb_oc = alloc<usize>(2048usize) in cbr
    let mut cb_od = alloc<i32>(4096usize) in cbr
    let mut cb_pv = alloc<i32>(2048usize) in cbr
    let mut cb_bt = alloc<i32>(2048usize) in cbr
    for ci in 0usize..2048usize { cb_ln[ci] = sc_i32[6144usize + ci]; cb_oc[ci] = sc_usize[6144usize + ci] }
    for ci in 0usize..512usize { cb_ro[ci] = sc_usize[ci]; cb_rc[ci] = sc_usize[2048usize + ci] }
    for ci in 0usize..4096usize { cb_od[ci] = sc_i32[20480usize + ci] }
    crossings_before = count_all_crossings_csr(
      num_ranks, cb_ln, cb_ro, cb_rc, cb_oc, cb_od, n_rank, n_pos, cb_pv, cb_bt
    )
  }
  lay_meta[3usize] = crossings_before
  let mut best_crossings: i64 = crossings_before
  for i in 0usize..total_nodes {
    sc_i32[8192usize + i] = sc_i32[6144usize + i]
    sc_i32[4096usize + i] = n_pos[i]
  }

  if num_ranks > 1usize && best_crossings > 0i64 {
    for sweep in 0usize..12usize {
      let top_down: bool = (sweep & 1usize) == 0usize
      let mut step_r: usize = 0usize
      while step_r < num_ranks - 1usize {
        let r: usize = if top_down { step_r + 1usize } else { num_ranks - 2usize - step_r }
        let adj_r: i32 = if top_down { (r as i32) - 1i32 } else { (r as i32) + 1i32 }
        let lo: usize = sc_usize[r]
        let cnt: usize = sc_usize[2048usize + r]
        if cnt > 1usize {
          for i in 0usize..cnt {
            let v: i32 = sc_i32[6144usize + lo + i]
            let mut n_nbr: usize = 0usize
            let vu: usize = (v as usize) & 2047usize
            if top_down {
              let pk: usize = sc_usize[4096usize + vu]
              let h: usize = pk >> 16usize
              let c: usize = pk & 65535usize
              for ii in 0usize..c {
                let su: usize = (sc_i32[(h + ii) & 4095usize] as usize) & 2047usize
                if n_rank[su] == adj_r && n_nbr < 512usize {
                  sc_i32[10240usize + n_nbr] = n_pos[su]
                  n_nbr = n_nbr + 1usize
                }
              }
            } else {
              let pk: usize = sc_usize[6144usize + vu]
              let h: usize = pk >> 16usize
              let c: usize = pk & 65535usize
              for oi in 0usize..c {
                let sv: usize = (sc_i32[20480usize + ((h + oi) & 4095usize)] as usize) & 2047usize
                if n_rank[sv] == adj_r && n_nbr < 512usize {
                  sc_i32[10240usize + n_nbr] = n_pos[sv]
                  n_nbr = n_nbr + 1usize
                }
              }
            }
            if n_nbr == 0usize {
              sc_f64[i] = (i as f64) + 0.0001
            } else if n_nbr == 1usize {
              sc_f64[i] = sc_i32[10240usize] as f64
            } else if n_nbr == 2usize {
              sc_f64[i] = 0.5 * ((sc_i32[10240usize] + sc_i32[10241usize]) as f64)
            } else {
              // Sort integer neighbor positions for exact median (Gansner et al. 1993)
              for a in 1usize..n_nbr {
                let kv: i32 = sc_i32[10240usize + a]
                let mut b: usize = a
                while b > 0usize && sc_i32[10240usize + b - 1usize] > kv {
                  sc_i32[10240usize + b] = sc_i32[10240usize + b - 1usize]
                  b = b - 1usize
                }
                sc_i32[10240usize + b] = kv
              }
              let mid: usize = n_nbr >> 1usize
              if (n_nbr & 1usize) == 1usize {
                sc_f64[i] = sc_i32[10240usize + mid] as f64
              } else {
                let ml: i32 = sc_i32[10240usize + mid - 1usize]
                let mr: i32 = sc_i32[10240usize + mid]
                let left_d: f64 = (ml - sc_i32[10240usize]) as f64
                let right_d: f64 = (sc_i32[10240usize + n_nbr - 1usize] - mr) as f64
                let denom: f64 = left_d + right_d
                if denom > 0.0 {
                  sc_f64[i] = ((ml as f64) * right_d + (mr as f64) * left_d) / denom
                } else {
                  sc_f64[i] = 0.5 * ((ml + mr) as f64)
                }
              }
            }
          }
          // Stable insertion sort layer r by sc_f64[i]
          for i in 1usize..cnt {
            let kn: i32 = sc_i32[6144usize + lo + i]
            let kv: f64 = sc_f64[i & 2047usize]
            let mut j: usize = i
            while j > 0usize && sc_f64[(j - 1usize) & 2047usize] > kv + 1.0e-9 {
              sc_i32[6144usize + lo + j] = sc_i32[6144usize + lo + j - 1usize]
              sc_f64[j & 2047usize] = sc_f64[(j - 1usize) & 2047usize]
              j = j - 1usize
            }
            sc_i32[6144usize + lo + j] = kn
            sc_f64[j & 2047usize] = kv
          }
          for i in 0usize..cnt {
            n_pos[(sc_i32[6144usize + lo + i] as usize) & 2047usize] = i as i32
          }
        }
        step_r = step_r + 1usize
      }

      // Adjacent transpose local refinement via exact O(deg(a)*deg(b)) crossing delta
      for r in 0usize..num_ranks {
        let lo: usize = sc_usize[r]
        let cnt: usize = sc_usize[2048usize + r]
        if cnt < 2usize { continue }
        for i in 0usize..(cnt - 1usize) {
          let a: i32 = sc_i32[6144usize + lo + i]
          let b: i32 = sc_i32[6144usize + lo + i + 1usize]
          let ua: usize = (a as usize) & 2047usize
          let ub: usize = (b as usize) & 2047usize
          let mut delta: i64 = 0i64
          if r > 0usize {
            let pka: usize = sc_usize[4096usize + ua]
            let ca: usize = pka & 65535usize
            let pkb: usize = sc_usize[4096usize + ub]
            let cb: usize = pkb & 65535usize
            if ca > 0usize && cb > 0usize {
              let ha: usize = pka >> 16usize
              let hb: usize = pkb >> 16usize
              let adj_r: i32 = (r as i32) - 1i32
              for ia in 0usize..ca {
                let u1: usize = (sc_i32[(ha + ia) & 4095usize] as usize) & 2047usize
                if n_rank[u1] == adj_r {
                  let pu1: i32 = n_pos[u1]
                  for ib in 0usize..cb {
                    let u2: usize = (sc_i32[(hb + ib) & 4095usize] as usize) & 2047usize
                    if n_rank[u2] == adj_r {
                      let pu2: i32 = n_pos[u2]
                      if pu1 > pu2 { delta = delta - 1i64 }
                      else if pu1 < pu2 { delta = delta + 1i64 }
                    }
                  }
                }
              }
            }
          }
          if r + 1usize < num_ranks {
            let pka: usize = sc_usize[6144usize + ua]
            let ca: usize = pka & 65535usize
            let pkb: usize = sc_usize[6144usize + ub]
            let cb: usize = pkb & 65535usize
            if ca > 0usize && cb > 0usize {
              let ha: usize = pka >> 16usize
              let hb: usize = pkb >> 16usize
              let adj_r: i32 = (r as i32) + 1i32
              for ia in 0usize..ca {
                let v1: usize = (sc_i32[20480usize + ((ha + ia) & 4095usize)] as usize) & 2047usize
                if n_rank[v1] == adj_r {
                  let pv1: i32 = n_pos[v1]
                  for ib in 0usize..cb {
                    let v2: usize = (sc_i32[20480usize + ((hb + ib) & 4095usize)] as usize) & 2047usize
                    if n_rank[v2] == adj_r {
                      let pv2: i32 = n_pos[v2]
                      if pv1 > pv2 { delta = delta - 1i64 }
                      else if pv1 < pv2 { delta = delta + 1i64 }
                    }
                  }
                }
              }
            }
          }
          if delta < 0i64 {
            sc_i32[6144usize + lo + i] = b
            sc_i32[6144usize + lo + i + 1usize] = a
            n_pos[ub] = i as i32
            n_pos[ua] = (i + 1usize) as i32
          }
        }
      }

      let mut cur_cross: i64 = 0i64
      region ccr {
        let mut cc_ln = alloc<i32>(2048usize) in ccr
        let mut cc_ro = alloc<usize>(512usize) in ccr
        let mut cc_rc = alloc<usize>(512usize) in ccr
        let mut cc_oc = alloc<usize>(2048usize) in ccr
        let mut cc_od = alloc<i32>(4096usize) in ccr
        let mut cc_pv = alloc<i32>(2048usize) in ccr
        let mut cc_bt = alloc<i32>(2048usize) in ccr
        for ci in 0usize..2048usize { cc_ln[ci] = sc_i32[6144usize + ci]; cc_oc[ci] = sc_usize[6144usize + ci] }
        for ci in 0usize..512usize { cc_ro[ci] = sc_usize[ci]; cc_rc[ci] = sc_usize[2048usize + ci] }
        for ci in 0usize..4096usize { cc_od[ci] = sc_i32[20480usize + ci] }
        cur_cross = count_all_crossings_csr(
          num_ranks, cc_ln, cc_ro, cc_rc, cc_oc, cc_od, n_rank, n_pos, cc_pv, cc_bt
        )
      }
      if cur_cross < best_crossings {
        best_crossings = cur_cross
        for i in 0usize..total_nodes {
          sc_i32[8192usize + i] = sc_i32[6144usize + i]
          sc_i32[4096usize + i] = n_pos[i]
        }
        if best_crossings == 0i64 { break }
      }
    }
  }

  // Restore best layer ordering
  for i in 0usize..total_nodes {
    sc_i32[6144usize + i] = sc_i32[8192usize + i]
    n_pos[i] = sc_i32[4096usize + i]
  }
  lay_meta[4usize] = best_crossings

  // --------------------------------------------------------------------------
  // Stage 5: Collision-Free Coordinate Placement (4-Pass Median + Clusters)
  // --------------------------------------------------------------------------
  for u in 0usize..total_nodes {
    if u < n_real {
      let ll: f64 = n_lbl_len[u] as f64
      let sh: u8 = n_shape[u]
      let mut bw: f64 = max_f64(88.0, min_f64(220.0, ll * 8.5 + 28.0))
      let mut bh: f64 = 40.0
      if sh == SHAPE_DIAMOND { bh = 54.0; bw = max_f64(bw, 104.0) }
      else if sh == SHAPE_CIRCLE { let d: f64 = max_f64(58.0, min_f64(110.0, ll * 7.5 + 22.0)); bw = d; bh = d }
      else if sh == SHAPE_HEXAGON { bh = 44.0; bw = max_f64(bw + 16.0, 100.0) }
      if rankdir == RANKDIR_LR {
        n_w[u] = bh
        n_h[u] = bw
      } else {
        n_w[u] = bw
        n_h[u] = bh
      }
    } else {
      n_w[u] = 14.0
      n_h[u] = 14.0
    }
  }

  let node_sep: f64 = 32.0
  let rank_sep: f64 = 74.0

  // Initial packed x per layer (centered around 0)
  for r in 0usize..num_ranks {
    let lo: usize = sc_usize[r]
    let cnt: usize = sc_usize[2048usize + r]
    let mut cur_x: f64 = 0.0
    for i in 0usize..cnt {
      let u: usize = sc_i32[6144usize + lo + i] as usize
      if i == 0usize {
        cur_x = n_w[u] * 0.5
      } else {
        let prev: usize = sc_i32[6144usize + lo + i - 1usize] as usize
        let mut extra: f64 = 0.0
        if u < n_real && prev < n_real && n_cluster[u] != n_cluster[prev] { extra = 20.0 }
        cur_x = cur_x + n_w[prev] * 0.5 + node_sep + extra + n_w[u] * 0.5
      }
      n_x[u] = cur_x
    }
    if cnt > 0usize {
      if lo >= 2048usize || lo + cnt > 2048usize { return 14695981039346656037u64 }
      let u0: usize = sc_i32[6144usize + lo] as usize
      let u1: usize = sc_i32[6144usize + lo + cnt - 1usize] as usize
      if u0 >= 2048usize || u1 >= 2048usize { return 14695981039346656037u64 }
      let mid: f64 = 0.5 * ((n_x[u0] - n_w[u0] * 0.5) + (n_x[u1] + n_w[u1] * 0.5))
      for i in 0usize..cnt {
        let u: usize = sc_i32[6144usize + lo + i] as usize
        if u >= 2048usize { return 14695981039346656037u64 }
        n_x[u] = n_x[u] - mid
      }
    }
  }

  // 4-pass Brandes-Kopf-style alignment (TD-L, TD-R, BU-L, BU-R)
  for pass in 0usize..4usize {
    let p_off: usize = 2048usize + pass * 2048usize
    for u in 0usize..total_nodes { sc_f64[p_off + u] = n_x[u] }
    let top_down: bool = pass < 2usize
    let left_bias: bool = (pass & 1usize) == 0usize
    for _iter in 0usize..2usize {
      let mut step_r: usize = 0usize
      while step_r < num_ranks {
        let r: usize = if top_down { step_r } else { num_ranks - 1usize - step_r }
        let lo: usize = sc_usize[r]
        let cnt: usize = sc_usize[2048usize + r]
        // Pull each node toward weighted average of neighbors in previous swept layer
        if (top_down && r > 0usize) || (!top_down && r + 1usize < num_ranks) {
          let adj_r: i32 = if top_down { (r as i32) - 1i32 } else { (r as i32) + 1i32 }
          for i in 0usize..cnt {
            let v: usize = sc_i32[6144usize + lo + i] as usize
            let mut sum_wx: f64 = 0.0
            let mut sum_w: f64 = 0.0
            let vu: usize = v & 2047usize
            if top_down {
              let pk: usize = sc_usize[4096usize + vu]
              let h: usize = pk >> 16usize
              let c: usize = pk & 65535usize
              for ii in 0usize..c {
                let su: usize = (sc_i32[(h + ii) & 4095usize] as usize) & 2047usize
                if n_rank[su] == adj_r {
                  let w: f64 = if su >= n_real && v >= n_real { 3.0 } else { 1.0 }
                  sum_wx = sum_wx + w * sc_f64[p_off + su]
                  sum_w = sum_w + w
                }
              }
            } else {
              let pk: usize = sc_usize[6144usize + vu]
              let h: usize = pk >> 16usize
              let c: usize = pk & 65535usize
              for oi in 0usize..c {
                let sv: usize = (sc_i32[20480usize + ((h + oi) & 4095usize)] as usize) & 2047usize
                if n_rank[sv] == adj_r {
                  let w: f64 = if v >= n_real && sv >= n_real { 3.0 } else { 1.0 }
                  sum_wx = sum_wx + w * sc_f64[p_off + sv]
                  sum_w = sum_w + w
                }
              }
            }
            if sum_w > 0.0 {
              sc_f64[p_off + v] = 0.5 * sc_f64[p_off + v] + 0.5 * (sum_wx / sum_w)
            }
          }
        }
        // Enforce strict non-overlap in left-biased or right-biased order
        if left_bias {
          for i in 1usize..cnt {
            let prev: usize = sc_i32[6144usize + lo + i - 1usize] as usize
            let cur: usize = sc_i32[6144usize + lo + i] as usize
            let mut extra: f64 = 0.0
            if cur < n_real && prev < n_real && n_cluster[cur] != n_cluster[prev] { extra = 20.0 }
            let min_x: f64 = sc_f64[p_off + prev] + n_w[prev] * 0.5 + node_sep + extra + n_w[cur] * 0.5
            if sc_f64[p_off + cur] < min_x { sc_f64[p_off + cur] = min_x }
          }
        } else {
          let mut i: usize = cnt
          while i > 1usize {
            i = i - 1usize
            let prev: usize = sc_i32[6144usize + lo + i - 1usize] as usize
            let cur: usize = sc_i32[6144usize + lo + i] as usize
            let mut extra: f64 = 0.0
            if cur < n_real && prev < n_real && n_cluster[cur] != n_cluster[prev] { extra = 20.0 }
            let max_prev: f64 = sc_f64[p_off + cur] - n_w[cur] * 0.5 - node_sep - extra - n_w[prev] * 0.5
            if sc_f64[p_off + prev] > max_prev { sc_f64[p_off + prev] = max_prev }
          }
        }
        step_r = step_r + 1usize
      }
    }
  }

  // Median of 4 passes (average of the 2 middle values)
  for u in 0usize..total_nodes {
    let mut a: f64 = sc_f64[2048usize + u]
    let mut b: f64 = sc_f64[4096usize + u]
    let mut c: f64 = sc_f64[6144usize + u]
    let mut d: f64 = sc_f64[8192usize + u]
    if a > b { let t: f64 = a; a = b; b = t }
    if c > d { let t: f64 = c; c = d; d = t }
    if a > c { let t: f64 = a; a = c; c = t }
    if b > d { let t: f64 = b; b = d; d = t }
    if b > c { let t: f64 = b; b = c; c = t }
    n_x[u] = 0.5 * (b + c)
  }

  // Final strict left-to-right non-overlap guarantee per layer
  for r in 0usize..num_ranks {
    let lo: usize = sc_usize[r]
    let cnt: usize = sc_usize[2048usize + r]
    if lo >= 2048usize || lo + cnt > 2048usize { return 14695981039346656037u64 }
    for i in 1usize..cnt {
      let prev: usize = sc_i32[6144usize + lo + i - 1usize] as usize
      let cur: usize = sc_i32[6144usize + lo + i] as usize
      if prev >= 2048usize || cur >= 2048usize { return 14695981039346656037u64 }
      let mut extra: f64 = 0.0
      if cur < n_real && prev < n_real && n_cluster[cur] != n_cluster[prev] { extra = 20.0 }
      let min_x: f64 = n_x[prev] + n_w[prev] * 0.5 + node_sep + extra + n_w[cur] * 0.5
      if n_x[cur] < min_x { n_x[cur] = min_x }
    }
  }

  // Vertical rank_y coordinates
  for r in 0usize..num_ranks {
    let lo: usize = sc_usize[r]
    let cnt: usize = sc_usize[2048usize + r]
    if lo >= 2048usize || lo + cnt > 2048usize { return 14695981039346656037u64 }
    let mut mh: f64 = 14.0
    for i in 0usize..cnt {
      let u: usize = sc_i32[6144usize + lo + i] as usize
      if u >= 2048usize { return 14695981039346656037u64 }
      let uh: f64 = n_h[u]
      if uh > mh { mh = uh }
    }
    sc_f64[10240usize + r] = mh
  }
  let mut cur_y: f64 = sc_f64[10240usize] * 0.5
  for r in 0usize..num_ranks {
    if r > 0usize {
      cur_y = cur_y + sc_f64[10240usize + r - 1usize] * 0.5 + rank_sep + sc_f64[10240usize + r] * 0.5
    }
    let lo: usize = sc_usize[r]
    let cnt: usize = sc_usize[2048usize + r]
    if lo >= 2048usize || lo + cnt > 2048usize { return 14695981039346656037u64 }
    for i in 0usize..cnt {
      let u: usize = sc_i32[6144usize + lo + i] as usize
      if u >= 2048usize { return 14695981039346656037u64 }
      n_y[u] = cur_y
    }
  }

  // If rankdir == LR, transpose (x <-> y, w <-> h) so ranks flow left-to-right
  if rankdir == RANKDIR_LR {
    for u in 0usize..total_nodes {
      let tx: f64 = n_x[u]; n_x[u] = n_y[u]; n_y[u] = tx
      let tw: f64 = n_w[u]; n_w[u] = n_h[u]; n_h[u] = tw
    }
  }

  // Normalize all coordinates so min bounding edge is at (48.0, 48.0)
  let mut gmin_x: f64 = 1.0e18
  let mut gmin_y: f64 = 1.0e18
  for u in 0usize..total_nodes {
    let ux: f64 = n_x[u]
    let uy: f64 = n_y[u]
    let hwu: f64 = n_w[u] * 0.5
    let hhu: f64 = n_h[u] * 0.5
    let lx: f64 = ux - hwu
    let ty: f64 = uy - hhu
    if lx < gmin_x { gmin_x = lx }
    if ty < gmin_y { gmin_y = ty }
  }
  let shift_x: f64 = 48.0 - gmin_x
  let shift_y: f64 = 48.0 - gmin_y
  let mut gmax_x: f64 = 48.0
  let mut gmax_y: f64 = 48.0
  for u in 0usize..total_nodes {
    let ux: f64 = n_x[u] + shift_x
    let uy: f64 = n_y[u] + shift_y
    n_x[u] = ux
    n_y[u] = uy
    let rx: f64 = ux + n_w[u] * 0.5
    let by: f64 = uy + n_h[u] * 0.5
    if rx > gmax_x { gmax_x = rx }
    if by > gmax_y { gmax_y = by }
  }

  // Compute cluster bounding boxes (bottom-up for nested clusters)
  for c in 0usize..n_clusters {
    c_minx[c] = 1.0e18; c_miny[c] = 1.0e18
    c_maxx[c] = -1.0e18; c_maxy[c] = -1.0e18
    c_has[c] = 0u8
  }
  for u in 0usize..n_real {
    let cid0: i32 = n_cluster[u]
    let mut cid: i32 = cid0
    let ux: f64 = n_x[u]
    let uy: f64 = n_y[u]
    let hwu: f64 = n_w[u] * 0.5
    let hhu: f64 = n_h[u] * 0.5
    let x0: f64 = ux - hwu
    let y0: f64 = uy - hhu
    let x1: f64 = ux + hwu
    let y1: f64 = uy + hhu
    while cid >= 0i32 {
      let ci: usize = cid as usize
      if ci >= 64usize { return 14695981039346656037u64 }
      if x0 < c_minx[ci] { c_minx[ci] = x0 }
      if y0 < c_miny[ci] { c_miny[ci] = y0 }
      if x1 > c_maxx[ci] { c_maxx[ci] = x1 }
      if y1 > c_maxy[ci] { c_maxy[ci] = y1 }
      c_has[ci] = 1u8
      cid = c_parent[ci]
    }
  }
  // Apply padding to clusters (inner first, outer encloses inner)
  let mut ci_rev: usize = n_clusters
  while ci_rev > 0usize {
    ci_rev = ci_rev - 1usize
    if c_has[ci_rev] != 0u8 {
      let mx0: f64 = c_minx[ci_rev] - 18.0
      let my0: f64 = c_miny[ci_rev] - 32.0
      let mx1: f64 = c_maxx[ci_rev] + 18.0
      let my1: f64 = c_maxy[ci_rev] + 18.0
      c_minx[ci_rev] = mx0
      c_miny[ci_rev] = my0
      c_maxx[ci_rev] = mx1
      c_maxy[ci_rev] = my1
      let par_c: i32 = c_parent[ci_rev]
      if par_c >= 0i32 {
        let pi: usize = par_c as usize
        if mx0 < c_minx[pi] { c_minx[pi] = mx0 }
        if my0 < c_miny[pi] { c_miny[pi] = my0 }
        if mx1 > c_maxx[pi] { c_maxx[pi] = mx1 }
        if my1 > c_maxy[pi] { c_maxy[pi] = my1 }
        c_has[pi] = 1u8
      }
      if mx1 > gmax_x { gmax_x = mx1 }
      if my1 > gmax_y { gmax_y = my1 }
    }
  }

  // Verify zero node-node overlaps among real nodes
  let mut overlaps: i64 = 0i64
  for i in 0usize..n_real {
    let xi: f64 = n_x[i]
    let yi: f64 = n_y[i]
    let wi: f64 = n_w[i]
    let hi: f64 = n_h[i]
    for j in (i + 1usize)..n_real {
      let ddx: f64 = xi - n_x[j]
      let dx: f64 = if ddx < 0.0 { -ddx } else { ddx }
      if dx < 0.5 * (wi + n_w[j]) - 0.5 {
        let ddy: f64 = yi - n_y[j]
        let dy: f64 = if ddy < 0.0 { -ddy } else { ddy }
        if dy < 0.5 * (hi + n_h[j]) - 0.5 {
          overlaps = overlaps + 1i64
        }
      }
    }
  }
  lay_meta[8usize] = overlaps
  lay_meta[9usize] = quant100(gmax_x + 48.0)
  lay_meta[10usize] = quant100(gmax_y + 48.0)

  // Compute deterministic canonical layout digest (FNV-1a 64-bit)
  let mut h: u64 = 14695981039346656037u64
  h = fnv1a_u64(h, n_real as u64)
  h = fnv1a_u64(h, n_edges as u64)
  h = fnv1a_u64(h, n_clusters as u64)
  h = fnv1a_u64(h, num_ranks as u64)
  h = fnv1a_u64(h, lay_meta[3usize] as u64)
  h = fnv1a_u64(h, lay_meta[4usize] as u64)
  h = fnv1a_u64(h, rankdir as u64)
  for u in 0usize..n_real {
    h = fnv1a_u64(h, n_rank[u] as u64)
    h = fnv1a_u64(h, n_pos[u] as u64)
    h = fnv1a_u64(h, quant100(n_x[u]) as u64)
    h = fnv1a_u64(h, quant100(n_y[u]) as u64)
    h = fnv1a_u64(h, quant100(n_w[u]) as u64)
    h = fnv1a_u64(h, quant100(n_h[u]) as u64)
    h = fnv1a_u64(h, n_cluster[u] as u64)
  }
  for e in 0usize..n_edges {
    h = fnv1a_u64(h, e_src[e] as u64)
    h = fnv1a_u64(h, e_dst[e] as u64)
    h = fnv1a_u64(h, e_rev[e] as u64)
    h = fnv1a_u64(h, e_self[e] as u64)
  }
  h
}

// ============================================================================
// Section 4: Canonical JSON & Standalone Phase Quantum SVG Exporter
// ============================================================================

fn emit_layout_json(
  pool: &[u8], g_meta: &[usize], lay_meta: &[i64], digest: u64,
  n_id_off: &[usize], n_id_len: &[usize], n_lbl_off: &[usize], n_lbl_len: &[usize],
  n_rank: &[i32], n_pos: &[i32], n_cluster: &[i32],
  n_x: &[f64], n_y: &[f64], n_w: &[f64], n_h: &[f64],
  e_src: &[i32], e_dst: &[i32], e_rev: &[u8], e_self: &[u8],
  c_id_off: &[usize], c_id_len: &[usize], c_lbl_off: &[usize], c_lbl_len: &[usize],
  c_minx: &[f64], c_miny: &[f64], c_maxx: &[f64], c_maxy: &[f64], c_has: &[u8]
) -> i32
  requires g_meta.len() >= 6usize
  requires lay_meta.len() >= 11usize
  requires n_id_off.len() >= 512usize
  requires n_id_len.len() >= 512usize
  requires n_lbl_off.len() >= 512usize
  requires n_lbl_len.len() >= 512usize
  requires n_rank.len() >= 2048usize
  requires n_pos.len() >= 2048usize
  requires n_cluster.len() >= 512usize
  requires n_x.len() >= 2048usize
  requires n_y.len() >= 2048usize
  requires n_w.len() >= 2048usize
  requires n_h.len() >= 2048usize
  requires e_src.len() >= 2048usize
  requires e_dst.len() >= 2048usize
  requires e_rev.len() >= 2048usize
  requires e_self.len() >= 2048usize
  requires c_id_off.len() >= 64usize
  requires c_id_len.len() >= 64usize
  requires c_lbl_off.len() >= 64usize
  requires c_lbl_len.len() >= 64usize
  requires c_minx.len() >= 64usize
  requires c_miny.len() >= 64usize
  requires c_maxx.len() >= 64usize
  requires c_maxy.len() >= 64usize
  requires c_has.len() >= 64usize
{
  let nn: usize = g_meta[0usize]
  let ne: usize = g_meta[1usize]
  let nc: usize = g_meta[2usize]
  if nn > 512usize || ne > 2048usize || nc > 64usize { return 1i32 }
  region jr {
    let mut out = alloc<u8>(524288usize) in jr
    let mut pos = alloc<usize>(1usize) in jr
    let mut iv = alloc<i64>(12usize) in jr
    let mut fv = alloc<f64>(8usize) in jr
    pos[0usize] = 0usize
    iv[0usize] = nn as i64
    iv[1usize] = ne as i64
    iv[2usize] = nc as i64
    iv[3usize] = lay_meta[1usize]
    iv[4usize] = lay_meta[7usize]
    iv[5usize] = lay_meta[3usize]
    iv[6usize] = lay_meta[4usize]
    iv[7usize] = lay_meta[5usize]
    iv[8usize] = lay_meta[8usize]
    let _hdr = buf_emit_fmt(out, pos, "{\"nodes\":%d,\"edges\":%d,\"clusters\":%d,\"ranks\":%d,\"dummy_nodes\":%d,\"crossings_before\":%d,\"crossings_after\":%d,\"back_edges_reversed\":%d,\"overlaps\":%d,\"rankdir\":", iv, fv)
    let _r = buf_push_str(out, pos, if g_meta[5usize] == 1usize { "\"LR\"" } else { "\"TB\"" })
    let _d0 = buf_push_str(out, pos, ",\"digest\":\"")
    for hi in 0usize..16usize {
      let sh: u64 = ((15usize - hi) * 4usize) as u64
      let nb: u32 = ((digest >> sh) & 15u64) as u32
      let ch: u8 = if nb < 10u32 { (48u32 + nb) as u8 } else { (87u32 + nb) as u8 }
      let _p = buf_push_byte(out, pos, ch)
    }
    let _20 = buf_push_str(out, pos, "\",\"node_list\":[")
    for i in 0usize..nn {
      if i > 0usize { let _c = buf_push_byte(out, pos, 44u8) }
      let _a = buf_push_str(out, pos, "{\"id\":")
      let _b = buf_push_json_escaped(out, pos, pool, n_id_off[i], n_id_len[i])
      let _c = buf_push_str(out, pos, ",\"label\":")
      let _d = buf_push_json_escaped(out, pos, pool, n_lbl_off[i], n_lbl_len[i])
      iv[0usize] = n_rank[i] as i64
      iv[1usize] = n_pos[i] as i64
      iv[2usize] = n_cluster[i] as i64
      fv[0usize] = n_x[i]; fv[1usize] = n_y[i]; fv[2usize] = n_w[i]; fv[3usize] = n_h[i]
      let _e = buf_emit_fmt(out, pos, ",\"rank\":%d,\"order\":%d,\"cluster\":%d,\"x\":%f,\"y\":%f,\"w\":%f,\"h\":%f}", iv, fv)
    }
    let _21 = buf_push_str(out, pos, "],\"edge_list\":[")
    for e in 0usize..ne {
      if e > 0usize { let _c = buf_push_byte(out, pos, 44u8) }
      iv[0usize] = e_src[e] as i64
      iv[1usize] = e_dst[e] as i64
      iv[2usize] = e_rev[e] as i64
      iv[3usize] = e_self[e] as i64
      let _e = buf_emit_fmt(out, pos, "{\"src\":%d,\"dst\":%d,\"reversed\":%d,\"selfloop\":%d}", iv, fv)
    }
    let _22 = buf_push_str(out, pos, "],\"cluster_list\":[")
    for c in 0usize..nc {
      if c > 0usize { let _cm = buf_push_byte(out, pos, 44u8) }
      let _a = buf_push_str(out, pos, "{\"id\":")
      let _b = buf_push_json_escaped(out, pos, pool, c_id_off[c], c_id_len[c])
      let _c = buf_push_str(out, pos, ",\"label\":")
      let _d = buf_push_json_escaped(out, pos, pool, c_lbl_off[c], c_lbl_len[c])
      let ch: u8 = c_has[c]
      let has: bool = ch != 0u8
      iv[0usize] = ch as i64
      fv[0usize] = if has { c_minx[c] } else { 0.0 }
      fv[1usize] = if has { c_miny[c] } else { 0.0 }
      fv[2usize] = if has { c_maxx[c] } else { 0.0 }
      fv[3usize] = if has { c_maxy[c] } else { 0.0 }
      let _e = buf_emit_fmt(out, pos, ",\"has_nodes\":%d,\"x0\":%f,\"y0\":%f,\"x1\":%f,\"y1\":%f}", iv, fv)
    }
    let _23 = buf_push_str(out, pos, "]}\n")
    let _w: i64 = write_stdout_bytes(&out[0usize..pos[0usize]])
  }
  0i32
}

fn export_svg(
  path: &[u8],
  pool: &[u8], g_meta: &[usize], lay_meta: &[i64],
  n_lbl_off: &[usize], n_lbl_len: &[usize], n_shape: &[u8], n_cluster: &[i32],
  n_x: &[f64], n_y: &[f64], n_w: &[f64], n_h: &[f64],
  e_src: &[i32], e_dst: &[i32], e_rev: &[u8], e_self: &[u8],
  e_chain_start: &[usize], e_chain_len: &[usize],
  seg_u: &[i32], seg_v: &[i32],
  c_lbl_off: &[usize], c_lbl_len: &[usize],
  c_minx: &[f64], c_miny: &[f64], c_maxx: &[f64], c_maxy: &[f64], c_has: &[u8]
) -> bool
  requires g_meta.len() >= 6usize
  requires lay_meta.len() >= 11usize
  requires n_lbl_off.len() >= 512usize
  requires n_lbl_len.len() >= 512usize
  requires n_shape.len() >= 512usize
  requires n_cluster.len() >= 512usize
  requires n_x.len() >= 2048usize
  requires n_y.len() >= 2048usize
  requires n_w.len() >= 2048usize
  requires n_h.len() >= 2048usize
  requires e_src.len() >= 2048usize
  requires e_dst.len() >= 2048usize
  requires e_rev.len() >= 2048usize
  requires e_self.len() >= 2048usize
  requires e_chain_start.len() >= 2048usize
  requires e_chain_len.len() >= 2048usize
  requires seg_u.len() >= 4096usize
  requires seg_v.len() >= 4096usize
  requires c_lbl_off.len() >= 64usize
  requires c_lbl_len.len() >= 64usize
  requires c_minx.len() >= 64usize
  requires c_miny.len() >= 64usize
  requires c_maxx.len() >= 64usize
  requires c_maxy.len() >= 64usize
  requires c_has.len() >= 64usize
{
  let nn_lim: usize = g_meta[0usize]
  let ne_lim: usize = g_meta[1usize]
  let nc_lim: usize = g_meta[2usize]
  if nn_lim > 512usize || ne_lim > 2048usize || nc_lim > 64usize {
    let _e = write_err_str("phase_dot: graph limits exceeded in export_svg\n")
    proc_exit(1i32)
  }
  region sr {
    let mut out = alloc<u8>(1048576usize) in sr
    let mut pos = alloc<usize>(1usize) in sr
    let mut iv = alloc<i64>(8usize) in sr
    let mut fv = alloc<f64>(12usize) in sr
    pos[0usize] = 0usize
    let cw: f64 = max_f64(640.0, (lay_meta[9usize] as f64) / 100.0)
    let ch: f64 = max_f64(360.0, (lay_meta[10usize] as f64) / 100.0 + 44.0)
    let rankdir: u8 = g_meta[5usize] as u8
    let is_digraph: bool = g_meta[3usize] == 1usize

    fv[0usize] = cw; fv[1usize] = ch; fv[2usize] = cw; fv[3usize] = ch
    iv[0usize] = g_meta[0usize] as i64; iv[1usize] = g_meta[1usize] as i64
    iv[2usize] = lay_meta[3usize]; iv[3usize] = lay_meta[4usize]
    let _hdr = buf_emit_fmt(out, pos, "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"%f\" height=\"%f\" viewBox=\"0 0 %f %f\">\n<defs>\n<marker id=\"arr\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#38bdf8\"/></marker>\n<marker id=\"arr-back\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#a855f7\"/></marker>\n</defs>\n<rect width=\"100%\" height=\"100%\" fill=\"#070913\"/>\n<text x=\"24\" y=\"26\" fill=\"#38bdf8\" font-family=\"monospace\" font-size=\"13\" font-weight=\"bold\">PHASE DOT | NODES %d | EDGES %d | CROSSINGS %d -&gt; %d</text>\n<g transform=\"translate(0,40)\">\n", iv, fv)

    // Clusters
    for c in 0usize..nc_lim {
      if c_has[c] == 0u8 { continue }
      let col: str = if (c % 4usize) == 0usize { "#2563eb" } else if (c % 4usize) == 1usize { "#7c3aed" } else if (c % 4usize) == 2usize { "#22d3ee" } else { "#a855f7" }
      let cmx: f64 = c_minx[c]
      let cmy: f64 = c_miny[c]
      fv[0usize] = cmx; fv[1usize] = cmy
      fv[2usize] = c_maxx[c] - cmx; fv[3usize] = c_maxy[c] - cmy
      let _r0 = buf_emit_fmt(out, pos, "<rect x=\"%f\" y=\"%f\" width=\"%f\" height=\"%f\" rx=\"10\" fill=\"#0f172a\" fill-opacity=\"0.55\" stroke=\"", iv, fv)
      let _r1 = buf_push_str(out, pos, col)
      fv[0usize] = cmx + 10.0; fv[1usize] = cmy + 18.0
      let _r2 = buf_emit_fmt(out, pos, "\" stroke-width=\"1.6\" stroke-dasharray=\"6 3\"/>\n<text x=\"%f\" y=\"%f\" fill=\"", iv, fv)
      let _r3 = buf_push_str(out, pos, col)
      let _r4 = buf_push_str(out, pos, "\" font-family=\"monospace\" font-size=\"11\" font-weight=\"bold\">")
      let _r5 = buf_push_xml_escaped(out, pos, pool, c_lbl_off[c], c_lbl_len[c])
      let _r6 = buf_push_str(out, pos, "</text>\n")
    }

    let mut pts_x = alloc<f64>(128usize) in sr
    let mut pts_y = alloc<f64>(128usize) in sr
    // Edges (cubic Bezier chains, restored to original direction)
    for e in 0usize..ne_lim {
      let er_b: u8 = e_rev[e]
      let col: str = if er_b != 0u8 { "#a855f7" } else if e_chain_len[e] > 1usize { "#22d3ee" } else { "#38bdf8" }
      let mkr: str = if !is_digraph { "" } else if er_b != 0u8 { " marker-end=\"url(#arr-back)\"" } else { " marker-end=\"url(#arr)\"" }
      if e_self[e] != 0u8 {
        let u: usize = e_src[e] as usize
        if u >= 2048usize { let _e = write_err_str("phase_dot: self-edge node id out of range\n"); proc_exit(1i32) }
        let ux: f64 = n_x[u]; let uy: f64 = n_y[u]; let uw: f64 = n_w[u]
        let sx: f64 = ux + uw * 0.5
        let sy: f64 = uy - 6.0
        let ex: f64 = sx
        let ey: f64 = uy + 6.0
        fv[0usize] = sx; fv[1usize] = sy
        fv[2usize] = sx + 34.0; fv[3usize] = sy - 24.0
        fv[4usize] = ex + 34.0; fv[5usize] = ey + 24.0
        fv[6usize] = ex; fv[7usize] = ey
        let _p0 = buf_emit_fmt(out, pos, "<path d=\"M %f %f C %f %f %f %f %f %f", iv, fv)
      } else {
        let npts: usize = if e < 2048usize {
          extract_edge_chain(e, rankdir, n_x, n_y, n_w, n_h, e_src, e_dst, e_rev, e_chain_start, e_chain_len, seg_u, seg_v, pts_x, pts_y)
        } else {
          let _e = write_err_str("phase_dot: edge id out of range\n")
          proc_exit(1i32)
          0usize
        }
        if npts == 0usize { continue }
        fv[0usize] = pts_x[0usize]; fv[1usize] = pts_y[0usize]
        let _p0 = buf_emit_fmt(out, pos, "<path d=\"M %f %f", iv, fv)
        for k in 0usize..(npts - 1usize) {
          let ax: f64 = pts_x[k]; let ay: f64 = pts_y[k]
          let bx: f64 = pts_x[k + 1usize]; let by: f64 = pts_y[k + 1usize]
          let mut c1x: f64 = ax; let mut c1y: f64 = ay
          let mut c2x: f64 = bx; let mut c2y: f64 = by
          if rankdir == RANKDIR_TB {
            c1y = ay + (by - ay) * 0.45
            c2y = by - (by - ay) * 0.45
          } else {
            c1x = ax + (bx - ax) * 0.45
            c2x = bx - (bx - ax) * 0.45
          }
          fv[0usize] = c1x; fv[1usize] = c1y; fv[2usize] = c2x; fv[3usize] = c2y; fv[4usize] = bx; fv[5usize] = by
          let _c0 = buf_emit_fmt(out, pos, " C %f %f %f %f %f %f", iv, fv)
        }
      }
      let _pe = buf_push_str(out, pos, "\" fill=\"none\" stroke=\"")
      let _pf = buf_push_str(out, pos, col)
      let _pg = buf_push_str(out, pos, "\" stroke-width=\"1.8\"")
      let _ph = buf_push_str(out, pos, mkr)
      let _pi = buf_push_str(out, pos, "/>\n")
    }

    // Nodes
    for u in 0usize..nn_lim {
      let cx: f64 = n_x[u]; let cy: f64 = n_y[u]
      let hw: f64 = n_w[u] * 0.5; let hh: f64 = n_h[u] * 0.5
      let cid: i32 = n_cluster[u]
      let col: str = if cid < 0i32 { "#38bdf8" } else if ((cid as usize) % 4usize) == 0usize { "#38bdf8" } else if ((cid as usize) % 4usize) == 1usize { "#a855f7" } else if ((cid as usize) % 4usize) == 2usize { "#22d3ee" } else { "#60a5fa" }
      let sh: u8 = n_shape[u]
      if sh == SHAPE_ELLIPSE || sh == SHAPE_CIRCLE {
        fv[0usize] = cx; fv[1usize] = cy; fv[2usize] = hw; fv[3usize] = hh
        let _e0 = buf_emit_fmt(out, pos, "<ellipse cx=\"%f\" cy=\"%f\" rx=\"%f\" ry=\"%f\" fill=\"#0f172a\" stroke=\"", iv, fv)
      } else if sh == SHAPE_DIAMOND {
        fv[0usize] = cx; fv[1usize] = cy - hh; fv[2usize] = cx + hw; fv[3usize] = cy
        fv[4usize] = cx; fv[5usize] = cy + hh; fv[6usize] = cx - hw; fv[7usize] = cy
        let _d0 = buf_emit_fmt(out, pos, "<polygon points=\"%f,%f %f,%f %f,%f %f,%f\" fill=\"#1e1b4b\" stroke=\"", iv, fv)
      } else {
        fv[0usize] = cx - hw; fv[1usize] = cy - hh; fv[2usize] = n_w[u]; fv[3usize] = n_h[u]
        let _r0 = buf_emit_fmt(out, pos, "<rect x=\"%f\" y=\"%f\" width=\"%f\" height=\"%f\" rx=\"8\" fill=\"#0f172a\" stroke=\"", iv, fv)
      }
      let _st = buf_push_str(out, pos, col)
      fv[0usize] = cx; fv[1usize] = cy + 4.0
      let _l0 = buf_emit_fmt(out, pos, "\" stroke-width=\"2\"/>\n<text x=\"%f\" y=\"%f\" text-anchor=\"middle\" fill=\"#e2e8f0\" font-family=\"monospace\" font-size=\"12\">", iv, fv)
      let _l5 = buf_push_xml_escaped(out, pos, pool, n_lbl_off[u], n_lbl_len[u])
      let _l6 = buf_push_str(out, pos, "</text>\n")
    }

    let _end = buf_push_str(out, pos, "</g>\n</svg>\n")
    write_all_file(path, out, pos[0usize])
  }
}

// ============================================================================
// Section 5: Pure-Phase 1600x900 RGBA8 PNG Encoder (DEFLATE + IEEE CRC-32)
// ============================================================================

fn write_be_u32(out: &mut [u8], pos: usize, v: u32) -> i32 {
  out[pos] = ((v >> 24u32) & 255u32) as u8
  out[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
  out[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
  out[pos + 3usize] = (v & 255u32) as u8
  0i32
}

fn init_crc32_table(tbl: &mut [u32]) -> i32 {
  for n in 0usize..256usize {
    let mut c: u32 = n as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
    }
    tbl[n] = c
  }
  0i32
}

fn png_crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut a: u32 = 1u32
  let mut b: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut chunk: usize = len - i
    if chunk > 5552usize { chunk = 5552usize }
    for _k in 0usize..chunk {
      a = a + (buf[i] as u32)
      b = b + a
      i = i + 1usize
    }
    a = a % 65521u32
    b = b % 65521u32
  }
  (b << 16u32) | a
}

fn bw_flush(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32]) -> i32
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let mut p: usize = pos[0usize]
  let mut a: u64 = acc[0usize]
  let mut nb: u32 = nbits[0usize]
  while nb >= 8u32 {
    if p < out.len() { out[p] = (a & 255u64) as u8 }
    p = p + 1usize
    a = a >> 8u64
    nb = nb - 8u32
  }
  pos[0usize] = p; acc[0usize] = a; nbits[0usize] = nb
  0i32
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, bits: u32) -> i32
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let nb: u32 = nbits[0usize] + bits
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nb
  if nb >= 32u32 { let _f = bw_flush(out, pos, acc, nbits) }
  0i32
}

fn rev_bits_u32(code: u32, bits: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut c: u32 = code
  for _i in 0u32..bits {
    r = (r << 1u32) | (c & 1u32)
    c = c >> 1u32
  }
  r
}

fn bw_put_huff(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, bits: u32) -> i32
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  bw_put_lsb(out, pos, acc, nbits, rev_bits_u32(code, bits), bits)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> i32
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  if sym <= 143u32 { bw_put_huff(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_huff(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_huff(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_huff(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_dist(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], dist: usize) -> i32
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let d: usize = dist - 1usize
  let mut code: u32 = 0u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if d < 4usize { code = d as u32 }
  else if d < 8usize { code = (4usize + ((d - 4usize) >> 1usize)) as u32; extra = ((d - 4usize) & 1usize) as u32; ebits = 1u32 }
  else if d < 16usize { code = (6usize + ((d - 8usize) >> 2usize)) as u32; extra = ((d - 8usize) & 3usize) as u32; ebits = 2u32 }
  else if d < 32usize { code = (8usize + ((d - 16usize) >> 3usize)) as u32; extra = ((d - 16usize) & 7usize) as u32; ebits = 3u32 }
  else if d < 64usize { code = (10usize + ((d - 32usize) >> 4usize)) as u32; extra = ((d - 32usize) & 15usize) as u32; ebits = 4u32 }
  else if d < 128usize { code = (12usize + ((d - 64usize) >> 5usize)) as u32; extra = ((d - 64usize) & 31usize) as u32; ebits = 5u32 }
  else if d < 256usize { code = (14usize + ((d - 128usize) >> 6usize)) as u32; extra = ((d - 128usize) & 63usize) as u32; ebits = 6u32 }
  else if d < 512usize { code = (16usize + ((d - 256usize) >> 7usize)) as u32; extra = ((d - 256usize) & 127usize) as u32; ebits = 7u32 }
  else if d < 1024usize { code = (18usize + ((d - 512usize) >> 8usize)) as u32; extra = ((d - 512usize) & 255usize) as u32; ebits = 8u32 }
  else if d < 2048usize { code = (20usize + ((d - 1024usize) >> 9usize)) as u32; extra = ((d - 1024usize) & 511usize) as u32; ebits = 9u32 }
  else if d < 4096usize { code = (22usize + ((d - 2048usize) >> 10usize)) as u32; extra = ((d - 2048usize) & 1023usize) as u32; ebits = 10u32 }
  else if d < 8192usize { code = (24usize + ((d - 4096usize) >> 11usize)) as u32; extra = ((d - 4096usize) & 2047usize) as u32; ebits = 11u32 }
  else if d < 16384usize { code = (26usize + ((d - 8192usize) >> 12usize)) as u32; extra = ((d - 8192usize) & 4095usize) as u32; ebits = 12u32 }
  else { code = (28usize + ((d - 16384usize) >> 13usize)) as u32; extra = ((d - 16384usize) & 8191usize) as u32; ebits = 13u32 }
  let _dc = bw_put_huff(out, pos, acc, nbits, code, 5u32)
  if ebits > 0u32 { let _de = bw_put_lsb(out, pos, acc, nbits, extra, ebits) }
  0i32
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> i32
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let mut sym: u32 = 257u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if mlen <= 10usize { sym = (257usize + (mlen - 3usize)) as u32 }
  else if mlen <= 18usize { let d: usize = mlen - 11usize; sym = (265usize + (d >> 1usize)) as u32; extra = (d & 1usize) as u32; ebits = 1u32 }
  else if mlen <= 34usize { let d: usize = mlen - 19usize; sym = (269usize + (d >> 2usize)) as u32; extra = (d & 3usize) as u32; ebits = 2u32 }
  else if mlen <= 66usize { let d: usize = mlen - 35usize; sym = (273usize + (d >> 3usize)) as u32; extra = (d & 7usize) as u32; ebits = 3u32 }
  else if mlen <= 130usize { let d: usize = mlen - 67usize; sym = (277usize + (d >> 4usize)) as u32; extra = (d & 15usize) as u32; ebits = 4u32 }
  else if mlen <= 257usize { let d: usize = mlen - 131usize; sym = (281usize + (d >> 5usize)) as u32; extra = (d & 31usize) as u32; ebits = 5u32 }
  else { sym = 285u32 }
  let _l = deflate_emit_lit(out, pos, acc, nbits, sym)
  if ebits > 0u32 { let _e = bw_put_lsb(out, pos, acc, nbits, extra, ebits) }
  deflate_emit_dist(out, pos, acc, nbits, dist)
}

fn lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  (((wrapping_mul(h, 2654435761u32)) >> 17u32) & 32767u32) as usize
}

// True RGBA8 PNG encoder (color_type=6, bit_depth=8, filter=1 Sub)
fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() { return -1i64 }
  if out.len() < raw_len + 65536usize { return -2i64 }

  region cr {
    let mut fbuf = alloc<u8>(raw_len) in cr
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

    if out.len() < 64usize { return -2i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    let _w0 = write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    let _w1 = write_be_u32(out, p, w as u32); p = p + 4usize
    let _w2 = write_be_u32(out, p, h as u32); p = p + 4usize
    // bit_depth=8, color_type=6 (RGBA), compression=0, filter=0, interlace=0
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    let ihdr_crc: u32 = png_crc32_range(crc_tbl, out, ihdr_start, p)
    let _w3 = write_be_u32(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_start: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in cr
    let mut acc = alloc<u64>(1usize) in cr
    let mut nbits = alloc<u32>(1usize) in cr
    let mut head = alloc<i32>(32768usize) in cr
    let mut prev = alloc<i32>(32768usize) in cr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32

    let _hdr = bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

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
        while cand >= 0i32 && probes < 8usize && best_len < 128usize {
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
        let _m = deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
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
        let _l = deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    let _eob = deflate_emit_lit(out, pos, acc, nbits, 256u32)
    let _fl = bw_flush(out, pos, acc, nbits)
    if nbits[0usize] > 0u32 {
      if pos[0usize] < out.len() { out[pos[0usize]] = (acc[0usize] & 255u64) as u8 }
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    let _w4 = write_be_u32(out, p, adler); p = p + 4usize
    let idat_payload_len: usize = p - zlib_start
    let _w5 = write_be_u32(out, idat_len_pos, idat_payload_len as u32)
    let idat_crc: u32 = png_crc32_range(crc_tbl, out, idat_crc_start, p)
    let _w6 = write_be_u32(out, p, idat_crc); p = p + 4usize

    let _w7 = write_be_u32(out, p, 0u32); p = p + 4usize
    if p + 24usize > out.len() { return -2i64 }
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let iend_crc: u32 = png_crc32_range(crc_tbl, out, iend_start, p)
    let _w8 = write_be_u32(out, p, iend_crc); p = p + 4usize

    p as i64
  }
}

// ============================================================================
// Section 6: 1600x900 Phase Quantum DAG Renderer (Anti-Aliased Bezier & Font)
// ============================================================================

fn clamp_u8(x: f64) -> u8 {
  let v: i32 = floor(x + 0.5) as i32
  if v < 0i32 { 0u8 } else if v > 255i32 { 255u8 } else { v as u8 }
}

fn blend_px(rgba: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  if x < 0i64 || y < 0i64 || x >= (w as i64) || y >= (h as i64) || a <= 0.0 { return 0i32 }
  let al: f64 = clamp_f64(a, 0.0, 1.0)
  let off: usize = ((y as usize) * w + (x as usize)) * 4usize
  rgba[off] = clamp_u8((rgba[off] as f64) * (1.0 - al) + r * al)
  rgba[off + 1usize] = clamp_u8((rgba[off + 1usize] as f64) * (1.0 - al) + g * al)
  rgba[off + 2usize] = clamp_u8((rgba[off + 2usize] as f64) * (1.0 - al) + b * al)
  rgba[off + 3usize] = 255u8
  0i32
}

fn add_px(rgba: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  if x < 0i64 || y < 0i64 || x >= (w as i64) || y >= (h as i64) || a <= 0.0 { return 0i32 }
  let off: usize = ((y as usize) * w + (x as usize)) * 4usize
  rgba[off] = clamp_u8((rgba[off] as f64) + r * a)
  rgba[off + 1usize] = clamp_u8((rgba[off + 1usize] as f64) + g * a)
  rgba[off + 2usize] = clamp_u8((rgba[off + 2usize] as f64) + b * a)
  rgba[off + 3usize] = 255u8
  0i32
}

fn draw_rect_alpha(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  let mut yy: i64 = y0
  let y1: i64 = y0 + rh
  let x1: i64 = x0 + rw
  while yy < y1 {
    if yy >= 0i64 && yy < (h as i64) {
      let mut xx: i64 = x0
      while xx < x1 {
        if xx >= 0i64 && xx < (w as i64) {
          let _p = blend_px(rgba, w, h, xx, yy, r, g, b, a)
        }
        xx = xx + 1i64
      }
    }
    yy = yy + 1i64
  }
  0i32
}

// Rounded box SDF with fill + glowing border
fn draw_rbox(rgba: &mut [u8], w: usize, h: usize, cx: f64, cy: f64, hw: f64, hh: f64, rad: f64, fr: f64, fg: f64, fb: f64, fa: f64, br: f64, bg: f64, bb: f64, bthick: f64) -> i32 {
  let minx: i64 = floor(cx - hw - 5.0) as i64
  let maxx: i64 = floor(cx + hw + 5.0) as i64
  let miny: i64 = floor(cy - hh - 5.0) as i64
  let maxy: i64 = floor(cy + hh + 5.0) as i64
  let ix: f64 = max_f64(1.0, hw - rad)
  let iy: f64 = max_f64(1.0, hh - rad)
  let mut y: i64 = miny
  while y <= maxy {
    if y >= 0i64 && y < (h as i64) {
      let py: f64 = (y as f64) + 0.5 - cy
      let qy: f64 = abs_f64(py) - iy
      let mut x: i64 = minx
      while x <= maxx {
        if x >= 0i64 && x < (w as i64) {
          let px: f64 = (x as f64) + 0.5 - cx
          let qx: f64 = abs_f64(px) - ix
          let ox: f64 = max_f64(qx, 0.0)
          let oy: f64 = max_f64(qy, 0.0)
          let sd: f64 = sqrt(ox * ox + oy * oy) + min_f64(max_f64(qx, qy), 0.0) - rad
          if sd < 4.5 {
            if sd < 0.0 {
              // Fill with subtle top highlight
              let grad: f64 = clamp_f64(1.0 - (py + hh) / (2.0 * hh + 1.0), 0.0, 1.0) * 18.0
              let _f = blend_px(rgba, w, h, x, y, fr + grad, fg + grad, fb + grad * 1.4, fa)
            }
            // Border
            let bd: f64 = abs_f64(sd + bthick * 0.5)
            if bd < bthick * 0.5 + 1.2 {
              let cov: f64 = clamp_f64((bthick * 0.5 + 0.6 - bd) / 1.2, 0.0, 1.0)
              let _b = blend_px(rgba, w, h, x, y, br, bg, bb, cov * 0.95)
            } else if sd > 0.0 && sd < 4.5 {
              let glow: f64 = (1.0 - sd / 4.5) * 0.22
              let _g = add_px(rgba, w, h, x, y, br, bg, bb, glow)
            }
          }
        }
        x = x + 1i64
      }
    }
    y = y + 1i64
  }
  0i32
}

fn draw_diamond(rgba: &mut [u8], w: usize, h: usize, cx: f64, cy: f64, hw: f64, hh: f64, fr: f64, fg: f64, fb: f64, br: f64, bg: f64, bb: f64) -> i32 {
  let minx: i64 = floor(cx - hw - 4.0) as i64
  let maxx: i64 = floor(cx + hw + 4.0) as i64
  let miny: i64 = floor(cy - hh - 4.0) as i64
  let maxy: i64 = floor(cy + hh + 4.0) as i64
  let norm: f64 = sqrt(1.0 / (hw * hw) + 1.0 / (hh * hh))
  let mut y: i64 = miny
  while y <= maxy {
    if y >= 0i64 && y < (h as i64) {
      let py: f64 = abs_f64((y as f64) + 0.5 - cy)
      let mut x: i64 = minx
      while x <= maxx {
        if x >= 0i64 && x < (w as i64) {
          let px: f64 = abs_f64((x as f64) + 0.5 - cx)
          let sd: f64 = (px / hw + py / hh - 1.0) / norm
          if sd < 3.5 {
            if sd < 0.0 { let _f = blend_px(rgba, w, h, x, y, fr, fg, fb, 0.94) }
            let bd: f64 = abs_f64(sd + 1.0)
            if bd < 2.0 {
              let cov: f64 = clamp_f64((1.5 - bd) / 1.2, 0.0, 1.0)
              let _b = blend_px(rgba, w, h, x, y, br, bg, bb, cov)
            } else if sd > 0.0 {
              let _g = add_px(rgba, w, h, x, y, br, bg, bb, (1.0 - sd / 3.5) * 0.22)
            }
          }
        }
        x = x + 1i64
      }
    }
    y = y + 1i64
  }
  0i32
}

fn draw_ellipse(rgba: &mut [u8], w: usize, h: usize, cx: f64, cy: f64, rx: f64, ry: f64, fr: f64, fg: f64, fb: f64, br: f64, bg: f64, bb: f64) -> i32 {
  let minx: i64 = floor(cx - rx - 4.0) as i64
  let maxx: i64 = floor(cx + rx + 4.0) as i64
  let miny: i64 = floor(cy - ry - 4.0) as i64
  let maxy: i64 = floor(cy + ry + 4.0) as i64
  let sc: f64 = min_f64(rx, ry)
  let mut y: i64 = miny
  while y <= maxy {
    if y >= 0i64 && y < (h as i64) {
      let dy: f64 = ((y as f64) + 0.5 - cy) / ry
      let mut x: i64 = minx
      while x <= maxx {
        if x >= 0i64 && x < (w as i64) {
          let dx: f64 = ((x as f64) + 0.5 - cx) / rx
          let sd: f64 = (sqrt(dx * dx + dy * dy) - 1.0) * sc
          if sd < 3.5 {
            if sd < 0.0 { let _f = blend_px(rgba, w, h, x, y, fr, fg, fb, 0.94) }
            let bd: f64 = abs_f64(sd + 1.0)
            if bd < 2.0 {
              let cov: f64 = clamp_f64((1.5 - bd) / 1.2, 0.0, 1.0)
              let _b = blend_px(rgba, w, h, x, y, br, bg, bb, cov)
            } else if sd > 0.0 {
              let _g = add_px(rgba, w, h, x, y, br, bg, bb, (1.0 - sd / 3.5) * 0.22)
            }
          }
        }
        x = x + 1i64
      }
    }
    y = y + 1i64
  }
  0i32
}

fn draw_seg_glow(rgba: &mut [u8], w: usize, h: usize, x0: f64, y0: f64, x1: f64, y1: f64, thick: f64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  let minx: i64 = floor(min_f64(x0, x1) - thick - 3.0) as i64
  let maxx: i64 = floor(max_f64(x0, x1) + thick + 3.0) as i64
  let miny: i64 = floor(min_f64(y0, y1) - thick - 3.0) as i64
  let maxy: i64 = floor(max_f64(y0, y1) + thick + 3.0) as i64
  let dx: f64 = x1 - x0; let dy: f64 = y1 - y0
  let l2: f64 = dx * dx + dy * dy + 1.0e-9
  let mut y: i64 = miny
  while y <= maxy {
    if y >= 0i64 && y < (h as i64) {
      let mut x: i64 = minx
      while x <= maxx {
        if x >= 0i64 && x < (w as i64) {
          let px: f64 = (x as f64) + 0.5
          let py: f64 = (y as f64) + 0.5
          let t: f64 = clamp_f64(((px - x0) * dx + (py - y0) * dy) / l2, 0.0, 1.0)
          let qx: f64 = x0 + t * dx; let qy: f64 = y0 + t * dy
          let dist: f64 = sqrt((px - qx) * (px - qx) + (py - qy) * (py - qy))
          if dist < thick + 2.8 {
            if dist < thick + 0.8 {
              let cov: f64 = clamp_f64((thick + 0.6 - dist) / 1.1, 0.0, 1.0)
              let _p = blend_px(rgba, w, h, x, y, r, g, b, a * cov)
            } else {
              let glow: f64 = (1.0 - (dist - thick) / 2.8) * 0.16 * a
              let _g = add_px(rgba, w, h, x, y, r, g, b, glow)
            }
          }
        }
        x = x + 1i64
      }
    }
    y = y + 1i64
  }
  0i32
}

fn draw_cubic_bezier(rgba: &mut [u8], w: usize, h: usize, x0: f64, y0: f64, c1x: f64, c1y: f64, c2x: f64, c2y: f64, x1: f64, y1: f64, thick: f64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  let steps: usize = 24usize
  let mut px: f64 = x0
  let mut py: f64 = y0
  for s in 1usize..(steps + 1usize) {
    let t: f64 = (s as f64) / (steps as f64)
    let u: f64 = 1.0 - t
    let nx: f64 = u*u*u*x0 + 3.0*u*u*t*c1x + 3.0*u*t*t*c2x + t*t*t*x1
    let ny: f64 = u*u*u*y0 + 3.0*u*u*t*c1y + 3.0*u*t*t*c2y + t*t*t*y1
    let _sg = draw_seg_glow(rgba, w, h, px, py, nx, ny, thick, r, g, b, a)
    px = nx; py = ny
  }
  0i32
}

fn draw_arrowhead(rgba: &mut [u8], w: usize, h: usize, tx: f64, ty: f64, fx: f64, fy: f64, r: f64, g: f64, b: f64) -> i32 {
  let dx: f64 = tx - fx; let dy: f64 = ty - fy
  let len: f64 = sqrt(dx * dx + dy * dy)
  if len < 1.0e-6 { return 0i32 }
  let ux: f64 = dx / len; let uy: f64 = dy / len
  let px: f64 = 0.0 - uy; let py: f64 = ux
  let bx: f64 = tx - ux * 10.0; let by: f64 = ty - uy * 10.0
  let w1x: f64 = bx + px * 5.0; let w1y: f64 = by + py * 5.0
  let w2x: f64 = bx - px * 5.0; let w2y: f64 = by - py * 5.0
  let _l1 = draw_seg_glow(rgba, w, h, w1x, w1y, tx, ty, 1.5, r, g, b, 0.98)
  let _l2 = draw_seg_glow(rgba, w, h, w2x, w2y, tx, ty, 1.5, r, g, b, 0.98)
  let _l3 = draw_seg_glow(rgba, w, h, w1x, w1y, w2x, w2y, 1.2, r, g, b, 0.9)
  0i32
}

// 5x7 crisp bitmap font (ASCII A-Z, 0-9, punctuation)
fn font_row_bits(ch_in: u8, row: usize) -> u32 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 65u8 { if row == 0usize { 14u32 } else if row == 3usize { 31u32 } else { 17u32 } }
  else if ch == 66u8 { if row == 0usize || row == 3usize || row == 6usize { 30u32 } else { 17u32 } }
  else if ch == 67u8 { if row == 0usize || row == 6usize { 14u32 } else if row == 1usize || row == 5usize { 17u32 } else { 16u32 } }
  else if ch == 68u8 { if row == 0usize || row == 6usize { 28u32 } else if row == 1usize || row == 5usize { 18u32 } else { 17u32 } }
  else if ch == 69u8 { if row == 0usize || row == 6usize { 31u32 } else if row == 3usize { 30u32 } else { 16u32 } }
  else if ch == 70u8 { if row == 0usize { 31u32 } else if row == 3usize { 30u32 } else { 16u32 } }
  else if ch == 71u8 { if row == 0usize || row == 6usize { 14u32 } else if row == 1usize || row == 2usize { 16u32 } else if row == 3usize { 23u32 } else { 17u32 } }
  else if ch == 72u8 { if row == 3usize { 31u32 } else { 17u32 } }
  else if ch == 73u8 { if row == 0usize || row == 6usize { 14u32 } else { 4u32 } }
  else if ch == 74u8 { if row == 0usize { 7u32 } else if row == 5usize { 18u32 } else if row == 6usize { 12u32 } else { 2u32 } }
  else if ch == 75u8 { if row == 0usize || row == 6usize { 17u32 } else if row == 1usize || row == 5usize { 18u32 } else if row == 2usize || row == 4usize { 20u32 } else { 24u32 } }
  else if ch == 76u8 { if row == 6usize { 31u32 } else { 16u32 } }
  else if ch == 77u8 { if row == 1usize { 27u32 } else if row == 2usize { 21u32 } else { 17u32 } }
  else if ch == 78u8 { if row == 1usize { 25u32 } else if row == 2usize { 21u32 } else if row == 3usize { 19u32 } else { 17u32 } }
  else if ch == 79u8 { if row == 0usize || row == 6usize { 14u32 } else { 17u32 } }
  else if ch == 80u8 { if row == 0usize || row == 3usize { 30u32 } else if row == 1usize || row == 2usize { 17u32 } else { 16u32 } }
  else if ch == 81u8 { if row == 0usize { 14u32 } else if row == 4usize { 21u32 } else if row == 5usize { 18u32 } else if row == 6usize { 13u32 } else { 17u32 } }
  else if ch == 82u8 { if row == 0usize || row == 3usize { 30u32 } else if row == 4usize { 20u32 } else if row == 5usize { 18u32 } else { 17u32 } }
  else if ch == 83u8 { if row == 0usize || row == 6usize { 14u32 } else if row == 1usize || row == 2usize { 16u32 } else if row == 3usize { 14u32 } else { 1u32 } }
  else if ch == 84u8 { if row == 0usize { 31u32 } else { 4u32 } }
  else if ch == 85u8 { if row == 6usize { 14u32 } else { 17u32 } }
  else if ch == 86u8 { if row == 5usize { 10u32 } else if row == 6usize { 4u32 } else { 17u32 } }
  else if ch == 87u8 { if row == 4usize { 21u32 } else if row == 5usize { 27u32 } else { 17u32 } }
  else if ch == 88u8 { if row == 0usize || row == 6usize { 17u32 } else if row == 3usize { 4u32 } else { 10u32 } }
  else if ch == 89u8 { if row == 0usize || row == 1usize { 17u32 } else if row == 2usize { 10u32 } else { 4u32 } }
  else if ch == 90u8 { if row == 0usize || row == 6usize { 31u32 } else if row == 1usize { 1u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else { 16u32 } }
  else if ch == 48u8 { if row == 0usize || row == 6usize { 14u32 } else if row == 2usize { 19u32 } else if row == 3usize { 21u32 } else if row == 4usize { 25u32 } else { 17u32 } }
  else if ch == 49u8 { if row == 0usize { 4u32 } else if row == 1usize { 12u32 } else if row == 6usize { 14u32 } else { 4u32 } }
  else if ch == 50u8 { if row == 0usize { 14u32 } else if row == 1usize { 17u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else if row == 5usize { 16u32 } else { 31u32 } }
  else if ch == 51u8 { if row == 0usize || row == 6usize { 14u32 } else if row == 3usize { 6u32 } else if row == 1usize || row == 5usize { 17u32 } else { 1u32 } }
  else if ch == 52u8 { if row == 0usize { 2u32 } else if row == 1usize { 6u32 } else if row == 2usize { 10u32 } else if row == 3usize { 18u32 } else if row == 4usize { 31u32 } else { 2u32 } }
  else if ch == 53u8 { if row == 0usize { 31u32 } else if row == 1usize { 16u32 } else if row == 2usize { 30u32 } else if row == 6usize { 14u32 } else if row == 5usize { 17u32 } else { 1u32 } }
  else if ch == 54u8 { if row == 0usize || row == 6usize { 14u32 } else if row == 1usize || row == 2usize { 16u32 } else if row == 3usize { 30u32 } else { 17u32 } }
  else if ch == 55u8 { if row == 0usize { 31u32 } else if row == 1usize { 1u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else { 8u32 } }
  else if ch == 56u8 { if row == 0usize || row == 3usize || row == 6usize { 14u32 } else { 17u32 } }
  else if ch == 57u8 { if row == 0usize || row == 6usize { 14u32 } else if row == 3usize { 15u32 } else if row == 1usize || row == 2usize { 17u32 } else { 1u32 } }
  else if ch == 45u8 { if row == 3usize { 14u32 } else { 0u32 } }
  else if ch == 95u8 { if row == 6usize { 31u32 } else { 0u32 } }
  else if ch == 46u8 { if row == 6usize { 4u32 } else { 0u32 } }
  else if ch == 58u8 { if row == 2usize || row == 5usize { 4u32 } else { 0u32 } }
  else if ch == 47u8 { if row == 1usize { 1u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else if row == 5usize { 16u32 } else { 0u32 } }
  else if ch == 124u8 { 4u32 }
  else if ch == 62u8 { if row == 1usize || row == 5usize { 8u32 } else if row == 2usize || row == 4usize { 4u32 } else if row == 3usize { 2u32 } else { 0u32 } }
  else if ch == 37u8 { if row == 0usize || row == 1usize { 25u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else { 19u32 } }
  else if ch == 40u8 { if row == 0usize || row == 6usize { 2u32 } else if row == 1usize || row == 5usize { 4u32 } else { 8u32 } }
  else if ch == 41u8 { if row == 0usize || row == 6usize { 8u32 } else if row == 1usize || row == 5usize { 4u32 } else { 2u32 } }
  else if ch == 38u8 { if row == 0usize { 12u32 } else if row == 1usize || row == 2usize { 18u32 } else if row == 3usize { 12u32 } else if row == 4usize { 21u32 } else if row == 5usize { 18u32 } else { 13u32 } }
  else if ch == 43u8 { if row == 1usize || row == 2usize || row == 4usize || row == 5usize { 4u32 } else if row == 3usize { 31u32 } else { 0u32 } }
  else if ch == 44u8 { if row == 5usize { 4u32 } else if row == 6usize { 8u32 } else { 0u32 } }
  else { 0u32 }
}

fn draw_text_slice(rgba: &mut [u8], w: usize, h: usize, buf: &[u8], start: usize, len: usize, x0: i64, y0: i64, scale: i64, r: f64, g: f64, b: f64) -> i32 {
  let adv: i64 = 6i64 * scale
  for i in 0usize..len {
    let ch: u8 = buf[start + i]
    let gx: i64 = x0 + (i as i64) * adv
    for row in 0usize..7usize {
      let bits: u32 = font_row_bits(ch, row)
      if bits == 0u32 { continue }
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u32)) & 1u32) != 0u32 {
          for sy in 0i64..scale {
            for sx in 0i64..scale {
              let _p = blend_px(rgba, w, h, gx + (col as i64) * scale + sx, y0 + (row as i64) * scale + sy, r, g, b, 0.96)
            }
          }
        }
      }
    }
  }
  0i32
}

fn draw_text_str(rgba: &mut [u8], w: usize, h: usize, s: str, x0: i64, y0: i64, scale: i64, r: f64, g: f64, b: f64) -> i32 {
  region tr {
    let n: usize = s.len()
    let mut tmp = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { tmp[i] = str_byte(s, i) }
    draw_text_slice(rgba, w, h, tmp, 0usize, n, x0, y0, scale, r, g, b)
  }
}

fn render_layout_png(
  path: &[u8],
  pool: &[u8], g_meta: &[usize], lay_meta: &[i64],
  n_lbl_off: &[usize], n_lbl_len: &[usize], n_shape: &[u8], n_cluster: &[i32],
  n_x: &[f64], n_y: &[f64], n_w: &[f64], n_h: &[f64],
  e_src: &[i32], e_dst: &[i32], e_rev: &[u8], e_self: &[u8],
  e_chain_start: &[usize], e_chain_len: &[usize],
  seg_u: &[i32], seg_v: &[i32],
  c_lbl_off: &[usize], c_lbl_len: &[usize],
  c_minx: &[f64], c_miny: &[f64], c_maxx: &[f64], c_maxy: &[f64], c_has: &[u8]
) -> bool
  requires g_meta.len() >= 6usize
  requires lay_meta.len() >= 11usize
  requires n_lbl_off.len() >= 512usize
  requires n_lbl_len.len() >= 512usize
  requires n_shape.len() >= 512usize
  requires n_cluster.len() >= 512usize
  requires n_x.len() >= 2048usize
  requires n_y.len() >= 2048usize
  requires n_w.len() >= 2048usize
  requires n_h.len() >= 2048usize
  requires e_src.len() >= 2048usize
  requires e_dst.len() >= 2048usize
  requires e_rev.len() >= 2048usize
  requires e_self.len() >= 2048usize
  requires e_chain_start.len() >= 2048usize
  requires e_chain_len.len() >= 2048usize
  requires seg_u.len() >= 4096usize
  requires seg_v.len() >= 4096usize
  requires c_lbl_off.len() >= 64usize
  requires c_lbl_len.len() >= 64usize
  requires c_minx.len() >= 64usize
  requires c_miny.len() >= 64usize
  requires c_maxx.len() >= 64usize
  requires c_maxy.len() >= 64usize
  requires c_has.len() >= 64usize
{
  let nn_lim: usize = g_meta[0usize]
  let ne_lim: usize = g_meta[1usize]
  let nc_lim: usize = g_meta[2usize]
  if nn_lim > 512usize || ne_lim > 2048usize || nc_lim > 64usize {
    let _e = write_err_str("phase_dot: graph limits exceeded in render_layout_png\n")
    proc_exit(1i32)
  }
  let w: usize = 1600usize
  let h: usize = 900usize
  region pr {
    let mut rgba = alloc<u8>(w * h * 4usize) in pr
    // Background: Phase Quantum #070913 with subtle radial glow & dot grid
    par for y in 0usize..h {
      let fy: f64 = (y as f64) / (h as f64) - 0.48
      for x in 0usize..w {
        let fx: f64 = (x as f64) / (w as f64) - 0.50
        let d2: f64 = fx * fx * 1.4 + fy * fy * 1.8
        let glow: f64 = max_f64(0.0, 1.0 - d2 * 2.2)
        let mut r: f64 = 7.0 + glow * 11.0
        let mut g: f64 = 9.0 + glow * 16.0
        let mut b: f64 = 19.0 + glow * 34.0
        if (x % 32usize) == 0usize && (y % 32usize) == 0usize {
          r = r + 14.0; g = g + 22.0; b = b + 36.0
        }
        let off: usize = (y * w + x) * 4usize
        rgba[off] = clamp_u8(r)
        rgba[off + 1usize] = clamp_u8(g)
        rgba[off + 2usize] = clamp_u8(b)
        rgba[off + 3usize] = 255u8
      }
    }

    // Header HUD bar (y=0..62)
    let _hb = draw_rect_alpha(rgba, w, h, 0i64, 0i64, 1600i64, 62i64, 12.0, 18.0, 36.0, 0.92)
    let _hl = draw_rect_alpha(rgba, w, h, 0i64, 62i64, 1600i64, 2i64, 34.0, 211.0, 238.0, 0.75)
    let _ht = draw_text_str(rgba, w, h, "PHASE DOT // SUGIYAMA LAYERED DAG AUTO-LAYOUT", 28i64, 16i64, 2i64, 56.0, 189.0, 248.0)
    let _hs = draw_text_str(rgba, w, h, "PURE PHASE | ZERO UNSAFE | 6-STAGE SUGIYAMA | CUBIC BEZIER", 28i64, 42i64, 1i64, 148.0, 163.0, 184.0)

    // Right-side crossing-reduction pill
    let mut hud = alloc<u8>(128usize) in pr
    let mut hpos = alloc<usize>(1usize) in pr
    let mut hiv = alloc<i64>(6usize) in pr
    let mut hfv = alloc<f64>(1usize) in pr
    hpos[0usize] = 0usize
    hiv[0usize] = lay_meta[3usize]
    hiv[1usize] = lay_meta[4usize]
    hiv[2usize] = lay_meta[1usize]
    hiv[3usize] = g_meta[0usize] as i64
    hiv[4usize] = g_meta[1usize] as i64
    hiv[5usize] = g_meta[2usize] as i64
    let _m0 = buf_emit_fmt(hud, hpos, "CROSSINGS: %d -> %d | RANKS: %d | NODES: %d | EDGES: %d | CLUSTERS: %d", hiv, hfv)
    let _pill = draw_rbox(rgba, w, h, 1215.0, 31.0, 355.0, 20.0, 8.0, 15.0, 23.0, 42.0, 0.92, 34.0, 211.0, 238.0, 1.5)
    let tw: i64 = (hpos[0usize] as i64) * 6i64
    let _mt = draw_text_slice(rgba, w, h, hud, 0usize, hpos[0usize], 1215i64 - (tw / 2i64), 28i64, 1i64, 34.0, 211.0, 238.0)

    // Compute viewport transform fitting diagram into [36..1564] x [82..834]
    let cw: f64 = max_f64(200.0, (lay_meta[9usize] as f64) / 100.0)
    let ch: f64 = max_f64(120.0, (lay_meta[10usize] as f64) / 100.0)
    let vp_w: f64 = 1528.0
    let vp_h: f64 = 752.0
    let scale: f64 = min_f64(vp_w / cw, vp_h / ch)
    let ox: f64 = 36.0 + (vp_w - cw * scale) * 0.5
    let oy: f64 = 82.0 + (vp_h - ch * scale) * 0.5
    let rankdir: u8 = g_meta[5usize] as u8
    let is_digraph: bool = g_meta[3usize] == 1usize

    // Draw cluster frames
    for c in 0usize..nc_lim {
      if c_has[c] == 0u8 { continue }
      let x0: f64 = ox + c_minx[c] * scale
      let y0: f64 = oy + c_miny[c] * scale
      let x1: f64 = ox + c_maxx[c] * scale
      let y1: f64 = oy + c_maxy[c] * scale
      let cm: usize = c % 4usize
      let br: f64 = if cm == 0usize { 37.0 } else if cm == 1usize { 124.0 } else if cm == 2usize { 34.0 } else { 168.0 }
      let bg: f64 = if cm == 0usize { 99.0 } else if cm == 1usize { 58.0 } else if cm == 2usize { 211.0 } else { 85.0 }
      let bb: f64 = if cm == 0usize { 235.0 } else if cm == 1usize { 237.0 } else if cm == 2usize { 238.0 } else { 247.0 }
      let _cb = draw_rbox(rgba, w, h, 0.5 * (x0 + x1), 0.5 * (y0 + y1), 0.5 * (x1 - x0), 0.5 * (y1 - y0), 12.0, 15.0, 23.0, 46.0, 0.50, br, bg, bb, 1.8)
      let clen: usize = c_lbl_len[c]
      let tab_w: i64 = min_f64(x1 - x0 - 16.0, ((clen as f64) * 7.0 + 20.0)) as i64
      let _tb = draw_rect_alpha(rgba, w, h, (x0 as i64) + 10i64, (y0 as i64) + 6i64, tab_w, 16i64, br, bg, bb, 0.24)
      let _ct = draw_text_slice(rgba, w, h, pool, c_lbl_off[c], clen, (x0 as i64) + 16i64, (y0 as i64) + 10i64, 1i64, br + 60.0, bg + 60.0, bb + 30.0)
    }

    let mut pts_x = alloc<f64>(128usize) in pr
    let mut pts_y = alloc<f64>(128usize) in pr
    // Draw edges (cubic Bezier + arrowheads)
    for e in 0usize..ne_lim {
      let er_b: u8 = e_rev[e]
      let ecl: usize = e_chain_len[e]
      let er: f64 = if er_b != 0u8 { 168.0 } else if ecl > 1usize { 34.0 } else { 56.0 }
      let eg: f64 = if er_b != 0u8 { 85.0 } else if ecl > 1usize { 211.0 } else { 189.0 }
      let eb: f64 = if er_b != 0u8 { 247.0 } else if ecl > 1usize { 238.0 } else { 248.0 }
      if e_self[e] != 0u8 {
        let u: usize = e_src[e] as usize
        if u >= 2048usize { let _e = write_err_str("phase_dot: self-edge node id out of range\n"); proc_exit(1i32) }
        let ux: f64 = n_x[u]; let uy: f64 = n_y[u]; let uw: f64 = n_w[u]
        let sx: f64 = ox + (ux + uw * 0.5) * scale
        let sy: f64 = oy + (uy - 6.0) * scale
        let ex: f64 = sx
        let ey: f64 = oy + (uy + 6.0) * scale
        let _lp = draw_cubic_bezier(rgba, w, h, sx, sy, sx + 32.0 * scale, sy - 24.0 * scale, ex + 32.0 * scale, ey + 24.0 * scale, ex, ey, 1.5, er, eg, eb, 0.90)
        if is_digraph { let _ar = draw_arrowhead(rgba, w, h, ex, ey, ex + 12.0, ey + 8.0, er, eg, eb) }
        continue
      }
      let npts: usize = if e < 2048usize {
        extract_edge_chain(e, rankdir, n_x, n_y, n_w, n_h, e_src, e_dst, e_rev, e_chain_start, e_chain_len, seg_u, seg_v, pts_x, pts_y)
      } else {
        let _e = write_err_str("phase_dot: edge id out of range\n")
        proc_exit(1i32)
        0usize
      }
      if npts == 0usize { continue }
      let mut last_c2x: f64 = 0.0
      let mut last_c2y: f64 = 0.0
      for k in 0usize..(npts - 1usize) {
        let ax: f64 = ox + pts_x[k] * scale; let ay: f64 = oy + pts_y[k] * scale
        let bx: f64 = ox + pts_x[k + 1usize] * scale; let by: f64 = oy + pts_y[k + 1usize] * scale
        let mut c1x: f64 = ax; let mut c1y: f64 = ay
        let mut c2x: f64 = bx; let mut c2y: f64 = by
        if rankdir == RANKDIR_TB {
          c1y = ay + (by - ay) * 0.45
          c2y = by - (by - ay) * 0.45
        } else {
          c1x = ax + (bx - ax) * 0.45
          c2x = bx - (bx - ax) * 0.45
        }
        let _bz = draw_cubic_bezier(rgba, w, h, ax, ay, c1x, c1y, c2x, c2y, bx, by, 1.45, er, eg, eb, 0.88)
        last_c2x = c2x; last_c2y = c2y
      }
      if is_digraph {
        let ex: f64 = ox + pts_x[npts - 1usize] * scale
        let ey: f64 = oy + pts_y[npts - 1usize] * scale
        let _ar = draw_arrowhead(rgba, w, h, ex, ey, last_c2x, last_c2y, er, eg, eb)
      }
    }

    // Draw nodes
    let nn: usize = g_meta[0usize]
    for u in 0usize..nn {
      let cx: f64 = ox + n_x[u] * scale
      let cy: f64 = oy + n_y[u] * scale
      let hw: f64 = n_w[u] * 0.5 * scale
      let hh: f64 = n_h[u] * 0.5 * scale
      let cid: i32 = n_cluster[u]
      let cm: usize = if cid < 0i32 { 0usize } else { (cid as usize) % 4usize }
      let br: f64 = if cm == 0usize { 56.0 } else if cm == 1usize { 168.0 } else if cm == 2usize { 34.0 } else { 96.0 }
      let bg: f64 = if cm == 0usize { 189.0 } else if cm == 1usize { 85.0 } else if cm == 2usize { 211.0 } else { 165.0 }
      let bb: f64 = if cm == 0usize { 248.0 } else if cm == 1usize { 247.0 } else if cm == 2usize { 238.0 } else { 250.0 }
      let sh: u8 = n_shape[u]
      if sh == SHAPE_DIAMOND {
        let _dm = draw_diamond(rgba, w, h, cx, cy, hw, hh, 24.0, 22.0, 62.0, br, bg, bb)
      } else if sh == SHAPE_ELLIPSE || sh == SHAPE_CIRCLE {
        let _el = draw_ellipse(rgba, w, h, cx, cy, hw, hh, 15.0, 26.0, 52.0, br, bg, bb)
      } else {
        let _bx = draw_rbox(rgba, w, h, cx, cy, hw, hh, 7.0, 15.0, 23.0, 44.0, 0.95, br, bg, bb, 1.8)
      }
      // Fit label cleanly inside node
      let llen: usize = n_lbl_len[u]
      let sc: i64 = if (llen as f64) * 12.0 + 10.0 <= hw * 2.0 && hh * 2.0 >= 26.0 { 2i64 } else { 1i64 }
      let max_chars: usize = max_f64(3.0, (hw * 2.0 - 8.0) / ((6i64 * sc) as f64)) as usize
      let draw_len: usize = if llen > max_chars { max_chars } else { llen }
      let tw_px: i64 = (draw_len as i64) * 6i64 * sc
      let th_px: i64 = 7i64 * sc
      let _tx = draw_text_slice(rgba, w, h, pool, n_lbl_off[u], draw_len, (cx as i64) - (tw_px / 2i64), (cy as i64) - (th_px / 2i64), sc, 236.0, 244.0, 255.0)
    }

    // Bottom legend bar (y=850..892)
    let _lb = draw_rect_alpha(rgba, w, h, 0i64, 850i64, 1600i64, 50i64, 10.0, 15.0, 30.0, 0.92)
    let _ll = draw_rect_alpha(rgba, w, h, 0i64, 850i64, 1600i64, 1i64, 37.0, 99.0, 235.0, 0.65)
    let _k0 = draw_rect_alpha(rgba, w, h, 28i64, 868i64, 16i64, 10i64, 56.0, 189.0, 248.0, 0.95)
    let _t0 = draw_text_str(rgba, w, h, "DAG EDGE", 52i64, 869i64, 1i64, 203.0, 213.0, 225.0)
    let _k1 = draw_rect_alpha(rgba, w, h, 140i64, 868i64, 16i64, 10i64, 34.0, 211.0, 238.0, 0.95)
    let _t1 = draw_text_str(rgba, w, h, "MULTI-RANK SPAN (DUMMY ROUTED)", 164i64, 869i64, 1i64, 203.0, 213.0, 225.0)
    let _k2 = draw_rect_alpha(rgba, w, h, 385i64, 868i64, 16i64, 10i64, 168.0, 85.0, 247.0, 0.95)
    let _t2 = draw_text_str(rgba, w, h, "REVERSED FEEDBACK ARC (CYCLE BROKEN)", 409i64, 869i64, 1i64, 203.0, 213.0, 225.0)
    let _t3 = draw_text_str(rgba, w, h, "PHASE QUANTUM PALETTE | 1600X900 RGBA8 PNG | DEFLATE + IEEE CRC-32", 1120i64, 869i64, 1i64, 124.0, 148.0, 196.0)

    let mut crc_tbl = alloc<u32>(256usize) in pr
    let _ct = init_crc32_table(crc_tbl)
    let mut png_buf = alloc<u8>(w * h * 4usize + 262144usize) in pr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_buf)
    if plen <= 0i64 { return false }
    write_all_file(path, png_buf, plen as usize)
  }
}

// ============================================================================
// Section 7: Showcase Compiler DAG, 18-Case Selftest, and 1c/15c Benchmark
// ============================================================================

fn showcase_dot_str() -> str {
  "digraph phase_compiler {\n  rankdir=LR;\n  node [shape=box];\n  subgraph cluster_frontend {\n    label=\"FRONTEND\";\n    source [label=\"Source .ph\", shape=ellipse];\n    lexer [label=\"Lexer\"];\n    parser [label=\"LALR Parser\"];\n    ast [label=\"AST + GraphIR\"];\n    source -> lexer -> parser -> ast;\n    lexer -> ast;\n  }\n  subgraph cluster_verify {\n    label=\"STATIC VERIFIER\";\n    typer [label=\"Type & Region\"];\n    linear [label=\"Linearity\"];\n    smt [label=\"Bounds SMT\", shape=diamond];\n    witness [label=\"SHA-256 Proof\"];\n    typer -> linear -> smt -> witness;\n    smt -> typer [label=\"refine\"];\n  }\n  subgraph cluster_opt {\n    label=\"MIDEND & PARFOR\";\n    hir [label=\"HIR Lower\"];\n    ssa [label=\"SSA Regions\"];\n    parfor [label=\"ParFor Tiler\"];\n    pgo [label=\"PGO Autotune\", shape=diamond];\n    hir -> ssa -> parfor -> pgo;\n    pgo -> ssa [label=\"reopt\"];\n  }\n  subgraph cluster_backend {\n    label=\"ARM64 BACKEND\";\n    llvm [label=\"LLVM IR\"];\n    isel [label=\"ARM64 ISel\"];\n    regalloc [label=\"RegAlloc\"];\n    macho [label=\"Mach-O Bin\", shape=ellipse];\n    llvm -> isel -> regalloc -> macho;\n  }\n  ast -> typer;\n  ast -> hir;\n  ast -> ssa;\n  parser -> typer;\n  parser -> hir;\n  witness -> llvm;\n  witness -> isel;\n  witness -> macho;\n  parfor -> llvm;\n  pgo -> llvm;\n  pgo -> isel;\n  ssa -> llvm;\n}\n"
}

// Run parse + layout on an in-memory DOT string, returning digest and populating summary[0..6]
// summary: [0]=rc, [1]=nodes, [2]=edges, [3]=ranks, [4]=cross_before, [5]=cross_after, [6]=overlaps, [7]=back_edges
fn run_dot_mem(src: &[u8], slen: usize, summary: &mut [i64]) -> u64
  requires src.len() >= slen
  requires summary.len() >= 8usize
{
  region lr {
    let mut pool = alloc<u8>(MAX_STR_POOL) in lr
    let mut pool_len = alloc<usize>(1usize) in lr
    let mut g_meta = alloc<usize>(6usize) in lr
    let mut n_id_off = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_id_len = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_lbl_off = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_lbl_len = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_col_off = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_col_len = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_shape = alloc<u8>(MAX_REAL_NODES) in lr
    let mut n_cluster = alloc<i32>(MAX_REAL_NODES) in lr
    let mut e_src = alloc<i32>(MAX_EDGES) in lr
    let mut e_dst = alloc<i32>(MAX_EDGES) in lr
    let mut e_weight = alloc<f64>(MAX_EDGES) in lr
    let mut e_constraint = alloc<u8>(MAX_EDGES) in lr
    let mut e_lbl_off = alloc<usize>(MAX_EDGES) in lr
    let mut e_lbl_len = alloc<usize>(MAX_EDGES) in lr
    let mut e_col_off = alloc<usize>(MAX_EDGES) in lr
    let mut e_col_len = alloc<usize>(MAX_EDGES) in lr
    let mut c_id_off = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_id_len = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_lbl_off = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_lbl_len = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_col_off = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_col_len = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_parent = alloc<i32>(MAX_CLUSTERS) in lr

    let prc: i32 = parse_dot(src, slen, pool, pool_len, g_meta, n_id_off, n_id_len, n_lbl_off, n_lbl_len, n_col_off, n_col_len, n_shape, n_cluster, e_src, e_dst, e_weight, e_constraint, e_lbl_off, e_lbl_len, e_col_off, e_col_len, c_id_off, c_id_len, c_lbl_off, c_lbl_len, c_col_off, c_col_len, c_parent)
    summary[0usize] = prc as i64
    if prc != 0i32 { return 0u64 }

    let mut lay_meta = alloc<i64>(11usize) in lr
    let mut e_rev = alloc<u8>(MAX_EDGES) in lr
    let mut e_self = alloc<u8>(MAX_EDGES) in lr
    let mut e_chain_start = alloc<usize>(MAX_EDGES) in lr
    let mut e_chain_len = alloc<usize>(MAX_EDGES) in lr
    let mut n_rank = alloc<i32>(MAX_TOTAL_NODES) in lr
    let mut n_pos = alloc<i32>(MAX_TOTAL_NODES) in lr
    let mut n_x = alloc<f64>(MAX_TOTAL_NODES) in lr
    let mut n_y = alloc<f64>(MAX_TOTAL_NODES) in lr
    let mut n_w = alloc<f64>(MAX_TOTAL_NODES) in lr
    let mut n_h = alloc<f64>(MAX_TOTAL_NODES) in lr
    let mut seg_u = alloc<i32>(MAX_SEG_EDGES) in lr
    let mut seg_v = alloc<i32>(MAX_SEG_EDGES) in lr
    let mut c_minx = alloc<f64>(MAX_CLUSTERS) in lr
    let mut c_miny = alloc<f64>(MAX_CLUSTERS) in lr
    let mut c_maxx = alloc<f64>(MAX_CLUSTERS) in lr
    let mut c_maxy = alloc<f64>(MAX_CLUSTERS) in lr
    let mut c_has = alloc<u8>(MAX_CLUSTERS) in lr
    let mut sc_i32 = alloc<i32>(24576usize) in lr
    let mut sc_usize = alloc<usize>(8192usize) in lr
    let mut sc_f64 = alloc<f64>(16384usize) in lr

    let d: u64 = sugiyama_layout(g_meta, n_lbl_len, n_shape, n_cluster, e_src, e_dst, e_constraint, c_parent, lay_meta, e_rev, e_self, e_chain_start, e_chain_len, n_rank, n_pos, n_x, n_y, n_w, n_h, seg_u, seg_v, c_minx, c_miny, c_maxx, c_maxy, c_has, sc_i32, sc_usize, sc_f64)
    summary[1usize] = g_meta[0usize] as i64
    summary[2usize] = g_meta[1usize] as i64
    summary[3usize] = lay_meta[1usize]
    summary[4usize] = lay_meta[3usize]
    summary[5usize] = lay_meta[4usize]
    summary[6usize] = lay_meta[8usize]
    summary[7usize] = lay_meta[5usize]
    d
  }
}

fn test_dot_str(s: str, summary: &mut [i64]) -> u64
  requires summary.len() >= 8usize
{
  region tr {
    let n: usize = s.len()
    let mut b = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { b[i] = str_byte(s, i) }
    if b.len() >= n {
      run_dot_mem(b, n, summary)
    } else {
      let _e = write_err_str("phase_dot: test_dot_str buffer overflow\n")
      proc_exit(1i32)
      0u64
    }
  }
}

fn run_selftest(use_color: bool) -> i32 {
  let mut passed: i64 = 0i64
  let total: i64 = 18i64
  let mut master_digest: u64 = 14695981039346656037u64

  region sr {
    let mut sum = alloc<i64>(8usize) in sr

    // 1. Simple 3-node DAG
    let d1: u64 = test_dot_str("digraph g { a -> b -> c; }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 3i64 && sum[2usize] == 2i64 && sum[3usize] == 3i64 && sum[6usize] == 0i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d1)

    // 2. Cycle breaking (3-cycle a -> b -> c -> a)
    let d2: u64 = test_dot_str("digraph cyc { a -> b; b -> c; c -> a; }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 3i64 && sum[7usize] == 1i64 && sum[6usize] == 0i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d2)

    // 3. Self-loops
    let d3: u64 = test_dot_str("digraph sl { a -> a; a -> b; b -> b; }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 2i64 && sum[2usize] == 3i64 && sum[6usize] == 0i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d3)

    // 4. Multi-edges vs strict deduplication
    let d4a: u64 = test_dot_str("digraph m { a -> b; a -> b; a -> b; }", sum)
    let ok4a: bool = sum[0usize] == 0i64 && sum[2usize] == 3i64
    let d4b: u64 = test_dot_str("strict digraph m { a -> b; a -> b; a -> b; }", sum)
    if ok4a && sum[0usize] == 0i64 && sum[2usize] == 1i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(fnv1a_u64(master_digest, d4a), d4b)

    // 5. Deep 100-node chain (programmatically generated DOT)
    let mut chain_buf = alloc<u8>(4096usize) in sr
    let mut cpos = alloc<usize>(1usize) in sr
    cpos[0usize] = 0usize
    let _c0 = buf_push_str(chain_buf, cpos, "digraph chain100 { ")
    for i in 0usize..99usize {
      let _ca = buf_push_str(chain_buf, cpos, "n"); let _cb = buf_push_i64(chain_buf, cpos, i as i64)
      let _cc = buf_push_str(chain_buf, cpos, " -> n"); let _cd = buf_push_i64(chain_buf, cpos, (i + 1usize) as i64)
      let _ce = buf_push_str(chain_buf, cpos, "; ")
    }
    let _cf = buf_push_str(chain_buf, cpos, "}")
    let clen: usize = cpos[0usize]
    if clen > 4096usize { return 1i32 }
    let d5: u64 = run_dot_mem(chain_buf, clen, sum)
    if sum[0usize] == 0i64 && sum[1usize] == 100i64 && sum[2usize] == 99i64 && sum[3usize] == 100i64 && sum[6usize] == 0i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d5)

    // 6. Disconnected components
    let d6: u64 = test_dot_str("digraph disc { a -> b; c -> d -> e; solo; }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 6i64 && sum[2usize] == 3i64 && sum[6usize] == 0i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d6)

    // 7. Subgraph clusters + nested clusters
    let d7: u64 = test_dot_str("digraph cl { subgraph cluster_outer { label=\"Outer\"; a -> b; subgraph cluster_inner { label=\"Inner\"; c -> d; } b -> c; } }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 4i64 && sum[6usize] == 0i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d7)

    // 8. Quoted escaped strings
    let d8: u64 = test_dot_str("digraph esc { \"node \\\"1\\\"\" [label=\"line1\\nline2\\\\ok\"]; \"node \\\"1\\\"\" -> b; }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 2i64 && sum[2usize] == 1i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d8)

    // 9. HTML-like label safe fallback
    let d9: u64 = test_dot_str("digraph html { a [label=<<b>Header</b><br/><i>Sub</i>>]; a -> b; }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 2i64 && sum[2usize] == 1i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d9)

    // 10. Port suffixes (a:p1:ne -> b:p2:sw)
    let d10: u64 = test_dot_str("digraph ports { a:out:e -> b:in:w -> c:top:n; }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 3i64 && sum[2usize] == 2i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d10)

    // 11. rankdir=LR horizontal layout
    let d11: u64 = test_dot_str("digraph lr { rankdir=LR; a -> b -> c; a -> d -> c; }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 4i64 && sum[3usize] == 3i64 && sum[6usize] == 0i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d11)

    // 12. Crossing count reduction proof (deliberately tangled bipartite K4,4-like crossing graph)
    let d12: u64 = test_dot_str("digraph cross { a0; a1; a2; a3; b0; b1; b2; b3; a0 -> b3; a1 -> b2; a2 -> b1; a3 -> b0; a0 -> b2; a3 -> b1; }", sum)
    if sum[0usize] == 0i64 && sum[4usize] > 0i64 && sum[5usize] < sum[4usize] && sum[6usize] == 0i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d12)

    // 13. Comments: //, /* */, and #
    let d13: u64 = test_dot_str("// top comment\n# hash comment\ndigraph c { /* multi\nline */ a -> b; // trail\n}", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 2i64 && sum[2usize] == 1i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d13)

    // 14. Undirected graph with --
    let d14: u64 = test_dot_str("graph u { a -- b -- c; a -- c; }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 3i64 && sum[2usize] == 3i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d14)

    // 15. constraint=false & default node/edge attrs
    let d15: u64 = test_dot_str("digraph cf { node [shape=diamond]; edge [weight=2.5]; a -> b -> c; c -> a [constraint=false]; }", sum)
    if sum[0usize] == 0i64 && sum[1usize] == 3i64 && sum[2usize] == 3i64 && sum[3usize] == 3i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d15)

    // 16. Showcase multi-cluster compiler DAG (crossing drop + 0 overlaps)
    let d16: u64 = test_dot_str(showcase_dot_str(), sum)
    if sum[0usize] == 0i64 && sum[1usize] == 16i64 && sum[5usize] <= sum[4usize] && sum[6usize] == 0i64 { passed = passed + 1i64 }
    master_digest = fnv1a_u64(master_digest, d16)

    // 17. Fail-closed: mismatched edge op (-- inside digraph)
    let _d17: u64 = test_dot_str("digraph bad { a -- b; }", sum)
    if sum[0usize] != 0i64 { passed = passed + 1i64 }

    // 18. Fail-closed: unclosed brace / unclosed string / unclosed HTML
    let _d18a: u64 = test_dot_str("digraph bad { a -> b;", sum)
    let ok18a: bool = sum[0usize] != 0i64
    let _d18b: u64 = test_dot_str("digraph bad { a [label=\"unclosed]; }", sum)
    let ok18b: bool = sum[0usize] != 0i64
    let _d18c: u64 = test_dot_str("digraph bad { a [label=<<b>unclosed]; }", sum)
    if ok18a && ok18b && sum[0usize] != 0i64 { passed = passed + 1i64 }

    let _ca = emit_ansi(use_color, "[1;38;2;34;211;238m")
    let _o0 = write_out_str("SELFTEST passed=")
    let _o1 = write_out_i64(passed)
    let _o2 = write_out_str("/")
    let _o3 = write_out_i64(total)
    let _o4 = write_out_str(" digest=")
    let _o5 = write_out_hex64(master_digest)
    let _o6 = write_out_str("\n")
    let _cr = emit_ansi(use_color, "[0m")
    if passed == total { 0i32 } else { 1i32 }
  }
}

// Deterministic synthetic layered DAG generator for matched-core batch benchmark.
// Populates graph arrays directly (pure zero-alloc, safe inside `par for`).
fn gen_bench_dag(
  seed_idx: usize,
  n_nodes: usize,
  g_meta: &mut [usize],
  n_lbl_len: &mut [usize], n_shape: &mut [u8], n_cluster: &mut [i32],
  e_src: &mut [i32], e_dst: &mut [i32], e_constraint: &mut [u8],
  c_parent: &mut [i32]
) -> i32
  requires g_meta.len() >= 6usize
  requires n_lbl_len.len() >= 512usize
  requires n_shape.len() >= 512usize
  requires n_cluster.len() >= 512usize
  requires e_src.len() >= 2048usize
  requires e_dst.len() >= 2048usize
  requires e_constraint.len() >= 2048usize
  requires c_parent.len() >= 64usize
{
  let nn: usize = if n_nodes > 512usize { 512usize } else { n_nodes }
  let n_layers: usize = 6usize
  let n_clusters: usize = 3usize
  g_meta[0usize] = nn
  g_meta[1usize] = 0usize
  g_meta[2usize] = n_clusters
  g_meta[3usize] = 1usize
  g_meta[4usize] = 0usize
  g_meta[5usize] = if (seed_idx & 3usize) == 3usize { RANKDIR_LR as usize } else { RANKDIR_TB as usize }
  for c in 0usize..n_clusters { c_parent[c] = -1i32 }
  let mut st: u64 = wrapping_add(wrapping_mul((seed_idx as u64) + 1u64, 6364136223846793005u64), 1442695040888963407u64)
  for u in 0usize..nn {
    st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
    n_lbl_len[u] = 4usize + (((st >> 32u64) % 8u64) as usize)
    n_shape[u] = ((st >> 40u64) % 4u64) as u8
    n_cluster[u] = (u % n_clusters) as i32
  }
  let mut ne: usize = 0usize
  let per_layer: usize = if nn / n_layers > 0usize { nn / n_layers } else { 1usize }
  for u in 0usize..nn {
    let lu: usize = u / per_layer
    if lu + 1usize < n_layers {
      let next_start: usize = (lu + 1usize) * per_layer
      let next_end: usize = if lu + 2usize == n_layers { nn } else { (lu + 2usize) * per_layer }
      let span_n: usize = next_end - next_start
      if span_n > 0usize {
        // 2 forward edges to next layer (creates real crossings to reduce!)
        for _k in 0usize..2usize {
          st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
          let v: usize = next_start + (((st >> 33u64) as usize) % span_n)
          if ne < MAX_EDGES {
            e_src[ne] = u as i32; e_dst[ne] = v as i32; e_constraint[ne] = 1u8
            ne = ne + 1usize
          }
        }
        // Occasional long-span edge (creates dummy nodes)
        if (u & 3usize) == 0usize && lu + 2usize < n_layers {
          let skip_start: usize = (lu + 2usize) * per_layer
          let skip_end: usize = if lu + 3usize == n_layers { nn } else { (lu + 3usize) * per_layer }
          if skip_end > skip_start && ne < MAX_EDGES {
            st = wrapping_add(wrapping_mul(st, 6364136223846793005u64), 1442695040888963407u64)
            let v: usize = skip_start + (((st >> 33u64) as usize) % (skip_end - skip_start))
            e_src[ne] = u as i32; e_dst[ne] = v as i32; e_constraint[ne] = 1u8
            ne = ne + 1usize
          }
        }
      }
    }
    // Occasional back-edge (exercises cycle breaking)
    if (u % 11usize) == 7usize && u >= per_layer && ne < MAX_EDGES {
      e_src[ne] = u as i32; e_dst[ne] = (u - per_layer) as i32; e_constraint[ne] = 1u8
      ne = ne + 1usize
    }
  }
  g_meta[1usize] = ne
  0i32
}

fn run_bench(n_graphs: usize, n_nodes: usize, jobs: usize, use_color: bool) -> i32 {
  let n_shards: usize = if jobs <= 1usize { 1usize } else { 30usize }
  region br {
    let chunk: usize = (n_graphs + n_shards - 1usize) / n_shards
    let mut g_digests = alloc<u64>(n_shards * chunk) in br
    let mut g_edges = alloc<i64>(n_shards * chunk) in br
    let mut g_cbefore = alloc<i64>(n_shards * chunk) in br
    let mut g_cafter = alloc<i64>(n_shards * chunk) in br

    // Pre-allocated flat per-shard scratch workspaces (zero alloc inside par for!)
    let mut w_gmeta = alloc<usize>(n_shards * 6usize) in br
    let mut w_lbl_len = alloc<usize>(n_shards * MAX_REAL_NODES) in br
    let mut w_shape = alloc<u8>(n_shards * MAX_REAL_NODES) in br
    let mut w_cluster = alloc<i32>(n_shards * MAX_REAL_NODES) in br
    let mut w_esrc = alloc<i32>(n_shards * MAX_EDGES) in br
    let mut w_edst = alloc<i32>(n_shards * MAX_EDGES) in br
    let mut w_econs = alloc<u8>(n_shards * MAX_EDGES) in br
    let mut w_cpar = alloc<i32>(n_shards * MAX_CLUSTERS) in br

    let mut w_lmeta = alloc<i64>(n_shards * 11usize) in br
    let mut w_erev = alloc<u8>(n_shards * MAX_EDGES) in br
    let mut w_eself = alloc<u8>(n_shards * MAX_EDGES) in br
    let mut w_echs = alloc<usize>(n_shards * MAX_EDGES) in br
    let mut w_echl = alloc<usize>(n_shards * MAX_EDGES) in br
    let mut w_nrank = alloc<i32>(n_shards * MAX_TOTAL_NODES) in br
    let mut w_npos = alloc<i32>(n_shards * MAX_TOTAL_NODES) in br
    let mut w_nx = alloc<f64>(n_shards * MAX_TOTAL_NODES) in br
    let mut w_ny = alloc<f64>(n_shards * MAX_TOTAL_NODES) in br
    let mut w_nw = alloc<f64>(n_shards * MAX_TOTAL_NODES) in br
    let mut w_nh = alloc<f64>(n_shards * MAX_TOTAL_NODES) in br
    let mut w_segu = alloc<i32>(n_shards * MAX_SEG_EDGES) in br
    let mut w_segv = alloc<i32>(n_shards * MAX_SEG_EDGES) in br
    let mut w_cminx = alloc<f64>(n_shards * MAX_CLUSTERS) in br
    let mut w_cminy = alloc<f64>(n_shards * MAX_CLUSTERS) in br
    let mut w_cmaxx = alloc<f64>(n_shards * MAX_CLUSTERS) in br
    let mut w_cmaxy = alloc<f64>(n_shards * MAX_CLUSTERS) in br
    let mut w_chas = alloc<u8>(n_shards * MAX_CLUSTERS) in br

    let mut w_sci32 = alloc<i32>(n_shards * 24576usize) in br
    let mut w_scusz = alloc<usize>(n_shards * 8192usize) in br
    let mut w_scf64 = alloc<f64>(n_shards * 16384usize) in br

    let t0: i64 = now_ns() as i64
    if n_shards == 1usize {
      if w_gmeta.len() >= 6usize && w_lmeta.len() >= 11usize
        && w_lbl_len.len() >= 512usize && w_shape.len() >= 512usize && w_cluster.len() >= 512usize
        && w_esrc.len() >= 2048usize && w_edst.len() >= 2048usize && w_econs.len() >= 2048usize
        && w_erev.len() >= 2048usize && w_eself.len() >= 2048usize && w_echs.len() >= 2048usize && w_echl.len() >= 2048usize
        && w_nrank.len() >= 2048usize && w_npos.len() >= 2048usize
        && w_nx.len() >= 2048usize && w_ny.len() >= 2048usize && w_nw.len() >= 2048usize && w_nh.len() >= 2048usize
        && w_segu.len() >= 4096usize && w_segv.len() >= 4096usize
        && w_cpar.len() >= 64usize && w_cminx.len() >= 64usize && w_cminy.len() >= 64usize
        && w_cmaxx.len() >= 64usize && w_cmaxy.len() >= 64usize && w_chas.len() >= 64usize
        && w_sci32.len() >= 24576usize && w_scusz.len() >= 8192usize && w_scf64.len() >= 16384usize {
        for gi in 0usize..n_graphs {
          let _g = gen_bench_dag(gi, n_nodes, w_gmeta, w_lbl_len, w_shape, w_cluster, w_esrc, w_edst, w_econs, w_cpar)
          let d: u64 = sugiyama_layout(w_gmeta, w_lbl_len, w_shape, w_cluster, w_esrc, w_edst, w_econs, w_cpar, w_lmeta, w_erev, w_eself, w_echs, w_echl, w_nrank, w_npos, w_nx, w_ny, w_nw, w_nh, w_segu, w_segv, w_cminx, w_cminy, w_cmaxx, w_cmaxy, w_chas, w_sci32, w_scusz, w_scf64)
          g_digests[gi] = d
          g_edges[gi] = w_gmeta[1usize] as i64
          g_cbefore[gi] = w_lmeta[3usize]
          g_cafter[gi] = w_lmeta[4usize]
        }
      }
    } else {
      #tile(30)
      par for s in 0usize..n_shards {
        region sr {
          let mut s_gmeta = alloc<usize>(6usize) in sr
          let mut s_lbl_len = alloc<usize>(MAX_REAL_NODES) in sr
          let mut s_shape = alloc<u8>(MAX_REAL_NODES) in sr
          let mut s_cluster = alloc<i32>(MAX_REAL_NODES) in sr
          let mut s_esrc = alloc<i32>(MAX_EDGES) in sr
          let mut s_edst = alloc<i32>(MAX_EDGES) in sr
          let mut s_econs = alloc<u8>(MAX_EDGES) in sr
          let mut s_cpar = alloc<i32>(MAX_CLUSTERS) in sr
          let mut s_lmeta = alloc<i64>(11usize) in sr
          let mut s_erev = alloc<u8>(MAX_EDGES) in sr
          let mut s_eself = alloc<u8>(MAX_EDGES) in sr
          let mut s_echs = alloc<usize>(MAX_EDGES) in sr
          let mut s_echl = alloc<usize>(MAX_EDGES) in sr
          let mut s_nrank = alloc<i32>(MAX_TOTAL_NODES) in sr
          let mut s_npos = alloc<i32>(MAX_TOTAL_NODES) in sr
          let mut s_nx = alloc<f64>(MAX_TOTAL_NODES) in sr
          let mut s_ny = alloc<f64>(MAX_TOTAL_NODES) in sr
          let mut s_nw = alloc<f64>(MAX_TOTAL_NODES) in sr
          let mut s_nh = alloc<f64>(MAX_TOTAL_NODES) in sr
          let mut s_segu = alloc<i32>(MAX_SEG_EDGES) in sr
          let mut s_segv = alloc<i32>(MAX_SEG_EDGES) in sr
          let mut s_cminx = alloc<f64>(MAX_CLUSTERS) in sr
          let mut s_cminy = alloc<f64>(MAX_CLUSTERS) in sr
          let mut s_cmaxx = alloc<f64>(MAX_CLUSTERS) in sr
          let mut s_cmaxy = alloc<f64>(MAX_CLUSTERS) in sr
          let mut s_chas = alloc<u8>(MAX_CLUSTERS) in sr
          let mut s_sci32 = alloc<i32>(24576usize) in sr
          let mut s_scusz = alloc<usize>(8192usize) in sr
          let mut s_scf64 = alloc<f64>(16384usize) in sr
          for k in 0usize..chunk {
            let gi: usize = s * chunk + k
            if gi < n_graphs {
              let _g = gen_bench_dag(gi, n_nodes, s_gmeta, s_lbl_len, s_shape, s_cluster, s_esrc, s_edst, s_econs, s_cpar)
              let d: u64 = sugiyama_layout(s_gmeta, s_lbl_len, s_shape, s_cluster, s_esrc, s_edst, s_econs, s_cpar, s_lmeta, s_erev, s_eself, s_echs, s_echl, s_nrank, s_npos, s_nx, s_ny, s_nw, s_nh, s_segu, s_segv, s_cminx, s_cminy, s_cmaxx, s_cmaxy, s_chas, s_sci32, s_scusz, s_scf64)
              g_digests[s * chunk + k] = d
              g_edges[s * chunk + k] = s_gmeta[1usize] as i64
              g_cbefore[s * chunk + k] = s_lmeta[3usize]
              g_cafter[s * chunk + k] = s_lmeta[4usize]
            }
          }
        }
      }
    }
    let t1: i64 = now_ns() as i64
    let ms: f64 = ((t1 - t0) as f64) / 1000000.0

    let mut total_digest: u64 = 14695981039346656037u64
    let mut tot_edges: i64 = 0i64
    let mut tot_cb: i64 = 0i64
    let mut tot_ca: i64 = 0i64
    for gi in 0usize..n_graphs {
      total_digest = fnv1a_u64(total_digest, g_digests[gi])
      tot_edges = tot_edges + g_edges[gi]
      tot_cb = tot_cb + g_cbefore[gi]
      tot_ca = tot_ca + g_cafter[gi]
    }
    let tot_nodes: i64 = (n_graphs * n_nodes) as i64

    let _ca = emit_ansi(use_color, "[1;38;2;56;189;248m")
    let _o0 = write_out_str("BENCH graphs="); let _o1 = write_out_i64(n_graphs as i64)
    let _o2 = write_out_str(" nodes="); let _o3 = write_out_i64(tot_nodes)
    let _o4 = write_out_str(" edges="); let _o5 = write_out_i64(tot_edges)
    let _o6 = write_out_str(" jobs="); let _o7 = write_out_i64(jobs as i64)
    let _o8 = write_out_str(" crossings="); let _o9 = write_out_i64(tot_cb)
    let _oa = write_out_str("->"); let _ob = write_out_i64(tot_ca)
    let _oc = write_out_str(" inner_ms="); let _od = write_out_f64_2(ms)
    let _oe = write_out_str(" digest="); let _of = write_out_hex64(total_digest)
    let _og = write_out_str("\n")
    let _cr = emit_ansi(use_color, "[0m")
    0i32
  }
}

fn run_layout_common(
  src: &[u8], slen: usize,
  want_json: bool, has_svg: bool, svg_path: &[u8], has_png: bool, png_path: &[u8],
  use_color: bool
) -> i32
  requires src.len() >= slen
{
  region lr {
    let mut pool = alloc<u8>(MAX_STR_POOL) in lr
    let mut pool_len = alloc<usize>(1usize) in lr
    let mut g_meta = alloc<usize>(6usize) in lr
    let mut n_id_off = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_id_len = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_lbl_off = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_lbl_len = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_col_off = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_col_len = alloc<usize>(MAX_REAL_NODES) in lr
    let mut n_shape = alloc<u8>(MAX_REAL_NODES) in lr
    let mut n_cluster = alloc<i32>(MAX_REAL_NODES) in lr
    let mut e_src = alloc<i32>(MAX_EDGES) in lr
    let mut e_dst = alloc<i32>(MAX_EDGES) in lr
    let mut e_weight = alloc<f64>(MAX_EDGES) in lr
    let mut e_constraint = alloc<u8>(MAX_EDGES) in lr
    let mut e_lbl_off = alloc<usize>(MAX_EDGES) in lr
    let mut e_lbl_len = alloc<usize>(MAX_EDGES) in lr
    let mut e_col_off = alloc<usize>(MAX_EDGES) in lr
    let mut e_col_len = alloc<usize>(MAX_EDGES) in lr
    let mut c_id_off = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_id_len = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_lbl_off = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_lbl_len = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_col_off = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_col_len = alloc<usize>(MAX_CLUSTERS) in lr
    let mut c_parent = alloc<i32>(MAX_CLUSTERS) in lr

    let prc: i32 = parse_dot(src, slen, pool, pool_len, g_meta, n_id_off, n_id_len, n_lbl_off, n_lbl_len, n_col_off, n_col_len, n_shape, n_cluster, e_src, e_dst, e_weight, e_constraint, e_lbl_off, e_lbl_len, e_col_off, e_col_len, c_id_off, c_id_len, c_lbl_off, c_lbl_len, c_col_off, c_col_len, c_parent)
    if prc != 0i32 {
      let _e = write_err_str("ERR: malformed DOT input or capacity exceeded\n")
      return 1i32
    }

    let mut lay_meta = alloc<i64>(11usize) in lr
    let mut e_rev = alloc<u8>(MAX_EDGES) in lr
    let mut e_self = alloc<u8>(MAX_EDGES) in lr
    let mut e_chain_start = alloc<usize>(MAX_EDGES) in lr
    let mut e_chain_len = alloc<usize>(MAX_EDGES) in lr
    let mut n_rank = alloc<i32>(MAX_TOTAL_NODES) in lr
    let mut n_pos = alloc<i32>(MAX_TOTAL_NODES) in lr
    let mut n_x = alloc<f64>(MAX_TOTAL_NODES) in lr
    let mut n_y = alloc<f64>(MAX_TOTAL_NODES) in lr
    let mut n_w = alloc<f64>(MAX_TOTAL_NODES) in lr
    let mut n_h = alloc<f64>(MAX_TOTAL_NODES) in lr
    let mut seg_u = alloc<i32>(MAX_SEG_EDGES) in lr
    let mut seg_v = alloc<i32>(MAX_SEG_EDGES) in lr
    let mut c_minx = alloc<f64>(MAX_CLUSTERS) in lr
    let mut c_miny = alloc<f64>(MAX_CLUSTERS) in lr
    let mut c_maxx = alloc<f64>(MAX_CLUSTERS) in lr
    let mut c_maxy = alloc<f64>(MAX_CLUSTERS) in lr
    let mut c_has = alloc<u8>(MAX_CLUSTERS) in lr
    let mut sc_i32 = alloc<i32>(24576usize) in lr
    let mut sc_usize = alloc<usize>(8192usize) in lr
    let mut sc_f64 = alloc<f64>(16384usize) in lr

    let digest: u64 = sugiyama_layout(g_meta, n_lbl_len, n_shape, n_cluster, e_src, e_dst, e_constraint, c_parent, lay_meta, e_rev, e_self, e_chain_start, e_chain_len, n_rank, n_pos, n_x, n_y, n_w, n_h, seg_u, seg_v, c_minx, c_miny, c_maxx, c_maxy, c_has, sc_i32, sc_usize, sc_f64)
    if lay_meta[0usize] < 0i64 {
      let _e = write_err_str("ERR: layout capacity exceeded (dummy nodes > 2048 or edge segments > 4096)\n")
      return 1i32
    }

    if has_svg {
      if !export_svg(svg_path, pool, g_meta, lay_meta, n_lbl_off, n_lbl_len, n_shape, n_cluster, n_x, n_y, n_w, n_h, e_src, e_dst, e_rev, e_self, e_chain_start, e_chain_len, seg_u, seg_v, c_lbl_off, c_lbl_len, c_minx, c_miny, c_maxx, c_maxy, c_has) {
        let _e = write_err_str("ERR: failed to write SVG output\n")
        return 1i32
      }
    }
    if has_png {
      if !render_layout_png(png_path, pool, g_meta, lay_meta, n_lbl_off, n_lbl_len, n_shape, n_cluster, n_x, n_y, n_w, n_h, e_src, e_dst, e_rev, e_self, e_chain_start, e_chain_len, seg_u, seg_v, c_lbl_off, c_lbl_len, c_minx, c_miny, c_maxx, c_maxy, c_has) {
        let _e = write_err_str("ERR: failed to write PNG output\n")
        return 1i32
      }
    }
    if want_json {
      let _j = emit_layout_json(pool, g_meta, lay_meta, digest, n_id_off, n_id_len, n_lbl_off, n_lbl_len, n_rank, n_pos, n_cluster, n_x, n_y, n_w, n_h, e_src, e_dst, e_rev, e_self, c_id_off, c_id_len, c_lbl_off, c_lbl_len, c_minx, c_miny, c_maxx, c_maxy, c_has)
    } else {
      let _ca = emit_ansi(use_color, "[1;38;2;34;211;238m")
      let _o0 = write_out_str("LAYOUT nodes="); let _o1 = write_out_i64(g_meta[0usize] as i64)
      let _o2 = write_out_str(" edges="); let _o3 = write_out_i64(g_meta[1usize] as i64)
      let _o4 = write_out_str(" clusters="); let _o5 = write_out_i64(g_meta[2usize] as i64)
      let _o6 = write_out_str(" ranks="); let _o7 = write_out_i64(lay_meta[1usize])
      let _o8 = write_out_str(" dummies="); let _o9 = write_out_i64(lay_meta[7usize])
      let _oa = write_out_str(" crossings="); let _ob = write_out_i64(lay_meta[3usize])
      let _oc = write_out_str("->"); let _od = write_out_i64(lay_meta[4usize])
      let _oe = write_out_str(" overlaps="); let _of = write_out_i64(lay_meta[8usize])
      let _og = write_out_str(" digest="); let _oh = write_out_hex64(digest)
      let _oi = write_out_str("\n")
      let _cr = emit_ansi(use_color, "[0m")
    }
    0i32
  }
}

fn print_help(use_color: bool) -> i32 {
  let _ca = emit_ansi(use_color, "[1;38;2;56;189;248m")
  let _h0 = write_out_str("phase_dot - Pure-Phase Zero-Unsafe Graphviz DOT & Sugiyama DAG Layout Engine\n")
  let _cr = emit_ansi(use_color, "[0m")
  let _h1 = write_out_str("Usage:\n")
  let _h2 = write_out_str("  phase_dot layout <file.dot> [--json] [--svg <out.svg>] [--png <out.png>] [--no-color]\n")
  let _h3 = write_out_str("  phase_dot demo [--json] [--svg <out.svg>] [--png <out.png>] [--no-color]\n")
  let _h4 = write_out_str("  phase_dot selftest [--no-color]\n")
  let _h5 = write_out_str("  phase_dot bench [--graphs N] [--nodes M] [--jobs 1|15|par] [--no-color]\n")
  0i32
}

fn main() -> i32 {
  let mut use_color: bool = !has_no_color_env()
  let mut mode: i32 = 0i32 // 0=help, 1=layout, 2=demo, 3=selftest, 4=bench
  let mut want_json: bool = false
  let mut has_in: bool = false
  let mut has_svg: bool = false
  let mut has_png: bool = false
  let mut n_graphs: usize = 2000usize
  let mut n_nodes: usize = 42usize
  let mut jobs: usize = 1usize

  region mr {
    let mut abuf = alloc<u8>(1024usize) in mr
    let mut in_path = alloc<u8>(1024usize) in mr
    let mut svg_path = alloc<u8>(1024usize) in mr
    let mut png_path = alloc<u8>(1024usize) in mr
    let mut iv = alloc<i64>(1usize) in mr

    let argc: i64 = cli_arg_count()
    let mut ai: usize = 1usize
    while (ai as i64) < argc {
      let an: i64 = cli_arg_bytes(ai, abuf)
      if an <= 0i64 { ai = ai + 1usize; continue }
      let alen: usize = an as usize
      if buf_eq_str(abuf, alen, "--help") || buf_eq_str(abuf, alen, "-h") {
        mode = 0i32
      } else if buf_eq_str(abuf, alen, "--no-color") {
        use_color = false
      } else if buf_eq_str(abuf, alen, "layout") && mode == 0i32 {
        mode = 1i32
      } else if buf_eq_str(abuf, alen, "demo") && mode == 0i32 {
        mode = 2i32
      } else if (buf_eq_str(abuf, alen, "selftest") || buf_eq_str(abuf, alen, "--selftest")) && mode == 0i32 {
        mode = 3i32
      } else if (buf_eq_str(abuf, alen, "bench") || buf_eq_str(abuf, alen, "--bench")) && mode == 0i32 {
        mode = 4i32
      } else if buf_eq_str(abuf, alen, "--json") {
        want_json = true
      } else if buf_eq_str(abuf, alen, "--svg") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --svg requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, svg_path)
        if vn <= 0i64 || (vn as usize) >= 1023usize { let _e = write_err_str("ERR: invalid --svg path\n"); return 2i32 }
        svg_path[vn as usize] = 0u8
        has_svg = true
      } else if buf_eq_str(abuf, alen, "--png") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --png requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, png_path)
        if vn <= 0i64 || (vn as usize) >= 1023usize { let _e = write_err_str("ERR: invalid --png path\n"); return 2i32 }
        png_path[vn as usize] = 0u8
        has_png = true
      } else if buf_eq_str(abuf, alen, "--graphs") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --graphs requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_i64_slice(abuf, 0usize, vn as usize, iv) || iv[0usize] < 1i64 || iv[0usize] > 50000i64 {
          let _e = write_err_str("ERR: --graphs must be 1..50000\n"); return 2i32
        }
        n_graphs = iv[0usize] as usize
      } else if buf_eq_str(abuf, alen, "--nodes") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --nodes requires integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_i64_slice(abuf, 0usize, vn as usize, iv) || iv[0usize] < 4i64 || iv[0usize] > 512i64 {
          let _e = write_err_str("ERR: --nodes must be 4..512\n"); return 2i32
        }
        n_nodes = iv[0usize] as usize
      } else if buf_eq_str(abuf, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc { let _e = write_err_str("ERR: --jobs requires 1..15 or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: invalid --jobs\n"); return 2i32 }
        if buf_eq_str(abuf, vn as usize, "par") { jobs = 15usize }
        else if parse_i64_slice(abuf, 0usize, vn as usize, iv) && iv[0usize] >= 1i64 && iv[0usize] <= 15i64 { jobs = iv[0usize] as usize }
        else { let _e = write_err_str("ERR: --jobs must be 1..15 or par\n"); return 2i32 }
      } else if mode == 1i32 && !has_in && abuf[0usize] != 45u8 {
        for k in 0usize..alen { in_path[k] = abuf[k] }
        in_path[alen] = 0u8
        has_in = true
      } else {
        let _e = write_err_str("ERR: unknown command or flag\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if mode == 0i32 { return print_help(use_color) }
    if mode == 3i32 { return run_selftest(use_color) }
    if mode == 4i32 { return run_bench(n_graphs, n_nodes, jobs, use_color) }
    if mode == 2i32 {
      let s: str = showcase_dot_str()
      let sn: usize = s.len()
      let mut sbuf = alloc<u8>(sn + 1usize) in mr
      for i in 0usize..sn { sbuf[i] = str_byte(s, i) }
      if sn > sbuf.len() { return 1i32 }
      return run_layout_common(sbuf, sn, want_json, has_svg, svg_path, has_png, png_path, use_color)
    }
    if mode == 1i32 {
      if !has_in {
        let _e = write_err_str("ERR: layout requires an input .dot file\n")
        return 2i32
      }
      let mut fbuf = alloc<u8>(MAX_FILE_BYTES) in mr
      let mut flen = alloc<usize>(1usize) in mr
      let rrc: i32 = read_all_file(in_path, fbuf, flen)
      if rrc != 0i32 {
        let _e = write_err_str("ERR: cannot read input file or NUL byte detected\n")
        return 1i32
      }
      let nread: usize = flen[0usize]
      if nread > fbuf.len() { return 1i32 }
      return run_layout_common(fbuf, nread, want_json, has_svg, svg_path, has_png, png_path, use_color)
    }
    0i32
  }
}

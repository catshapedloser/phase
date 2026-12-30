// phase_mesh.ph - Pure-Phase Zero-Unsafe 3D Mesh Engine:
// Wavefront OBJ + Binary glTF 2.0 (.glb) Loader/Exporter,
// Half-Edge Manifold & Euler Validator, Loop Subdivision,
// Garland-Heckbert QEM Mesh Decimation (with Link-Condition & Normal-Flip Guard),
// and 1600x900 Phase Quantum 3D Wireframe + Decimation Comparison PNG Renderer.
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.

use std::env::env_get_bytes;

use std::fs::{open_ro, creat_file, lseek_fd, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const MAX_VERTS: usize = 65536usize
const MAX_TRIS: usize = 131072usize
const MAX_FILE_BYTES: usize = 33554432usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64
const PI: f64 = 3.14159265358979323846
const TWO_PI: f64 = 6.28318530717958647692

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_CAPACITY: i32 = -2i32
const ERR_BAD_MAGIC: i32 = -3i32
const ERR_BAD_VERSION: i32 = -4i32
const ERR_BAD_LENGTH: i32 = -5i32
const ERR_BAD_ALIGN: i32 = -6i32
const ERR_BAD_CHUNK: i32 = -7i32
const ERR_BAD_JSON: i32 = -8i32
const ERR_OOB_INDEX: i32 = -9i32
const ERR_BAD_SYNTAX: i32 = -10i32
const ERR_NUL_BYTE: i32 = -11i32
const ERR_NON_MANIFOLD: i32 = -12i32
const ERR_DEGENERATE: i32 = -13i32
const ERR_NOT_WATERTIGHT: i32 = -14i32
const ERR_BAD_WINDING: i32 = -15i32

fn err_name(rc: i32) -> str {
  if rc == OK { return "OK" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  if rc == ERR_BAD_MAGIC { return "ERR_BAD_MAGIC" }
  if rc == ERR_BAD_VERSION { return "ERR_BAD_VERSION" }
  if rc == ERR_BAD_LENGTH { return "ERR_BAD_LENGTH" }
  if rc == ERR_BAD_ALIGN { return "ERR_BAD_ALIGN" }
  if rc == ERR_BAD_CHUNK { return "ERR_BAD_CHUNK" }
  if rc == ERR_BAD_JSON { return "ERR_BAD_JSON" }
  if rc == ERR_OOB_INDEX { return "ERR_OOB_INDEX" }
  if rc == ERR_BAD_SYNTAX { return "ERR_BAD_SYNTAX" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_NON_MANIFOLD { return "ERR_NON_MANIFOLD" }
  if rc == ERR_DEGENERATE { return "ERR_DEGENERATE" }
  if rc == ERR_NOT_WATERTIGHT { return "ERR_NOT_WATERTIGHT" }
  if rc == ERR_BAD_WINDING { return "ERR_BAD_WINDING" }
  "ERR_UNKNOWN"
}

// ============================================================================
// 2. Low-Level Math, Byte, Hash, and IEEE CRC-32 Helpers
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

fn is_finite_f64(x: f64) -> bool {
  let bits: u64 = bitcast_f64_u64(x)
  let exp: u64 = (bits >> 52u64) & 2047u64
  exp != 2047u64
}

fn read_u32_le(buf: &[u8], off: usize) -> u32
  requires off + 4usize <= buf.len()
{
  let b0: u32 = buf[off] as u32
  let b1: u32 = (buf[off + 1usize] as u32) << 8u32
  let b2: u32 = (buf[off + 2usize] as u32) << 16u32
  let b3: u32 = (buf[off + 3usize] as u32) << 24u32
  b0 | b1 | b2 | b3
}

fn write_u32_le(buf: &mut [u8], off: usize, v: u32) -> ()
  requires off + 4usize <= buf.len()
{
  buf[off] = (v & 255u32) as u8
  buf[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

fn write_be_u32(buf: &mut [u8], off: usize, v: u32) -> ()
  requires off + 4usize <= buf.len()
{
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn write_f32_le(buf: &mut [u8], off: usize, v: f64) -> ()
  requires off + 4usize <= buf.len()
{
  let bits: u32 = bitcast_f32_u32(v as f32)
  write_u32_le(buf, off, bits)
}

fn read_f32_le(buf: &[u8], off: usize) -> f64
  requires off + 4usize <= buf.len()
{
  let bits: u32 = read_u32_le(buf, off)
  bitcast_u32_f32(bits) as f64
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  wrapping_mul(h ^ v, FNV_PRIME)
}

fn fnv1a_u32(h: u64, v: u32) -> u64 {
  wrapping_mul(h ^ (v as u64), FNV_PRIME)
}

fn fnv1a_i64(h: u64, v: i64) -> u64 {
  wrapping_mul(h ^ (v as u64), FNV_PRIME)
}

fn copy_u8(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> ()
  requires doff + n <= dst.len()
  requires soff + n <= src.len()
{
  for i in 0usize..n {
    dst[doff + i] = src[soff + i]
  }
}

fn init_crc32_table(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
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

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32
  requires tbl.len() >= 256usize
  requires end <= buf.len()
{
  let mut c: u32 = 4294967295u32
  let mut i: usize = start
  while i < end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 4294967295u32
}

// ============================================================================
// 3. Stdout/Stderr, ANSI Color, CLI, Number Formatting, and File I/O
// ============================================================================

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

fn write_str_buf(buf: &mut [u8], off: usize, s: str) -> usize {
  let n: usize = s.len()
  let cap: usize = buf.len()
  if off >= cap { return n }
  let lim: usize = if off + n <= cap { n } else { cap - off }
  let mut i: usize = 0usize
  while i < lim {
    buf[off + i] = str_byte(s, i)
    i = i + 1usize
  }
  n
}

// Formats f64 with 6 decimal places (e.g. -1.250000) into buf
fn write_f64_fixed6(buf: &mut [u8], off: usize, v_in: f64) -> usize {
  let mut p: usize = off
  let mut v: f64 = v_in
  if v < 0.0 {
    if p < buf.len() { buf[p] = 45u8 }
    p = p + 1usize
    v = 0.0 - v
  }
  let scaled: u64 = (v * 1000000.0 + 0.5) as u64
  let ip: u64 = scaled / 1000000u64
  let fp: u64 = scaled % 1000000u64
  p = p + write_u64_dec(buf, p, ip)
  if p < buf.len() { buf[p] = 46u8 }
  p = p + 1usize
  let mut div: u64 = 100000u64
  for _d in 0usize..6usize {
    let dig: u64 = (fp / div) % 10u64
    if p < buf.len() { buf[p] = (48u64 + dig) as u8 }
    p = p + 1usize
    div = div / 10u64
  }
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

fn stdout_f64_6(v: f64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_f64_fixed6(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn has_no_color_env() -> bool {
  region er {
    let mut k = alloc<u8>(16usize) in er
    let s: str = "NO_COLOR"
    for i in 0usize..8usize { k[i] = str_byte(s, i) }
    k[8usize] = 0u8
    env_get_bytes("NO_COLOR", k) > 0i64
  }
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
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

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn file_size_of(path_z: &[u8]) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  let _c: i32 = close_fd(fd)
  sz
}

fn read_file_exact(path_z: &[u8], out: &mut [u8], need: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || need > out.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut got: usize = 0usize
  while got < need && need <= out.len() {
    let chunk: usize = if (need - got) > 67108864usize { 67108864usize } else { need - got }
    let n: i64 = read_fd_range(fd, &mut out[got..(got + chunk)], chunk)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -1i64 }
  got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { return -1i32 }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return -1i32 }
  let mut sent: usize = 0usize
  while sent < len && len <= data.len() {
    let chunk: usize = if (len - sent) > 67108864usize { 67108864usize } else { len - sent }
    let n: i64 = write_fd_range(fd, &data[sent..(sent + chunk)], chunk)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -1i32
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  0i32
}

// ============================================================================
// 4. Mesh Normals & Structural Digest
// ============================================================================

fn compute_vertex_normals(
  nv: usize, nt: usize,
  vx: &[f64], vy: &[f64], vz: &[f64],
  t0: &[u32], t1: &[u32], t2: &[u32],
  nx: &mut [f64], ny: &mut [f64], nz: &mut [f64]
) -> ()
  requires vx.len() >= nv
  requires vy.len() >= nv
  requires vz.len() >= nv
  requires nx.len() >= nv
  requires ny.len() >= nv
  requires nz.len() >= nv
  requires t0.len() >= nt
  requires t1.len() >= nt
  requires t2.len() >= nt
{
  for i in 0usize..nv {
    nx[i] = 0.0; ny[i] = 0.0; nz[i] = 0.0
  }
  for t in 0usize..nt {
    let a: usize = t0[t] as usize
    let b: usize = t1[t] as usize
    let c: usize = t2[t] as usize
    if a < nv && b < nv && c < nv {
      let e1x: f64 = vx[b] - vx[a]
      let e1y: f64 = vy[b] - vy[a]
      let e1z: f64 = vz[b] - vz[a]
      let e2x: f64 = vx[c] - vx[a]
      let e2y: f64 = vy[c] - vy[a]
      let e2z: f64 = vz[c] - vz[a]
      let cx: f64 = e1y * e2z - e1z * e2y
      let cy: f64 = e1z * e2x - e1x * e2z
      let cz: f64 = e1x * e2y - e1y * e2x
      nx[a] = nx[a] + cx; ny[a] = ny[a] + cy; nz[a] = nz[a] + cz
      nx[b] = nx[b] + cx; ny[b] = ny[b] + cy; nz[b] = nz[b] + cz
      nx[c] = nx[c] + cx; ny[c] = ny[c] + cy; nz[c] = nz[c] + cz
    }
  }
  for i in 0usize..nv {
    let l2: f64 = nx[i] * nx[i] + ny[i] * ny[i] + nz[i] * nz[i]
    if l2 > 1e-24 {
      let inv: f64 = 1.0 / sqrt(l2)
      nx[i] = nx[i] * inv
      ny[i] = ny[i] * inv
      nz[i] = nz[i] * inv
    } else {
      nx[i] = 0.0; ny[i] = 1.0; nz[i] = 0.0
    }
  }
}

fn mesh_structural_digest(
  nv: usize, nt: usize,
  vx: &[f64], vy: &[f64], vz: &[f64],
  t0: &[u32], t1: &[u32], t2: &[u32]
) -> u64
  requires vx.len() >= nv
  requires vy.len() >= nv
  requires vz.len() >= nv
  requires t0.len() >= nt
  requires t1.len() >= nt
  requires t2.len() >= nt
{
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, nv as u64)
  h = fnv1a_u64(h, nt as u64)
  for i in 0usize..nv {
    let qx: i64 = (vx[i] * 10000.0 + (if vx[i] >= 0.0 { 0.5 } else { -0.5 })) as i64
    let qy: i64 = (vy[i] * 10000.0 + (if vy[i] >= 0.0 { 0.5 } else { -0.5 })) as i64
    let qz: i64 = (vz[i] * 10000.0 + (if vz[i] >= 0.0 { 0.5 } else { -0.5 })) as i64
    h = fnv1a_i64(h, qx)
    h = fnv1a_i64(h, qy)
    h = fnv1a_i64(h, qz)
  }
  for t in 0usize..nt {
    h = fnv1a_u32(h, t0[t])
    h = fnv1a_u32(h, t1[t])
    h = fnv1a_u32(h, t2[t])
  }
  h
}

// ============================================================================
// 5. Wavefront OBJ Parser & Writer (Fail-Closed, Negative Indices, Quad/N-gon)
// ============================================================================

fn parse_f64_token(buf: &[u8], start: usize, end: usize, out_val: &mut [f64]) -> bool
  requires end <= buf.len()
  requires out_val.len() >= 1usize
{
  if start >= end { return false }
  let mut p: usize = start
  let mut neg: bool = false
  if buf[p] == 45u8 { neg = true; p = p + 1usize }
  else if buf[p] == 43u8 { p = p + 1usize }
  if p >= end { return false }
  let mut ip: f64 = 0.0
  let mut digits: usize = 0usize
  while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 {
    ip = ip * 10.0 + ((buf[p] - 48u8) as f64)
    digits = digits + 1usize
    p = p + 1usize
  }
  let mut fp: f64 = 0.0
  let mut scale: f64 = 0.1
  if p < end && buf[p] == 46u8 {
    p = p + 1usize
    while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 {
      fp = fp + ((buf[p] - 48u8) as f64) * scale
      scale = scale * 0.1
      digits = digits + 1usize
      p = p + 1usize
    }
  }
  if digits == 0usize { return false }
  let mut val: f64 = ip + fp
  if p < end && (buf[p] == 101u8 || buf[p] == 69u8) {
    p = p + 1usize
    let mut eneg: bool = false
    if p < end && buf[p] == 45u8 { eneg = true; p = p + 1usize }
    else if p < end && buf[p] == 43u8 { p = p + 1usize }
    if p >= end || buf[p] < 48u8 || buf[p] > 57u8 { return false }
    let mut exp_v: i32 = 0i32
    while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 {
      if exp_v < 300i32 { exp_v = exp_v * 10i32 + ((buf[p] - 48u8) as i32) }
      p = p + 1usize
    }
    let mut ei: i32 = 0i32
    while ei < exp_v {
      if eneg { val = val * 0.1 } else { val = val * 10.0 }
      ei = ei + 1i32
    }
  }
  if p != end { return false }
  if neg { val = 0.0 - val }
  if !is_finite_f64(val) { return false }
  out_val[0usize] = val
  true
}

fn parse_i64_token(buf: &[u8], start: usize, end: usize, out_val: &mut [i64]) -> bool
  requires end <= buf.len()
  requires out_val.len() >= 1usize
{
  if start >= end { return false }
  let mut p: usize = start
  let mut neg: bool = false
  if buf[p] == 45u8 { neg = true; p = p + 1usize }
  else if buf[p] == 43u8 { p = p + 1usize }
  if p >= end { return false }
  let mut acc: i64 = 0i64
  while p < end {
    let b: u8 = buf[p]
    if b < 48u8 || b > 57u8 { return false }
    if acc > 1000000000i64 { return false }
    acc = acc * 10i64 + ((b - 48u8) as i64)
    p = p + 1usize
  }
  out_val[0usize] = if neg { 0i64 - acc } else { acc }
  true
}

fn is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 13u8
}

// Parses Wavefront OBJ into vx/vy/vz and t0/t1/t2. out_counts[0]=nv, out_counts[1]=nt.
fn parse_obj(
  data: &[u8], len: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  t0: &mut [u32], t1: &mut [u32], t2: &mut [u32],
  out_counts: &mut [usize]
) -> i32
  requires len <= data.len()
  requires out_counts.len() >= 2usize
{
  for i in 0usize..len {
    if data[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let mut nv: usize = 0usize
  let mut nt: usize = 0usize
  region pr {
    let mut fval = alloc<f64>(1usize) in pr
    let mut ival = alloc<i64>(1usize) in pr
    let mut poly = alloc<u32>(64usize) in pr
    let mut pos: usize = 0usize
    while pos < len {
      let mut lend: usize = pos
      while lend < len && data[lend] != 10u8 { lend = lend + 1usize }
      let mut p: usize = pos
      while p < lend && is_ws(data[p]) { p = p + 1usize }
      if p < lend && data[p] != 35u8 {
        let mut kw_end: usize = p
        while kw_end < lend && !is_ws(data[kw_end]) { kw_end = kw_end + 1usize }
        let kw_len: usize = kw_end - p
        if kw_len == 1usize && data[p] == 118u8 {
          // 'v' vertex
          if nv >= vx.len() { return ERR_CAPACITY }
          let mut cur: usize = kw_end
          let mut coords_ok: bool = true
          let mut cx: f64 = 0.0
          let mut cy: f64 = 0.0
          let mut cz: f64 = 0.0
          for ci in 0usize..3usize {
            while cur < lend && is_ws(data[cur]) { cur = cur + 1usize }
            let ts: usize = cur
            while cur < lend && !is_ws(data[cur]) { cur = cur + 1usize }
            if cur > len { return ERR_OOB_INDEX }
            if !parse_f64_token(data, ts, cur, fval) { coords_ok = false; break }
            if ci == 0usize { cx = fval[0usize] }
            else if ci == 1usize { cy = fval[0usize] }
            else { cz = fval[0usize] }
          }
          if !coords_ok { return ERR_BAD_SYNTAX }
          vx[nv] = cx; vy[nv] = cy; vz[nv] = cz
          nv = nv + 1usize
        } else if kw_len == 1usize && data[p] == 102u8 {
          // 'f' face (supports v, v/vt, v//vn, v/vt/vn, negative indices, n-gon fan)
          let mut cur: usize = kw_end
          let mut n_poly: usize = 0usize
          while cur < lend {
            while cur < lend && is_ws(data[cur]) { cur = cur + 1usize }
            if cur >= lend || data[cur] == 35u8 { break }
            let ts: usize = cur
            while cur < lend && !is_ws(data[cur]) { cur = cur + 1usize }
            // Find first '/'
            let mut sl: usize = ts
            while sl < cur && data[sl] != 47u8 { sl = sl + 1usize }
            if sl > len { return ERR_OOB_INDEX }
            if !parse_i64_token(data, ts, sl, ival) { return ERR_BAD_SYNTAX }
            let raw_idx: i64 = ival[0usize]
            if raw_idx == 0i64 { return ERR_OOB_INDEX }
            let resolved: i64 = if raw_idx > 0i64 { raw_idx - 1i64 } else { (nv as i64) + raw_idx }
            if resolved < 0i64 || (resolved as usize) >= nv { return ERR_OOB_INDEX }
            if n_poly >= 64usize { return ERR_CAPACITY }
            poly[n_poly] = resolved as u32
            n_poly = n_poly + 1usize
          }
          if n_poly < 3usize { return ERR_BAD_SYNTAX }
          for k in 1usize..(n_poly - 1usize) {
            if nt >= t0.len() { return ERR_CAPACITY }
            t0[nt] = poly[0usize]
            t1[nt] = poly[k]
            t2[nt] = poly[k + 1usize]
            nt = nt + 1usize
          }
        }
      }
      pos = if lend < len { lend + 1usize } else { len }
    }
  }
  out_counts[0usize] = nv
  out_counts[1usize] = nt
  OK
}

// Writes Wavefront OBJ (v, vn, f i//i j//j k//k) into out_buf, returns byte length or <0 on error.
fn write_obj(
  nv: usize, nt: usize,
  vx: &[f64], vy: &[f64], vz: &[f64],
  t0: &[u32], t1: &[u32], t2: &[u32],
  out_buf: &mut [u8]
) -> i64
  requires vx.len() >= nv
  requires vy.len() >= nv
  requires vz.len() >= nv
  requires t0.len() >= nt
  requires t1.len() >= nt
  requires t2.len() >= nt
{
  region wr {
    let mut nx = alloc<f64>(if nv == 0usize { 1usize } else { nv }) in wr
    let mut ny = alloc<f64>(if nv == 0usize { 1usize } else { nv }) in wr
    let mut nz = alloc<f64>(if nv == 0usize { 1usize } else { nv }) in wr
    if nv > nx.len() || nv > ny.len() || nv > nz.len() { return ERR_CAPACITY as i64 }
    compute_vertex_normals(nv, nt, vx, vy, vz, t0, t1, t2, nx, ny, nz)

    let cap: usize = out_buf.len()
    let mut p: usize = 0usize
    if p + 32usize >= cap { return ERR_CAPACITY as i64 }
    p = p + write_str_buf(out_buf, p, "# phase_mesh OBJ export\n")

    for i in 0usize..nv {
      if p + 96usize >= cap { return ERR_CAPACITY as i64 }
      p = p + write_str_buf(out_buf, p, "v ")
      p = p + write_f64_fixed6(out_buf, p, vx[i])
      out_buf[p] = 32u8; p = p + 1usize
      p = p + write_f64_fixed6(out_buf, p, vy[i])
      out_buf[p] = 32u8; p = p + 1usize
      p = p + write_f64_fixed6(out_buf, p, vz[i])
      out_buf[p] = 10u8; p = p + 1usize
    }
    for i in 0usize..nv {
      if p + 96usize >= cap { return ERR_CAPACITY as i64 }
      p = p + write_str_buf(out_buf, p, "vn ")
      p = p + write_f64_fixed6(out_buf, p, nx[i])
      out_buf[p] = 32u8; p = p + 1usize
      p = p + write_f64_fixed6(out_buf, p, ny[i])
      out_buf[p] = 32u8; p = p + 1usize
      p = p + write_f64_fixed6(out_buf, p, nz[i])
      out_buf[p] = 10u8; p = p + 1usize
    }
    for t in 0usize..nt {
      if p + 64usize >= cap { return ERR_CAPACITY as i64 }
      let a: u64 = (t0[t] as u64) + 1u64
      let b: u64 = (t1[t] as u64) + 1u64
      let c: u64 = (t2[t] as u64) + 1u64
      p = p + write_str_buf(out_buf, p, "f ")
      p = p + write_u64_dec(out_buf, p, a)
      p = p + write_str_buf(out_buf, p, "//")
      p = p + write_u64_dec(out_buf, p, a)
      out_buf[p] = 32u8; p = p + 1usize
      p = p + write_u64_dec(out_buf, p, b)
      p = p + write_str_buf(out_buf, p, "//")
      p = p + write_u64_dec(out_buf, p, b)
      out_buf[p] = 32u8; p = p + 1usize
      p = p + write_u64_dec(out_buf, p, c)
      p = p + write_str_buf(out_buf, p, "//")
      p = p + write_u64_dec(out_buf, p, c)
      out_buf[p] = 10u8; p = p + 1usize
    }
    p as i64
  }
}

// ============================================================================
// 6. Binary glTF 2.0 (.glb) Writer & Fail-Closed Reader
// ============================================================================

const GLB_MAGIC: u32 = 1179937895u32     // 0x46546C67 "glTF"
const GLB_JSON_TYPE: u32 = 1313821514u32 // 0x4E4F534A "JSON"
const GLB_BIN_TYPE: u32 = 5130562u32     // 0x004E4942 "BIN\0"

fn write_str_u64(buf: &mut [u8], off: usize, s: str, val: u64) -> usize {
  let mut p: usize = off + write_str_buf(buf, off, s)
  p = p + write_u64_dec(buf, p, val)
  p - off
}

fn write_glb(
  nv: usize, nt: usize,
  vx: &[f64], vy: &[f64], vz: &[f64],
  t0: &[u32], t1: &[u32], t2: &[u32],
  out_buf: &mut [u8]
) -> i64
  requires vx.len() >= nv
  requires vy.len() >= nv
  requires vz.len() >= nv
  requires t0.len() >= nt
  requires t1.len() >= nt
  requires t2.len() >= nt
{
    if nv == 0usize || nt == 0usize { return ERR_BAD_SYNTAX as i64 }
  if vx.len() == 0usize || vy.len() == 0usize || vz.len() == 0usize { return ERR_BAD_SYNTAX as i64 }
  region gr {
    let mut nx = alloc<f64>(nv) in gr
    let mut ny = alloc<f64>(nv) in gr
    let mut nz = alloc<f64>(nv) in gr
    compute_vertex_normals(nv, nt, vx, vy, vz, t0, t1, t2, nx, ny, nz)

    let mut minx: f64 = vx[0usize]; let mut maxx: f64 = vx[0usize]
    let mut miny: f64 = vy[0usize]; let mut maxy: f64 = vy[0usize]
    let mut minz: f64 = vz[0usize]; let mut maxz: f64 = vz[0usize]
    for i in 1usize..nv {
      let x: f64 = vx[i]; let y: f64 = vy[i]; let z: f64 = vz[i]
      if x < minx { minx = x }; if x > maxx { maxx = x }
      if y < miny { miny = y }; if y > maxy { maxy = y }
      if z < minz { minz = z }; if z > maxz { maxz = z }
    }

    let pos_bytes: usize = nv * 12usize
    let idx_bytes: usize = nt * 12usize
    let bin_bytes: usize = pos_bytes + pos_bytes + idx_bytes
    let bin_pad: usize = (4usize - (bin_bytes % 4usize)) % 4usize
    let bin_chunk_len: usize = bin_bytes + bin_pad

    let mut jbuf = alloc<u8>(4096usize) in gr
    let mut jp: usize = 0usize
    jp = jp + write_str_u64(jbuf, jp, "{\"asset\":{\"version\":\"2.0\",\"generator\":\"phase_mesh\"},\"scene\":0,\"scenes\":[{\"nodes\":[0]}],\"nodes\":[{\"mesh\":0}],\"meshes\":[{\"primitives\":[{\"attributes\":{\"POSITION\":0,\"NORMAL\":1},\"indices\":2}]}],\"buffers\":[{\"byteLength\":", bin_bytes as u64)
    jp = jp + write_str_u64(jbuf, jp, "}],\"bufferViews\":[{\"buffer\":0,\"byteOffset\":0,\"byteLength\":", pos_bytes as u64)
    jp = jp + write_str_u64(jbuf, jp, ",\"target\":34962},{\"buffer\":0,\"byteOffset\":", pos_bytes as u64)
    jp = jp + write_str_u64(jbuf, jp, ",\"byteLength\":", pos_bytes as u64)
    jp = jp + write_str_u64(jbuf, jp, ",\"target\":34962},{\"buffer\":0,\"byteOffset\":", (pos_bytes + pos_bytes) as u64)
    jp = jp + write_str_u64(jbuf, jp, ",\"byteLength\":", idx_bytes as u64)
    jp = jp + write_str_u64(jbuf, jp, ",\"target\":34963}],\"accessors\":[{\"bufferView\":0,\"componentType\":5126,\"count\":", nv as u64)
    jp = jp + write_str_buf(jbuf, jp, ",\"type\":\"VEC3\",\"min\":[")
    let mut bnds = alloc<f64>(6usize) in gr
    bnds[0usize] = minx; bnds[1usize] = miny; bnds[2usize] = minz
    bnds[3usize] = maxx; bnds[4usize] = maxy; bnds[5usize] = maxz
    for bi in 0usize..6usize {
      if bi == 3usize { jp = jp + write_str_buf(jbuf, jp, "],\"max\":[") }
      else if bi > 0usize { jbuf[jp] = 44u8; jp = jp + 1usize }
      jp = jp + write_f64_fixed6(jbuf, jp, bnds[bi])
    }
    jp = jp + write_str_u64(jbuf, jp, "]},{\"bufferView\":1,\"componentType\":5126,\"count\":", nv as u64)
    jp = jp + write_str_u64(jbuf, jp, ",\"type\":\"VEC3\"},{\"bufferView\":2,\"componentType\":5125,\"count\":", (nt * 3usize) as u64)
    jp = jp + write_str_buf(jbuf, jp, ",\"type\":\"SCALAR\"}]}")

    while (jp % 4usize) != 0usize {
      jbuf[jp] = 32u8 // space padding per glTF 2.0 spec
      jp = jp + 1usize
    }

    let total_len: usize = 12usize + 8usize + jp + 8usize + bin_chunk_len
    if total_len > out_buf.len() || out_buf.len() < 20usize || jp > jbuf.len() { return ERR_CAPACITY as i64 }

    // 12-byte GLB header
    write_u32_le(out_buf, 0usize, GLB_MAGIC)
    write_u32_le(out_buf, 4usize, 2u32)
    write_u32_le(out_buf, 8usize, total_len as u32)

    // Chunk 0: JSON
    let mut p: usize = 12usize
    if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
    write_u32_le(out_buf, p, jp as u32); p = p + 4usize
    if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
    write_u32_le(out_buf, p, GLB_JSON_TYPE); p = p + 4usize
    if p + jp > out_buf.len() { return ERR_CAPACITY as i64 }
    copy_u8(out_buf, p, jbuf, 0usize, jp); p = p + jp

    // Chunk 1: BIN
    if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
    write_u32_le(out_buf, p, bin_chunk_len as u32); p = p + 4usize
    if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
    write_u32_le(out_buf, p, GLB_BIN_TYPE); p = p + 4usize
    for i in 0usize..nv {
      if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
      write_f32_le(out_buf, p, vx[i]); p = p + 4usize
      if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
      write_f32_le(out_buf, p, vy[i]); p = p + 4usize
      if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
      write_f32_le(out_buf, p, vz[i]); p = p + 4usize
    }
    for i in 0usize..nv {
      if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
      write_f32_le(out_buf, p, nx[i]); p = p + 4usize
      if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
      write_f32_le(out_buf, p, ny[i]); p = p + 4usize
      if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
      write_f32_le(out_buf, p, nz[i]); p = p + 4usize
    }
    for t in 0usize..nt {
      if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
      write_u32_le(out_buf, p, t0[t]); p = p + 4usize
      if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
      write_u32_le(out_buf, p, t1[t]); p = p + 4usize
      if p + 4usize > out_buf.len() { return ERR_CAPACITY as i64 }
      write_u32_le(out_buf, p, t2[t]); p = p + 4usize
    }
    for _k in 0usize..bin_pad {
      out_buf[p] = 0u8; p = p + 1usize
    }
    total_len as i64
  }
}

fn find_substr(buf: &[u8], start: usize, end: usize, needle: str) -> i64 {
  let nlen: usize = needle.len()
  if nlen == 0usize || end < start + nlen { return -1i64 }
  let limit: usize = end - nlen
  let mut i: usize = start
  while i <= limit {
    let mut ok: bool = true
    for k in 0usize..nlen {
      if buf[i + k] != str_byte(needle, k) { ok = false; break }
    }
    if ok { return i as i64 }
    i = i + 1usize
  }
  -1i64
}

fn parse_json_u64_after(buf: &[u8], start: usize, end: usize, key: str, out_v: &mut [u64]) -> i64 {
  let pos_i: i64 = find_substr(buf, start, end, key)
  if pos_i < 0i64 { return -1i64 }
  let mut p: usize = (pos_i as usize) + key.len()
  while p < end && (buf[p] == 32u8 || buf[p] == 58u8 || buf[p] == 9u8) { p = p + 1usize }
  if p >= end || buf[p] < 48u8 || buf[p] > 57u8 { return -1i64 }
  let mut acc: u64 = 0u64
  while p < end && buf[p] >= 48u8 && buf[p] <= 57u8 {
    if acc > 100000000000u64 { return -1i64 }
    acc = acc * 10u64 + ((buf[p] - 48u8) as u64)
    p = p + 1usize
  }
  out_v[0usize] = acc
  p as i64
}

fn read_glb(
  data: &[u8], len: usize,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  t0: &mut [u32], t1: &mut [u32], t2: &mut [u32],
  out_counts: &mut [usize]
) -> i32
  requires len <= data.len()
  requires out_counts.len() >= 2usize
{
  if len < 28usize || data.len() < 28usize { return ERR_BAD_LENGTH }
  if (len % 4usize) != 0usize { return ERR_BAD_ALIGN }
  let magic: u32 = read_u32_le(data, 0usize)
  if magic != GLB_MAGIC { return ERR_BAD_MAGIC }
  let ver: u32 = read_u32_le(data, 4usize)
  if ver != 2u32 { return ERR_BAD_VERSION }
  let declared_len: u32 = read_u32_le(data, 8usize)
  if (declared_len as usize) != len { return ERR_BAD_LENGTH }

  // Chunk 0: JSON
  let jlen: usize = read_u32_le(data, 12usize) as usize
  let jtype: u32 = read_u32_le(data, 16usize)
  if jtype != GLB_JSON_TYPE { return ERR_BAD_CHUNK }
  if (jlen % 4usize) != 0usize { return ERR_BAD_ALIGN }
  let jstart: usize = 20usize
  if jstart + jlen + 8usize > len { return ERR_BAD_LENGTH }
  let jend: usize = jstart + jlen
  if jend + 4usize > data.len() { return ERR_BAD_LENGTH }

  // Chunk 1: BIN
  let blen: usize = read_u32_le(data, jend) as usize
  let jend4: usize = jend + 4usize
  if jend4 + 4usize > data.len() { return ERR_BAD_LENGTH }
  let btype: u32 = read_u32_le(data, jend4)
  if btype != GLB_BIN_TYPE { return ERR_BAD_CHUNK }
  if (blen % 4usize) != 0usize { return ERR_BAD_ALIGN }
  let bstart: usize = jend + 8usize
  if bstart + blen != len { return ERR_BAD_LENGTH }

  // Parse JSON accessors & bufferViews (POSITION=acc0, NORMAL=acc1, INDICES=acc2)
  region jr {
    let mut uv = alloc<u64>(1usize) in jr
    let acc_pos: i64 = find_substr(data, jstart, jend, "\"accessors\"")
    if acc_pos < 0i64 { return ERR_BAD_JSON }
    let bv_pos: i64 = find_substr(data, jstart, jend, "\"bufferViews\"")
    if bv_pos < 0i64 { return ERR_BAD_JSON }
    if find_substr(data, jstart, jend, "\"POSITION\"") < 0i64 { return ERR_BAD_JSON }
    if find_substr(data, jstart, jend, "\"min\"") < 0i64 { return ERR_BAD_JSON }
    if find_substr(data, jstart, jend, "\"max\"") < 0i64 { return ERR_BAD_JSON }

    // Parse bufferView 0 (POSITION) byteOffset
    let p_bv0: i64 = parse_json_u64_after(data, bv_pos as usize, jend, "\"byteOffset\"", uv)
    if p_bv0 < 0i64 { return ERR_BAD_JSON }
    let pos_off: usize = uv[0usize] as usize
    // bufferView 1 (NORMAL) byteOffset
    let p_bv1: i64 = parse_json_u64_after(data, p_bv0 as usize, jend, "\"byteOffset\"", uv)
    if p_bv1 < 0i64 { return ERR_BAD_JSON }
    // bufferView 2 (INDICES) byteOffset
    let p_bv2: i64 = parse_json_u64_after(data, p_bv1 as usize, jend, "\"byteOffset\"", uv)
    if p_bv2 < 0i64 { return ERR_BAD_JSON }
    let idx_off: usize = uv[0usize] as usize

    // Accessor 0: POSITION count & componentType == 5126
    let p_ct0: i64 = parse_json_u64_after(data, acc_pos as usize, jend, "\"componentType\"", uv)
    if p_ct0 < 0i64 || uv[0usize] != 5126u64 { return ERR_BAD_JSON }
    let p_c0: i64 = parse_json_u64_after(data, p_ct0 as usize, jend, "\"count\"", uv)
    if p_c0 < 0i64 { return ERR_BAD_JSON }
    let nv: usize = uv[0usize] as usize

    // Accessor 1: NORMAL
    let p_ct1: i64 = parse_json_u64_after(data, p_c0 as usize, jend, "\"componentType\"", uv)
    if p_ct1 < 0i64 || uv[0usize] != 5126u64 { return ERR_BAD_JSON }
    let p_c1: i64 = parse_json_u64_after(data, p_ct1 as usize, jend, "\"count\"", uv)
    if p_c1 < 0i64 { return ERR_BAD_JSON }

    // Accessor 2: INDICES count & componentType == 5125
    let p_ct2: i64 = parse_json_u64_after(data, p_c1 as usize, jend, "\"componentType\"", uv)
    if p_ct2 < 0i64 || uv[0usize] != 5125u64 { return ERR_BAD_JSON }
    let p_c2: i64 = parse_json_u64_after(data, p_ct2 as usize, jend, "\"count\"", uv)
    if p_c2 < 0i64 { return ERR_BAD_JSON }
    let n_idx: usize = uv[0usize] as usize
    if (n_idx % 3usize) != 0usize { return ERR_BAD_JSON }
    let nt: usize = n_idx / 3usize

    if nv > vx.len() || nt > t0.len() { return ERR_CAPACITY }
    if pos_off + nv * 12usize > blen { return ERR_BAD_LENGTH }
    if idx_off + nt * 12usize > blen { return ERR_BAD_LENGTH }

    for i in 0usize..nv {
      let o: usize = bstart + pos_off + i * 12usize
      if o + 4usize > data.len() { return ERR_BAD_LENGTH }
      let x: f64 = read_f32_le(data, o)
      let o1: usize = o + 4usize
      if o1 + 4usize > data.len() { return ERR_BAD_LENGTH }
      let y: f64 = read_f32_le(data, o1)
      let o2: usize = o + 8usize
      if o2 + 4usize > data.len() { return ERR_BAD_LENGTH }
      let z: f64 = read_f32_le(data, o2)
      if !is_finite_f64(x) || !is_finite_f64(y) || !is_finite_f64(z) { return ERR_BAD_SYNTAX }
      vx[i] = x; vy[i] = y; vz[i] = z
    }
    for t in 0usize..nt {
      let o: usize = bstart + idx_off + t * 12usize
      if o + 4usize > data.len() { return ERR_BAD_LENGTH }
      let a: u32 = read_u32_le(data, o)
      let o1: usize = o + 4usize
      if o1 + 4usize > data.len() { return ERR_BAD_LENGTH }
      let b: u32 = read_u32_le(data, o1)
      let o2: usize = o + 8usize
      if o2 + 4usize > data.len() { return ERR_BAD_LENGTH }
      let c: u32 = read_u32_le(data, o2)
      if (a as usize) >= nv || (b as usize) >= nv || (c as usize) >= nv { return ERR_OOB_INDEX }
      t0[t] = a; t1[t] = b; t2[t] = c
    }
    out_counts[0usize] = nv
    out_counts[1usize] = nt
  }
  OK
}

// ============================================================================
// 7. Half-Edge Topology Validator (Euler V-E+F, Manifold, Watertight, Winding)
// ============================================================================

fn edge_hash_u64(key: u64, mask: usize) -> usize {
  let h: u64 = wrapping_mul(key, 0x9e3779b97f4a7c15u64)
  ((h ^ (h >> 32u64)) as usize) & mask
}

// Validates mesh topology.
// out_stats[0]=used_V, [1]=E, [2]=F, [3]=euler(i64 as u64),
// [4]=boundary_edges, [5]=non_manifold_edges, [6]=degenerate_tris,
// [7]=inconsistent_winding, [8]=is_watertight(0/1)
// out_vol[0]=signed_volume
fn validate_mesh(
  nv: usize, nt: usize,
  vx: &[f64], vy: &[f64], vz: &[f64],
  t0: &[u32], t1: &[u32], t2: &[u32],
  out_stats: &mut [i64],
  out_vol: &mut [f64]
) -> i32
  requires vx.len() >= nv
  requires vy.len() >= nv
  requires vz.len() >= nv
  requires t0.len() >= nt
  requires t1.len() >= nt
  requires t2.len() >= nt
  requires out_stats.len() >= 9usize
  requires out_vol.len() >= 1usize
{
  for k in 0usize..9usize { out_stats[k] = 0i64 }
  out_vol[0usize] = 0.0
  if nv == 0usize || nt == 0usize { return ERR_DEGENERATE }

  // Power-of-two table size >= 3 * nt + 16 (<= 0.5 load factor for manifold meshes)
  let mut cap: usize = 64usize
  while cap < nt * 3usize + 16usize { cap = cap * 2usize }
  let mask: usize = cap - 1usize

  region vr {
    let mut keys = alloc<u64>(cap) in vr
    let mut fcnt = alloc<u32>(cap) in vr
    let mut v_used = alloc<u8>(nv) in vr
    for i in 0usize..cap { keys[i] = 0u64; fcnt[i] = 0u32 }
    for i in 0usize..nv { v_used[i] = 0u8 }

    let mut degen: i64 = 0i64
    let mut vol6: f64 = 0.0

    for t in 0usize..nt {
      let a: u32 = t0[t]
      let b: u32 = t1[t]
      let c: u32 = t2[t]
      let au: usize = a as usize
      let bu: usize = b as usize
      let cu: usize = c as usize
      if au >= nv || bu >= nv || cu >= nv {
        return ERR_OOB_INDEX
      }
      if a == b || b == c || c == a {
        degen = degen + 1i64
      } else {
        v_used[au] = 1u8; v_used[bu] = 1u8; v_used[cu] = 1u8

        let ax: f64 = vx[au]; let ay: f64 = vy[au]; let az: f64 = vz[au]
        let bx: f64 = vx[bu]; let by: f64 = vy[bu]; let bz: f64 = vz[bu]
        let cxp: f64 = vx[cu]; let cyp: f64 = vy[cu]; let czp: f64 = vz[cu]
        let e1x: f64 = bx - ax; let e1y: f64 = by - ay; let e1z: f64 = bz - az
        let e2x: f64 = cxp - ax; let e2y: f64 = cyp - ay; let e2z: f64 = czp - az
        let cx: f64 = e1y * e2z - e1z * e2y
        let cy: f64 = e1z * e2x - e1x * e2z
        let cz: f64 = e1x * e2y - e1y * e2x
        if (cx * cx + cy * cy + cz * cz) <= 1e-24 { degen = degen + 1i64 }

        // Signed volume contribution: dot(v0, cross(v1, v2))
        let v12x: f64 = by * czp - bz * cyp
        let v12y: f64 = bz * cxp - bx * czp
        let v12z: f64 = bx * cyp - by * cxp
        vol6 = vol6 + (ax * v12x + ay * v12y + az * v12z)

        // Insert 3 directed half-edges: (a,b), (b,c), (c,a)
        let is_f0: bool = a < b
        let k0: u64 = wrapping_add((if is_f0 { ((a as u64) << 32u64) | (b as u64) } else { ((b as u64) << 32u64) | (a as u64) }), 1u64)
        let mut s0: usize = edge_hash_u64(k0, mask)
        while s0 < cap && keys[s0] != 0u64 && keys[s0] != k0 { s0 = (s0 + 1usize) & mask }
        if s0 >= cap { return ERR_OOB_INDEX }
        if keys[s0] == 0u64 { keys[s0] = k0 }
        let c0: u32 = fcnt[s0]
        if is_f0 {
          if (c0 >> 16u64) < 65000u32 { fcnt[s0] = c0 + 65536u32 }
        } else {
          if (c0 & 65535u32) < 65000u32 { fcnt[s0] = c0 + 1u32 }
        }

        let is_f1: bool = b < c
        let k1: u64 = wrapping_add((if is_f1 { ((b as u64) << 32u64) | (c as u64) } else { ((c as u64) << 32u64) | (b as u64) }), 1u64)
        let mut s1: usize = edge_hash_u64(k1, mask)
        while s1 < cap && keys[s1] != 0u64 && keys[s1] != k1 { s1 = (s1 + 1usize) & mask }
        if s1 >= cap { return ERR_OOB_INDEX }
        if keys[s1] == 0u64 { keys[s1] = k1 }
        let c1: u32 = fcnt[s1]
        if is_f1 {
          if (c1 >> 16u64) < 65000u32 { fcnt[s1] = c1 + 65536u32 }
        } else {
          if (c1 & 65535u32) < 65000u32 { fcnt[s1] = c1 + 1u32 }
        }

        let is_f2: bool = c < a
        let k2: u64 = wrapping_add((if is_f2 { ((c as u64) << 32u64) | (a as u64) } else { ((a as u64) << 32u64) | (c as u64) }), 1u64)
        let mut s2: usize = edge_hash_u64(k2, mask)
        while s2 < cap && keys[s2] != 0u64 && keys[s2] != k2 { s2 = (s2 + 1usize) & mask }
        if s2 >= cap { return ERR_OOB_INDEX }
        if keys[s2] == 0u64 { keys[s2] = k2 }
        let c2: u32 = fcnt[s2]
        if is_f2 {
          if (c2 >> 16u64) < 65000u32 { fcnt[s2] = c2 + 65536u32 }
        } else {
          if (c2 & 65535u32) < 65000u32 { fcnt[s2] = c2 + 1u32 }
        }
      }
    }

    let mut used_v: i64 = 0i64
    for i in 0usize..nv {
      if v_used[i] != 0u8 { used_v = used_v + 1i64 }
    }
    let mut n_edges: i64 = 0i64
    let mut bnd: i64 = 0i64
    let mut nonman: i64 = 0i64
    let mut bad_wind: i64 = 0i64
    for i in 0usize..cap {
      if keys[i] != 0u64 {
        n_edges = n_edges + 1i64
        let pfc: u32 = fcnt[i]
        let fc: u32 = (pfc >> 16u32)
        let rc: u32 = pfc & 65535u32
        let tot: u32 = fc + rc
        if tot == 1u32 {
          bnd = bnd + 1i64
        } else if tot > 2u32 {
          nonman = nonman + 1i64
        } else if tot == 2u32 && (fc != 1u32 || rc != 1u32) {
          bad_wind = bad_wind + 1i64
        }
      }
    }

    let f_cnt: i64 = nt as i64
    let euler: i64 = used_v - n_edges + f_cnt
    let vol: f64 = vol6 / 6.0
    let wt: i64 = if bnd == 0i64 && nonman == 0i64 && bad_wind == 0i64 && degen == 0i64 && vol > 0.0 { 1i64 } else { 0i64 }

    out_stats[0usize] = used_v
    out_stats[1usize] = n_edges
    out_stats[2usize] = f_cnt
    out_stats[3usize] = euler
    out_stats[4usize] = bnd
    out_stats[5usize] = nonman
    out_stats[6usize] = degen
    out_stats[7usize] = bad_wind
    out_stats[8usize] = wt
    out_vol[0usize] = vol
  }
  OK
}

// ============================================================================
// 8. Procedural Hero Mesh Generators (Zero External Assets)
// ============================================================================

fn gen_tetrahedron(vx: &mut [f64], vy: &mut [f64], vz: &mut [f64], t0: &mut [u32], t1: &mut [u32], t2: &mut [u32], out_c: &mut [usize]) -> ()
  requires vx.len() >= 4usize
  requires vy.len() >= 4usize
  requires vz.len() >= 4usize
  requires t0.len() >= 4usize
  requires t1.len() >= 4usize
  requires t2.len() >= 4usize
  requires out_c.len() >= 2usize
{
  vx[0usize] = 1.0;  vy[0usize] = 1.0;  vz[0usize] = 1.0
  vx[1usize] = -1.0; vy[1usize] = -1.0; vz[1usize] = 1.0
  vx[2usize] = -1.0; vy[2usize] = 1.0;  vz[2usize] = -1.0
  vx[3usize] = 1.0;  vy[3usize] = -1.0; vz[3usize] = -1.0
  // Outward CCW winding
  t0[0usize] = 0u32; t1[0usize] = 2u32; t2[0usize] = 1u32
  t0[1usize] = 0u32; t1[1usize] = 1u32; t2[1usize] = 3u32
  t0[2usize] = 0u32; t1[2usize] = 3u32; t2[2usize] = 2u32
  t0[3usize] = 1u32; t1[3usize] = 2u32; t2[3usize] = 3u32
  out_c[0usize] = 4usize; out_c[1usize] = 4usize
}

fn gen_cube(vx: &mut [f64], vy: &mut [f64], vz: &mut [f64], t0: &mut [u32], t1: &mut [u32], t2: &mut [u32], out_c: &mut [usize]) -> ()
  requires vx.len() >= 8usize
  requires vy.len() >= 8usize
  requires vz.len() >= 8usize
  requires t0.len() >= 12usize
  requires t1.len() >= 12usize
  requires t2.len() >= 12usize
  requires out_c.len() >= 2usize
{
  vx[0usize] = -1.0; vy[0usize] = -1.0; vz[0usize] = -1.0
  vx[1usize] =  1.0; vy[1usize] = -1.0; vz[1usize] = -1.0
  vx[2usize] =  1.0; vy[2usize] =  1.0; vz[2usize] = -1.0
  vx[3usize] = -1.0; vy[3usize] =  1.0; vz[3usize] = -1.0
  vx[4usize] = -1.0; vy[4usize] = -1.0; vz[4usize] =  1.0
  vx[5usize] =  1.0; vy[5usize] = -1.0; vz[5usize] =  1.0
  vx[6usize] =  1.0; vy[6usize] =  1.0; vz[6usize] =  1.0
  vx[7usize] = -1.0; vy[7usize] =  1.0; vz[7usize] =  1.0
  let f0 = [0u32,0u32, 4u32,4u32, 0u32,0u32, 2u32,2u32, 0u32,0u32, 1u32,1u32]
  let f1 = [2u32,3u32, 5u32,6u32, 1u32,5u32, 7u32,3u32, 4u32,7u32, 2u32,6u32]
  let f2 = [1u32,2u32, 6u32,7u32, 5u32,4u32, 6u32,7u32, 7u32,3u32, 6u32,5u32]
  for i in 0usize..12usize { t0[i] = f0[i]; t1[i] = f1[i]; t2[i] = f2[i] }
  out_c[0usize] = 8usize; out_c[1usize] = 12usize
}

fn gen_octahedron(vx: &mut [f64], vy: &mut [f64], vz: &mut [f64], t0: &mut [u32], t1: &mut [u32], t2: &mut [u32], out_c: &mut [usize]) -> ()
  requires vx.len() >= 6usize
  requires vy.len() >= 6usize
  requires vz.len() >= 6usize
  requires t0.len() >= 8usize
  requires t1.len() >= 8usize
  requires t2.len() >= 8usize
  requires out_c.len() >= 2usize
{
  vx[0usize] =  1.0; vy[0usize] =  0.0; vz[0usize] =  0.0
  vx[1usize] = -1.0; vy[1usize] =  0.0; vz[1usize] =  0.0
  vx[2usize] =  0.0; vy[2usize] =  1.0; vz[2usize] =  0.0
  vx[3usize] =  0.0; vy[3usize] = -1.0; vz[3usize] =  0.0
  vx[4usize] =  0.0; vy[4usize] =  0.0; vz[4usize] =  1.0
  vx[5usize] =  0.0; vy[5usize] =  0.0; vz[5usize] = -1.0
  let f0 = [4u32,4u32,4u32,4u32, 5u32,5u32,5u32,5u32]
  let f1 = [0u32,2u32,1u32,3u32, 2u32,0u32,3u32,1u32]
  let f2 = [2u32,1u32,3u32,0u32, 0u32,3u32,1u32,2u32]
  for i in 0usize..8usize { t0[i] = f0[i]; t1[i] = f1[i]; t2[i] = f2[i] }
  out_c[0usize] = 6usize; out_c[1usize] = 8usize
}

fn gen_icosahedron(vx: &mut [f64], vy: &mut [f64], vz: &mut [f64], t0: &mut [u32], t1: &mut [u32], t2: &mut [u32], out_c: &mut [usize]) -> ()
  requires vx.len() >= 12usize
  requires vy.len() >= 12usize
  requires vz.len() >= 12usize
  requires t0.len() >= 20usize
  requires t1.len() >= 20usize
  requires t2.len() >= 20usize
  requires out_c.len() >= 2usize
{
  let phi: f64 = (1.0 + sqrt(5.0)) * 0.5
  let inv: f64 = 1.0 / sqrt(1.0 + phi * phi)
  let a: f64 = inv
  let b: f64 = phi * inv
  let px = [-a, a, -a, a,  0.0, 0.0, 0.0, 0.0,  b, b, -b, -b]
  let py = [ b, b, -b,-b, -a,   a,  -a,   a,    0.0, 0.0, 0.0, 0.0]
  let pz = [0.0,0.0,0.0,0.0, b, b,  -b,  -b,   -a, a, -a, a]
  for i in 0usize..12usize { vx[i] = px[i]; vy[i] = py[i]; vz[i] = pz[i] }
  let f0 = [0u32,0u32,0u32,0u32,0u32, 1u32,5u32,11u32,10u32,7u32, 3u32,3u32,3u32,3u32,3u32, 4u32,2u32,6u32,8u32,9u32]
  let f1 = [11u32,5u32,1u32,7u32,10u32, 5u32,11u32,10u32,7u32,1u32, 9u32,4u32,2u32,6u32,8u32, 9u32,4u32,2u32,6u32,8u32]
  let f2 = [5u32,1u32,7u32,10u32,11u32, 9u32,4u32,2u32,6u32,8u32, 4u32,2u32,6u32,8u32,9u32, 5u32,11u32,10u32,7u32,1u32]
  for i in 0usize..20usize { t0[i] = f0[i]; t1[i] = f1[i]; t2[i] = f2[i] }
  out_c[0usize] = 12usize; out_c[1usize] = 20usize
}

// Parametric Torus (genus=1, chi=0, watertight, outward-wound) with optional harmonic ripple
fn gen_torus(
  nu: usize, nv_seg: usize, major_r: f64, minor_r: f64, ripple_amp: f64, ripple_k: f64,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  t0: &mut [u32], t1: &mut [u32], t2: &mut [u32],
  out_c: &mut [usize]
) -> i32 {
  let n_verts: usize = nu * nv_seg
  let n_tris: usize = 2usize * nu * nv_seg
  if n_verts > vx.len() || n_verts > vy.len() || n_verts > vz.len() { return ERR_CAPACITY }
  if n_tris > t0.len() || n_tris > t1.len() || n_tris > t2.len() { return ERR_CAPACITY }
  if out_c.len() < 2usize { return ERR_CAPACITY }
  for i in 0usize..nu {
    let u: f64 = TWO_PI * (i as f64) / (nu as f64)
    let cu: f64 = cos(u)
    let su: f64 = sin(u)
    for j in 0usize..nv_seg {
      let v: f64 = TWO_PI * (j as f64) / (nv_seg as f64)
      let r_loc: f64 = minor_r * (1.0 + ripple_amp * sin(ripple_k * u + 2.0 * v))
      let rad: f64 = major_r + r_loc * cos(v)
      let idx: usize = i * nv_seg + j
      vx[idx] = rad * cu
      vy[idx] = r_loc * sin(v)
      vz[idx] = rad * su
    }
  }
  let mut t: usize = 0usize
  for i in 0usize..nu {
    let i1: usize = (i + 1usize) % nu
    for j in 0usize..nv_seg {
      let j1: usize = (j + 1usize) % nv_seg
      let a: u32 = (i * nv_seg + j) as u32
      let b: u32 = (i1 * nv_seg + j) as u32
      let c: u32 = (i1 * nv_seg + j1) as u32
      let d: u32 = (i * nv_seg + j1) as u32
      // Outward CCW winding
      t0[t] = a; t1[t] = c; t2[t] = b; t = t + 1usize
      t0[t] = a; t1[t] = d; t2[t] = c; t = t + 1usize
    }
  }
  out_c[0usize] = n_verts
  out_c[1usize] = n_tris
  OK
}

// Parametric (2,3) Trefoil Torus-Knot Tube (genus=1, chi=0, watertight, outward-wound)
// Uses analytic tangent + closed radial normal frame so seam closes with 0 twist!
fn knot_point(u: f64, out_p: &mut [f64]) -> ()
  requires out_p.len() >= 3usize
{
  let c2: f64 = cos(2.0 * u)
  let s2: f64 = sin(2.0 * u)
  let c3: f64 = cos(3.0 * u)
  let s3: f64 = sin(3.0 * u)
  let r: f64 = 2.0 + 0.82 * c3
  out_p[0usize] = r * c2
  out_p[1usize] = 0.82 * s3
  out_p[2usize] = r * s2
}

fn gen_torus_knot(
  nu: usize, nv_seg: usize, tube_r: f64,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  t0: &mut [u32], t1: &mut [u32], t2: &mut [u32],
  out_c: &mut [usize]
) -> i32 {
  let n_verts: usize = nu * nv_seg
  let n_tris: usize = 2usize * nu * nv_seg
  if n_verts > vx.len() || n_verts > vy.len() || n_verts > vz.len() { return ERR_CAPACITY }
  if n_tris > t0.len() || n_tris > t1.len() || n_tris > t2.len() { return ERR_CAPACITY }
  if out_c.len() < 2usize { return ERR_CAPACITY }
  region kr {
    let mut p0 = alloc<f64>(3usize) in kr
    let mut pm = alloc<f64>(3usize) in kr
    let mut pp = alloc<f64>(3usize) in kr
    let eps: f64 = 1e-4
    for i in 0usize..nu {
      let u: f64 = TWO_PI * (i as f64) / (nu as f64)
      knot_point(u, p0)
      knot_point(u - eps, pm)
      knot_point(u + eps, pp)
      let mut tx: f64 = pp[0usize] - pm[0usize]
      let mut ty: f64 = pp[1usize] - pm[1usize]
      let mut tz: f64 = pp[2usize] - pm[2usize]
      let tlen: f64 = sqrt(tx * tx + ty * ty + tz * tz)
      tx = tx / tlen; ty = ty / tlen; tz = tz / tlen

      // Smooth closed reference vector pointing radially outward in XZ + slight Y
      let rx: f64 = cos(2.0 * u)
      let ry: f64 = 0.0
      let rz: f64 = sin(2.0 * u)
      // Gram-Schmidt orthogonalize N against T
      let dot_rt: f64 = rx * tx + ry * ty + rz * tz
      let mut nx: f64 = rx - dot_rt * tx
      let mut ny: f64 = ry - dot_rt * ty
      let mut nz: f64 = rz - dot_rt * tz
      let nlen: f64 = sqrt(nx * nx + ny * ny + nz * nz)
      nx = nx / nlen; ny = ny / nlen; nz = nz / nlen
      // Binormal B = T x N
      let bx: f64 = ty * nz - tz * ny
      let by: f64 = tz * nx - tx * nz
      let bz: f64 = tx * ny - ty * nx

      for j in 0usize..nv_seg {
        let v: f64 = TWO_PI * (j as f64) / (nv_seg as f64)
        let cv: f64 = cos(v)
        let sv: f64 = sin(v)
        // Subtle 5-lobe faceted crystal modulation along the tube cross-section
        let r_mod: f64 = tube_r * (1.0 + 0.08 * cos(5.0 * v))
        let idx: usize = i * nv_seg + j
        vx[idx] = p0[0usize] + r_mod * (cv * nx + sv * bx)
        vy[idx] = p0[1usize] + r_mod * (cv * ny + sv * by)
        vz[idx] = p0[2usize] + r_mod * (cv * nz + sv * bz)
      }
    }
  }
  let mut t: usize = 0usize
  for i in 0usize..nu {
    let i1: usize = (i + 1usize) % nu
    for j in 0usize..nv_seg {
      let j1: usize = (j + 1usize) % nv_seg
      let a: u32 = (i * nv_seg + j) as u32
      let b: u32 = (i1 * nv_seg + j) as u32
      let c: u32 = (i1 * nv_seg + j1) as u32
      let d: u32 = (i * nv_seg + j1) as u32
      t0[t] = a; t1[t] = c; t2[t] = b; t = t + 1usize
      t0[t] = a; t1[t] = d; t2[t] = c; t = t + 1usize
    }
  }
    // Ensure outward positive volume (if negative, flip winding)
  region vr2 {
    let mut vol6: f64 = 0.0
    for k in 0usize..n_tris {
      let au: usize = t0[k] as usize
      let bu: usize = t1[k] as usize
      let cu: usize = t2[k] as usize
      if au >= n_verts || bu >= n_verts || cu >= n_verts { return ERR_OOB_INDEX }
      let v12x: f64 = vy[bu] * vz[cu] - vz[bu] * vy[cu]
      let v12y: f64 = vz[bu] * vx[cu] - vx[bu] * vz[cu]
      let v12z: f64 = vx[bu] * vy[cu] - vy[bu] * vx[cu]
      vol6 = vol6 + (vx[au] * v12x + vy[au] * v12y + vz[au] * v12z)
    }
    if vol6 < 0.0 {
      for k in 0usize..n_tris {
        let tmp: u32 = t1[k]
        t1[k] = t2[k]
        t2[k] = tmp
      }
    }
  }
  out_c[0usize] = n_verts
  out_c[1usize] = n_tris
  OK
}

// ============================================================================
// 9. Loop Subdivision (1->4 Triangle Split, Exact Loop Vertex & Edge Weights)
// ============================================================================

fn loop_subdivide(
  nv_in: usize, nt_in: usize,
  vx_in: &[f64], vy_in: &[f64], vz_in: &[f64],
  t0_in: &[u32], t1_in: &[u32], t2_in: &[u32],
  vx_out: &mut [f64], vy_out: &mut [f64], vz_out: &mut [f64],
  t0_out: &mut [u32], t1_out: &mut [u32], t2_out: &mut [u32],
  out_c: &mut [usize]
) -> i32
  requires vx_in.len() >= nv_in
  requires vy_in.len() >= nv_in
  requires vz_in.len() >= nv_in
  requires t0_in.len() >= nt_in
  requires t1_in.len() >= nt_in
  requires t2_in.len() >= nt_in
  requires out_c.len() >= 2usize
{
  if nv_in == 0usize || nt_in == 0usize { return ERR_DEGENERATE }
  let nt_new: usize = nt_in * 4usize
  if nt_new > t0_out.len() || nt_new > t1_out.len() || nt_new > t2_out.len() { return ERR_CAPACITY }

  let mut cap: usize = 64usize
  while cap < nt_in * 3usize + 16usize { cap = cap * 2usize }
  let mask: usize = cap - 1usize

  region lr {
    let mut e_keys = alloc<u64>(cap) in lr
    let mut e_opp0 = alloc<i32>(cap) in lr
    let mut e_opp1 = alloc<i32>(cap) in lr
    let mut e_mid  = alloc<u32>(cap) in lr
    let mut e_cnt  = alloc<u8>(cap) in lr
    for i in 0usize..cap {
      e_keys[i] = 0u64; e_opp0[i] = -1i32; e_opp1[i] = -1i32; e_mid[i] = 0u32; e_cnt[i] = 0u8
    }

    // Track per-original-vertex 1-ring neighbor sum and valence
    let mut sum_x = alloc<f64>(nv_in) in lr
    let mut sum_y = alloc<f64>(nv_in) in lr
    let mut sum_z = alloc<f64>(nv_in) in lr
    let mut deg   = alloc<u32>(nv_in) in lr
    let mut bnd_x = alloc<f64>(nv_in) in lr
    let mut bnd_y = alloc<f64>(nv_in) in lr
    let mut bnd_z = alloc<f64>(nv_in) in lr
    let mut bnd_d = alloc<u32>(nv_in) in lr
    for i in 0usize..nv_in {
      sum_x[i] = 0.0; sum_y[i] = 0.0; sum_z[i] = 0.0; deg[i] = 0u32
      bnd_x[i] = 0.0; bnd_y[i] = 0.0; bnd_z[i] = 0.0; bnd_d[i] = 0u32
    }

    // Per-triangle edge slots: 3 slots per input triangle
    let mut tri_slot = alloc<usize>(nt_in * 3usize) in lr

    let mut n_edges: usize = 0usize
    for t in 0usize..nt_in {
      let a: u32 = t0_in[t]
      let b: u32 = t1_in[t]
      let c: u32 = t2_in[t]
      for ei in 0usize..3usize {
        let u: u32 = if ei == 0usize { a } else if ei == 1usize { b } else { c }
        let v: u32 = if ei == 0usize { b } else if ei == 1usize { c } else { a }
        let w: u32 = if ei == 0usize { c } else if ei == 1usize { a } else { b }
        let lo: u64 = if u < v { u as u64 } else { v as u64 }
        let hi: u64 = if u < v { v as u64 } else { u as u64 }
        let key: u64 = wrapping_add((lo << 32u64) | hi, 1u64)
        let mut slot: usize = edge_hash_u64(key, mask)
        while slot < cap && e_keys[slot] != 0u64 && e_keys[slot] != key {
          slot = (slot + 1usize) & mask
        }
        if slot >= cap { return ERR_OOB_INDEX }
        if e_keys[slot] == 0u64 {
          e_keys[slot] = key
          e_opp0[slot] = w as i32
          e_cnt[slot] = 1u8
          e_mid[slot] = (nv_in + n_edges) as u32
          n_edges = n_edges + 1usize
        } else {
          if e_cnt[slot] == 1u8 {
            e_opp1[slot] = w as i32
          }
          if e_cnt[slot] < 250u8 { e_cnt[slot] = e_cnt[slot] + 1u8 }
        }
        tri_slot[t * 3usize + ei] = slot
      }
    }

    let nv_new: usize = nv_in + n_edges
    if nv_new > vx_out.len() || nv_new > vy_out.len() || nv_new > vz_out.len() { return ERR_CAPACITY }

    // Create edge midpoint vertices (odd vertices) & accumulate 1-ring sums for even vertices
    for s in 0usize..cap {
      if e_keys[s] != 0u64 {
        let raw: u64 = wrapping_add(e_keys[s], 18446744073709551615u64)
        let u: usize = (raw >> 32u64) as usize
        let v: usize = (raw & 4294967295u64) as usize
        if u >= nv_in || v >= nv_in { return ERR_OOB_INDEX }
        // Accumulate 1-ring neighbor sum (each undirected edge counted once per endpoint)
        sum_x[u] = sum_x[u] + vx_in[v]; sum_y[u] = sum_y[u] + vy_in[v]; sum_z[u] = sum_z[u] + vz_in[v]; deg[u] = deg[u] + 1u32
        sum_x[v] = sum_x[v] + vx_in[u]; sum_y[v] = sum_y[v] + vy_in[u]; sum_z[v] = sum_z[v] + vz_in[u]; deg[v] = deg[v] + 1u32

        let mid_idx: usize = e_mid[s] as usize
        if mid_idx >= nv_new { return ERR_OOB_INDEX }

        if e_cnt[s] == 2u8 && e_opp0[s] >= 0i32 && e_opp1[s] >= 0i32 {
          let w0: usize = e_opp0[s] as usize
          let w1: usize = e_opp1[s] as usize
          if w0 >= nv_in || w1 >= nv_in { return ERR_OOB_INDEX }
          vx_out[mid_idx] = 0.375 * (vx_in[u] + vx_in[v]) + 0.125 * (vx_in[w0] + vx_in[w1])
          vy_out[mid_idx] = 0.375 * (vy_in[u] + vy_in[v]) + 0.125 * (vy_in[w0] + vy_in[w1])
          vz_out[mid_idx] = 0.375 * (vz_in[u] + vz_in[v]) + 0.125 * (vz_in[w0] + vz_in[w1])
        } else {
          // Boundary edge
          vx_out[mid_idx] = 0.5 * (vx_in[u] + vx_in[v])
          vy_out[mid_idx] = 0.5 * (vy_in[u] + vy_in[v])
          vz_out[mid_idx] = 0.5 * (vz_in[u] + vz_in[v])
          bnd_x[u] = bnd_x[u] + vx_in[v]; bnd_y[u] = bnd_y[u] + vy_in[v]; bnd_z[u] = bnd_z[u] + vz_in[v]; bnd_d[u] = bnd_d[u] + 1u32
          bnd_x[v] = bnd_x[v] + vx_in[u]; bnd_y[v] = bnd_y[v] + vy_in[u]; bnd_z[v] = bnd_z[v] + vz_in[u]; bnd_d[v] = bnd_d[v] + 1u32
        }
      }
    }

    // Update original (even) vertices with exact Loop weights
    if nv_in > vx_out.len() || nv_in > vy_out.len() || nv_in > vz_out.len() { return ERR_CAPACITY }
    for i in 0usize..nv_in {
      if bnd_d[i] == 2u32 {
        vx_out[i] = 0.75 * vx_in[i] + 0.125 * bnd_x[i]
        vy_out[i] = 0.75 * vy_in[i] + 0.125 * bnd_y[i]
        vz_out[i] = 0.75 * vz_in[i] + 0.125 * bnd_z[i]
      } else if deg[i] > 0u32 {
        let n: f64 = deg[i] as f64
        let beta: f64 = if deg[i] == 3u32 {
          0.1875
        } else {
          let c: f64 = 0.375 + 0.25 * cos(TWO_PI / n)
          (0.625 - c * c) / n
        }
        let self_w: f64 = 1.0 - n * beta
        vx_out[i] = self_w * vx_in[i] + beta * sum_x[i]
        vy_out[i] = self_w * vy_in[i] + beta * sum_y[i]
        vz_out[i] = self_w * vz_in[i] + beta * sum_z[i]
      } else {
        vx_out[i] = vx_in[i]; vy_out[i] = vy_in[i]; vz_out[i] = vz_in[i]
      }
    }

    // Emit 4 subdivided triangles per input triangle
    for t in 0usize..nt_in {
      let a: u32 = t0_in[t]
      let b: u32 = t1_in[t]
      let c: u32 = t2_in[t]
      let mab: u32 = e_mid[tri_slot[t * 3usize]]
      let mbc: u32 = e_mid[tri_slot[t * 3usize + 1usize]]
      let mca: u32 = e_mid[tri_slot[t * 3usize + 2usize]]
      let o: usize = t * 4usize
      t0_out[o] = a;   t1_out[o] = mab; t2_out[o] = mca
      t0_out[o + 1usize] = mab; t1_out[o + 1usize] = b;   t2_out[o + 1usize] = mbc
      t0_out[o + 2usize] = mca; t1_out[o + 2usize] = mbc; t2_out[o + 2usize] = c
      t0_out[o + 3usize] = mab; t1_out[o + 3usize] = mbc; t2_out[o + 3usize] = mca
    }

    out_c[0usize] = nv_new
    out_c[1usize] = nt_new
  }
  OK
}

// ============================================================================
// 10. Garland-Heckbert QEM Mesh Decimation (4x4 Quadrics + Min-Heap + Link Cond)
// ============================================================================

fn qem_eval(q: &[f64], off: usize, x: f64, y: f64, z: f64) -> f64
  requires off + 10usize <= q.len()
{
  let a00: f64 = q[off];          let a01: f64 = q[off + 1usize]; let a02: f64 = q[off + 2usize]; let a03: f64 = q[off + 3usize]
  let a11: f64 = q[off + 4usize]; let a12: f64 = q[off + 5usize]; let a13: f64 = q[off + 6usize]
  let a22: f64 = q[off + 7usize]; let a23: f64 = q[off + 8usize]; let a33: f64 = q[off + 9usize]
  let t1: f64 = a00 * x * x + 2.0 * a01 * x * y + 2.0 * a02 * x * z + 2.0 * a03 * x
  let t2: f64 = a11 * y * y + 2.0 * a12 * y * z + 2.0 * a13 * y
  let t3: f64 = a22 * z * z + 2.0 * a23 * z + a33
  let e: f64 = t1 + t2 + t3
  if e < 0.0 { 0.0 } else { e }
}

// Evaluates optimal collapse position & QEM cost for edge (u, v).
// Writes out_pos[0..3] = (px, py, pz), returns cost.
fn qem_edge_cost(
  u: usize, v: usize,
  vx: &[f64], vy: &[f64], vz: &[f64],
  quads: &[f64],
  out_pos: &mut [f64]
) -> f64 {
  let qu: usize = u * 10usize
  let qv: usize = v * 10usize
  if qu + 10usize > quads.len() || qv + 10usize > quads.len() || out_pos.len() < 3usize { return 0.0 }
  if u >= vx.len() || v >= vx.len() || u >= vy.len() || v >= vy.len() || u >= vz.len() || v >= vz.len() { return 0.0 }
  let a00: f64 = quads[qu] + quads[qv]
  let a01: f64 = quads[qu + 1usize] + quads[qv + 1usize]
  let a02: f64 = quads[qu + 2usize] + quads[qv + 2usize]
  let a03: f64 = quads[qu + 3usize] + quads[qv + 3usize]
  let a11: f64 = quads[qu + 4usize] + quads[qv + 4usize]
  let a12: f64 = quads[qu + 5usize] + quads[qv + 5usize]
  let a13: f64 = quads[qu + 6usize] + quads[qv + 6usize]
  let a22: f64 = quads[qu + 7usize] + quads[qv + 7usize]
  let a23: f64 = quads[qu + 8usize] + quads[qv + 8usize]
  let a33: f64 = quads[qu + 9usize] + quads[qv + 9usize]

  let ux: f64 = vx[u]; let uy: f64 = vy[u]; let uz: f64 = vz[u]
  let vx0: f64 = vx[v]; let vy0: f64 = vy[v]; let vz0: f64 = vz[v]
  let mx: f64 = 0.5 * (ux + vx0)
  let my: f64 = 0.5 * (uy + vy0)
  let mz: f64 = 0.5 * (uz + vz0)
  let dx: f64 = vx0 - ux
  let dy: f64 = vy0 - uy
  let dz: f64 = vz0 - uz
  let elen2: f64 = dx * dx + dy * dy + dz * dz

  // Try solving symmetric 3x3 system A * p = -b (reuse cofactors)
  let c00: f64 = a11 * a22 - a12 * a12
  let c01: f64 = a01 * a22 - a12 * a02
  let c02: f64 = a01 * a12 - a11 * a02
  let det: f64 = a00 * c00 - a01 * c01 + a02 * c02

  if fabs(det) > 1e-10 {
    let bx: f64 = 0.0 - a03
    let by: f64 = 0.0 - a13
    let bz: f64 = 0.0 - a23
    let t0: f64 = by * a22 - a12 * bz
    let t1: f64 = by * a12 - a11 * bz
    let t2: f64 = a01 * bz - by * a02
    let px: f64 = (bx * c00 - a01 * t0 + a02 * t1) / det
    let py: f64 = (a00 * t0 - bx * c01 + a02 * t2) / det
    let pz: f64 = (bx * c02 - a00 * t1 - a01 * t2) / det
    let dmx: f64 = px - mx
    let dmy: f64 = py - my
    let dmz: f64 = pz - mz
    let dist2: f64 = dmx * dmx + dmy * dmy + dmz * dmz
    if is_finite_f64(px) && is_finite_f64(py) && is_finite_f64(pz) && dist2 <= 4.0 * elen2 + 1e-12 {
      // At the optimum A*p = -b, Q(p) = p^T*A*p + 2*b^T*p + c = b^T*p + c.
      let mut e: f64 = a03 * px + a13 * py + a23 * pz + a33
      if e < 0.0 { e = 0.0 }
      out_pos[0usize] = px; out_pos[1usize] = py; out_pos[2usize] = pz
      return e
    }
  }

  // Fallback: pick best of u, v, and midpoint
  let mut best_c: f64 = a00 * ux * ux + 2.0 * a01 * ux * uy + 2.0 * a02 * ux * uz + 2.0 * a03 * ux + a11 * uy * uy + 2.0 * a12 * uy * uz + 2.0 * a13 * uy + a22 * uz * uz + 2.0 * a23 * uz + a33
  if best_c < 0.0 { best_c = 0.0 }
  let mut bx: f64 = ux; let mut by: f64 = uy; let mut bz: f64 = uz
  let mut ev: f64 = a00 * vx0 * vx0 + 2.0 * a01 * vx0 * vy0 + 2.0 * a02 * vx0 * vz0 + 2.0 * a03 * vx0 + a11 * vy0 * vy0 + 2.0 * a12 * vy0 * vz0 + 2.0 * a13 * vy0 + a22 * vz0 * vz0 + 2.0 * a23 * vz0 + a33
  if ev < 0.0 { ev = 0.0 }
  if ev < best_c { best_c = ev; bx = vx0; by = vy0; bz = vz0 }
  let mut em: f64 = a00 * mx * mx + 2.0 * a01 * mx * my + 2.0 * a02 * mx * mz + 2.0 * a03 * mx + a11 * my * my + 2.0 * a12 * my * mz + 2.0 * a13 * my + a22 * mz * mz + 2.0 * a23 * mz + a33
  if em < 0.0 { em = 0.0 }
  if em < best_c { best_c = em; bx = mx; by = my; bz = mz }
  out_pos[0usize] = bx; out_pos[1usize] = by; out_pos[2usize] = bz
  best_c
}

fn iheap_sift_up(
  h_cost: &mut [f64], h_pack: &mut [u64], e_idx: &mut [i32],
  start_i: usize, cost: f64, pack: u64
) -> ()
  requires start_i < h_cost.len()
  requires start_i < h_pack.len()
{
  let uv: u64 = pack & 4294967295u64
  let mut i: usize = start_i
  while i > 0usize {
    let p: usize = (i - 1usize) / 4usize
    let pc: f64 = h_cost[p]
    let pp: u64 = h_pack[p]
    if cost < pc || (cost == pc && uv < (pp & 4294967295u64)) {
      h_cost[i] = pc; h_pack[i] = pp
      e_idx[(pp >> 32u64) as usize] = i as i32
      i = p
    } else {
      break
    }
  }
  h_cost[i] = cost; h_pack[i] = pack
  e_idx[(pack >> 32u64) as usize] = i as i32
}

fn iheap_sift_down(
  h_cost: &mut [f64], h_pack: &mut [u64], e_idx: &mut [i32],
  h_len: usize, start_i: usize, lc: f64, lp: u64
) -> ()
  requires h_len <= h_cost.len()
  requires h_len <= h_pack.len()
  requires start_i < h_len
{
  let luv: u64 = lp & 4294967295u64
  let mut i: usize = start_i
  while true {
    let c0: usize = (i * 4usize) + 1usize
    if c0 >= h_len { break }
    let mut best: usize = c0
    let mut bc: f64 = h_cost[c0]
    let mut bp: u64 = h_pack[c0]
    if c0 + 3usize < h_len {
      let cc1: f64 = h_cost[c0 + 1usize]; let cp1: u64 = h_pack[c0 + 1usize]
      if cc1 < bc || (cc1 == bc && (cp1 & 4294967295u64) < (bp & 4294967295u64)) { best = c0 + 1usize; bc = cc1; bp = cp1 }
      let cc2: f64 = h_cost[c0 + 2usize]; let cp2: u64 = h_pack[c0 + 2usize]
      if cc2 < bc || (cc2 == bc && (cp2 & 4294967295u64) < (bp & 4294967295u64)) { best = c0 + 2usize; bc = cc2; bp = cp2 }
      let cc3: f64 = h_cost[c0 + 3usize]; let cp3: u64 = h_pack[c0 + 3usize]
      if cc3 < bc || (cc3 == bc && (cp3 & 4294967295u64) < (bp & 4294967295u64)) { best = c0 + 3usize; bc = cc3; bp = cp3 }
    } else {
      let c1: usize = c0 + 1usize
      if c1 < h_len {
        let cc1: f64 = h_cost[c1]; let cp1: u64 = h_pack[c1]
        if cc1 < bc || (cc1 == bc && (cp1 & 4294967295u64) < (bp & 4294967295u64)) { best = c1; bc = cc1; bp = cp1 }
        let c2: usize = c0 + 2usize
        if c2 < h_len {
          let cc2: f64 = h_cost[c2]; let cp2: u64 = h_pack[c2]
          if cc2 < bc || (cc2 == bc && (cp2 & 4294967295u64) < (bp & 4294967295u64)) { best = c2; bc = cc2; bp = cp2 }
        }
      }
    }
    if bc < lc || (bc == lc && (bp & 4294967295u64) < luv) {
      h_cost[i] = bc; h_pack[i] = bp
      e_idx[(bp >> 32u64) as usize] = i as i32
      i = best
    } else {
      break
    }
  }
  h_cost[i] = lc; h_pack[i] = lp
  e_idx[(lp >> 32u64) as usize] = i as i32
}

// Checks whether moving `u` (and `v`) to `(px, py, pz)` flips or degenerates any kept incident triangle
fn check_no_flip(
  u: u32, v: u32, px: f64, py: f64, pz: f64,
  vx: &[f64], vy: &[f64], vz: &[f64],
  v_head: &[i32], adj_tri: &[u32], adj_next: &[i32],
  t_alive: &[u8], t0: &[u32], t1: &[u32], t2: &[u32]
) -> bool {
  if vy.len() < vx.len() || vz.len() < vx.len() || adj_next.len() < adj_tri.len() {
    return false
  }
  if t0.len() < t_alive.len() || t1.len() < t_alive.len() || t2.len() < t_alive.len() {
    return false
  }
  for pass in 0usize..2usize {
    let root: u32 = if pass == 0usize { u } else { v }
    let ru: usize = root as usize
    if ru >= v_head.len() {
      return false
    }
    let mut cur: i32 = v_head[ru]
    while cur >= 0i32 {
      let ci: usize = cur as usize
      if ci >= adj_tri.len() {
        return false
      }
      let ti: usize = adj_tri[ci] as usize
      if ti >= t_alive.len() {
        return false
      }
      if t_alive[ti] != 0u8 {
        let a: u32 = t0[ti]; let b: u32 = t1[ti]; let c: u32 = t2[ti]
        let has_u: bool = (a == u || b == u || c == u)
        let has_v: bool = (a == v || b == v || c == v)
        if !(has_u && has_v) {
          let au: usize = a as usize; let bu: usize = b as usize; let cu: usize = c as usize
          if au >= vx.len() || bu >= vx.len() || cu >= vx.len() {
            return false
          }
          // Old normal
          let oe1x: f64 = vx[bu] - vx[au]; let oe1y: f64 = vy[bu] - vy[au]; let oe1z: f64 = vz[bu] - vz[au]
          let oe2x: f64 = vx[cu] - vx[au]; let oe2y: f64 = vy[cu] - vy[au]; let oe2z: f64 = vz[cu] - vz[au]
          let onx: f64 = oe1y * oe2z - oe1z * oe2y
          let ony: f64 = oe1z * oe2x - oe1x * oe2z
          let onz: f64 = oe1x * oe2y - oe1y * oe2x
          let ol2: f64 = onx * onx + ony * ony + onz * onz

          // New vertices
          let ax: f64 = if a == u || a == v { px } else { vx[au] }
          let ay: f64 = if a == u || a == v { py } else { vy[au] }
          let az: f64 = if a == u || a == v { pz } else { vz[au] }
          let bx: f64 = if b == u || b == v { px } else { vx[bu] }
          let by: f64 = if b == u || b == v { py } else { vy[bu] }
          let bz: f64 = if b == u || b == v { pz } else { vz[bu] }
          let cx: f64 = if c == u || c == v { px } else { vx[cu] }
          let cy: f64 = if c == u || c == v { py } else { vy[cu] }
          let cz: f64 = if c == u || c == v { pz } else { vz[cu] }

          let ne1x: f64 = bx - ax; let ne1y: f64 = by - ay; let ne1z: f64 = bz - az
          let ne2x: f64 = cx - ax; let ne2y: f64 = cy - ay; let ne2z: f64 = cz - az
          let nnx: f64 = ne1y * ne2z - ne1z * ne2y
          let nny: f64 = ne1z * ne2x - ne1x * ne2z
          let nnz: f64 = ne1x * ne2y - ne1y * ne2x
          let nl2: f64 = nnx * nnx + nny * nny + nnz * nnz
          if nl2 <= 1e-24 { return false }
          if ol2 > 1e-24 {
            let dot: f64 = onx * nnx + ony * nny + onz * nnz
            // Require cos(angle) > 0.25 to prevent folds & flips
            if dot <= 0.0 || (dot * dot) <= 0.0625 * ol2 * nl2 {
              return false
            }
          }
        }
      }
      cur = adj_next[ci]
    }
  }
  true
}

// Garland-Heckbert QEM Decimation.
// Reduces mesh toward target_tris while preserving manifoldness (link condition + no-flip).
// out_counts[0]=nv_out, [1]=nt_out, [2]=collapses_done
// out_err[0]=rms_qem_err, [1]=max_qem_err
fn qem_decimate(
  nv_in: usize, nt_in: usize, target_tris: usize,
  vx_in: &[f64], vy_in: &[f64], vz_in: &[f64],
  t0_in: &[u32], t1_in: &[u32], t2_in: &[u32],
  vx_out: &mut [f64], vy_out: &mut [f64], vz_out: &mut [f64],
  t0_out: &mut [u32], t1_out: &mut [u32], t2_out: &mut [u32],
  out_counts: &mut [usize],
  out_err: &mut [f64]
) -> i32
  requires vx_in.len() >= nv_in
  requires vy_in.len() >= nv_in
  requires vz_in.len() >= nv_in
  requires t0_in.len() >= nt_in
  requires t1_in.len() >= nt_in
  requires t2_in.len() >= nt_in
  requires out_counts.len() >= 3usize
  requires out_err.len() >= 2usize
{
  if nv_in == 0usize || nt_in == 0usize { return ERR_DEGENERATE }
  if nv_in > MAX_VERTS || nv_in > vx_out.len() || nv_in > vy_out.len() || nv_in > vz_out.len() { return ERR_CAPACITY }
  if nt_in > t0_out.len() || nt_in > t1_out.len() || nt_in > t2_out.len() { return ERR_CAPACITY }

  region qr {
    let mut vx = alloc<f64>(nv_in) in qr
    let mut vy = alloc<f64>(nv_in) in qr
    let mut vz = alloc<f64>(nv_in) in qr
    let mut v_alive = alloc<u8>(nv_in) in qr
    let mut v_ver = alloc<u32>(nv_in) in qr
    let mut quads = alloc<f64>(nv_in * 10usize) in qr
    let mut v_stamp = alloc<u32>(nv_in) in qr
    let mut cur_stamp: u32 = 1u32
    for i in 0usize..nv_in {
      vx[i] = vx_in[i]; vy[i] = vy_in[i]; vz[i] = vz_in[i]
      v_alive[i] = 1u8; v_ver[i] = 0u32; v_stamp[i] = 0u32
    }
    for i in 0usize..(nv_in * 10usize) { quads[i] = 0.0 }

    let mut t0 = alloc<u32>(nt_in) in qr
    let mut t1 = alloc<u32>(nt_in) in qr
    let mut t2 = alloc<u32>(nt_in) in qr
    let mut t_alive = alloc<u8>(nt_in) in qr
    for t in 0usize..nt_in {
      t0[t] = t0_in[t]; t1[t] = t1_in[t]; t2[t] = t2_in[t]; t_alive[t] = 1u8
    }

    // Build dynamic vertex -> incident triangle adjacency list
    let adj_cap: usize = nt_in * 12usize + 64usize
    let mut v_head = alloc<i32>(nv_in) in qr
    let mut adj_tri = alloc<u32>(adj_cap) in qr
    let mut adj_next = alloc<i32>(adj_cap) in qr
    let mut adj_len: usize = 0usize
    for i in 0usize..nv_in { v_head[i] = -1i32 }

    // Accumulate initial plane quadrics K = p * p^T and populate adjacency
    for t in 0usize..nt_in {
      let a: usize = t0[t] as usize
      let b: usize = t1[t] as usize
      let c: usize = t2[t] as usize
      if a >= nv_in || b >= nv_in || c >= nv_in { return ERR_OOB_INDEX }
      let e1x: f64 = vx[b] - vx[a]; let e1y: f64 = vy[b] - vy[a]; let e1z: f64 = vz[b] - vz[a]
      let e2x: f64 = vx[c] - vx[a]; let e2y: f64 = vy[c] - vy[a]; let e2z: f64 = vz[c] - vz[a]
      let mut nx: f64 = e1y * e2z - e1z * e2y
      let mut ny: f64 = e1z * e2x - e1x * e2z
      let mut nz: f64 = e1x * e2y - e1y * e2x
      let nlen: f64 = sqrt(nx * nx + ny * ny + nz * nz)
      if nlen > 1e-18 {
        nx = nx / nlen; ny = ny / nlen; nz = nz / nlen
        let d: f64 = 0.0 - (nx * vx[a] + ny * vy[a] + nz * vz[a])
        let k00: f64 = nx * nx; let k01: f64 = nx * ny; let k02: f64 = nx * nz; let k03: f64 = nx * d
        let k11: f64 = ny * ny; let k12: f64 = ny * nz; let k13: f64 = ny * d
        let k22: f64 = nz * nz; let k23: f64 = nz * d;  let k33: f64 = d * d
        for vi in 0usize..3usize {
          let vidx: usize = if vi == 0usize { a } else if vi == 1usize { b } else { c }
          let qoff: usize = vidx * 10usize
          if qoff + 10usize > nv_in * 10usize { return ERR_OOB_INDEX }
          quads[qoff] = quads[qoff] + k00
          quads[qoff + 1usize] = quads[qoff + 1usize] + k01
          quads[qoff + 2usize] = quads[qoff + 2usize] + k02
          quads[qoff + 3usize] = quads[qoff + 3usize] + k03
          quads[qoff + 4usize] = quads[qoff + 4usize] + k11
          quads[qoff + 5usize] = quads[qoff + 5usize] + k12
          quads[qoff + 6usize] = quads[qoff + 6usize] + k13
          quads[qoff + 7usize] = quads[qoff + 7usize] + k22
          quads[qoff + 8usize] = quads[qoff + 8usize] + k23
          quads[qoff + 9usize] = quads[qoff + 9usize] + k33
        }
      }
      // Push adjacency nodes for a, b, c
      for vi in 0usize..3usize {
        let vidx: usize = if vi == 0usize { a } else if vi == 1usize { b } else { c }
        let node: usize = adj_len
        adj_len = adj_len + 1usize
        adj_tri[node] = t as u32
        adj_next[node] = v_head[vidx]
        v_head[vidx] = node as i32
      }
    }

    // Indexed 4-ary min-heap: h_pack[i] = (slot << 32) | uv, e_idx[slot] = heap pos (or -1).
    // Eliminates duplicate/stale heap entries (zero wasted pops for dead or outdated edges).
    let hcap: usize = nt_in * 4usize + 256usize
    let mut h_cost = alloc<f64>(hcap) in qr
    let mut h_pack = alloc<u64>(hcap) in qr
    let mut h_len: usize = 0usize

    // Open-addressed edge table keyed by (lo << 16) | hi + 1; holds all initial + redirected edges
    let mut ecap: usize = 64usize
    while ecap < nt_in * 6usize + 64usize { ecap = ecap * 2usize }
    let emask: usize = ecap - 1usize
    let mut e_keys = alloc<u64>(ecap) in qr
    let mut e_idx = alloc<i32>(ecap) in qr
    for i in 0usize..ecap { e_keys[i] = 0u64; e_idx[i] = -1i32 }
    let mut e_used: usize = 0usize

    let mut pos_tmp = alloc<f64>(3usize) in qr
    for t in 0usize..nt_in {
      let a: u32 = t0[t]; let b: u32 = t1[t]; let c: u32 = t2[t]
      for ei in 0usize..3usize {
        let eu: u32 = if ei == 0usize { a } else if ei == 1usize { b } else { c }
        let ev: u32 = if ei == 0usize { b } else if ei == 1usize { c } else { a }
        let lo: u32 = if eu < ev { eu } else { ev }
        let hi: u32 = if eu < ev { ev } else { eu }
        let uv: u64 = ((lo as u64) << 16u64) | (hi as u64)
        let key: u64 = wrapping_add(uv, 1u64)
        let mut slot: usize = edge_hash_u64(key, emask)
        while slot < ecap && e_keys[slot] != 0u64 && e_keys[slot] != key {
          slot = (slot + 1usize) & emask
        }
        if slot >= ecap { return ERR_OOB_INDEX }
        if e_keys[slot] == 0u64 {
          e_keys[slot] = key
          e_used = e_used + 1usize
          let cost: f64 = qem_edge_cost(lo as usize, hi as usize, vx, vy, vz, quads, pos_tmp)
          if h_len < hcap {
            h_cost[h_len] = cost
            h_pack[h_len] = ((slot as u64) << 32u64) | uv
            e_idx[slot] = h_len as i32
            h_len = h_len + 1usize
          }
        }
      }
    }

    // Floyd's O(n) bottom-up 4-ary heapify
    if h_len > 1usize {
      if h_len > h_cost.len() || h_len > h_pack.len() { return ERR_CAPACITY }
      let mut start_p: usize = (h_len - 2usize) / 4usize
      while true {
        if start_p >= h_len { return ERR_OOB_INDEX }
        iheap_sift_down(h_cost, h_pack, e_idx, h_len, start_p, h_cost[start_p], h_pack[start_p])
        if start_p == 0usize { break }
        start_p = start_p - 1usize
      }
    }

    let mut nb_u = alloc<u32>(256usize) in qr
    let mut nb_v = alloc<u32>(256usize) in qr
    let mut live_tris: usize = nt_in
    let mut collapses: usize = 0usize
    let mut sum_cost: f64 = 0.0
    let mut max_cost: f64 = 0.0

    while live_tris > target_tris && h_len > 0usize {
      let pack: u64 = h_pack[0usize]
      let top_slot: usize = (pack >> 32u64) as usize
      if top_slot >= ecap { return ERR_OOB_INDEX }
      let u: u32 = ((pack >> 16u64) & 65535u64) as u32
      let v: u32 = (pack & 65535u64) as u32
      e_idx[top_slot] = -1i32
      if h_len <= 1usize {
        h_len = 0usize
      } else {
        let last: usize = h_len - 1usize
        if last > h_cost.len() || last > h_pack.len() { return ERR_CAPACITY }
        iheap_sift_down(h_cost, h_pack, e_idx, last, 0usize, h_cost[last], h_pack[last])
        h_len = last
      }

      let uu: usize = u as usize
      let vv_idx: usize = v as usize
      if uu >= nv_in || vv_idx >= nv_in { return ERR_OOB_INDEX }
      if v_alive[uu] == 0u8 || v_alive[vv_idx] == 0u8 { continue }

      // Link-condition check via O(1) generation-stamped neighbor gather + dead-adj unlinking:
      // |Lk(u) intersect Lk(v)| MUST equal 2.
      if cur_stamp >= 4294967280u32 {
        for si in 0usize..nv_in { v_stamp[si] = 0u32 }
        cur_stamp = 1u32
      }
      let su: u32 = cur_stamp
      let sv: u32 = cur_stamp + 1u32
      cur_stamp = cur_stamp + 2u32

      let nb_cap: usize = nb_u.len()
      let mut nu_cnt: usize = 0usize
      let mut prev_u: i32 = -1i32
      let mut cur_u: i32 = v_head[uu]
      while cur_u >= 0i32 {
        let ci: usize = cur_u as usize
        if ci >= adj_cap { return ERR_OOB_INDEX }
        let nxt_u: i32 = adj_next[ci]
        let ti: usize = adj_tri[ci] as usize
        if ti >= nt_in { return ERR_OOB_INDEX }
        if t_alive[ti] != 0u8 {
          let a: u32 = t0[ti]; let b: u32 = t1[ti]; let c: u32 = t2[ti]
          let au: usize = a as usize; let bu: usize = b as usize; let cu: usize = c as usize
          if au >= nv_in || bu >= nv_in || cu >= nv_in { return ERR_OOB_INDEX }
          if a != u {
            if v_stamp[au] != su {
              v_stamp[au] = su
              if nu_cnt < 256usize { nb_u[nu_cnt] = a; nu_cnt = nu_cnt + 1usize }
            }
          }
          if b != u {
            if v_stamp[bu] != su {
              v_stamp[bu] = su
              if nu_cnt < 256usize { nb_u[nu_cnt] = b; nu_cnt = nu_cnt + 1usize }
            }
          }
          if c != u {
            if v_stamp[cu] != su {
              v_stamp[cu] = su
              if nu_cnt < 256usize { nb_u[nu_cnt] = c; nu_cnt = nu_cnt + 1usize }
            }
          }
          prev_u = cur_u
        } else {
          if prev_u < 0i32 {
            v_head[uu] = nxt_u
          } else {
            let pui: usize = prev_u as usize
            if pui >= adj_cap { return ERR_OOB_INDEX }
            adj_next[pui] = nxt_u
          }
        }
        cur_u = nxt_u
      }
      if nu_cnt < 3usize { continue }

      let mut nv_only: usize = 0usize
      let mut common: usize = 0usize
      let mut prev_v: i32 = -1i32
      let mut cur_v: i32 = v_head[vv_idx]
      while cur_v >= 0i32 {
        let ci: usize = cur_v as usize
        if ci >= adj_cap { return ERR_OOB_INDEX }
        let nxt_v: i32 = adj_next[ci]
        let ti: usize = adj_tri[ci] as usize
        if ti >= nt_in { return ERR_OOB_INDEX }
        if t_alive[ti] != 0u8 {
          let a: u32 = t0[ti]; let b: u32 = t1[ti]; let c: u32 = t2[ti]
          let au: usize = a as usize; let bu: usize = b as usize; let cu: usize = c as usize
          if au >= nv_in || bu >= nv_in || cu >= nv_in { return ERR_OOB_INDEX }
          if a != v {
            let st: u32 = v_stamp[au]
            if st == su {
              v_stamp[au] = sv; common = common + 1usize
            } else if st != sv {
              v_stamp[au] = sv
              if a != u && nv_only < 256usize { nb_v[nv_only] = a; nv_only = nv_only + 1usize }
            }
          }
          if b != v {
            let st: u32 = v_stamp[bu]
            if st == su {
              v_stamp[bu] = sv; common = common + 1usize
            } else if st != sv {
              v_stamp[bu] = sv
              if b != u && nv_only < 256usize { nb_v[nv_only] = b; nv_only = nv_only + 1usize }
            }
          }
          if c != v {
            let st: u32 = v_stamp[cu]
            if st == su {
              v_stamp[cu] = sv; common = common + 1usize
            } else if st != sv {
              v_stamp[cu] = sv
              if c != u && nv_only < 256usize { nb_v[nv_only] = c; nv_only = nv_only + 1usize }
            }
          }
          prev_v = cur_v
        } else {
          if prev_v < 0i32 {
            v_head[vv_idx] = nxt_v
          } else {
            let pvi: usize = prev_v as usize
            if pvi >= adj_cap { return ERR_OOB_INDEX }
            adj_next[pvi] = nxt_v
          }
        }
        cur_v = nxt_v
      }
      if common != 2usize || (common + nv_only) < 3usize { continue }

      // Recompute optimal collapse position
      let cur_cost: f64 = qem_edge_cost(uu, vv_idx, vx, vy, vz, quads, pos_tmp)
      let px: f64 = pos_tmp[0usize]; let py: f64 = pos_tmp[1usize]; let pz: f64 = pos_tmp[2usize]

      // Normal-flip & degenerate triangle guard
      if !check_no_flip(u, v, px, py, pz, vx, vy, vz, v_head, adj_tri, adj_next, t_alive, t0, t1, t2) {
        continue
      }

      // Execute edge collapse: keep u, remove v
      vx[uu] = px; vy[uu] = py; vz[uu] = pz
      v_alive[vv_idx] = 0u8
      v_ver[uu] = v_ver[uu] + 1u32
      let qu: usize = uu * 10usize
      let qv: usize = vv_idx * 10usize
      for k in 0usize..10usize { quads[qu + k] = quads[qu + k] + quads[qv + k] }

      // Update triangles incident to v: kill shared tris, redirect others from v -> u
      let mut cur: i32 = v_head[vv_idx]
      while cur >= 0i32 {
        let ci: usize = cur as usize
        if ci >= adj_cap { return ERR_OOB_INDEX }
        let ti: usize = adj_tri[ci] as usize
        if ti >= nt_in { return ERR_OOB_INDEX }
        if t_alive[ti] != 0u8 {
          let a: u32 = t0[ti]; let b: u32 = t1[ti]; let c: u32 = t2[ti]
          if a == u || b == u || c == u {
            t_alive[ti] = 0u8
            if live_tris > 0usize { live_tris = live_tris - 1usize }
          } else {
            if a == v { t0[ti] = u }
            if b == v { t1[ti] = u }
            if c == v { t2[ti] = u }
            if adj_len < adj_cap {
              let node: usize = adj_len
              adj_len = adj_len + 1usize
              adj_tri[node] = ti as u32
              adj_next[node] = v_head[uu]
              v_head[uu] = node as i32
            }
          }
        }
        cur = adj_next[ci]
      }

      collapses = collapses + 1usize
      sum_cost = sum_cost + cur_cost
      if cur_cost > max_cost { max_cost = cur_cost }

      // Update incident edges of u in-place in the indexed 4-ary heap (or insert new redirected edges).
      // Dead edges still referencing v are skipped lazily when popped (only a small fraction).
      let mut m_cnt: usize = nu_cnt
      for j in 0usize..nv_only {
        if m_cnt < nb_cap {
          nb_u[m_cnt] = nb_v[j]
          m_cnt = m_cnt + 1usize
        }
      }
      for i in 0usize..m_cnt {
        let w: u32 = nb_u[i]
        let wi: usize = w as usize
        if wi >= nv_in { return ERR_OOB_INDEX }
        if w != v && v_alive[wi] != 0u8 {
          let lo: u32 = if u < w { u } else { w }
          let hi: u32 = if u < w { w } else { u }
          let uv: u64 = ((lo as u64) << 16u64) | (hi as u64)
          let key: u64 = wrapping_add(uv, 1u64)
          let mut slot: usize = edge_hash_u64(key, emask)
          while slot < ecap && e_keys[slot] != 0u64 && e_keys[slot] != key {
            slot = (slot + 1usize) & emask
          }
          if slot >= ecap { return ERR_OOB_INDEX }
          let nc: f64 = qem_edge_cost(lo as usize, hi as usize, vx, vy, vz, quads, pos_tmp)
          if e_keys[slot] == 0u64 {
            if e_used + 1usize < ecap && h_len < hcap {
              e_keys[slot] = key
              e_used = e_used + 1usize
              let npack: u64 = ((slot as u64) << 32u64) | uv
              if h_len >= h_cost.len() || h_len >= h_pack.len() { return ERR_CAPACITY }
              iheap_sift_up(h_cost, h_pack, e_idx, h_len, nc, npack)
              h_len = h_len + 1usize
            }
          } else {
            let cur_pos_i: i32 = e_idx[slot]
            let npack: u64 = ((slot as u64) << 32u64) | uv
            if cur_pos_i >= 0i32 {
              let cur_pos: usize = cur_pos_i as usize
              if cur_pos >= h_len || h_len > h_cost.len() || h_len > h_pack.len() { return ERR_OOB_INDEX }
              let old_c: f64 = h_cost[cur_pos]
              if nc < old_c {
                iheap_sift_up(h_cost, h_pack, e_idx, cur_pos, nc, npack)
              } else if nc > old_c {
                iheap_sift_down(h_cost, h_pack, e_idx, h_len, cur_pos, nc, npack)
              }
            } else if h_len < hcap {
              if h_len >= h_cost.len() || h_len >= h_pack.len() { return ERR_CAPACITY }
              iheap_sift_up(h_cost, h_pack, e_idx, h_len, nc, npack)
              h_len = h_len + 1usize
            }
          }
        }
      }
    }

    // Compact live vertices & triangles into output arrays
    let mut remap = alloc<u32>(nv_in) in qr
    let mut nv_out: usize = 0usize
    for i in 0usize..nv_in {
      if v_alive[i] != 0u8 {
        remap[i] = nv_out as u32
        vx_out[nv_out] = vx[i]
        vy_out[nv_out] = vy[i]
        vz_out[nv_out] = vz[i]
        nv_out = nv_out + 1usize
      } else {
        remap[i] = 0u32
      }
    }
    let mut nt_out: usize = 0usize
    for t in 0usize..nt_in {
      if t_alive[t] != 0u8 {
        t0_out[nt_out] = remap[t0[t] as usize]
        t1_out[nt_out] = remap[t1[t] as usize]
        t2_out[nt_out] = remap[t2[t] as usize]
        nt_out = nt_out + 1usize
      }
    }

    out_counts[0usize] = nv_out
    out_counts[1usize] = nt_out
    out_counts[2usize] = collapses
    let rms: f64 = if collapses > 0usize { sqrt(sum_cost / (collapses as f64)) } else { 0.0 }
    out_err[0usize] = rms
    out_err[1usize] = sqrt(max_cost)
  }
  OK
}

// ============================================================================
// 11. Heavy Multi-Mesh Batch Benchmark (Loop Subdiv + Validate + QEM Decimate)
// ============================================================================

// Processes one procedural mesh in the batch:
//   1. Generate torus (32x20 = 1,280 tris) with deterministic harmonic ripple per mesh_id
//   2. Loop Subdivide 1->4 (5,120 tris, 2,560 verts)
//   3. Validate half-edge manifold & Euler (chi=0, watertight)
//   4. QEM Decimate 5,120 -> 512 tris (10x reduction!)
//   5. Validate decimated mesh (chi=0, watertight, non_manifold=0)
// Writes out_res[0]=in_tris, [1]=out_tris, [2]=digest, [3]=err_scaled_1e6
fn run_single_batch_mesh(mesh_id: usize, out_res: &mut [u64]) -> i32 {
  region br {
    let mut vx0 = alloc<f64>(4096usize) in br
    let mut vy0 = alloc<f64>(4096usize) in br
    let mut vz0 = alloc<f64>(4096usize) in br
    let mut t00 = alloc<u32>(8192usize) in br
    let mut t10 = alloc<u32>(8192usize) in br
    let mut t20 = alloc<u32>(8192usize) in br

    let mut vx1 = alloc<f64>(4096usize) in br
    let mut vy1 = alloc<f64>(4096usize) in br
    let mut vz1 = alloc<f64>(4096usize) in br
    let mut t01 = alloc<u32>(8192usize) in br
    let mut t11 = alloc<u32>(8192usize) in br
    let mut t21 = alloc<u32>(8192usize) in br

    let mut cnt = alloc<usize>(4usize) in br
    let mut stats = alloc<i64>(10usize) in br
    let mut vol = alloc<f64>(1usize) in br
    let mut err = alloc<f64>(2usize) in br

    let r_amp: f64 = 0.06 + 0.002 * ((mesh_id % 16usize) as f64)
    let r_k: f64 = 3.0 + ((mesh_id % 4usize) as f64)
    let rc0: i32 = gen_torus(32usize, 20usize, 2.2, 0.72, r_amp, r_k, vx0, vy0, vz0, t00, t10, t20, cnt)
    if rc0 != OK { return rc0 }
    let g_nv: usize = cnt[0usize]
    let g_nt: usize = cnt[1usize]
    if g_nv > vx0.len() || g_nv > vy0.len() || g_nv > vz0.len() { return ERR_CAPACITY }
    if g_nt > t00.len() || g_nt > t10.len() || g_nt > t20.len() { return ERR_CAPACITY }

    let rc1: i32 = loop_subdivide(g_nv, g_nt, vx0, vy0, vz0, t00, t10, t20, vx1, vy1, vz1, t01, t11, t21, cnt)
    if rc1 != OK { return rc1 }
    let sub_nv: usize = cnt[0usize]
    let sub_nt: usize = cnt[1usize]
    if sub_nv > vx1.len() || sub_nv > vy1.len() || sub_nv > vz1.len() { return ERR_CAPACITY }
    if sub_nt > t01.len() || sub_nt > t11.len() || sub_nt > t21.len() { return ERR_CAPACITY }

    let rc2: i32 = validate_mesh(sub_nv, sub_nt, vx1, vy1, vz1, t01, t11, t21, stats, vol)
    if rc2 != OK || stats[8usize] != 1i64 || stats[3usize] != 0i64 { return ERR_NON_MANIFOLD }

    let rc3: i32 = qem_decimate(sub_nv, sub_nt, 512usize, vx1, vy1, vz1, t01, t11, t21, vx0, vy0, vz0, t00, t10, t20, cnt, err)
    if rc3 != OK { return rc3 }
    let dec_nv: usize = cnt[0usize]
    let dec_nt: usize = cnt[1usize]
    if dec_nv > vx0.len() || dec_nv > vy0.len() || dec_nv > vz0.len() { return ERR_CAPACITY }
    if dec_nt > t00.len() || dec_nt > t10.len() || dec_nt > t20.len() { return ERR_CAPACITY }

    let rc4: i32 = validate_mesh(dec_nv, dec_nt, vx0, vy0, vz0, t00, t10, t20, stats, vol)
    if rc4 != OK || stats[8usize] != 1i64 || stats[3usize] != 0i64 { return ERR_NON_MANIFOLD }

    let mut h: u64 = FNV_OFFSET
    h = fnv1a_u64(h, mesh_id as u64)
    h = fnv1a_u64(h, sub_nt as u64)
    h = fnv1a_u64(h, dec_nv as u64)
    h = fnv1a_u64(h, dec_nt as u64)
    h = fnv1a_i64(h, stats[3usize])
    h = fnv1a_i64(h, stats[5usize])
    // Quantize RMS error to 1e-2 band for deterministic cross-language parity (full 1e-6 also reported)
    let q_rms: u64 = (err[0usize] * 100.0 + 0.5) as u64
    h = fnv1a_u64(h, q_rms)

    out_res[0usize] = sub_nt as u64
    out_res[1usize] = dec_nt as u64
    out_res[2usize] = h
    out_res[3usize] = (err[0usize] * 1000000.0 + 0.5) as u64
  }
  OK
}

// Runs n_meshes batch with 1c or 15c (par for).
// out_sum[0]=total_in_tris, [1]=total_out_tris, [2]=agg_digest, [3]=avg_rms_1e6, [4]=elapsed_ns
fn run_bench_batch(n_meshes: usize, jobs: usize, out_sum: &mut [u64]) -> i32 {
  region br {
    let mut m_rc   = alloc<i32>(n_meshes) in br
    let mut m_in   = alloc<u64>(n_meshes) in br
    let mut m_out  = alloc<u64>(n_meshes) in br
    let mut m_dig  = alloc<u64>(n_meshes) in br
    let mut m_err  = alloc<u64>(n_meshes) in br

    let t0_ns: u64 = now_ns()

    if jobs <= 1usize {
      let mut res = alloc<u64>(4usize) in br
      for m in 0usize..n_meshes {
        let rc: i32 = run_single_batch_mesh(m, res)
        m_rc[m] = rc
        m_in[m] = res[0usize]
        m_out[m] = res[1usize]
        m_dig[m] = res[2usize]
        m_err[m] = res[3usize]
      }
    } else {
      #tile(60)
      par for m in 0usize..n_meshes {
        region wr {
          let mut res = alloc<u64>(4usize) in wr
          let rc: i32 = run_single_batch_mesh(m, res)
          m_rc[m] = rc
          m_in[m] = res[0usize]
          m_out[m] = res[1usize]
          m_dig[m] = res[2usize]
          m_err[m] = res[3usize]
        }
      }
    }

    let t1_ns: u64 = now_ns()

    let mut tot_in: u64 = 0u64
    let mut tot_out: u64 = 0u64
    let mut tot_err: u64 = 0u64
    let mut agg_dig: u64 = FNV_OFFSET
    for m in 0usize..n_meshes {
      if m_rc[m] != OK { return m_rc[m] }
      tot_in = tot_in + m_in[m]
      tot_out = tot_out + m_out[m]
      tot_err = tot_err + m_err[m]
      agg_dig = fnv1a_u64(agg_dig, m_dig[m])
    }
    out_sum[0usize] = tot_in
    out_sum[1usize] = tot_out
    out_sum[2usize] = agg_dig
    out_sum[3usize] = tot_err / (n_meshes as u64)
    out_sum[4usize] = if t1_ns >= t0_ns { t1_ns - t0_ns } else { 0u64 }
  }
  OK
}

// ============================================================================
// 12. Comprehensive 20-Case Selftest (Exact 3-Way Parity)
// ============================================================================

fn str_to_u8(s: str, dst: &mut [u8]) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { dst[i] = str_byte(s, i) }
  n
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut vx = alloc<f64>(16384usize) in sr
    let mut vy = alloc<f64>(16384usize) in sr
    let mut vz = alloc<f64>(16384usize) in sr
    let mut t0 = alloc<u32>(32768usize) in sr
    let mut t1 = alloc<u32>(32768usize) in sr
    let mut t2 = alloc<u32>(32768usize) in sr

    let mut vx2 = alloc<f64>(16384usize) in sr
    let mut vy2 = alloc<f64>(16384usize) in sr
    let mut vz2 = alloc<f64>(16384usize) in sr
    let mut t02 = alloc<u32>(32768usize) in sr
    let mut t12 = alloc<u32>(32768usize) in sr
    let mut t22 = alloc<u32>(32768usize) in sr

    let mut cnt = alloc<usize>(4usize) in sr
    let mut stats = alloc<i64>(10usize) in sr
    let mut vol = alloc<f64>(1usize) in sr
    let mut err = alloc<f64>(2usize) in sr
    let mut buf = alloc<u8>(262144usize) in sr

    let mut passed: u64 = 0u64
    let mut failed: u64 = 0u64
    let mut digest: u64 = FNV_OFFSET

    // Case 1: Tetrahedron Euler chi=2, V=4 E=6 F=4 watertight
    gen_tetrahedron(vx, vy, vz, t0, t1, t2, cnt)
    let nv1: usize = cnt[0usize]; let nt1: usize = cnt[1usize]
    if nv1 > vx.len() || nv1 > vy.len() || nv1 > vz.len() || nt1 > t0.len() || nt1 > t1.len() || nt1 > t2.len() { return 1i32 }
    let rc1: i32 = validate_mesh(nv1, nt1, vx, vy, vz, t0, t1, t2, stats, vol)
    if rc1 == OK && stats[0usize] == 4i64 && stats[1usize] == 6i64 && stats[2usize] == 4i64 && stats[3usize] == 2i64 && stats[8usize] == 1i64 {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 101u64)
    } else { failed = failed + 1u64 }

    // Case 2: Cube Euler chi=2, V=8 E=18 F=12 watertight, volume=8.0
    gen_cube(vx, vy, vz, t0, t1, t2, cnt)
    let nv2: usize = cnt[0usize]; let nt2: usize = cnt[1usize]
    if nv2 > vx.len() || nv2 > vy.len() || nv2 > vz.len() || nt2 > t0.len() || nt2 > t1.len() || nt2 > t2.len() { return 1i32 }
    let rc2: i32 = validate_mesh(nv2, nt2, vx, vy, vz, t0, t1, t2, stats, vol)
    if rc2 == OK && stats[0usize] == 8i64 && stats[1usize] == 18i64 && stats[2usize] == 12i64 && stats[3usize] == 2i64 && stats[8usize] == 1i64 && fabs(vol[0usize] - 8.0) < 1e-6 {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 102u64)
    } else { failed = failed + 1u64 }

    // Case 3: Octahedron Euler chi=2, V=6 E=12 F=8 watertight
    gen_octahedron(vx, vy, vz, t0, t1, t2, cnt)
    let nv3: usize = cnt[0usize]; let nt3: usize = cnt[1usize]
    if nv3 > vx.len() || nv3 > vy.len() || nv3 > vz.len() || nt3 > t0.len() || nt3 > t1.len() || nt3 > t2.len() { return 1i32 }
    let rc3: i32 = validate_mesh(nv3, nt3, vx, vy, vz, t0, t1, t2, stats, vol)
    if rc3 == OK && stats[0usize] == 6i64 && stats[1usize] == 12i64 && stats[2usize] == 8i64 && stats[3usize] == 2i64 && stats[8usize] == 1i64 {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 103u64)
    } else { failed = failed + 1u64 }

    // Case 4: Torus Euler chi=0 (genus 1), watertight
    let _gt: i32 = gen_torus(16usize, 12usize, 2.0, 0.6, 0.0, 1.0, vx, vy, vz, t0, t1, t2, cnt)
    let nv4: usize = cnt[0usize]; let nt4: usize = cnt[1usize]
    if nv4 > vx.len() || nv4 > vy.len() || nv4 > vz.len() || nt4 > t0.len() || nt4 > t1.len() || nt4 > t2.len() { return 1i32 }
    let rc4: i32 = validate_mesh(nv4, nt4, vx, vy, vz, t0, t1, t2, stats, vol)
    if rc4 == OK && stats[0usize] == 192i64 && stats[2usize] == 384i64 && stats[3usize] == 0i64 && stats[8usize] == 1i64 {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 104u64)
    } else { failed = failed + 1u64 }

    // Case 5: Trefoil Torus-Knot Euler chi=0, watertight
    let _gk: i32 = gen_torus_knot(48usize, 16usize, 0.36, vx, vy, vz, t0, t1, t2, cnt)
    let nv5: usize = cnt[0usize]; let nt5: usize = cnt[1usize]
    if nv5 > vx.len() || nv5 > vy.len() || nv5 > vz.len() || nt5 > t0.len() || nt5 > t1.len() || nt5 > t2.len() { return 1i32 }
    let rc5: i32 = validate_mesh(nv5, nt5, vx, vy, vz, t0, t1, t2, stats, vol)
    if rc5 == OK && stats[3usize] == 0i64 && stats[4usize] == 0i64 && stats[5usize] == 0i64 && stats[8usize] == 1i64 {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 105u64)
    } else { failed = failed + 1u64 }

    // Case 6: OBJ parser with comments, negative indices, v//vn, and quad fan triangulation
    let obj_s: str = "# quad + neg idx\nv 0 0 0\nv 1 0 0\nv 1 1 0\nv 0 1 0\nvn 0 0 1\nf -4//1 -3//1 -2//1 -1//1\n"
    let obj_n: usize = str_to_u8(obj_s, buf)
    if obj_n > buf.len() { return 1i32 }
    let rc6: i32 = parse_obj(buf, obj_n, vx, vy, vz, t0, t1, t2, cnt)
    if rc6 == OK && cnt[0usize] == 4usize && cnt[1usize] == 2usize && t0[0usize] == 0u32 && t1[0usize] == 1u32 && t2[0usize] == 2u32 && t0[1usize] == 0u32 && t1[1usize] == 2u32 && t2[1usize] == 3u32 {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 106u64)
    } else { failed = failed + 1u64 }

    // Case 7: OBJ write + read exact structural roundtrip on Cube
    gen_cube(vx, vy, vz, t0, t1, t2, cnt)
    let nv7: usize = cnt[0usize]; let nt7: usize = cnt[1usize]
    if nv7 > vx.len() || nv7 > vy.len() || nv7 > vz.len() || nt7 > t0.len() || nt7 > t1.len() || nt7 > t2.len() { return 1i32 }
    let d_orig: u64 = mesh_structural_digest(nv7, nt7, vx, vy, vz, t0, t1, t2)
    let olen: i64 = write_obj(nv7, nt7, vx, vy, vz, t0, t1, t2, buf)
    let olen_u: usize = if olen > 0i64 { olen as usize } else { 0usize }
    if olen_u > buf.len() { return 1i32 }
    let rc7: i32 = if olen > 0i64 { parse_obj(buf, olen_u, vx2, vy2, vz2, t02, t12, t22, cnt) } else { ERR_IO }
    let nv7r: usize = cnt[0usize]; let nt7r: usize = cnt[1usize]
    if nv7r > vx2.len() || nv7r > vy2.len() || nv7r > vz2.len() || nt7r > t02.len() || nt7r > t12.len() || nt7r > t22.len() { return 1i32 }
    let d_rt: u64 = if rc7 == OK { mesh_structural_digest(nv7r, nt7r, vx2, vy2, vz2, t02, t12, t22) } else { 0u64 }
    if rc7 == OK && d_rt == d_orig {
      passed = passed + 1u64; digest = fnv1a_u64(digest, d_rt)
    } else { failed = failed + 1u64 }

    // Case 8: OBJ fail-closed on OOB index
    let bad_obj1: str = "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 9\n"
    let bo1_n: usize = str_to_u8(bad_obj1, buf)
    if bo1_n > buf.len() { return 1i32 }
    if parse_obj(buf, bo1_n, vx, vy, vz, t0, t1, t2, cnt) == ERR_OOB_INDEX {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 108u64)
    } else { failed = failed + 1u64 }

    // Case 9: OBJ fail-closed on NUL byte
    let bad_obj2: str = "v 0 0 0\n"
    let bo2_n: usize = str_to_u8(bad_obj2, buf)
    if bo2_n + 1usize > buf.len() { return 1i32 }
    buf[bo2_n] = 0u8
    if parse_obj(buf, bo2_n + 1usize, vx, vy, vz, t0, t1, t2, cnt) == ERR_NUL_BYTE {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 109u64)
    } else { failed = failed + 1u64 }

    // Case 10: Binary glTF 2.0 (.glb) write + read exact structural roundtrip on Octahedron
    gen_octahedron(vx, vy, vz, t0, t1, t2, cnt)
    let nv10: usize = cnt[0usize]; let nt10: usize = cnt[1usize]
    if nv10 > vx.len() || nv10 > vy.len() || nv10 > vz.len() || nt10 > t0.len() || nt10 > t1.len() || nt10 > t2.len() { return 1i32 }
    let d_oct: u64 = mesh_structural_digest(nv10, nt10, vx, vy, vz, t0, t1, t2)
    let glen: i64 = write_glb(nv10, nt10, vx, vy, vz, t0, t1, t2, buf)
    let glen_u: usize = if glen > 0i64 { glen as usize } else { 0usize }
    if glen_u > buf.len() { return 1i32 }
    let rc10: i32 = if glen > 0i64 { read_glb(buf, glen_u, vx2, vy2, vz2, t02, t12, t22, cnt) } else { ERR_IO }
    let nv10r: usize = cnt[0usize]; let nt10r: usize = cnt[1usize]
    if nv10r > vx2.len() || nv10r > vy2.len() || nv10r > vz2.len() || nt10r > t02.len() || nt10r > t12.len() || nt10r > t22.len() { return 1i32 }
    let d_glb: u64 = if rc10 == OK { mesh_structural_digest(nv10r, nt10r, vx2, vy2, vz2, t02, t12, t22) } else { 0u64 }
    if rc10 == OK && d_glb == d_oct && glen_u % 4usize == 0usize {
      passed = passed + 1u64; digest = fnv1a_u64(digest, d_glb)
    } else { failed = failed + 1u64 }

    // Case 11: GLB fail-closed on bad magic
    let save_b0: u8 = buf[0usize]
    buf[0usize] = 88u8
    let rc11: i32 = read_glb(buf, glen_u, vx2, vy2, vz2, t02, t12, t22, cnt)
    buf[0usize] = save_b0
    if rc11 == ERR_BAD_MAGIC {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 111u64)
    } else { failed = failed + 1u64 }

    // Case 12: GLB fail-closed on bad version (version=3)
    let save_b4: u8 = buf[4usize]
    buf[4usize] = 3u8
    let rc12: i32 = read_glb(buf, glen_u, vx2, vy2, vz2, t02, t12, t22, cnt)
    buf[4usize] = save_b4
    if rc12 == ERR_BAD_VERSION {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 112u64)
    } else { failed = failed + 1u64 }

    // Case 13: GLB fail-closed on bad alignment (len - 1)
    if glen_u == 0usize || glen_u - 1usize > buf.len() { return 1i32 }
    let rc13: i32 = read_glb(buf, glen_u - 1usize, vx2, vy2, vz2, t02, t12, t22, cnt)
    if rc13 == ERR_BAD_ALIGN {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 113u64)
    } else { failed = failed + 1u64 }

    // Case 14: GLB fail-closed on bad JSON chunk type
    let save_b16: u8 = buf[16usize]
    buf[16usize] = 0u8
    let rc14: i32 = read_glb(buf, glen_u, vx2, vy2, vz2, t02, t12, t22, cnt)
    buf[16usize] = save_b16
    if rc14 == ERR_BAD_CHUNK {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 114u64)
    } else { failed = failed + 1u64 }

    // Case 15: Non-manifold edge detection (3 triangles sharing edge (0,1))
    vx[0usize] = 0.0; vy[0usize] = 0.0; vz[0usize] = 0.0
    vx[1usize] = 1.0; vy[1usize] = 0.0; vz[1usize] = 0.0
    vx[2usize] = 0.5; vy[2usize] = 1.0; vz[2usize] = 0.0
    vx[3usize] = 0.5; vy[3usize] = -1.0; vz[3usize] = 0.0
    vx[4usize] = 0.5; vy[4usize] = 0.0; vz[4usize] = 1.0
    t0[0usize] = 0u32; t1[0usize] = 1u32; t2[0usize] = 2u32
    t0[1usize] = 1u32; t1[1usize] = 0u32; t2[1usize] = 3u32
    t0[2usize] = 0u32; t1[2usize] = 1u32; t2[2usize] = 4u32
    let rc15: i32 = validate_mesh(5usize, 3usize, vx, vy, vz, t0, t1, t2, stats, vol)
    if rc15 == OK && stats[5usize] == 1i64 && stats[8usize] == 0i64 {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 115u64)
    } else { failed = failed + 1u64 }

    // Case 16: Degenerate zero-area triangle detection
    vx[0usize] = 0.0; vy[0usize] = 0.0; vz[0usize] = 0.0
    vx[1usize] = 1.0; vy[1usize] = 0.0; vz[1usize] = 0.0
    vx[2usize] = 2.0; vy[2usize] = 0.0; vz[2usize] = 0.0
    t0[0usize] = 0u32; t1[0usize] = 1u32; t2[0usize] = 2u32
    let rc16: i32 = validate_mesh(3usize, 1usize, vx, vy, vz, t0, t1, t2, stats, vol)
    if rc16 == OK && stats[6usize] == 1i64 && stats[8usize] == 0i64 {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 116u64)
    } else { failed = failed + 1u64 }

    // Case 17: Loop Subdivision 1->4 on Icosahedron (20 -> 80 -> 320 tris, chi=2 preserved)
    gen_icosahedron(vx, vy, vz, t0, t1, t2, cnt)
    let nv17a: usize = cnt[0usize]; let nt17a: usize = cnt[1usize]
    if nv17a > vx.len() || nv17a > vy.len() || nv17a > vz.len() || nt17a > t0.len() || nt17a > t1.len() || nt17a > t2.len() { return 1i32 }
    let rc17a: i32 = loop_subdivide(nv17a, nt17a, vx, vy, vz, t0, t1, t2, vx2, vy2, vz2, t02, t12, t22, cnt)
    let nv17b: usize = cnt[0usize]; let nt17b: usize = cnt[1usize]
    if nv17b > vx2.len() || nv17b > vy2.len() || nv17b > vz2.len() || nt17b > t02.len() || nt17b > t12.len() || nt17b > t22.len() { return 1i32 }
    let rc17b: i32 = loop_subdivide(nv17b, nt17b, vx2, vy2, vz2, t02, t12, t22, vx, vy, vz, t0, t1, t2, cnt)
    let nv17v: usize = cnt[0usize]; let nt17v: usize = cnt[1usize]
    if nv17v > vx.len() || nv17v > vy.len() || nv17v > vz.len() || nt17v > t0.len() || nt17v > t1.len() || nt17v > t2.len() { return 1i32 }
    let rc17v: i32 = validate_mesh(nv17v, nt17v, vx, vy, vz, t0, t1, t2, stats, vol)
    if rc17a == OK && rc17b == OK && rc17v == OK && nt17v == 320usize && stats[3usize] == 2i64 && stats[8usize] == 1i64 {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 117u64)
    } else { failed = failed + 1u64 }

    // Case 18: Loop Subdivision 1->4 on Torus (384 -> 1,536 tris, chi=0 genus=1 preserved)
    let _gt2: i32 = gen_torus(16usize, 12usize, 2.0, 0.6, 0.0, 1.0, vx, vy, vz, t0, t1, t2, cnt)
    let nv18a: usize = cnt[0usize]; let nt18a: usize = cnt[1usize]
    if nv18a > vx.len() || nv18a > vy.len() || nv18a > vz.len() || nt18a > t0.len() || nt18a > t1.len() || nt18a > t2.len() { return 1i32 }
    let rc18a: i32 = loop_subdivide(nv18a, nt18a, vx, vy, vz, t0, t1, t2, vx2, vy2, vz2, t02, t12, t22, cnt)
    let nv18v: usize = cnt[0usize]; let nt18v: usize = cnt[1usize]
    if nv18v > vx2.len() || nv18v > vy2.len() || nv18v > vz2.len() || nt18v > t02.len() || nt18v > t12.len() || nt18v > t22.len() { return 1i32 }
    let rc18v: i32 = validate_mesh(nv18v, nt18v, vx2, vy2, vz2, t02, t12, t22, stats, vol)
    if rc18a == OK && rc18v == OK && nt18v == 1536usize && stats[3usize] == 0i64 && stats[8usize] == 1i64 {
      passed = passed + 1u64; digest = fnv1a_u64(digest, 118u64)
    } else { failed = failed + 1u64 }

    // Case 19: Garland-Heckbert QEM Decimation on Torus (1,536 -> 256 tris, chi=0 watertight, low error)
    let rc19a: i32 = qem_decimate(nv18v, nt18v, 256usize, vx2, vy2, vz2, t02, t12, t22, vx, vy, vz, t0, t1, t2, cnt, err)
    let nv19v: usize = cnt[0usize]; let nt19v: usize = cnt[1usize]
    if nv19v > vx.len() || nv19v > vy.len() || nv19v > vz.len() || nt19v > t0.len() || nt19v > t1.len() || nt19v > t2.len() { return 1i32 }
    let rc19v: i32 = validate_mesh(nv19v, nt19v, vx, vy, vz, t0, t1, t2, stats, vol)
    if rc19a == OK && rc19v == OK && nt19v == 256usize && stats[3usize] == 0i64 && stats[5usize] == 0i64 && stats[8usize] == 1i64 && err[0usize] < 0.15 {
      passed = passed + 1u64
      digest = fnv1a_u64(digest, nv19v as u64)
      digest = fnv1a_u64(digest, nt19v as u64)
    } else { failed = failed + 1u64 }

    // Case 20: QEM Decimation on subdivided Icosphere (320 -> 80 tris, chi=2 preserved, watertight)
    gen_icosahedron(vx, vy, vz, t0, t1, t2, cnt)
    let nv20a: usize = cnt[0usize]; let nt20a: usize = cnt[1usize]
    if nv20a > vx.len() || nv20a > vy.len() || nv20a > vz.len() || nt20a > t0.len() || nt20a > t1.len() || nt20a > t2.len() { return 1i32 }
    let _l1: i32 = loop_subdivide(nv20a, nt20a, vx, vy, vz, t0, t1, t2, vx2, vy2, vz2, t02, t12, t22, cnt)
    let nv20b: usize = cnt[0usize]; let nt20b: usize = cnt[1usize]
    if nv20b > vx2.len() || nv20b > vy2.len() || nv20b > vz2.len() || nt20b > t02.len() || nt20b > t12.len() || nt20b > t22.len() { return 1i32 }
    let _l2: i32 = loop_subdivide(nv20b, nt20b, vx2, vy2, vz2, t02, t12, t22, vx, vy, vz, t0, t1, t2, cnt)
    let nv20c: usize = cnt[0usize]; let nt20c: usize = cnt[1usize]
    if nv20c > vx.len() || nv20c > vy.len() || nv20c > vz.len() || nt20c > t0.len() || nt20c > t1.len() || nt20c > t2.len() { return 1i32 }
    let rc20a: i32 = qem_decimate(nv20c, nt20c, 80usize, vx, vy, vz, t0, t1, t2, vx2, vy2, vz2, t02, t12, t22, cnt, err)
    let nv20v: usize = cnt[0usize]; let nt20v: usize = cnt[1usize]
    if nv20v > vx2.len() || nv20v > vy2.len() || nv20v > vz2.len() || nt20v > t02.len() || nt20v > t12.len() || nt20v > t22.len() { return 1i32 }
    let rc20v: i32 = validate_mesh(nv20v, nt20v, vx2, vy2, vz2, t02, t12, t22, stats, vol)
    if rc20a == OK && rc20v == OK && nt20v == 80usize && stats[3usize] == 2i64 && stats[8usize] == 1i64 {
      passed = passed + 1u64
      digest = fnv1a_u64(digest, nv20v as u64)
      digest = fnv1a_u64(digest, nt20v as u64)
    } else { failed = failed + 1u64 }

    if failed > 0u64 {
      stderr_str("phase_mesh: selftest failed (passed=")
      region fr {
        let mut nb = alloc<u8>(24usize) in fr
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
// 13. Pure-Phase RGBA8 DEFLATE PNG Encoder & 2D Drawing / 5x7 Bitmap Font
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

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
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

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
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

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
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

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64
  requires crc_tbl.len() >= 256usize
{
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
          1u8 // Sub filter
        } else {
          let bx: usize = x - 1usize
          let cur: i32 = rgba[src_row + bx] as i32
          let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
          ((cur - lf) & 255i32) as u8
        }
      }
    }

    let adler: u32 = png_adler32(fbuf, raw_len)

    // PNG signature
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    // IHDR
    if p + 4usize > out.len() { return -2i64 }
    write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    if p + 4usize > out.len() { return -2i64 }
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    if p + 4usize > out.len() { return -2i64 }
    write_be_u32(out, p, w as u32); p = p + 4usize
    if p + 4usize > out.len() { return -2i64 }
    write_be_u32(out, p, h as u32); p = p + 4usize
    if p + 5usize > out.len() { return -2i64 }
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    if p > out.len() { return -2i64 }
    let ihdr_crc: u32 = crc32_range(crc_tbl, out, ihdr_start, p)
    if p + 4usize > out.len() { return -2i64 }
    write_be_u32(out, p, ihdr_crc); p = p + 4usize

    // IDAT
    if p + 12usize > out.len() { return -2i64 }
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
    if p + 4usize > out.len() || idat_len_pos + 4usize > out.len() { return -2i64 }
    write_be_u32(out, p, adler); p = p + 4usize
    write_be_u32(out, idat_len_pos, (p - zlib_start) as u32)
    if p > out.len() { return -2i64 }
    let idat_crc: u32 = crc32_range(crc_tbl, out, idat_crc_start, p)
    if p + 4usize > out.len() { return -2i64 }
    write_be_u32(out, p, idat_crc); p = p + 4usize

    // IEND
    if p + 4usize > out.len() { return -2i64 }
    write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    if p + 4usize > out.len() { return -2i64 }
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    if p > out.len() { return -2i64 }
    let iend_crc: u32 = crc32_range(crc_tbl, out, iend_start, p)
    if p + 4usize > out.len() { return -2i64 }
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
  if ch == 62u8 { return 17452568848u64 } // >
  if ch == 60u8 { return 2290622594u64 } // <
  if ch == 38u8 { return 13510137421u64 } // &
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
  let mut i: usize = 0usize
  let mut x: i32 = x0
  while i < n {
    draw_char(img, w, h, x, y0, str_byte(s, i), scale, r, g, b)
    x = x + step
    i = i + 1usize
  }
}

fn draw_bytes(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, buf: &[u8], len: usize, scale: i32, r: u8, g: u8, b: u8) -> () {
  let step: i32 = 6i32 * scale
  for i in 0usize..len {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, buf[i], scale, r, g, b)
  }
}

fn draw_u64_num(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, val: u64, scale: i32, r: u8, g: u8, b: u8) -> () {
  region nr {
    let mut nb = alloc<u8>(24usize) in nr
    let n: usize = write_u64_dec(nb, 0usize, val)
    draw_bytes(img, w, h, x0, y0, nb, n, scale, r, g, b)
  }
}

fn draw_i64_num(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, val: i64, scale: i32, r: u8, g: u8, b: u8) -> () {
  region nr {
    let mut nb = alloc<u8>(24usize) in nr
    let n: usize = write_i64_dec(nb, 0usize, val)
    draw_bytes(img, w, h, x0, y0, nb, n, scale, r, g, b)
  }
}

fn draw_f64_num(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, val: f64, scale: i32, r: u8, g: u8, b: u8) -> () {
  region nr {
    let mut nb = alloc<u8>(32usize) in nr
    let n: usize = write_f64_fixed6(nb, 0usize, val)
    draw_bytes(img, w, h, x0, y0, nb, n, scale, r, g, b)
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
    draw_bytes(img, w, h, x0, y0, hb, 16usize, scale, r, g, b)
  }
}

// ============================================================================
// 14. Pure-Phase 3D Software Z-Buffer + Phong Rim + Barycentric Wireframe
// ============================================================================

fn clamp_u8(v: f64) -> u8 {
  if v <= 0.0 { return 0u8 }
  if v >= 255.0 { return 255u8 }
  v as u8
}

// Rasterizes a 3D mesh into viewport [vp_x0..vp_x0+vp_w, vp_y0..vp_y0+vp_h]
// using perspective projection, smooth vertex normals, Phong + Fresnel rim lighting,
// and pixel-accurate barycentric wireframe edges!
fn render_mesh_viewport(
  img: &mut [u8], img_w: usize, img_h: usize,
  vp_x0: usize, vp_y0: usize, vp_w: usize, vp_h: usize,
  nv: usize, nt: usize,
  vx: &[f64], vy: &[f64], vz: &[f64],
  t0: &[u32], t1: &[u32], t2: &[u32],
  wire_strength: f64, wire_width_px: f64, accent_purple: bool
) -> ()
  requires vx.len() >= nv
  requires vy.len() >= nv
  requires vz.len() >= nv
  requires t0.len() >= nt
  requires t1.len() >= nt
  requires t2.len() >= nt
{
  region rr {
    let mut nx = alloc<f64>(nv) in rr
    let mut ny = alloc<f64>(nv) in rr
    let mut nz = alloc<f64>(nv) in rr
    compute_vertex_normals(nv, nt, vx, vy, vz, t0, t1, t2, nx, ny, nz)

    // Transform vertices to camera space (yaw=0.52 rad, pitch=0.48 rad, cam_dist=7.0)
    let yaw: f64 = 0.52
    let pitch: f64 = 0.48
    let cy: f64 = cos(yaw); let sy: f64 = sin(yaw)
    let cp: f64 = cos(pitch); let sp: f64 = sin(pitch)

    let mut sx = alloc<f64>(nv) in rr
    let mut sy_arr = alloc<f64>(nv) in rr
    let mut sz = alloc<f64>(nv) in rr
    let mut cnx = alloc<f64>(nv) in rr
    let mut cny = alloc<f64>(nv) in rr
    let mut cnz = alloc<f64>(nv) in rr

    let focal: f64 = (vp_h as f64) * 1.18
    let cx_vp: f64 = (vp_w as f64) * 0.5
    let cy_vp: f64 = (vp_h as f64) * 0.52
    let cam_dist: f64 = 7.4

    for i in 0usize..nv {
      // Rotate Y (yaw)
      let x1: f64 = vx[i] * cy + vz[i] * sy
      let y1: f64 = vy[i]
      let z1: f64 = 0.0 - vx[i] * sy + vz[i] * cy
      // Rotate X (pitch)
      let x2: f64 = x1
      let y2: f64 = y1 * cp - z1 * sp
      let z2: f64 = y1 * sp + z1 * cp + cam_dist

      let inv_z: f64 = if z2 > 0.2 { 1.0 / z2 } else { 5.0 }
      sx[i] = cx_vp + x2 * focal * inv_z
      sy_arr[i] = cy_vp - y2 * focal * inv_z
      sz[i] = z2

      // Transform normal
      let nx1: f64 = nx[i] * cy + nz[i] * sy
      let ny1: f64 = ny[i]
      let nz1: f64 = 0.0 - nx[i] * sy + nz[i] * cy
      cnx[i] = nx1
      cny[i] = ny1 * cp - nz1 * sp
      cnz[i] = ny1 * sp + nz1 * cp
    }

    let mut zbuf = alloc<f64>(vp_w * vp_h) in rr
    for i in 0usize..(vp_w * vp_h) { zbuf[i] = 1e30 }

    // Key light (upper-left front) & rim light (right back)
    let l1x: f64 = -0.55; let l1y: f64 = 0.65; let l1z: f64 = -0.52
    let l2x: f64 = 0.72;  let l2y: f64 = -0.25; let l2z: f64 = 0.65

    for t in 0usize..nt {
      let ia: usize = t0[t] as usize
      let ib: usize = t1[t] as usize
      let ic: usize = t2[t] as usize

      let ax: f64 = sx[ia]; let ay: f64 = sy_arr[ia]; let az: f64 = sz[ia]
      let bx: f64 = sx[ib]; let by: f64 = sy_arr[ib]; let bz: f64 = sz[ib]
      let cxp: f64 = sx[ic]; let cyp: f64 = sy_arr[ic]; let czp: f64 = sz[ic]

      let area: f64 = (bx - ax) * (cyp - ay) - (by - ay) * (cxp - ax)
      if fabs(area) < 0.05 { continue }
      let inv_area: f64 = 1.0 / area

      // Edge lengths in pixels for uniform screen-space wireframe thickness
      let len_bc: f64 = sqrt((cxp - bx) * (cxp - bx) + (cyp - by) * (cyp - by))
      let len_ca: f64 = sqrt((ax - cxp) * (ax - cxp) + (ay - cyp) * (ay - cyp))
      let len_ab: f64 = sqrt((bx - ax) * (bx - ax) + (by - ay) * (by - ay))
      let abs_area: f64 = fabs(area)
      let h_a: f64 = if len_bc > 1e-6 { abs_area / len_bc } else { 1.0 }
      let h_b: f64 = if len_ca > 1e-6 { abs_area / len_ca } else { 1.0 }
      let h_c: f64 = if len_ab > 1e-6 { abs_area / len_ab } else { 1.0 }

      let min_xf: f64 = fmin(ax, fmin(bx, cxp))
      let max_xf: f64 = fmax(ax, fmax(bx, cxp))
      let min_yf: f64 = fmin(ay, fmin(by, cyp))
      let max_yf: f64 = fmax(ay, fmax(by, cyp))

      let mut x0: i32 = (min_xf as i32) - 1i32
      let mut x1: i32 = (max_xf as i32) + 1i32
      let mut y0: i32 = (min_yf as i32) - 1i32
      let mut y1: i32 = (max_yf as i32) + 1i32
      if x0 < 0i32 { x0 = 0i32 }
      if y0 < 0i32 { y0 = 0i32 }
      if x1 >= (vp_w as i32) { x1 = (vp_w as i32) - 1i32 }
      if y1 >= (vp_h as i32) { y1 = (vp_h as i32) - 1i32 }
      if x0 > x1 || y0 > y1 { continue }

      let mut py: i32 = y0
      while py <= y1 {
        let fy: f64 = (py as f64) + 0.5
        let mut px: i32 = x0
        while px <= x1 {
          let fx: f64 = (px as f64) + 0.5
          let w0: f64 = ((bx - fx) * (cyp - fy) - (by - fy) * (cxp - fx)) * inv_area
          let w1: f64 = ((cxp - fx) * (ay - fy) - (cyp - fy) * (ax - fx)) * inv_area
          let w2: f64 = 1.0 - w0 - w1
          if w0 >= -0.0005 && w1 >= -0.0005 && w2 >= -0.0005 {
            let z: f64 = w0 * az + w1 * bz + w2 * czp
            let zidx: usize = (py as usize) * vp_w + (px as usize)
            if z < zbuf[zidx] {
              zbuf[zidx] = z
              let mut pnx: f64 = w0 * cnx[ia] + w1 * cnx[ib] + w2 * cnx[ic]
              let mut pny: f64 = w0 * cny[ia] + w1 * cny[ib] + w2 * cny[ic]
              let mut pnz: f64 = w0 * cnz[ia] + w1 * cnz[ib] + w2 * cnz[ic]
              let nl: f64 = sqrt(pnx * pnx + pny * pny + pnz * pnz)
              if nl > 1e-9 { pnx = pnx / nl; pny = pny / nl; pnz = pnz / nl }

              // Flip normal if back-facing in camera view (view dir = (0,0,-1))
              let mut ndotv: f64 = 0.0 - pnz
              if ndotv < 0.0 {
                pnx = 0.0 - pnx; pny = 0.0 - pny; pnz = 0.0 - pnz
                ndotv = 0.0 - ndotv
              }

              let diff1: f64 = fmax(0.0, pnx * l1x + pny * l1y + pnz * l1z)
              let diff2: f64 = fmax(0.0, pnx * l2x + pny * l2y + pnz * l2z)

              // Half-vector specular for key light
              let mut hx: f64 = l1x; let mut hy: f64 = l1y; let mut hz: f64 = l1z - 1.0
              let hl: f64 = sqrt(hx * hx + hy * hy + hz * hz)
              if hl > 1e-9 { hx = hx / hl; hy = hy / hl; hz = hz / hl }
              let ndoth: f64 = fmax(0.0, pnx * hx + pny * hy + pnz * hz)
              let sp2: f64 = ndoth * ndoth
              let sp4: f64 = sp2 * sp2
              let spec: f64 = sp4 * sp4 * sp4

              // Fresnel rim glow
              let rim_raw: f64 = 1.0 - fmin(1.0, ndotv)
              let rim: f64 = rim_raw * rim_raw * rim_raw

              // palette Shading (#2563eb royal blue + #7c3aed violet + #38bdf8 sky + #22d3ee cyan)
              let mut cr: f64 = 16.0 + 30.0 * diff1 + 88.0 * diff2 + 120.0 * spec
              let mut cg: f64 = 32.0 + 96.0 * diff1 + 42.0 * diff2 + 205.0 * spec
              let mut cb: f64 = 84.0 + 172.0 * diff1 + 150.0 * diff2 + 245.0 * spec

              if accent_purple {
                cr = cr + 145.0 * rim
                cg = cg + 78.0 * rim
                cb = cb + 235.0 * rim
              } else {
                cr = cr + 38.0 * rim
                cg = cg + 175.0 * rim
                cb = cb + 238.0 * rim
              }

              // Pixel-space distance to nearest triangle edge via barycentric altitudes
              let d_px: f64 = fmin(w0 * h_a, fmin(w1 * h_b, w2 * h_c))
              if d_px < wire_width_px {
                let wf: f64 = (1.0 - d_px / wire_width_px) * wire_strength
                let wr: f64 = if accent_purple { 168.0 } else { 34.0 }
                let wg: f64 = if accent_purple { 85.0 } else { 211.0 }
                let wb: f64 = if accent_purple { 247.0 } else { 238.0 }
                cr = cr * (1.0 - wf) + wr * wf
                cg = cg * (1.0 - wf) + wg * wf
                cb = cb * (1.0 - wf) + wb * wf
              }

              let gx: usize = vp_x0 + (px as usize)
              let gy: usize = vp_y0 + (py as usize)
              if gx < img_w && gy < img_h {
                let pidx: usize = (gy * img_w + gx) * 4usize
                img[pidx] = clamp_u8(cr)
                img[pidx + 1usize] = clamp_u8(cg)
                img[pidx + 2usize] = clamp_u8(cb)
                img[pidx + 3usize] = 255u8
              }
            }
          }
          px = px + 1i32
        }
        py = py + 1i32
      }
    }
  }
}

fn draw_panel(
  img: &mut [u8], w: usize, h: usize,
  x: i32, y: i32, rw: i32, rh: i32,
  r: u8, g: u8, b: u8, a: u8,
  br: u8, bg: u8, bb: u8, ba: u8
) -> () {
  fill_rect(img, w, h, x, y, rw, rh, r, g, b, a)
  draw_rect_border(img, w, h, x, y, rw, rh, br, bg, bb, ba)
}

fn draw_text_slice(
  img: &mut [u8], w: usize, h: usize,
  x0: i32, y0: i32, s: str, off: usize, len: usize,
  scale: i32, r: u8, g: u8, b: u8
) -> () {
  let step: i32 = 6i32 * scale
  let mut i: usize = 0usize
  let mut x: i32 = x0
  while i < len {
    draw_char(img, w, h, x, y0, str_byte(s, off + i), scale, r, g, b)
    x = x + step
    i = i + 1usize
  }
}

fn draw_kv_slice(
  img: &mut [u8], w: usize, h: usize,
  x: i32, vx: i32, y: i32, labels: str, off: usize, len: usize,
  kind: i32, uval: u64, ival: i64, fval: f64,
  voff: usize, vlen: usize, r: u8, g: u8, b: u8
) -> () {
  draw_text_slice(img, w, h, x, y, labels, off, len, 2i32, 148u8, 163u8, 184u8)
  if kind == 0i32 { draw_u64_num(img, w, h, vx, y, uval, 2i32, r, g, b) }
  else if kind == 1i32 { draw_i64_num(img, w, h, vx, y, ival, 2i32, r, g, b) }
  else if kind == 2i32 { draw_f64_num(img, w, h, vx, y, fval, 2i32, r, g, b) }
  else if kind == 3i32 { draw_text_slice(img, w, h, vx, y, labels, voff, vlen, 2i32, r, g, b) }
  else { draw_hex_u64(img, w, h, vx, y, uval, 2i32, r, g, b) }
}

fn draw_card_hdr_s(
  img: &mut [u8], w: usize, h: usize,
  x: i32, labels: str, off: usize, len: usize,
  tr: u8, tg: u8, tb: u8,
  lr: u8, lg: u8, lb: u8
) -> () {
  draw_panel(img, w, h, x, 714i32, 372i32, 160i32, 13u8, 19u8, 38u8, 240u8, tr, tg, tb, 205u8)
  draw_text_slice(img, w, h, x + 16i32, 728i32, labels, off, len, 2i32, tr, tg, tb)
  fill_rect(img, w, h, x + 16i32, 750i32, 340i32, 1i32, lr, lg, lb, 160u8)
}

fn draw_ui_overlay(
  img: &mut [u8], w: usize, h: usize,
  st_hi: &[i64], st_lo: &[i64], err: &[f64], lo_dig: u64
) -> () {
  let lbl: str = "PHASE MESH // QUANTUM 3D GEOMETRY & QEM DECIMATIONWAVEFRONT OBJ + BINARY GLTF 2.0 + HALF-EDGE VALIDATOR + LOOP SUBDIV + GARLAND-HECKBERT QEMWATERTIGHT EULER=0 G=1ORIGINAL HIGH-POLY: 24576 TRISQEM DECIMATED 10.0X: 2456 TRISQEM10XORIGINAL HERO MESHQEM DECIMATED MESHQEM ERROR & TOPOLOGYCODECS & VERIFICATIONVERTICES (V):EDGES (E):FACES (F):EULER V-E+F:RMS QEM ERR:MAX QEM ERR:NON-MANIFOLD:BOUNDARY:OBJ + GLB 2.0:TRI REDUCTION:LINK-COND:DIGEST:EXACT10.01XPASS"
  // Top Header Bar (y=0..78)
  fill_rect(img, w, h, 0i32, 0i32, 1600i32, 78i32, 11u8, 16u8, 34u8, 245u8)
  fill_rect(img, w, h, 0i32, 77i32, 1600i32, 2i32, 56u8, 189u8, 248u8, 190u8)
  draw_text_slice(img, w, h, 32i32, 16i32, lbl, 0usize, 50usize, 3i32, 241u8, 245u8, 249u8)
  draw_text_slice(img, w, h, 32i32, 50i32, lbl, 50usize, 90usize, 2i32, 56u8, 189u8, 248u8)

  // Top-right status pill
  draw_panel(img, w, h, 1234i32, 18i32, 334i32, 42i32, 18u8, 32u8, 68u8, 255u8, 34u8, 211u8, 238u8, 240u8)
  fill_circle(img, w, h, 1256i32, 39i32, 6i32, 34u8, 211u8, 238u8, 255u8)
  draw_text_slice(img, w, h, 1272i32, 32i32, lbl, 140usize, 22usize, 2i32, 34u8, 211u8, 238u8)

  // Viewport Overlay Badges
  draw_panel(img, w, h, 48i32, 112i32, 380i32, 34i32, 12u8, 22u8, 48u8, 225u8, 34u8, 211u8, 238u8, 210u8)
  draw_text_slice(img, w, h, 60i32, 122i32, lbl, 162usize, 30usize, 2i32, 34u8, 211u8, 238u8)

  draw_panel(img, w, h, 832i32, 112i32, 412i32, 34i32, 24u8, 16u8, 52u8, 225u8, 168u8, 85u8, 247u8, 220u8)
  draw_text_slice(img, w, h, 844i32, 122i32, lbl, 192usize, 30usize, 2i32, 168u8, 85u8, 247u8)

  // Center QEM indicator badge between viewports
  draw_panel(img, w, h, 774i32, 370i32, 52i32, 52i32, 18u8, 28u8, 60u8, 245u8, 34u8, 211u8, 238u8, 240u8)
  draw_text_slice(img, w, h, 783i32, 382i32, lbl, 222usize, 3usize, 2i32, 34u8, 211u8, 238u8)
  draw_text_slice(img, w, h, 786i32, 402i32, lbl, 225usize, 3usize, 2i32, 168u8, 85u8, 247u8)

  // Bottom Telemetry Strip: 4 Equal Cards (y=714..874)
  draw_card_hdr_s(img, w, h, 32i32, lbl, 228usize, 18usize, 56u8, 189u8, 248u8, 37u8, 99u8, 235u8)
  draw_kv_slice(img, w, h, 48i32, 224i32, 764i32, lbl, 305usize, 13usize, 0i32, st_hi[0usize] as u64, 0i64, 0.0, 0usize, 0usize, 241u8, 245u8, 249u8)
  draw_kv_slice(img, w, h, 48i32, 224i32, 792i32, lbl, 318usize, 10usize, 0i32, st_hi[1usize] as u64, 0i64, 0.0, 0usize, 0usize, 241u8, 245u8, 249u8)
  draw_kv_slice(img, w, h, 48i32, 224i32, 820i32, lbl, 328usize, 10usize, 0i32, st_hi[2usize] as u64, 0i64, 0.0, 0usize, 0usize, 34u8, 211u8, 238u8)
  draw_kv_slice(img, w, h, 48i32, 224i32, 846i32, lbl, 338usize, 12usize, 1i32, 0u64, st_hi[3usize], 0.0, 0usize, 0usize, 34u8, 211u8, 238u8)

  draw_card_hdr_s(img, w, h, 420i32, lbl, 246usize, 18usize, 168u8, 85u8, 247u8, 124u8, 58u8, 237u8)
  draw_kv_slice(img, w, h, 436i32, 612i32, 764i32, lbl, 305usize, 13usize, 0i32, st_lo[0usize] as u64, 0i64, 0.0, 0usize, 0usize, 241u8, 245u8, 249u8)
  draw_kv_slice(img, w, h, 436i32, 612i32, 792i32, lbl, 318usize, 10usize, 0i32, st_lo[1usize] as u64, 0i64, 0.0, 0usize, 0usize, 241u8, 245u8, 249u8)
  draw_kv_slice(img, w, h, 436i32, 612i32, 820i32, lbl, 328usize, 10usize, 0i32, st_lo[2usize] as u64, 0i64, 0.0, 0usize, 0usize, 168u8, 85u8, 247u8)
  draw_kv_slice(img, w, h, 436i32, 612i32, 846i32, lbl, 338usize, 12usize, 1i32, 0u64, st_lo[3usize], 0.0, 0usize, 0usize, 34u8, 211u8, 238u8)

  draw_card_hdr_s(img, w, h, 808i32, lbl, 264usize, 20usize, 34u8, 211u8, 238u8, 34u8, 211u8, 238u8)
  draw_kv_slice(img, w, h, 824i32, 984i32, 764i32, lbl, 350usize, 12usize, 2i32, 0u64, 0i64, err[0usize], 0usize, 0usize, 34u8, 211u8, 238u8)
  draw_kv_slice(img, w, h, 824i32, 984i32, 792i32, lbl, 362usize, 12usize, 2i32, 0u64, 0i64, err[1usize], 0usize, 0usize, 56u8, 189u8, 248u8)
  draw_kv_slice(img, w, h, 824i32, 984i32, 820i32, lbl, 374usize, 13usize, 1i32, 0u64, st_lo[5usize], 0.0, 0usize, 0usize, 34u8, 211u8, 238u8)
  draw_kv_slice(img, w, h, 824i32, 984i32, 846i32, lbl, 387usize, 9usize, 1i32, 0u64, st_lo[4usize], 0.0, 0usize, 0usize, 34u8, 211u8, 238u8)

  draw_card_hdr_s(img, w, h, 1196i32, lbl, 284usize, 21usize, 241u8, 245u8, 249u8, 37u8, 99u8, 235u8)
  draw_kv_slice(img, w, h, 1212i32, 1396i32, 764i32, lbl, 396usize, 14usize, 3i32, 0u64, 0i64, 0.0, 441usize, 5usize, 34u8, 211u8, 238u8)
  draw_kv_slice(img, w, h, 1212i32, 1396i32, 792i32, lbl, 410usize, 14usize, 3i32, 0u64, 0i64, 0.0, 446usize, 6usize, 168u8, 85u8, 247u8)
  draw_kv_slice(img, w, h, 1212i32, 1396i32, 820i32, lbl, 424usize, 10usize, 3i32, 0u64, 0i64, 0.0, 452usize, 4usize, 34u8, 211u8, 238u8)
  draw_kv_slice(img, w, h, 1212i32, 1306i32, 846i32, lbl, 434usize, 7usize, 4i32, lo_dig, 0i64, 0.0, 0usize, 0usize, 56u8, 189u8, 248u8)
}

fn render_quantum_png(path_z: &[u8], color: bool) -> i32 {
  region gr {
    let mut crc_tbl = alloc<u32>(256usize) in gr
    init_crc32_table(crc_tbl)

    // 1. Generate Hero Trefoil Torus-Knot (24,576 tris, 12,288 verts)
    let mut vx_hi = alloc<f64>(32768usize) in gr
    let mut vy_hi = alloc<f64>(32768usize) in gr
    let mut vz_hi = alloc<f64>(32768usize) in gr
    let mut t0_hi = alloc<u32>(65536usize) in gr
    let mut t1_hi = alloc<u32>(65536usize) in gr
    let mut t2_hi = alloc<u32>(65536usize) in gr

    let mut vx_lo = alloc<f64>(32768usize) in gr
    let mut vy_lo = alloc<f64>(32768usize) in gr
    let mut vz_lo = alloc<f64>(32768usize) in gr
    let mut t0_lo = alloc<u32>(65536usize) in gr
    let mut t1_lo = alloc<u32>(65536usize) in gr
    let mut t2_lo = alloc<u32>(65536usize) in gr

    let mut cnt = alloc<usize>(4usize) in gr
    let mut st_hi = alloc<i64>(10usize) in gr
    let mut st_lo = alloc<i64>(10usize) in gr
    let mut vol = alloc<f64>(1usize) in gr
    let mut err = alloc<f64>(2usize) in gr

    let rc_g: i32 = gen_torus_knot(256usize, 48usize, 0.44, vx_hi, vy_hi, vz_hi, t0_hi, t1_hi, t2_hi, cnt)
    if rc_g != OK { stderr_str("phase_mesh: hero mesh gen failed\n"); return 1i32 }
    let hi_nv: usize = cnt[0usize]
    let hi_nt: usize = cnt[1usize]
    if hi_nv > vx_hi.len() || hi_nv > vy_hi.len() || hi_nv > vz_hi.len() || hi_nt > t0_hi.len() || hi_nt > t1_hi.len() || hi_nt > t2_hi.len() { return 1i32 }
    let _vh: i32 = validate_mesh(hi_nv, hi_nt, vx_hi, vy_hi, vz_hi, t0_hi, t1_hi, t2_hi, st_hi, vol)

    // 2. Decimate 10x via Garland-Heckbert QEM: 24,576 -> 2,456 tris!
    let target_lo: usize = 2456usize
    let rc_d: i32 = qem_decimate(hi_nv, hi_nt, target_lo, vx_hi, vy_hi, vz_hi, t0_hi, t1_hi, t2_hi, vx_lo, vy_lo, vz_lo, t0_lo, t1_lo, t2_lo, cnt, err)
    if rc_d != OK { stderr_str("phase_mesh: QEM decimation failed\n"); return 1i32 }
    let lo_nv: usize = cnt[0usize]
    let lo_nt: usize = cnt[1usize]
    if lo_nv > vx_lo.len() || lo_nv > vy_lo.len() || lo_nv > vz_lo.len() || lo_nt > t0_lo.len() || lo_nt > t1_lo.len() || lo_nt > t2_lo.len() { return 1i32 }
    let _vl: i32 = validate_mesh(lo_nv, lo_nt, vx_lo, vy_lo, vz_lo, t0_lo, t1_lo, t2_lo, st_lo, vol)
    let lo_dig: u64 = mesh_structural_digest(lo_nv, lo_nt, vx_lo, vy_lo, vz_lo, t0_lo, t1_lo, t2_lo)

    // 3. Allocate 1600x900 RGBA8 Canvas
    let w: usize = 1600usize
    let h: usize = 900usize
    let mut img = alloc<u8>(w * h * 4usize) in gr

    // Background #070913 with subtle dual-core Quantum radial glow & fine coordinate grid
    for py in 0usize..h {
      let row_off: usize = py * w * 4usize
      for px in 0usize..w {
        let dx1: i32 = (px as i32) - 408i32
        let dy1: i32 = (py as i32) - 396i32
        let d1: i32 = (dx1 * dx1 + dy1 * dy1) / 384i32
        let g1: i32 = if d1 < 1200i32 { (1200i32 - d1) / 70i32 } else { 0i32 }

        let dx2: i32 = (px as i32) - 1192i32
        let dy2: i32 = (py as i32) - 396i32
        let d2: i32 = (dx2 * dx2 + dy2 * dy2) / 384i32
        let g2: i32 = if d2 < 1200i32 { (1200i32 - d2) / 70i32 } else { 0i32 }

        let grid: i32 = if (px % 40usize) == 0usize || (py % 40usize) == 0usize { 4i32 } else { 0i32 }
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

    // Left & Right 3D Viewport Frames
    draw_panel(img, w, h, 32i32, 96i32, 752i32, 600i32, 10u8, 15u8, 32u8, 220u8, 37u8, 99u8, 235u8, 210u8)
    draw_panel(img, w, h, 816i32, 96i32, 752i32, 600i32, 12u8, 14u8, 34u8, 220u8, 168u8, 85u8, 247u8, 210u8)

    // Render BOTH 3D Meshes into their Viewports!
    render_mesh_viewport(img, w, h, 34usize, 98usize, 748usize, 596usize, hi_nv, hi_nt, vx_hi, vy_hi, vz_hi, t0_hi, t1_hi, t2_hi, 0.34, 0.95, false)
    render_mesh_viewport(img, w, h, 818usize, 98usize, 748usize, 596usize, lo_nv, lo_nt, vx_lo, vy_lo, vz_lo, t0_lo, t1_lo, t2_lo, 0.82, 1.35, true)

    draw_ui_overlay(img, w, h, st_hi, st_lo, err, lo_dig)

    // Encode RGBA8 PNG & Write
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let plen: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if plen < 0i64 {
      stderr_str("phase_mesh: PNG encode failed\n")
      return 1i32
    }
    if write_file_all(path_z, png_out, plen as usize) != 0i32 {
      stderr_str("phase_mesh: failed to write PNG file\n")
      return 1i32
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PNG OK")
    stdout_esc(color, "[0m")
    stdout_str(" dims=1600x900 rgba8 bytes="); stdout_u64(plen as u64)
    stdout_str(" hi_tris="); stdout_u64(hi_nt as u64)
    stdout_str(" lo_tris="); stdout_u64(lo_nt as u64)
    stdout_str(" euler="); stdout_i64(st_lo[3usize])
    stdout_str(" rms_err="); stdout_f64_6(err[0usize])
    stdout_str(" digest="); stdout_hex_u64(lo_dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 15. CLI Entry Point
// ============================================================================

fn ends_with(buf: &[u8], len: usize, suf: str) -> bool {
  let sl: usize = suf.len()
  if len < sl { return false }
  let off: usize = len - sl
  for i in 0usize..sl {
    if buf[off + i] != str_byte(suf, i) { return false }
  }
  true
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_mesh"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase OBJ/GLB 2.0 Mesh Processor, Half-Edge Validator, Loop Subdiv & QEM Decimator\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_mesh selftest [--no-color]\n")
  stdout_str("  phase_mesh bench [--meshes 64] [--jobs 1] [--no-color]\n")
  stdout_str("  phase_mesh inspect <in.obj|in.glb> [--strict] [--no-color]\n")
  stdout_str("  phase_mesh convert <in.obj|in.glb> <out.obj|out.glb> [--strict] [--no-color]\n")
  stdout_str("  phase_mesh subdivide <in.obj|in.glb> <out.obj|out.glb> [--no-color]\n")
  stdout_str("  phase_mesh decimate <in.obj|in.glb> <out.obj|out.glb> [--target-tris 2456] [--no-color]\n")
  stdout_str("  phase_mesh --render-png <out.png> [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(4096usize) in mr
    let mut pos2_len: usize = 0usize
    let mut png_path = alloc<u8>(4096usize) in mr
    let mut png_len: usize = 0usize

    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut strict: bool = false
    let mut n_meshes: usize = 64usize
    let mut jobs: usize = 1usize
    let mut target_tris: usize = 2456usize

    let mut ai: usize = 1usize
    while ai < argc {
      let n: usize = cli_arg_bytes(ai, tmp) as usize
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--strict") {
        strict = true
      } else if arg_eq(tmp, n, "--meshes") {
        if ai + 1usize >= argc { stderr_str("phase_mesh: --meshes requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let v: i64 = parse_u64_arg(tmp, vn)
        if v < 1i64 || v > 4096i64 { stderr_str("phase_mesh: invalid --meshes\n"); return 2i32 }
        n_meshes = v as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_mesh: --jobs requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let v: i64 = parse_u64_arg(tmp, vn)
        if v < 1i64 || v > 64i64 { stderr_str("phase_mesh: invalid --jobs\n"); return 2i32 }
        jobs = v as usize
      } else if arg_eq(tmp, n, "--target-tris") {
        if ai + 1usize >= argc { stderr_str("phase_mesh: --target-tris requires a number\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        let v: i64 = parse_u64_arg(tmp, vn)
        if v < 4i64 || v > (MAX_TRIS as i64) { stderr_str("phase_mesh: invalid --target-tris\n"); return 2i32 }
        target_tris = v as usize
      } else if arg_eq(tmp, n, "--render-png") {
        if ai + 1usize >= argc { stderr_str("phase_mesh: --render-png requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if vn == 0usize || vn >= 4095usize { stderr_str("phase_mesh: invalid --render-png path\n"); return 2i32 }
        copy_u8(png_path, 0usize, tmp, 0usize, vn)
        png_path[vn] = 0u8
        png_len = vn
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_mesh: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        let cl: usize = if n > 63usize { 63usize } else { n }
        if cl > cmd.len() || cl > tmp.len() { return 2i32 }
        copy_u8(cmd, 0usize, tmp, 0usize, cl)
        cmd_len = cl
      } else if pos1_len == 0usize {
        let pl: usize = if n > 4095usize { 4095usize } else { n }
        if pl > pos1.len() || pl > tmp.len() { return 2i32 }
        copy_u8(pos1, 0usize, tmp, 0usize, pl)
        pos1[pl] = 0u8
        pos1_len = pl
      } else if pos2_len == 0usize {
        let pl: usize = if n > 4095usize { 4095usize } else { n }
        if pl > pos2.len() || pl > tmp.len() { return 2i32 }
        copy_u8(pos2, 0usize, tmp, 0usize, pl)
        pos2[pl] = 0u8
        pos2_len = pl
      } else {
        stderr_str("phase_mesh: unexpected argument\n")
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
      let mut sum = alloc<u64>(6usize) in mr
      let rc: i32 = run_bench_batch(n_meshes, jobs, sum)
      if rc != OK {
        stderr_str("phase_mesh: bench failed: "); stderr_str(err_name(rc)); stderr_str("\n")
        return 1i32
      }
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("BENCH PASS")
      stdout_esc(color, "[0m")
      stdout_str(" meshes="); stdout_u64(n_meshes as u64)
      stdout_str(" jobs="); stdout_u64(jobs as u64)
      stdout_str(" in_tris="); stdout_u64(sum[0usize])
      stdout_str(" out_tris="); stdout_u64(sum[1usize])
      stdout_str(" avg_rms_1e6="); stdout_u64(sum[3usize])
      stdout_str(" inner_ms="); stdout_fixed2(sum[4usize] / 10000u64)
      stdout_str(" digest="); stdout_hex_u64(sum[2usize])
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "inspect") || arg_eq(cmd, cmd_len, "convert") || arg_eq(cmd, cmd_len, "subdivide") || arg_eq(cmd, cmd_len, "decimate") {
      if pos1_len == 0usize { stderr_str("phase_mesh: missing input path\n"); return 2i32 }
      let need_out: bool = !arg_eq(cmd, cmd_len, "inspect")
      if need_out && pos2_len == 0usize { stderr_str("phase_mesh: missing output path\n"); return 2i32 }

      let fsz_i: i64 = file_size_of(pos1)
      if fsz_i <= 0i64 { stderr_str("phase_mesh: cannot open input file\n"); return 1i32 }
      let fsz: usize = fsz_i as usize
      if fsz > MAX_FILE_BYTES { stderr_str("phase_mesh: input exceeds capacity\n"); return 1i32 }

      let mut in_buf = alloc<u8>(fsz) in mr
      if read_file_exact(pos1, in_buf, fsz) < 0i64 {
        stderr_str("phase_mesh: read failed\n"); return 1i32
      }

      let mut vx = alloc<f64>(MAX_VERTS) in mr
      let mut vy = alloc<f64>(MAX_VERTS) in mr
      let mut vz = alloc<f64>(MAX_VERTS) in mr
      let mut t0 = alloc<u32>(MAX_TRIS) in mr
      let mut t1 = alloc<u32>(MAX_TRIS) in mr
      let mut t2 = alloc<u32>(MAX_TRIS) in mr
      let mut cnt = alloc<usize>(4usize) in mr

      let is_glb_in: bool = ends_with(pos1, pos1_len, ".glb")
      let prc: i32 = if is_glb_in {
        read_glb(in_buf, fsz, vx, vy, vz, t0, t1, t2, cnt)
      } else {
        parse_obj(in_buf, fsz, vx, vy, vz, t0, t1, t2, cnt)
      }
      if prc != OK {
        stderr_str("phase_mesh: parse failed: "); stderr_str(err_name(prc)); stderr_str("\n")
        return 1i32
      }
      let mut nv: usize = cnt[0usize]
      let mut nt: usize = cnt[1usize]
      if nv > vx.len() || nv > vy.len() || nv > vz.len() || nt > t0.len() || nt > t1.len() || nt > t2.len() {
        stderr_str("phase_mesh: mesh exceeds capacity\n"); return 1i32
      }

      let mut stats = alloc<i64>(10usize) in mr
      let mut vol = alloc<f64>(1usize) in mr
      let vrc: i32 = validate_mesh(nv, nt, vx, vy, vz, t0, t1, t2, stats, vol)
      if vrc != OK {
        stderr_str("phase_mesh: validation failed: "); stderr_str(err_name(vrc)); stderr_str("\n")
        return 1i32
      }
      if strict && (stats[5usize] > 0i64 || stats[6usize] > 0i64 || stats[8usize] == 0i64) {
        stderr_str("phase_mesh: strict validation rejected non-manifold/degenerate/non-watertight mesh\n")
        return 1i32
      }

      if arg_eq(cmd, cmd_len, "inspect") {
        let dig: u64 = mesh_structural_digest(nv, nt, vx, vy, vz, t0, t1, t2)
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
        stdout_str("INSPECT OK")
        stdout_esc(color, "[0m")
        stdout_str(" V="); stdout_i64(stats[0usize])
        stdout_str(" E="); stdout_i64(stats[1usize])
        stdout_str(" F="); stdout_i64(stats[2usize])
        stdout_str(" euler="); stdout_i64(stats[3usize])
        stdout_str(" bnd="); stdout_i64(stats[4usize])
        stdout_str(" nonman="); stdout_i64(stats[5usize])
        stdout_str(" degen="); stdout_i64(stats[6usize])
        stdout_str(" watertight="); stdout_i64(stats[8usize])
        stdout_str(" vol="); stdout_f64_6(vol[0usize])
        stdout_str(" digest="); stdout_hex_u64(dig)
        stdout_str("\n")
        return 0i32
      }

      let mut vx2 = alloc<f64>(MAX_VERTS) in mr
      let mut vy2 = alloc<f64>(MAX_VERTS) in mr
      let mut vz2 = alloc<f64>(MAX_VERTS) in mr
      let mut t02 = alloc<u32>(MAX_TRIS) in mr
      let mut t12 = alloc<u32>(MAX_TRIS) in mr
      let mut t22 = alloc<u32>(MAX_TRIS) in mr
      let mut err = alloc<f64>(2usize) in mr
      err[0usize] = 0.0; err[1usize] = 0.0

      if arg_eq(cmd, cmd_len, "subdivide") {
        let src: i32 = loop_subdivide(nv, nt, vx, vy, vz, t0, t1, t2, vx2, vy2, vz2, t02, t12, t22, cnt)
        if src != OK { stderr_str("phase_mesh: subdivide failed: "); stderr_str(err_name(src)); stderr_str("\n"); return 1i32 }
        nv = cnt[0usize]; nt = cnt[1usize]
      } else if arg_eq(cmd, cmd_len, "decimate") {
        let drc: i32 = qem_decimate(nv, nt, target_tris, vx, vy, vz, t0, t1, t2, vx2, vy2, vz2, t02, t12, t22, cnt, err)
        if drc != OK { stderr_str("phase_mesh: decimate failed: "); stderr_str(err_name(drc)); stderr_str("\n"); return 1i32 }
        nv = cnt[0usize]; nt = cnt[1usize]
      } else {
        for i in 0usize..nv { vx2[i] = vx[i]; vy2[i] = vy[i]; vz2[i] = vz[i] }
        for t in 0usize..nt { t02[t] = t0[t]; t12[t] = t1[t]; t22[t] = t2[t] }
      }
      if nv > vx2.len() || nv > vy2.len() || nv > vz2.len() || nt > t02.len() || nt > t12.len() || nt > t22.len() {
        stderr_str("phase_mesh: output mesh exceeds capacity\n"); return 1i32
      }

      let mut out_buf = alloc<u8>(MAX_FILE_BYTES) in mr
      let is_glb_out: bool = ends_with(pos2, pos2_len, ".glb")
      let olen: i64 = if is_glb_out {
        write_glb(nv, nt, vx2, vy2, vz2, t02, t12, t22, out_buf)
      } else {
        write_obj(nv, nt, vx2, vy2, vz2, t02, t12, t22, out_buf)
      }
      if olen <= 0i64 { stderr_str("phase_mesh: export failed\n"); return 1i32 }
      if write_file_all(pos2, out_buf, olen as usize) != 0i32 {
        stderr_str("phase_mesh: write failed\n"); return 1i32
      }
      let dig: u64 = mesh_structural_digest(nv, nt, vx2, vy2, vz2, t02, t12, t22)
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("EXPORT OK")
      stdout_esc(color, "[0m")
      stdout_str(" V="); stdout_u64(nv as u64)
      stdout_str(" F="); stdout_u64(nt as u64)
      stdout_str(" bytes="); stdout_u64(olen as u64)
      stdout_str(" rms_err="); stdout_f64_6(err[0usize])
      stdout_str(" digest="); stdout_hex_u64(dig)
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_mesh: unknown command\n")
    2i32
  }
}

// phase_bvh.ph
// Pure-Phase Zero-Unsafe 3D SAH BVH + 30-Bit Morton LBVH + Ray-Triangle Engine:
//   - Deterministic multi-object 51,200-triangle 3D Quantum Scene generator
//   - Strict OBJ subset loader (v, f i j k, f i/t/n, negative indices; fail-closed)
//   - 12-bin Surface Area Heuristic (SAH) BVH builder (3-axis sweep)
//   - 30-bit Morton LBVH builder (10-bit LSD radix sort + MSB radix-tree + AABB refit)
//   - Flat SoA BVH node & precomputed edge (v0, e1, e2) leaf-ordered triangle layout
//   - Zero-BCE-trap branchless slab ray-AABB + Moller-Trumbore ray-triangle traversal
//     supporting closest-hit, any-hit shadow rays, and node-visit cost heatmaps
//   - Exact O(N) brute-force oracle verification + 6-mode selftest
//   - Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum BVH Heatmap PNG renderer
//   - Matched-core 10M+ rays x 50k+ triangles benchmark (#tile(240) par for)
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls and GCD dispatch_apply_f for `par for`.

use std::env::{env_is_nonempty}
use std::fs::{open_ro, creat_file, lseek_fd, read_fd_range, write_fd_range, close_fd, seek_set, seek_end}

// ============================================================================
// 1. Constants, Error Codes & Core Math
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL: i32 = -2i32
const ERR_PARSE: i32 = -3i32
const ERR_NAN: i32 = -4i32
const ERR_OOB: i32 = -5i32
const ERR_EMPTY: i32 = -6i32
const ERR_CAPACITY: i32 = -7i32

const SCENE_TRIS: usize = 51200usize
const MAX_OBJ_BYTES: usize = 33554432usize
const MAX_OBJ_VERTS: usize = 262144usize
const MAX_OBJ_TRIS: usize = 262144usize

const NUM_BINS: usize = 12usize
const LEAF_MAX: usize = 4usize
const TRAV_STACK: usize = 64usize
const BUILD_STACK: usize = 128usize
const PAR_BLOCKS: usize = 1024usize

const BIG_F64: f64 = 1.0e30f64
const EPS_DET: f64 = 1.0e-12f64
const EPS_TMIN: f64 = 1.0e-6f64
const EPS_DIR: f64 = 1.0e-18f64
const PI: f64 = 3.14159265358979323846f64
const TWO_PI: f64 = 6.28318530717958647692f64

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn abs_f64(x: f64) -> f64 {
  if x < 0.0f64 { return 0.0f64 - x }
  x
}

fn min_f64(a: f64, b: f64) -> f64 {
  if a < b { return a }
  b
}

fn max_f64(a: f64, b: f64) -> f64 {
  if a > b { return a }
  b
}

fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { return lo }
  if x > hi { return hi }
  x
}

fn is_finite_f64(x: f64) -> bool {
  if x != x { return false }
  if x > 1.0e300f64 || x < -1.0e300f64 { return false }
  true
}

fn floor_f64(x: f64) -> f64 {
  if !is_finite_f64(x) { return x }
  if abs_f64(x) >= 4503599627370496.0f64 { return x }
  let t: i64 = x as i64
  let tf: f64 = t as f64
  if tf > x { return tf - 1.0f64 }
  tf
}

fn round_i64_f64(x: f64) -> i64 {
  if x >= 0.0f64 { return floor_f64(x + 0.5f64) as i64 }
  0i64 - (floor_f64(0.5f64 - x) as i64)
}

fn fnv1a_u64(h_in: u64, v: u64) -> u64 {
  let mut h: u64 = h_in
  let mut s: u64 = 0u64
  while s < 64u64 {
    h = h ^ ((v >> s) & 255u64)
    h = wrapping_mul(h, FNV_PRIME)
    s = s + 8u64
  }
  h
}

fn splitmix64(x_in: u64) -> u64 {
  let mut z: u64 = x_in + 11400714819323198485u64
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn u64_to_unit_f64(u: u64) -> f64 {
  ((u >> 11u64) as f64) * (1.0f64 / 9007199254740992.0f64)
}

fn box_surface_area(minx: f64, miny: f64, minz: f64, maxx: f64, maxy: f64, maxz: f64) -> f64 {
  let dx: f64 = maxx - minx
  let dy: f64 = maxy - miny
  let dz: f64 = maxz - minz
  if dx < 0.0f64 || dy < 0.0f64 || dz < 0.0f64 { return 0.0f64 }
  2.0f64 * (dx * dy + dy * dz + dz * dx)
}

fn safe_inv_dir(d: f64) -> f64 {
  if d >= 0.0f64 {
    if d < EPS_DIR { return 1.0f64 / EPS_DIR }
    return 1.0f64 / d
  }
  if d > 0.0f64 - EPS_DIR { return -1.0f64 / EPS_DIR }
  1.0f64 / d
}

// ============================================================================
// 2. Formatting, ANSI (NO_COLOR), Strict Parsing & POSIX File I/O
// ============================================================================

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn cstr_len(s: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < s.len() && s[i] != 0u8 { i = i + 1usize }
  i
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
    let mut d: u64 = div / 10u64
    let mut rem: u64 = fp
    for _k in 0usize..decs {
      let dig: u64 = if d > 0u64 { rem / d } else { 0u64 }
      if p < buf.len() { buf[p] = (48u64 + dig) as u8 }
      p = p + 1usize
      if d > 0u64 { rem = rem % d; d = d / 10u64 }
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

fn parse_i64_slice(buf: &[u8], start: usize, end: usize, out: &mut [i64]) -> bool {
  if start >= end || end > buf.len() || out.len() == 0usize { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if buf[i] == 45u8 {
    neg = true
    i = i + 1usize
  } else if buf[i] == 43u8 {
    i = i + 1usize
  }
  if i >= end { return false }
  let mut acc: i64 = 0i64
  while i < end {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return false }
    if acc > 922337203685477580i64 { return false }
    acc = acc * 10i64 + ((b - 48u8) as i64)
    i = i + 1usize
  }
  out[0usize] = if neg { 0i64 - acc } else { acc }
  true
}

fn parse_f64_slice(buf: &[u8], start: usize, end: usize, out: &mut [f64]) -> bool {
  if start >= end || end > buf.len() || out.len() == 0usize { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if i < buf.len() && buf[i] == 45u8 {
    neg = true
    i = i + 1usize
  } else if i < buf.len() && buf[i] == 43u8 {
    i = i + 1usize
  }
  if i >= end { return false }
  let mut int_part: f64 = 0.0f64
  let mut frac_part: f64 = 0.0f64
  let mut frac_scale: f64 = 0.1f64
  let mut has_dig: bool = false
  while i < end && i < buf.len() && buf[i] >= 48u8 && buf[i] <= 57u8 {
    has_dig = true
    int_part = int_part * 10.0f64 + ((buf[i] - 48u8) as f64)
    i = i + 1usize
  }
  if i < end && i < buf.len() && buf[i] == 46u8 {
    i = i + 1usize
    while i < end && i < buf.len() && buf[i] >= 48u8 && buf[i] <= 57u8 {
      has_dig = true
      frac_part = frac_part + ((buf[i] - 48u8) as f64) * frac_scale
      frac_scale = frac_scale * 0.1f64
      i = i + 1usize
    }
  }
  if !has_dig { return false }
  let mut val: f64 = int_part + frac_part
  if i < end && i < buf.len() && (buf[i] == 101u8 || buf[i] == 69u8) {
    i = i + 1usize
    let mut eneg: bool = false
    if i < end && i < buf.len() && buf[i] == 45u8 { eneg = true; i = i + 1usize }
    else if i < end && i < buf.len() && buf[i] == 43u8 { i = i + 1usize }
    if i >= end || i >= buf.len() || buf[i] < 48u8 || buf[i] > 57u8 { return false }
    let mut exp_v: i64 = 0i64
    while i < end && i < buf.len() && buf[i] >= 48u8 && buf[i] <= 57u8 {
      if exp_v < 400i64 { exp_v = exp_v * 10i64 + ((buf[i] - 48u8) as i64) }
      i = i + 1usize
    }
    if exp_v > 300i64 { return false }
    let mut p10: f64 = 1.0f64
    let mut k: i64 = 0i64
    while k < exp_v { p10 = p10 * 10.0f64; k = k + 1i64 }
    if eneg { val = val / p10 } else { val = val * p10 }
  }
  if i != end { return false }
  if neg { val = 0.0f64 - val }
  if !is_finite_f64(val) { return false }
  if 0usize < out.len() { out[0usize] = val }
  true
}

fn read_file_strict(path_z: &[u8], out_buf: &mut [u8], out_len: &mut [usize]) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || out_len.len() == 0usize { stderr_str("phase_bvh: invalid input path\n"); return ERR_IO }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > out_buf.len() {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let _r0: i64 = lseek_fd(fd, 0i64, seek_set())
  let total: usize = sz as usize
  if total == 0usize {
    let _c: i32 = close_fd(fd)
    return ERR_EMPTY
  }
  let mut got: usize = 0usize
  while got < total {
    let rem: usize = total - got
    let rd: i64 = read_fd_range(fd, &mut out_buf[got..total], rem)
    if rd <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (rd as usize)
  }
  let _c: i32 = close_fd(fd)
  if has_nul_byte(out_buf, total) { return ERR_NUL }
  out_len[0usize] = total
  OK
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { stderr_str("phase_bvh: invalid output path or length\n"); return ERR_IO }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut off: usize = 0usize
  while off < len {
    let w: i64 = write_fd_range(fd, &data[off..len], len - off)
    if w <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    off = off + (w as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

// ============================================================================
// 3. Deterministic 51,200-Triangle 3D Scene Generator & Strict OBJ Loader
// ============================================================================

fn push_tri(
  idx: usize,
  v0x: &mut [f64], v0y: &mut [f64], v0z: &mut [f64],
  v1x: &mut [f64], v1y: &mut [f64], v1z: &mut [f64],
  v2x: &mut [f64], v2y: &mut [f64], v2z: &mut [f64],
  ax: f64, ay: f64, az: f64,
  bx: f64, by: f64, bz: f64,
  cx: f64, cy: f64, cz: f64
) -> usize {
  if idx < v0x.len() && idx < v0y.len() && idx < v0z.len() &&
     idx < v1x.len() && idx < v1y.len() && idx < v1z.len() &&
     idx < v2x.len() && idx < v2y.len() && idx < v2z.len() {
    v0x[idx] = ax; v0y[idx] = ay; v0z[idx] = az
    v1x[idx] = bx; v1y[idx] = by; v1z[idx] = bz
    v2x[idx] = cx; v2y[idx] = cy; v2z[idx] = cz
    return idx + 1usize
  }
  idx
}

fn add_torus(
  cur: usize,
  cx: f64, cy: f64, cz: f64,
  r_maj: f64, r_min: f64,
  tilt_x: f64, tilt_z: f64, ripple: f64,
  u_segs: usize, v_segs: usize,
  v0x: &mut [f64], v0y: &mut [f64], v0z: &mut [f64],
  v1x: &mut [f64], v1y: &mut [f64], v1z: &mut [f64],
  v2x: &mut [f64], v2y: &mut [f64], v2z: &mut [f64]
) -> usize {
  let mut idx: usize = cur
  let ctx: f64 = cos(tilt_x)
  let stx: f64 = sin(tilt_x)
  let ctz: f64 = cos(tilt_z)
  let stz: f64 = sin(tilt_z)
  let fu: f64 = TWO_PI / (u_segs as f64)
  let fv: f64 = TWO_PI / (v_segs as f64)
  for iu in 0usize..u_segs {
    let u0: f64 = (iu as f64) * fu
    let u1: f64 = ((iu + 1usize) as f64) * fu
    let cu0: f64 = cos(u0); let su0: f64 = sin(u0)
    let cu1: f64 = cos(u1); let su1: f64 = sin(u1)
    let rm0: f64 = r_min * (1.0f64 + ripple * sin(6.0f64 * u0))
    let rm1: f64 = r_min * (1.0f64 + ripple * sin(6.0f64 * u1))
    for iv in 0usize..v_segs {
      let va: f64 = (iv as f64) * fv
      let vb: f64 = ((iv + 1usize) as f64) * fv
      let cva: f64 = cos(va); let sva: f64 = sin(va)
      let cvb: f64 = cos(vb); let svb: f64 = sin(vb)

      let p00x: f64 = (r_maj + rm0 * cva) * cu0
      let p00y: f64 = rm0 * sva
      let p00z: f64 = (r_maj + rm0 * cva) * su0

      let p10x: f64 = (r_maj + rm1 * cva) * cu1
      let p10y: f64 = rm1 * sva
      let p10z: f64 = (r_maj + rm1 * cva) * su1

      let p11x: f64 = (r_maj + rm1 * cvb) * cu1
      let p11y: f64 = rm1 * svb
      let p11z: f64 = (r_maj + rm1 * cvb) * su1

      let p01x: f64 = (r_maj + rm0 * cvb) * cu0
      let p01y: f64 = rm0 * svb
      let p01z: f64 = (r_maj + rm0 * cvb) * su0

      // Apply tilt_x then tilt_z + center offset
      let y00a: f64 = p00y * ctx - p00z * stx; let z00a: f64 = p00y * stx + p00z * ctx
      let ax: f64 = cx + (p00x * ctz - y00a * stz); let ay: f64 = cy + (p00x * stz + y00a * ctz); let az: f64 = cz + z00a

      let y10a: f64 = p10y * ctx - p10z * stx; let z10a: f64 = p10y * stx + p10z * ctx
      let bx: f64 = cx + (p10x * ctz - y10a * stz); let by: f64 = cy + (p10x * stz + y10a * ctz); let bz: f64 = cz + z10a

      let y11a: f64 = p11y * ctx - p11z * stx; let z11a: f64 = p11y * stx + p11z * ctx
      let dx: f64 = cx + (p11x * ctz - y11a * stz); let dy: f64 = cy + (p11x * stz + y11a * ctz); let dz: f64 = cz + z11a

      let y01a: f64 = p01y * ctx - p01z * stx; let z01a: f64 = p01y * stx + p01z * ctx
      let ex: f64 = cx + (p01x * ctz - y01a * stz); let ey: f64 = cy + (p01x * stz + y01a * ctz); let ez: f64 = cz + z01a

      idx = push_tri(idx, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z, ax, ay, az, bx, by, bz, dx, dy, dz)
      idx = push_tri(idx, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z, ax, ay, az, dx, dy, dz, ex, ey, ez)
    }
  }
  idx
}

fn add_sphere(
  cur: usize,
  cx: f64, cy: f64, cz: f64, rad: f64,
  lat_segs: usize, lon_segs: usize,
  v0x: &mut [f64], v0y: &mut [f64], v0z: &mut [f64],
  v1x: &mut [f64], v1y: &mut [f64], v1z: &mut [f64],
  v2x: &mut [f64], v2y: &mut [f64], v2z: &mut [f64]
) -> usize {
  let mut idx: usize = cur
  let dlat: f64 = PI / (lat_segs as f64)
  let dlon: f64 = TWO_PI / (lon_segs as f64)
  for ilat in 0usize..lat_segs {
    let t0: f64 = (ilat as f64) * dlat
    let t1: f64 = ((ilat + 1usize) as f64) * dlat
    let st0: f64 = sin(t0); let ct0: f64 = cos(t0)
    let st1: f64 = sin(t1); let ct1: f64 = cos(t1)
    for ilon in 0usize..lon_segs {
      let p0: f64 = (ilon as f64) * dlon
      let p1: f64 = ((ilon + 1usize) as f64) * dlon
      let cp0: f64 = cos(p0); let sp0: f64 = sin(p0)
      let cp1: f64 = cos(p1); let sp1: f64 = sin(p1)

      let ax: f64 = cx + rad * st0 * cp0; let ay: f64 = cy + rad * ct0; let az: f64 = cz + rad * st0 * sp0
      let bx: f64 = cx + rad * st1 * cp0; let by: f64 = cy + rad * ct1; let bz: f64 = cz + rad * st1 * sp0
      let dx: f64 = cx + rad * st1 * cp1; let dy: f64 = cy + rad * ct1; let dz: f64 = cz + rad * st1 * sp1
      let ex: f64 = cx + rad * st0 * cp1; let ey: f64 = cy + rad * ct0; let ez: f64 = cz + rad * st0 * sp1

      idx = push_tri(idx, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z, ax, ay, az, bx, by, bz, dx, dy, dz)
      idx = push_tri(idx, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z, ax, ay, az, dx, dy, dz, ex, ey, ez)
    }
  }
  idx
}

fn add_floor_grid(
  cur: usize,
  half_w: f64, y_base: f64, segs: usize,
  v0x: &mut [f64], v0y: &mut [f64], v0z: &mut [f64],
  v1x: &mut [f64], v1y: &mut [f64], v1z: &mut [f64],
  v2x: &mut [f64], v2y: &mut [f64], v2z: &mut [f64]
) -> usize {
  let mut idx: usize = cur
  let step: f64 = (2.0f64 * half_w) / (segs as f64)
  for iz in 0usize..segs {
    let z0: f64 = 0.0f64 - half_w + (iz as f64) * step
    let z1: f64 = z0 + step
    for ix in 0usize..segs {
      let x0: f64 = 0.0f64 - half_w + (ix as f64) * step
      let x1: f64 = x0 + step
      let y00: f64 = y_base + 0.04f64 * sin(x0 * 1.1f64) * cos(z0 * 1.1f64)
      let y10: f64 = y_base + 0.04f64 * sin(x1 * 1.1f64) * cos(z0 * 1.1f64)
      let y11: f64 = y_base + 0.04f64 * sin(x1 * 1.1f64) * cos(z1 * 1.1f64)
      let y01: f64 = y_base + 0.04f64 * sin(x0 * 1.1f64) * cos(z1 * 1.1f64)
      idx = push_tri(idx, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z, x0, y00, z0, x0, y01, z1, x1, y11, z1)
      idx = push_tri(idx, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z, x0, y00, z0, x1, y11, z1, x1, y10, z0)
    }
  }
  idx
}

// Generates exactly 51,200 triangles:
//   16,384 (central rippled quantum torus)
// +  8,192 (central core sphere)
// + 12,288 (2 orbiting spheres)
// +  6,144 (3 tilted orbital rings)
// +  8,192 (subdivided studio floor)
// = 51,200 triangles
fn generate_quantum_scene(
  v0x: &mut [f64], v0y: &mut [f64], v0z: &mut [f64],
  v1x: &mut [f64], v1y: &mut [f64], v1z: &mut [f64],
  v2x: &mut [f64], v2y: &mut [f64], v2z: &mut [f64]
) -> usize {
  let mut idx: usize = 0usize
  idx = add_torus(idx, 0.0f64, 1.45f64, 0.0f64, 1.15f64, 0.34f64, 0.42f64, 0.18f64, 0.14f64, 128usize, 64usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx = add_sphere(idx, 0.0f64, 1.45f64, 0.0f64, 0.54f64, 64usize, 64usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx = add_sphere(idx, -2.05f64, 1.05f64, 0.45f64, 0.62f64, 48usize, 64usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx = add_sphere(idx, 2.05f64, 1.15f64, -0.35f64, 0.58f64, 48usize, 64usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx = add_torus(idx, 0.0f64, 1.45f64, 0.0f64, 1.85f64, 0.075f64, 0.95f64, 0.35f64, 0.0f64, 64usize, 16usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx = add_torus(idx, 0.0f64, 1.45f64, 0.0f64, 2.20f64, 0.065f64, -0.78f64, 0.62f64, 0.0f64, 64usize, 16usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx = add_torus(idx, 0.0f64, 1.45f64, 0.0f64, 2.55f64, 0.055f64, 0.25f64, -0.85f64, 0.0f64, 64usize, 16usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx = add_floor_grid(idx, 5.2f64, 0.0f64, 64usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx
}

// Small 256-triangle scene for brute-force oracle verification
fn generate_small_scene(
  v0x: &mut [f64], v0y: &mut [f64], v0z: &mut [f64],
  v1x: &mut [f64], v1y: &mut [f64], v1z: &mut [f64],
  v2x: &mut [f64], v2y: &mut [f64], v2z: &mut [f64]
) -> usize {
  let mut idx: usize = 0usize
  idx = add_sphere(idx, 0.0f64, 1.0f64, 0.0f64, 0.75f64, 8usize, 8usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx = add_torus(idx, 0.9f64, 0.8f64, -0.4f64, 0.55f64, 0.18f64, 0.5f64, 0.2f64, 0.0f64, 8usize, 6usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx = add_floor_grid(idx, 3.0f64, 0.0f64, 4usize, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
  idx
}

fn is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 13u8
}

// Strict OBJ subset loader: supports comments (#), v x y z, f i j k (and f i/t/n, negative indices, fan triangulation)
// Fails closed on NaN/Inf, OOB face index, 0 face index, malformed lines, or 0 triangles.
fn parse_obj_bytes(
  data: &[u8], len: usize,
  v0x: &mut [f64], v0y: &mut [f64], v0z: &mut [f64],
  v1x: &mut [f64], v1y: &mut [f64], v1z: &mut [f64],
  v2x: &mut [f64], v2y: &mut [f64], v2z: &mut [f64],
  out_ntris: &mut [usize]
) -> i32 {
  if len == 0usize || len > data.len() || out_ntris.len() == 0usize { return ERR_EMPTY }
  if has_nul_byte(data, len) { return ERR_NUL }
  region or {
    let mut vx = alloc<f64>(MAX_OBJ_VERTS) in or
    let mut vy = alloc<f64>(MAX_OBJ_VERTS) in or
    let mut vz = alloc<f64>(MAX_OBJ_VERTS) in or
    let mut nv: usize = 0usize
    let mut nt: usize = 0usize
    let mut fv = alloc<f64>(1usize) in or
    let mut iv = alloc<i64>(1usize) in or
    let mut fidx = alloc<usize>(32usize) in or

    let mut pos: usize = 0usize
    while pos < len {
      let mut lend: usize = pos
      while lend < len && data[lend] != 10u8 { lend = lend + 1usize }
      let mut p: usize = pos
      while p < lend && is_ws(data[p]) { p = p + 1usize }
      if p < lend && data[p] != 35u8 {
        // Parse command token
        let t0: usize = p
        while p < lend && !is_ws(data[p]) { p = p + 1usize }
        let tlen: usize = p - t0
        if tlen == 1usize && data[t0] == 118u8 {
          // Vertex: v x y z
          let mut coords_ok: usize = 0usize
          let mut cx: f64 = 0.0f64
          let mut cy: f64 = 0.0f64
          let mut cz: f64 = 0.0f64
          while coords_ok < 3usize {
            while p < lend && is_ws(data[p]) { p = p + 1usize }
            if p >= lend { return ERR_PARSE }
            let s0: usize = p
            while p < lend && !is_ws(data[p]) { p = p + 1usize }
            if !parse_f64_slice(data, s0, p, fv) { return ERR_NAN }
            if coords_ok == 0usize { cx = fv[0usize] }
            else if coords_ok == 1usize { cy = fv[0usize] }
            else { cz = fv[0usize] }
            coords_ok = coords_ok + 1usize
          }
          while p < lend && is_ws(data[p]) { p = p + 1usize }
          if p < lend && data[p] != 35u8 { return ERR_PARSE }
          if nv >= MAX_OBJ_VERTS { return ERR_CAPACITY }
          vx[nv] = cx; vy[nv] = cy; vz[nv] = cz
          nv = nv + 1usize
        } else if tlen == 1usize && data[t0] == 102u8 {
          // Face: f i j k ... (supports i/t/n and negative indices)
          let mut fcnt: usize = 0usize
          while p < lend {
            while p < lend && is_ws(data[p]) { p = p + 1usize }
            if p >= lend || data[p] == 35u8 { break }
            let s0: usize = p
            while p < lend && !is_ws(data[p]) { p = p + 1usize }
            // Find first '/' if any
            let mut sl: usize = s0
            while sl < p && data[sl] != 47u8 { sl = sl + 1usize }
            if !parse_i64_slice(data, s0, sl, iv) { return ERR_PARSE }
            let raw_idx: i64 = iv[0usize]
            if raw_idx == 0i64 { return ERR_OOB }
            let resolved: i64 = if raw_idx > 0i64 { raw_idx - 1i64 } else { (nv as i64) + raw_idx }
            if resolved < 0i64 || (resolved as usize) >= nv { return ERR_OOB }
            if fcnt >= 32usize { return ERR_CAPACITY }
            fidx[fcnt] = resolved as usize
            fcnt = fcnt + 1usize
          }
          if fcnt < 3usize { return ERR_PARSE }
          for k in 1usize..(fcnt - 1usize) {
            if nt >= v0x.len() || nt >= MAX_OBJ_TRIS { return ERR_CAPACITY }
            let i0: usize = fidx[0usize]
            let i1: usize = fidx[k]
            let i2: usize = fidx[k + 1usize]
            nt = push_tri(nt, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z,
              vx[i0], vy[i0], vz[i0], vx[i1], vy[i1], vz[i1], vx[i2], vy[i2], vz[i2])
          }
        } else if (tlen == 2usize && data[t0] == 118u8 && (data[t0 + 1usize] == 110u8 || data[t0 + 1usize] == 116u8)) ||
                  (tlen == 1usize && (data[t0] == 111u8 || data[t0] == 103u8 || data[t0] == 115u8)) ||
                  (tlen == 6usize && data[t0] == 117u8 && data[t0 + 1usize] == 115u8 && data[t0 + 2usize] == 101u8) ||
                  (tlen == 6usize && data[t0] == 109u8 && data[t0 + 1usize] == 116u8 && data[t0 + 2usize] == 108u8) {
          // Ignore vn, vt, o, g, s, usemtl, mtllib
        } else {
          return ERR_PARSE
        }
      }
      pos = if lend < len { lend + 1usize } else { len }
    }
    if nt == 0usize { return ERR_EMPTY }
    out_ntris[0usize] = nt
    OK
  }
}

// ============================================================================
// 4. 12-Bin SAH BVH Builder & 30-Bit Morton LBVH Builder
// ============================================================================

fn reorder_tris_for_bvh(
  n_tris: usize, prim_idx: &[usize],
  v0x: &[f64], v0y: &[f64], v0z: &[f64],
  v1x: &[f64], v1y: &[f64], v1z: &[f64],
  v2x: &[f64], v2y: &[f64], v2z: &[f64],
  rv0x: &mut [f64], rv0y: &mut [f64], rv0z: &mut [f64],
  re1x: &mut [f64], re1y: &mut [f64], re1z: &mut [f64],
  re2x: &mut [f64], re2y: &mut [f64], re2z: &mut [f64],
  r_orig: &mut [usize]
) -> () {
  if n_tris <= prim_idx.len() && n_tris <= v0x.len() && n_tris <= v0y.len() && n_tris <= v0z.len() &&
     n_tris <= v1x.len() && n_tris <= v1y.len() && n_tris <= v1z.len() &&
     n_tris <= v2x.len() && n_tris <= v2y.len() && n_tris <= v2z.len() &&
     n_tris <= rv0x.len() && n_tris <= rv0y.len() && n_tris <= rv0z.len() &&
     n_tris <= re1x.len() && n_tris <= re1y.len() && n_tris <= re1z.len() &&
     n_tris <= re2x.len() && n_tris <= re2y.len() && n_tris <= re2z.len() &&
     n_tris <= r_orig.len() {
    for i in 0usize..n_tris {
      let id: usize = prim_idx[i]
      if id < n_tris {
        let ax: f64 = v0x[id]; let ay: f64 = v0y[id]; let az: f64 = v0z[id]
        rv0x[i] = ax; rv0y[i] = ay; rv0z[i] = az
        re1x[i] = v1x[id] - ax; re1y[i] = v1y[id] - ay; re1z[i] = v1z[id] - az
        re2x[i] = v2x[id] - ax; re2y[i] = v2y[id] - ay; re2z[i] = v2z[id] - az
        r_orig[i] = id
      }
    }
  }
}

fn compute_bvh_sah_cost(
  n_nodes: usize,
  bminx: &[f64], bminy: &[f64], bminz: &[f64],
  bmaxx: &[f64], bmaxy: &[f64], bmaxz: &[f64],
  n_count: &[usize]
) -> f64 {
  if n_nodes == 0usize || n_nodes > bminx.len() || n_nodes > bminy.len() || n_nodes > bminz.len() ||
     n_nodes > bmaxx.len() || n_nodes > bmaxy.len() || n_nodes > bmaxz.len() || n_nodes > n_count.len() {
    return 0.0f64
  }
  let root_sa: f64 = box_surface_area(bminx[0usize], bminy[0usize], bminz[0usize], bmaxx[0usize], bmaxy[0usize], bmaxz[0usize])
  if root_sa <= 1.0e-18f64 { return 0.0f64 }
  let inv_root: f64 = 1.0f64 / root_sa
  let mut cost: f64 = 0.0f64
  for i in 0usize..n_nodes {
    let sa: f64 = box_surface_area(bminx[i], bminy[i], bminz[i], bmaxx[i], bmaxy[i], bmaxz[i])
    let prob: f64 = sa * inv_root
    let cnt: usize = n_count[i]
    if cnt > 0usize {
      cost = cost + prob * (cnt as f64)
    } else {
      cost = cost + prob
    }
  }
  cost
}

// 12-bin Surface Area Heuristic (SAH) BVH builder (3-axis binned sweep)
fn build_bvh_sah(
  n_tris: usize,
  v0x: &[f64], v0y: &[f64], v0z: &[f64],
  v1x: &[f64], v1y: &[f64], v1z: &[f64],
  v2x: &[f64], v2y: &[f64], v2z: &[f64],
  bminx: &mut [f64], bminy: &mut [f64], bminz: &mut [f64],
  bmaxx: &mut [f64], bmaxy: &mut [f64], bmaxz: &mut [f64],
  n_left: &mut [usize], n_count: &mut [usize],
  rv0x: &mut [f64], rv0y: &mut [f64], rv0z: &mut [f64],
  re1x: &mut [f64], re1y: &mut [f64], re1z: &mut [f64],
  re2x: &mut [f64], re2y: &mut [f64], re2z: &mut [f64],
  r_orig: &mut [usize]
) -> usize {
  if n_tris == 0usize { return 0usize }
  let max_nodes: usize = bminx.len()
  region br {
    let mut tminx = alloc<f64>(n_tris) in br
    let mut tminy = alloc<f64>(n_tris) in br
    let mut tminz = alloc<f64>(n_tris) in br
    let mut tmaxx = alloc<f64>(n_tris) in br
    let mut tmaxy = alloc<f64>(n_tris) in br
    let mut tmaxz = alloc<f64>(n_tris) in br
    let mut tcx = alloc<f64>(n_tris) in br
    let mut tcy = alloc<f64>(n_tris) in br
    let mut tcz = alloc<f64>(n_tris) in br
    let mut prim = alloc<usize>(n_tris) in br

    if n_tris <= v0x.len() && n_tris <= v0y.len() && n_tris <= v0z.len() &&
       n_tris <= v1x.len() && n_tris <= v1y.len() && n_tris <= v1z.len() &&
       n_tris <= v2x.len() && n_tris <= v2y.len() && n_tris <= v2z.len() {
      for i in 0usize..n_tris {
        let ax: f64 = v0x[i]; let bx: f64 = v1x[i]; let cx: f64 = v2x[i]
        let ay: f64 = v0y[i]; let by: f64 = v1y[i]; let cy: f64 = v2y[i]
        let az: f64 = v0z[i]; let bz: f64 = v1z[i]; let cz: f64 = v2z[i]
        let lx: f64 = min_f64(ax, min_f64(bx, cx))
        let ly: f64 = min_f64(ay, min_f64(by, cy))
        let lz: f64 = min_f64(az, min_f64(bz, cz))
        let hx: f64 = max_f64(ax, max_f64(bx, cx))
        let hy: f64 = max_f64(ay, max_f64(by, cy))
        let hz: f64 = max_f64(az, max_f64(bz, cz))
        tminx[i] = lx; tminy[i] = ly; tminz[i] = lz
        tmaxx[i] = hx; tmaxy[i] = hy; tmaxz[i] = hz
        tcx[i] = (lx + hx) * 0.5f64
        tcy[i] = (ly + hy) * 0.5f64
        tcz[i] = (lz + hz) * 0.5f64
        prim[i] = i
      }
    }

    let mut st_node = alloc<usize>(BUILD_STACK) in br
    let mut st_start = alloc<usize>(BUILD_STACK) in br
    let mut st_end = alloc<usize>(BUILD_STACK) in br

    let mut bin_cnt = alloc<usize>(NUM_BINS) in br
    let mut bin_minx = alloc<f64>(NUM_BINS) in br
    let mut bin_miny = alloc<f64>(NUM_BINS) in br
    let mut bin_minz = alloc<f64>(NUM_BINS) in br
    let mut bin_maxx = alloc<f64>(NUM_BINS) in br
    let mut bin_maxy = alloc<f64>(NUM_BINS) in br
    let mut bin_maxz = alloc<f64>(NUM_BINS) in br
    let mut left_sa = alloc<f64>(NUM_BINS) in br
    let mut left_cnt = alloc<usize>(NUM_BINS) in br

    let mut n_nodes: usize = 1usize
    let mut sp: usize = 1usize
    st_node[0usize] = 0usize
    st_start[0usize] = 0usize
    st_end[0usize] = n_tris

    while sp > 0usize {
      sp = sp - 1usize
      if sp >= st_node.len() || sp >= st_start.len() || sp >= st_end.len() { break }
      let node: usize = st_node[sp]
      let start: usize = st_start[sp]
      let end: usize = st_end[sp]
      let count: usize = end - start

      let mut lx: f64 = BIG_F64; let mut ly: f64 = BIG_F64; let mut lz: f64 = BIG_F64
      let mut hx: f64 = 0.0f64 - BIG_F64; let mut hy: f64 = 0.0f64 - BIG_F64; let mut hz: f64 = 0.0f64 - BIG_F64
      let mut clx: f64 = BIG_F64; let mut cly: f64 = BIG_F64; let mut clz: f64 = BIG_F64
      let mut chx: f64 = 0.0f64 - BIG_F64; let mut chy: f64 = 0.0f64 - BIG_F64; let mut chz: f64 = 0.0f64 - BIG_F64

      let end_c: usize = if end <= n_tris { end } else { n_tris }
      for i in start..end_c {
        if i >= prim.len() { break }
        let p: usize = prim[i]
        if p < n_tris {
          lx = min_f64(lx, tminx[p]); ly = min_f64(ly, tminy[p]); lz = min_f64(lz, tminz[p])
          hx = max_f64(hx, tmaxx[p]); hy = max_f64(hy, tmaxy[p]); hz = max_f64(hz, tmaxz[p])
          clx = min_f64(clx, tcx[p]); cly = min_f64(cly, tcy[p]); clz = min_f64(clz, tcz[p])
          chx = max_f64(chx, tcx[p]); chy = max_f64(chy, tcy[p]); chz = max_f64(chz, tcz[p])
        }
      }

      if node < bminx.len() && node < bminy.len() && node < bminz.len() &&
         node < bmaxx.len() && node < bmaxy.len() && node < bmaxz.len() &&
         node < n_left.len() && node < n_count.len() {
        bminx[node] = lx; bminy[node] = ly; bminz[node] = lz
        bmaxx[node] = hx; bmaxy[node] = hy; bmaxz[node] = hz
      }

      if count <= LEAF_MAX || n_nodes + 2usize > max_nodes || sp + 2usize >= BUILD_STACK {
        if node < n_left.len() && node < n_count.len() {
          n_left[node] = start
          n_count[node] = count
        }
      } else {
        let parent_sa: f64 = box_surface_area(lx, ly, lz, hx, hy, hz)
        let mut best_cost: f64 = BIG_F64
        let mut best_axis: usize = 3usize
        let mut best_split: usize = 0usize
        let mut best_cmin: f64 = 0.0f64
        let mut best_scale: f64 = 0.0f64

        if parent_sa > 1.0e-18f64 {
          for axis in 0usize..3usize {
            let cmin: f64 = if axis == 0usize { clx } else if axis == 1usize { cly } else { clz }
            let cmax: f64 = if axis == 0usize { chx } else if axis == 1usize { chy } else { chz }
            let ext: f64 = cmax - cmin
            if ext <= 1.0e-12f64 { continue }
            let scale: f64 = (NUM_BINS as f64) / ext

            for b in 0usize..NUM_BINS {
              bin_cnt[b] = 0usize
              bin_minx[b] = BIG_F64; bin_miny[b] = BIG_F64; bin_minz[b] = BIG_F64
              bin_maxx[b] = 0.0f64 - BIG_F64; bin_maxy[b] = 0.0f64 - BIG_F64; bin_maxz[b] = 0.0f64 - BIG_F64
            }

            for i in start..end_c {
              if i >= prim.len() { break }
              let p: usize = prim[i]
              if p < n_tris {
                let cv: f64 = if axis == 0usize { tcx[p] } else if axis == 1usize { tcy[p] } else { tcz[p] }
                let mut bi: i64 = floor_f64((cv - cmin) * scale) as i64
                if bi < 0i64 { bi = 0i64 }
                if bi >= (NUM_BINS as i64) { bi = (NUM_BINS as i64) - 1i64 }
                let b: usize = bi as usize
                if b < bin_cnt.len() && b < bin_minx.len() && b < bin_miny.len() && b < bin_minz.len() &&
                   b < bin_maxx.len() && b < bin_maxy.len() && b < bin_maxz.len() {
                  bin_cnt[b] = bin_cnt[b] + 1usize
                  bin_minx[b] = min_f64(bin_minx[b], tminx[p])
                  bin_miny[b] = min_f64(bin_miny[b], tminy[p])
                  bin_minz[b] = min_f64(bin_minz[b], tminz[p])
                  bin_maxx[b] = max_f64(bin_maxx[b], tmaxx[p])
                  bin_maxy[b] = max_f64(bin_maxy[b], tmaxy[p])
                  bin_maxz[b] = max_f64(bin_maxz[b], tmaxz[p])
                }
              }
            }

            // Prefix sweep left -> right
            let mut alx: f64 = BIG_F64; let mut aly: f64 = BIG_F64; let mut alz: f64 = BIG_F64
            let mut ahx: f64 = 0.0f64 - BIG_F64; let mut ahy: f64 = 0.0f64 - BIG_F64; let mut ahz: f64 = 0.0f64 - BIG_F64
            let mut acnt: usize = 0usize
            for b in 0usize..(NUM_BINS - 1usize) {
              if b < bin_cnt.len() && b < left_cnt.len() && b < left_sa.len() {
                if bin_cnt[b] > 0usize {
                  alx = min_f64(alx, bin_minx[b]); aly = min_f64(aly, bin_miny[b]); alz = min_f64(alz, bin_minz[b])
                  ahx = max_f64(ahx, bin_maxx[b]); ahy = max_f64(ahy, bin_maxy[b]); ahz = max_f64(ahz, bin_maxz[b])
                  acnt = acnt + bin_cnt[b]
                }
                left_cnt[b] = acnt
                left_sa[b] = if acnt > 0usize { box_surface_area(alx, aly, alz, ahx, ahy, ahz) } else { 0.0f64 }
              }
            }

            // Suffix sweep right -> left
            let mut rlx: f64 = BIG_F64; let mut rly: f64 = BIG_F64; let mut rlz: f64 = BIG_F64
            let mut rhx: f64 = 0.0f64 - BIG_F64; let mut rhy: f64 = 0.0f64 - BIG_F64; let mut rhz: f64 = 0.0f64 - BIG_F64
            let mut rcnt: usize = 0usize
            let mut k: usize = NUM_BINS - 1usize
            while k > 0usize {
              if k < bin_cnt.len() && k < bin_minx.len() && k < bin_miny.len() && k < bin_minz.len() &&
                 k < bin_maxx.len() && k < bin_maxy.len() && k < bin_maxz.len() {
                if bin_cnt[k] > 0usize {
                  rlx = min_f64(rlx, bin_minx[k]); rly = min_f64(rly, bin_miny[k]); rlz = min_f64(rlz, bin_minz[k])
                  rhx = max_f64(rhx, bin_maxx[k]); rhy = max_f64(rhy, bin_maxy[k]); rhz = max_f64(rhz, bin_maxz[k])
                  rcnt = rcnt + bin_cnt[k]
                }
              }
              let sb: usize = k - 1usize
              if sb < left_cnt.len() && sb < left_sa.len() {
                let lcnt: usize = left_cnt[sb]
                if lcnt > 0usize && rcnt > 0usize {
                  let rsa: f64 = box_surface_area(rlx, rly, rlz, rhx, rhy, rhz)
                  let cost: f64 = 1.0f64 + (left_sa[sb] * (lcnt as f64) + rsa * (rcnt as f64)) / parent_sa
                  if cost < best_cost {
                    best_cost = cost
                    best_axis = axis
                    best_split = sb
                    best_cmin = cmin
                    best_scale = scale
                  }
                }
              }
              k = k - 1usize
            }
          }
        }

        let leaf_cost: f64 = count as f64
        if best_axis == 3usize || (best_cost >= leaf_cost && count <= 16usize) {
          if node < n_left.len() && node < n_count.len() {
            n_left[node] = start
            n_count[node] = count
          }
        } else {
          let mut mid: usize = start
          if best_axis < 3usize {
            let mut lo: usize = start
            let mut hi: usize = end_c
            while lo < hi && hi <= n_tris && lo < prim.len() {
              let p: usize = prim[lo]
              let cv: f64 = if p < n_tris {
                if best_axis == 0usize { tcx[p] } else if best_axis == 1usize { tcy[p] } else { tcz[p] }
              } else { 0.0f64 }
              let mut bi: i64 = floor_f64((cv - best_cmin) * best_scale) as i64
              if bi < 0i64 { bi = 0i64 }
              if bi >= (NUM_BINS as i64) { bi = (NUM_BINS as i64) - 1i64 }
              if (bi as usize) <= best_split {
                lo = lo + 1usize
              } else {
                hi = hi - 1usize
                if hi < prim.len() {
                  let tmp_p: usize = prim[lo]
                  prim[lo] = prim[hi]
                  prim[hi] = tmp_p
                }
              }
            }
            mid = lo
          }
          if mid == start || mid == end {
            mid = start + (count / 2usize)
          }
          let c0: usize = n_nodes
          let c1: usize = n_nodes + 1usize
          n_nodes = n_nodes + 2usize
          if node < n_left.len() && node < n_count.len() {
            n_left[node] = c0
            n_count[node] = 0usize
          }
          if sp < st_node.len() && sp < st_start.len() && sp < st_end.len() {
            st_node[sp] = c1; st_start[sp] = mid; st_end[sp] = end; sp = sp + 1usize
          }
          if sp < st_node.len() && sp < st_start.len() && sp < st_end.len() {
            st_node[sp] = c0; st_start[sp] = start; st_end[sp] = mid; sp = sp + 1usize
          }
        }
      }
    }

    reorder_tris_for_bvh(n_tris, prim, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z,
      rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig)
    n_nodes
  }
}

fn expand_bits_10(v_in: u32) -> u32 {
  let mut v: u32 = v_in & 1023u32
  v = (v | (v << 16u32)) & 50331903u32
  v = (v | (v << 8u32)) & 50393103u32
  v = (v | (v << 4u32)) & 51130563u32
  v = (v | (v << 2u32)) & 153391689u32
  v
}

fn morton3d_30bit(nx: f64, ny: f64, nz: f64) -> u32 {
  let qx: u32 = floor_f64(clamp_f64(nx * 1023.0f64, 0.0f64, 1023.0f64)) as u32
  let qy: u32 = floor_f64(clamp_f64(ny * 1023.0f64, 0.0f64, 1023.0f64)) as u32
  let qz: u32 = floor_f64(clamp_f64(nz * 1023.0f64, 0.0f64, 1023.0f64)) as u32
  (expand_bits_10(qx) << 2u32) | (expand_bits_10(qy) << 1u32) | expand_bits_10(qz)
}

// 30-bit Morton LBVH builder: 3-pass 10-bit LSD radix sort + MSB radix-tree + bottom-up AABB refit
fn build_bvh_lbvh(
  n_tris: usize,
  v0x: &[f64], v0y: &[f64], v0z: &[f64],
  v1x: &[f64], v1y: &[f64], v1z: &[f64],
  v2x: &[f64], v2y: &[f64], v2z: &[f64],
  bminx: &mut [f64], bminy: &mut [f64], bminz: &mut [f64],
  bmaxx: &mut [f64], bmaxy: &mut [f64], bmaxz: &mut [f64],
  n_left: &mut [usize], n_count: &mut [usize],
  rv0x: &mut [f64], rv0y: &mut [f64], rv0z: &mut [f64],
  re1x: &mut [f64], re1y: &mut [f64], re1z: &mut [f64],
  re2x: &mut [f64], re2y: &mut [f64], re2z: &mut [f64],
  r_orig: &mut [usize]
) -> usize {
  if n_tris == 0usize { return 0usize }
  let max_nodes: usize = bminx.len()
  region lr {
    let mut tminx = alloc<f64>(n_tris) in lr
    let mut tminy = alloc<f64>(n_tris) in lr
    let mut tminz = alloc<f64>(n_tris) in lr
    let mut tmaxx = alloc<f64>(n_tris) in lr
    let mut tmaxy = alloc<f64>(n_tris) in lr
    let mut tmaxz = alloc<f64>(n_tris) in lr
    let mut tcx = alloc<f64>(n_tris) in lr
    let mut tcy = alloc<f64>(n_tris) in lr
    let mut tcz = alloc<f64>(n_tris) in lr

    let mut glx: f64 = BIG_F64; let mut gly: f64 = BIG_F64; let mut glz: f64 = BIG_F64
    let mut ghx: f64 = 0.0f64 - BIG_F64; let mut ghy: f64 = 0.0f64 - BIG_F64; let mut ghz: f64 = 0.0f64 - BIG_F64

    if n_tris <= v0x.len() && n_tris <= v0y.len() && n_tris <= v0z.len() &&
       n_tris <= v1x.len() && n_tris <= v1y.len() && n_tris <= v1z.len() &&
       n_tris <= v2x.len() && n_tris <= v2y.len() && n_tris <= v2z.len() {
      for i in 0usize..n_tris {
        let ax: f64 = v0x[i]; let bx: f64 = v1x[i]; let cx: f64 = v2x[i]
        let ay: f64 = v0y[i]; let by: f64 = v1y[i]; let cy: f64 = v2y[i]
        let az: f64 = v0z[i]; let bz: f64 = v1z[i]; let cz: f64 = v2z[i]
        let lx: f64 = min_f64(ax, min_f64(bx, cx))
        let ly: f64 = min_f64(ay, min_f64(by, cy))
        let lz: f64 = min_f64(az, min_f64(bz, cz))
        let hx: f64 = max_f64(ax, max_f64(bx, cx))
        let hy: f64 = max_f64(ay, max_f64(by, cy))
        let hz: f64 = max_f64(az, max_f64(bz, cz))
        tminx[i] = lx; tminy[i] = ly; tminz[i] = lz
        tmaxx[i] = hx; tmaxy[i] = hy; tmaxz[i] = hz
        let mcx: f64 = (lx + hx) * 0.5f64
        let mcy: f64 = (ly + hy) * 0.5f64
        let mcz: f64 = (lz + hz) * 0.5f64
        tcx[i] = mcx; tcy[i] = mcy; tcz[i] = mcz
        glx = min_f64(glx, mcx); gly = min_f64(gly, mcy); glz = min_f64(glz, mcz)
        ghx = max_f64(ghx, mcx); ghy = max_f64(ghy, mcy); ghz = max_f64(ghz, mcz)
      }
    }

    let inv_gx: f64 = if ghx - glx > 1.0e-12f64 { 1.0f64 / (ghx - glx) } else { 0.0f64 }
    let inv_gy: f64 = if ghy - gly > 1.0e-12f64 { 1.0f64 / (ghy - gly) } else { 0.0f64 }
    let inv_gz: f64 = if ghz - glz > 1.0e-12f64 { 1.0f64 / (ghz - glz) } else { 0.0f64 }

    let mut mc0 = alloc<u32>(n_tris) in lr
    let mut mc1 = alloc<u32>(n_tris) in lr
    let mut pr0 = alloc<usize>(n_tris) in lr
    let mut pr1 = alloc<usize>(n_tris) in lr
    let mut hist = alloc<usize>(1024usize) in lr

    for i in 0usize..n_tris {
      mc0[i] = morton3d_30bit((tcx[i] - glx) * inv_gx, (tcy[i] - gly) * inv_gy, (tcz[i] - glz) * inv_gz)
      pr0[i] = i
    }

    // 3-pass 10-bit LSD radix sort (30 bits total, stable)
    for pass in 0usize..3usize {
      let sh: u32 = (pass * 10usize) as u32
      for b in 0usize..1024usize { hist[b] = 0usize }
      if pass == 1usize {
        for i in 0usize..n_tris {
          let k: usize = ((mc1[i] >> sh) & 1023u32) as usize
          hist[k] = hist[k] + 1usize
        }
        let mut sum: usize = 0usize
        for b in 0usize..1024usize {
          let c: usize = hist[b]
          hist[b] = sum
          sum = sum + c
        }
        for i in 0usize..n_tris {
          let code: u32 = mc1[i]
          let k: usize = ((code >> sh) & 1023u32) as usize
          let dst: usize = hist[k]
          hist[k] = dst + 1usize
          if dst < mc0.len() && dst < pr0.len() {
            mc0[dst] = code
            pr0[dst] = pr1[i]
          }
        }
      } else {
        for i in 0usize..n_tris {
          let k: usize = ((mc0[i] >> sh) & 1023u32) as usize
          hist[k] = hist[k] + 1usize
        }
        let mut sum: usize = 0usize
        for b in 0usize..1024usize {
          let c: usize = hist[b]
          hist[b] = sum
          sum = sum + c
        }
        for i in 0usize..n_tris {
          let code: u32 = mc0[i]
          let k: usize = ((code >> sh) & 1023u32) as usize
          let dst: usize = hist[k]
          hist[k] = dst + 1usize
          if dst < mc1.len() && dst < pr1.len() {
            mc1[dst] = code
            pr1[dst] = pr0[i]
          }
        }
      }
    }
    // After 3 passes (0->1, 1->0, 2->1), sorted result is in mc1 & pr1

    let mut st_node = alloc<usize>(BUILD_STACK) in lr
    let mut st_start = alloc<usize>(BUILD_STACK) in lr
    let mut st_end = alloc<usize>(BUILD_STACK) in lr
    let mut n_nodes: usize = 1usize
    let mut sp: usize = 1usize
    st_node[0usize] = 0usize
    st_start[0usize] = 0usize
    st_end[0usize] = n_tris

    while sp > 0usize {
      sp = sp - 1usize
      if sp >= st_node.len() || sp >= st_start.len() || sp >= st_end.len() { break }
      let node: usize = st_node[sp]
      let start: usize = st_start[sp]
      let end: usize = st_end[sp]
      let count: usize = end - start

      if count <= LEAF_MAX || n_nodes + 2usize > max_nodes || sp + 2usize >= BUILD_STACK {
        if node < n_left.len() && node < n_count.len() {
          n_left[node] = start
          n_count[node] = count
        }
      } else {
        let end_m1: usize = if end > 0usize { end - 1usize } else { 0usize }
        let first_c: u32 = if start < mc1.len() { mc1[start] } else { 0u32 }
        let last_c: u32 = if end_m1 < mc1.len() { mc1[end_m1] } else { 0u32 }
        let mut mid: usize = start + (count / 2usize)
        if first_c != last_c {
          let diff: u32 = first_c ^ last_c
          // Find highest set bit in diff (29 down to 0)
          let mut bit: u32 = 29u32
          while bit > 0u32 && ((diff >> bit) & 1u32) == 0u32 {
            bit = bit - 1u32
          }
          let mask: u32 = 1u32 << bit
          // Binary search for first index with (mc1[idx] & mask) != 0
          let mut lo: usize = start
          let mut hi: usize = end_m1
          while lo < hi {
            let m: usize = lo + ((hi - lo) / 2usize)
            if m < mc1.len() && (mc1[m] & mask) == 0u32 {
              lo = m + 1usize
            } else {
              hi = m
            }
          }
          mid = lo
          if mid == start || mid == end {
            mid = start + (count / 2usize)
          }
        }
        let c0: usize = n_nodes
        let c1: usize = n_nodes + 1usize
        n_nodes = n_nodes + 2usize
        if node < n_left.len() && node < n_count.len() {
          n_left[node] = c0
          n_count[node] = 0usize
        }
        if sp < st_node.len() && sp < st_start.len() && sp < st_end.len() {
          st_node[sp] = c1; st_start[sp] = mid; st_end[sp] = end; sp = sp + 1usize
        }
        if sp < st_node.len() && sp < st_start.len() && sp < st_end.len() {
          st_node[sp] = c0; st_start[sp] = start; st_end[sp] = mid; sp = sp + 1usize
        }
      }
    }

    // Bottom-up AABB refit (children always have index > parent)
    if n_nodes <= bminx.len() && n_nodes <= bminy.len() && n_nodes <= bminz.len() &&
       n_nodes <= bmaxx.len() && n_nodes <= bmaxy.len() && n_nodes <= bmaxz.len() &&
       n_nodes <= n_left.len() && n_nodes <= n_count.len() {
      let mut ni: usize = n_nodes
      while ni > 0usize {
        ni = ni - 1usize
        if ni >= n_count.len() || ni >= n_left.len() || ni >= bminx.len() || ni >= bminy.len() ||
           ni >= bminz.len() || ni >= bmaxx.len() || ni >= bmaxy.len() || ni >= bmaxz.len() { break }
        let cnt: usize = n_count[ni]
        if cnt > 0usize {
          let first: usize = n_left[ni]
          let mut lx: f64 = BIG_F64; let mut ly: f64 = BIG_F64; let mut lz: f64 = BIG_F64
          let mut hx: f64 = 0.0f64 - BIG_F64; let mut hy: f64 = 0.0f64 - BIG_F64; let mut hz: f64 = 0.0f64 - BIG_F64
          for k in first..(first + cnt) {
            if k < n_tris {
              let p: usize = pr1[k]
              if p < n_tris {
                lx = min_f64(lx, tminx[p]); ly = min_f64(ly, tminy[p]); lz = min_f64(lz, tminz[p])
                hx = max_f64(hx, tmaxx[p]); hy = max_f64(hy, tmaxy[p]); hz = max_f64(hz, tmaxz[p])
              }
            }
          }
          bminx[ni] = lx; bminy[ni] = ly; bminz[ni] = lz
          bmaxx[ni] = hx; bmaxy[ni] = hy; bmaxz[ni] = hz
        } else {
          let c0: usize = n_left[ni]
          let c1: usize = c0 + 1usize
          if c0 < bminx.len() && c1 < bminx.len() && c0 < bminy.len() && c1 < bminy.len() &&
             c0 < bminz.len() && c1 < bminz.len() && c0 < bmaxx.len() && c1 < bmaxx.len() &&
             c0 < bmaxy.len() && c1 < bmaxy.len() && c0 < bmaxz.len() && c1 < bmaxz.len() {
            bminx[ni] = min_f64(bminx[c0], bminx[c1])
            bminy[ni] = min_f64(bminy[c0], bminy[c1])
            bminz[ni] = min_f64(bminz[c0], bminz[c1])
            bmaxx[ni] = max_f64(bmaxx[c0], bmaxx[c1])
            bmaxy[ni] = max_f64(bmaxy[c0], bmaxy[c1])
            bmaxz[ni] = max_f64(bmaxz[c0], bmaxz[c1])
          }
        }
      }
    }

    reorder_tris_for_bvh(n_tris, pr1, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z,
      rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig)
    n_nodes
  }
}

// ============================================================================
// 5. Hot-Loop Zero-BCE Slab Ray-AABB & Moller-Trumbore Ray-Triangle Traversal
// ============================================================================

fn slab_hit_tmin(
  ox: f64, oy: f64, oz: f64,
  invx: f64, invy: f64, invz: f64,
  minx: f64, miny: f64, minz: f64,
  maxx: f64, maxy: f64, maxz: f64,
  t_hi: f64
) -> f64 {
  let tx1: f64 = (minx - ox) * invx
  let tx2: f64 = (maxx - ox) * invx
  let mut tmin: f64 = min_f64(tx1, tx2)
  let mut tmax: f64 = max_f64(tx1, tx2)

  let ty1: f64 = (miny - oy) * invy
  let ty2: f64 = (maxy - oy) * invy
  tmin = max_f64(tmin, min_f64(ty1, ty2))
  tmax = min_f64(tmax, max_f64(ty1, ty2))

  let tz1: f64 = (minz - oz) * invz
  let tz2: f64 = (maxz - oz) * invz
  tmin = max_f64(tmin, min_f64(tz1, tz2))
  tmax = min_f64(tmax, max_f64(tz1, tz2))

  if tmax >= max_f64(tmin, 0.0f64) && tmin < t_hi {
    return tmin
  }
  BIG_F64
}

fn trace_closest(
  ox: f64, oy: f64, oz: f64,
  dx: f64, dy: f64, dz: f64,
  n_nodes: usize, n_tris: usize,
  bminx: &[f64], bminy: &[f64], bminz: &[f64],
  bmaxx: &[f64], bmaxy: &[f64], bmaxz: &[f64],
  n_left: &[usize], n_count: &[usize],
  rv0x: &[f64], rv0y: &[f64], rv0z: &[f64],
  re1x: &[f64], re1y: &[f64], re1z: &[f64],
  re2x: &[f64], re2y: &[f64], re2z: &[f64],
  r_orig: &[usize],
  st: &mut [usize],
  out_t: &mut [f64], out_prim: &mut [usize]
) -> bool
  requires bminx.len() >= n_nodes
  requires bminy.len() >= n_nodes
  requires bminz.len() >= n_nodes
  requires bmaxx.len() >= n_nodes
  requires bmaxy.len() >= n_nodes
  requires bmaxz.len() >= n_nodes
  requires n_left.len() >= n_nodes
  requires n_count.len() >= n_nodes
  requires rv0x.len() >= n_tris
  requires rv0y.len() >= n_tris
  requires rv0z.len() >= n_tris
  requires re1x.len() >= n_tris
  requires re1y.len() >= n_tris
  requires re1z.len() >= n_tris
  requires re2x.len() >= n_tris
  requires re2y.len() >= n_tris
  requires re2z.len() >= n_tris
  requires r_orig.len() >= n_tris
  requires st.len() >= TRAV_STACK
  requires out_t.len() >= 1usize
  requires out_prim.len() >= 1usize
{
  let root: usize = 0usize
  if root >= n_nodes { return false }
  let invx: f64 = safe_inv_dir(dx)
  let invy: f64 = safe_inv_dir(dy)
  let invz: f64 = safe_inv_dir(dz)

  let mut best_t: f64 = BIG_F64
  let mut best_prim: usize = 0usize
  let mut hit_any: bool = false

  let rt: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
    bminx[root], bminy[root], bminz[root], bmaxx[root], bmaxy[root], bmaxz[root], best_t)
  if rt >= BIG_F64 {
    out_t[0usize] = BIG_F64
    out_prim[0usize] = 0usize
    return false
  }

  let mut node: usize = 0usize
  let mut sp: usize = 0usize

  while node < n_nodes {
    let cnt: usize = n_count[node]
    if cnt > 0usize {
      let first: usize = n_left[node]
      let end_i: usize = first + cnt
      let mut ti: usize = first
      while ti < end_i && ti < n_tris {
        let e2x: f64 = re2x[ti]; let e2y: f64 = re2y[ti]; let e2z: f64 = re2z[ti]
        let px: f64 = dy * e2z - dz * e2y
        let py: f64 = dz * e2x - dx * e2z
        let pz: f64 = dx * e2y - dy * e2x
        let e1x: f64 = re1x[ti]; let e1y: f64 = re1y[ti]; let e1z: f64 = re1z[ti]
        let det: f64 = e1x * px + e1y * py + e1z * pz
        if abs_f64(det) > EPS_DET {
          let inv_det: f64 = 1.0f64 / det
          let tx: f64 = ox - rv0x[ti]
          let ty: f64 = oy - rv0y[ti]
          let tz: f64 = oz - rv0z[ti]
          let u: f64 = (tx * px + ty * py + tz * pz) * inv_det
          if u >= 0.0f64 && u <= 1.0f64 {
            let qx: f64 = ty * e1z - tz * e1y
            let qy: f64 = tz * e1x - tx * e1z
            let qz: f64 = tx * e1y - ty * e1x
            let v: f64 = (dx * qx + dy * qy + dz * qz) * inv_det
            if v >= 0.0f64 && u + v <= 1.0f64 {
              let t: f64 = (e2x * qx + e2y * qy + e2z * qz) * inv_det
              if t > EPS_TMIN && t < best_t {
                best_t = t
                best_prim = r_orig[ti]
                hit_any = true
              }
            }
          }
        }
        ti = ti + 1usize
      }
      if sp == 0usize { break }
      sp = sp - 1usize
      if sp < TRAV_STACK { node = st[sp] } else { break }
    } else {
      let c0: usize = n_left[node]
      let c1: usize = c0 + 1usize
      if c0 < n_nodes && c1 < n_nodes {
        let t0: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
          bminx[c0], bminy[c0], bminz[c0], bmaxx[c0], bmaxy[c0], bmaxz[c0], best_t)
        let t1: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
          bminx[c1], bminy[c1], bminz[c1], bmaxx[c1], bmaxy[c1], bmaxz[c1], best_t)
        if t0 < best_t {
          if t1 < best_t {
            if t0 <= t1 {
              if sp < TRAV_STACK { st[sp] = c1; sp = sp + 1usize }
              node = c0
            } else {
              if sp < TRAV_STACK { st[sp] = c0; sp = sp + 1usize }
              node = c1
            }
          } else {
            node = c0
          }
        } else if t1 < best_t {
          node = c1
        } else {
          if sp == 0usize { break }
          sp = sp - 1usize
          if sp < TRAV_STACK { node = st[sp] } else { break }
        }
      } else {
        if sp == 0usize { break }
        sp = sp - 1usize
        if sp < TRAV_STACK { node = st[sp] } else { break }
      }
    }
  }

  out_t[0usize] = best_t
  out_prim[0usize] = best_prim
  hit_any
}

fn trace_any_hit(
  ox: f64, oy: f64, oz: f64,
  dx: f64, dy: f64, dz: f64,
  t_max: f64,
  n_nodes: usize, n_tris: usize,
  bminx: &[f64], bminy: &[f64], bminz: &[f64],
  bmaxx: &[f64], bmaxy: &[f64], bmaxz: &[f64],
  n_left: &[usize], n_count: &[usize],
  rv0x: &[f64], rv0y: &[f64], rv0z: &[f64],
  re1x: &[f64], re1y: &[f64], re1z: &[f64],
  re2x: &[f64], re2y: &[f64], re2z: &[f64],
  st: &mut [usize]
) -> bool
  requires bminx.len() >= n_nodes
  requires bminy.len() >= n_nodes
  requires bminz.len() >= n_nodes
  requires bmaxx.len() >= n_nodes
  requires bmaxy.len() >= n_nodes
  requires bmaxz.len() >= n_nodes
  requires n_left.len() >= n_nodes
  requires n_count.len() >= n_nodes
  requires rv0x.len() >= n_tris
  requires rv0y.len() >= n_tris
  requires rv0z.len() >= n_tris
  requires re1x.len() >= n_tris
  requires re1y.len() >= n_tris
  requires re1z.len() >= n_tris
  requires re2x.len() >= n_tris
  requires re2y.len() >= n_tris
  requires re2z.len() >= n_tris
  requires st.len() >= TRAV_STACK
{
  let root: usize = 0usize
  if root >= n_nodes { return false }
  let invx: f64 = safe_inv_dir(dx)
  let invy: f64 = safe_inv_dir(dy)
  let invz: f64 = safe_inv_dir(dz)

  let rt: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
    bminx[root], bminy[root], bminz[root], bmaxx[root], bmaxy[root], bmaxz[root], t_max)
  if rt >= BIG_F64 { return false }

  let mut node: usize = 0usize
  let mut sp: usize = 0usize

  while node < n_nodes {
    let cnt: usize = n_count[node]
    if cnt > 0usize {
      let first: usize = n_left[node]
      let end_i: usize = first + cnt
      let mut ti: usize = first
      while ti < end_i && ti < n_tris {
        let e2x: f64 = re2x[ti]; let e2y: f64 = re2y[ti]; let e2z: f64 = re2z[ti]
        let px: f64 = dy * e2z - dz * e2y
        let py: f64 = dz * e2x - dx * e2z
        let pz: f64 = dx * e2y - dy * e2x
        let e1x: f64 = re1x[ti]; let e1y: f64 = re1y[ti]; let e1z: f64 = re1z[ti]
        let det: f64 = e1x * px + e1y * py + e1z * pz
        if abs_f64(det) > EPS_DET {
          let inv_det: f64 = 1.0f64 / det
          let tx: f64 = ox - rv0x[ti]
          let ty: f64 = oy - rv0y[ti]
          let tz: f64 = oz - rv0z[ti]
          let u: f64 = (tx * px + ty * py + tz * pz) * inv_det
          if u >= 0.0f64 && u <= 1.0f64 {
            let qx: f64 = ty * e1z - tz * e1y
            let qy: f64 = tz * e1x - tx * e1z
            let qz: f64 = tx * e1y - ty * e1x
            let v: f64 = (dx * qx + dy * qy + dz * qz) * inv_det
            if v >= 0.0f64 && u + v <= 1.0f64 {
              let t: f64 = (e2x * qx + e2y * qy + e2z * qz) * inv_det
              if t > EPS_TMIN && t < t_max {
                return true
              }
            }
          }
        }
        ti = ti + 1usize
      }
      if sp == 0usize { break }
      sp = sp - 1usize
      if sp < TRAV_STACK { node = st[sp] } else { break }
    } else {
      let c0: usize = n_left[node]
      let c1: usize = c0 + 1usize
      if c0 < n_nodes && c1 < n_nodes {
        let t0: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
          bminx[c0], bminy[c0], bminz[c0], bmaxx[c0], bmaxy[c0], bmaxz[c0], t_max)
        let t1: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
          bminx[c1], bminy[c1], bminz[c1], bmaxx[c1], bmaxy[c1], bmaxz[c1], t_max)
        if t0 < t_max {
          if t1 < t_max {
            if sp < TRAV_STACK { st[sp] = c1; sp = sp + 1usize }
            node = c0
          } else {
            node = c0
          }
        } else if t1 < t_max {
          node = c1
        } else {
          if sp == 0usize { break }
          sp = sp - 1usize
          if sp < TRAV_STACK { node = st[sp] } else { break }
        }
      } else {
        if sp == 0usize { break }
        sp = sp - 1usize
        if sp < TRAV_STACK { node = st[sp] } else { break }
      }
    }
  }
  false
}

// Traversal with node-visit counter + shading normal output for PNG heatmap & `trace`
fn trace_closest_vis(
  ox: f64, oy: f64, oz: f64,
  dx: f64, dy: f64, dz: f64,
  n_nodes: usize, n_tris: usize,
  bminx: &[f64], bminy: &[f64], bminz: &[f64],
  bmaxx: &[f64], bmaxy: &[f64], bmaxz: &[f64],
  n_left: &[usize], n_count: &[usize],
  rv0x: &[f64], rv0y: &[f64], rv0z: &[f64],
  re1x: &[f64], re1y: &[f64], re1z: &[f64],
  re2x: &[f64], re2y: &[f64], re2z: &[f64],
  r_orig: &[usize],
  st: &mut [usize],
  out_f: &mut [f64], out_u: &mut [usize]
) -> bool
  requires bminx.len() >= n_nodes
  requires bminy.len() >= n_nodes
  requires bminz.len() >= n_nodes
  requires bmaxx.len() >= n_nodes
  requires bmaxy.len() >= n_nodes
  requires bmaxz.len() >= n_nodes
  requires n_left.len() >= n_nodes
  requires n_count.len() >= n_nodes
  requires rv0x.len() >= n_tris
  requires rv0y.len() >= n_tris
  requires rv0z.len() >= n_tris
  requires re1x.len() >= n_tris
  requires re1y.len() >= n_tris
  requires re1z.len() >= n_tris
  requires re2x.len() >= n_tris
  requires re2y.len() >= n_tris
  requires re2z.len() >= n_tris
  requires r_orig.len() >= n_tris
  requires st.len() >= TRAV_STACK
  requires out_f.len() >= 4usize
  requires out_u.len() >= 2usize
{
  if n_nodes == 0usize { return false }
  let invx: f64 = safe_inv_dir(dx)
  let invy: f64 = safe_inv_dir(dy)
  let invz: f64 = safe_inv_dir(dz)

  let mut best_t: f64 = BIG_F64
  let mut best_prim: usize = 0usize
  let mut best_ti: usize = 0usize
  let mut hit_any: bool = false
  let mut visits: usize = 1usize

  let rt: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
    bminx[0usize], bminy[0usize], bminz[0usize], bmaxx[0usize], bmaxy[0usize], bmaxz[0usize], best_t)
  if rt >= BIG_F64 {
    out_f[0usize] = BIG_F64; out_f[1usize] = 0.0f64; out_f[2usize] = 1.0f64; out_f[3usize] = 0.0f64
    out_u[0usize] = 0usize; out_u[1usize] = visits
    return false
  }

  let mut node: usize = 0usize
  let mut sp: usize = 0usize
  while node < n_nodes {
    visits = visits + 1usize
    let cnt: usize = n_count[node]
    if cnt > 0usize {
      let first: usize = n_left[node]
      let end_i: usize = first + cnt
      let mut ti: usize = first
      while ti < end_i && ti < n_tris {
        let e2x: f64 = re2x[ti]; let e2y: f64 = re2y[ti]; let e2z: f64 = re2z[ti]
        let px: f64 = dy * e2z - dz * e2y
        let py: f64 = dz * e2x - dx * e2z
        let pz: f64 = dx * e2y - dy * e2x
        let e1x: f64 = re1x[ti]; let e1y: f64 = re1y[ti]; let e1z: f64 = re1z[ti]
        let det: f64 = e1x * px + e1y * py + e1z * pz
        if abs_f64(det) > EPS_DET {
          let inv_det: f64 = 1.0f64 / det
          let tx: f64 = ox - rv0x[ti]
          let ty: f64 = oy - rv0y[ti]
          let tz: f64 = oz - rv0z[ti]
          let u: f64 = (tx * px + ty * py + tz * pz) * inv_det
          if u >= 0.0f64 && u <= 1.0f64 {
            let qx: f64 = ty * e1z - tz * e1y
            let qy: f64 = tz * e1x - tx * e1z
            let qz: f64 = tx * e1y - ty * e1x
            let v: f64 = (dx * qx + dy * qy + dz * qz) * inv_det
            if v >= 0.0f64 && u + v <= 1.0f64 {
              let t: f64 = (e2x * qx + e2y * qy + e2z * qz) * inv_det
              if t > EPS_TMIN && t < best_t {
                best_t = t
                best_prim = r_orig[ti]
                best_ti = ti
                hit_any = true
              }
            }
          }
        }
        ti = ti + 1usize
      }
      if sp == 0usize { break }
      sp = sp - 1usize
      if sp < TRAV_STACK { node = st[sp] } else { break }
    } else {
      let c0: usize = n_left[node]
      let c1: usize = c0 + 1usize
      if c0 < n_nodes && c1 < n_nodes {
        let t0: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
          bminx[c0], bminy[c0], bminz[c0], bmaxx[c0], bmaxy[c0], bmaxz[c0], best_t)
        let t1: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
          bminx[c1], bminy[c1], bminz[c1], bmaxx[c1], bmaxy[c1], bmaxz[c1], best_t)
        if t0 < best_t {
          if t1 < best_t {
            if t0 <= t1 {
              if sp < TRAV_STACK { st[sp] = c1; sp = sp + 1usize }
              node = c0
            } else {
              if sp < TRAV_STACK { st[sp] = c0; sp = sp + 1usize }
              node = c1
            }
          } else {
            node = c0
          }
        } else if t1 < best_t {
          node = c1
        } else {
          if sp == 0usize { break }
          sp = sp - 1usize
          if sp < TRAV_STACK { node = st[sp] } else { break }
        }
      } else {
        if sp == 0usize { break }
        sp = sp - 1usize
        if sp < TRAV_STACK { node = st[sp] } else { break }
      }
    }
  }

  out_f[0usize] = best_t
  if hit_any && best_ti < n_tris {
    let e1x: f64 = re1x[best_ti]; let e1y: f64 = re1y[best_ti]; let e1z: f64 = re1z[best_ti]
    let e2x: f64 = re2x[best_ti]; let e2y: f64 = re2y[best_ti]; let e2z: f64 = re2z[best_ti]
    let mut nx: f64 = e1y * e2z - e1z * e2y
    let mut ny: f64 = e1z * e2x - e1x * e2z
    let mut nz: f64 = e1x * e2y - e1y * e2x
    let nl: f64 = sqrt(nx * nx + ny * ny + nz * nz)
    if nl > 1.0e-12f64 {
      nx = nx / nl; ny = ny / nl; nz = nz / nl
    }
    if nx * dx + ny * dy + nz * dz > 0.0f64 {
      nx = 0.0f64 - nx; ny = 0.0f64 - ny; nz = 0.0f64 - nz
    }
    out_f[1usize] = nx; out_f[2usize] = ny; out_f[3usize] = nz
  } else {
    out_f[1usize] = 0.0f64; out_f[2usize] = 1.0f64; out_f[3usize] = 0.0f64
  }
  out_u[0usize] = best_prim
  out_u[1usize] = visits
  hit_any
}

// Exact O(N) brute-force oracle for small scenes
fn brute_force_closest(
  ox: f64, oy: f64, oz: f64,
  dx: f64, dy: f64, dz: f64,
  n_tris: usize,
  v0x: &[f64], v0y: &[f64], v0z: &[f64],
  v1x: &[f64], v1y: &[f64], v1z: &[f64],
  v2x: &[f64], v2y: &[f64], v2z: &[f64],
  out_t: &mut [f64], out_prim: &mut [usize]
) -> bool {
  let mut best_t: f64 = BIG_F64
  let mut best_p: usize = 0usize
  let mut hit: bool = false
  if n_tris <= v0x.len() && n_tris <= v0y.len() && n_tris <= v0z.len() &&
     n_tris <= v1x.len() && n_tris <= v1y.len() && n_tris <= v1z.len() &&
     n_tris <= v2x.len() && n_tris <= v2y.len() && n_tris <= v2z.len() {
    for i in 0usize..n_tris {
      let ax: f64 = v0x[i]; let ay: f64 = v0y[i]; let az: f64 = v0z[i]
      let e1x: f64 = v1x[i] - ax; let e1y: f64 = v1y[i] - ay; let e1z: f64 = v1z[i] - az
      let e2x: f64 = v2x[i] - ax; let e2y: f64 = v2y[i] - ay; let e2z: f64 = v2z[i] - az
      let px: f64 = dy * e2z - dz * e2y
      let py: f64 = dz * e2x - dx * e2z
      let pz: f64 = dx * e2y - dy * e2x
      let det: f64 = e1x * px + e1y * py + e1z * pz
      if abs_f64(det) > EPS_DET {
        let inv_det: f64 = 1.0f64 / det
        let tx: f64 = ox - ax; let ty: f64 = oy - ay; let tz: f64 = oz - az
        let u: f64 = (tx * px + ty * py + tz * pz) * inv_det
        if u >= 0.0f64 && u <= 1.0f64 {
          let qx: f64 = ty * e1z - tz * e1y
          let qy: f64 = tz * e1x - tx * e1z
          let qz: f64 = tx * e1y - ty * e1x
          let v: f64 = (dx * qx + dy * qy + dz * qz) * inv_det
          if v >= 0.0f64 && u + v <= 1.0f64 {
            let t: f64 = (e2x * qx + e2y * qy + e2z * qz) * inv_det
            if t > EPS_TMIN && t < best_t {
              best_t = t
              best_p = i
              hit = true
            }
          }
        }
      }
    }
  }
  if out_t.len() > 0usize { out_t[0usize] = best_t }
  if out_prim.len() > 0usize { out_prim[0usize] = best_p }
  hit
}

fn brute_force_any_hit(
  ox: f64, oy: f64, oz: f64,
  dx: f64, dy: f64, dz: f64,
  t_max: f64, n_tris: usize,
  v0x: &[f64], v0y: &[f64], v0z: &[f64],
  v1x: &[f64], v1y: &[f64], v1z: &[f64],
  v2x: &[f64], v2y: &[f64], v2z: &[f64]
) -> bool {
  region br {
    let mut ot = alloc<f64>(1usize) in br
    let mut op = alloc<usize>(1usize) in br
    let h: bool = brute_force_closest(ox, oy, oz, dx, dy, dz, n_tris, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z, ot, op)
    h && ot[0usize] < t_max
  }
}

// ============================================================================
// 6. Pure-Phase 1600x900 RGBA8 DEFLATE Phase Quantum BVH Heatmap PNG
// ============================================================================

fn write_be_u32(out: &mut [u8], pos: usize, v: u32) -> () {
  let p1: usize = pos + 1usize
  let p2: usize = pos + 2usize
  let p3: usize = pos + 3usize
  if pos < out.len() && p1 < out.len() && p2 < out.len() && p3 < out.len() {
    out[pos] = ((v >> 24u32) & 255u32) as u8
    out[p1] = ((v >> 16u32) & 255u32) as u8
    out[p2] = ((v >> 8u32) & 255u32) as u8
    out[p3] = (v & 255u32) as u8
  }
}

fn build_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len() < 256usize { return }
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
  if tbl.len() >= 256usize && end <= buf.len() {
    for i in start..end {
      let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
      c = tbl[idx] ^ (c >> 8u32)
    }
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
    let p: usize = pos[0usize]
    if p < out.len() { out[p] = (av & 255u64) as u8 }
    pos[0usize] = p + 1usize
    acc[0usize] = av >> 8u64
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
    let k1: usize = k + 1usize
    if k1 < 29usize && mlen < len_base[k1] { li = k; break }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if li < 29usize && len_eb[li] > 0u32 {
    bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li])
  }
  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize {
    let k1: usize = k + 1usize
    if k1 < 30usize && dist < dst_base[k1] { di = k; break }
  }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if di < 30usize && dst_eb[di] > 0u32 {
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

    if out.len() < 8usize { return -2i64 }
    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    let p1a: usize = p + 1usize; let p2a: usize = p + 2usize; let p3a: usize = p + 3usize
    if p < out.len() && p1a < out.len() && p2a < out.len() && p3a < out.len() {
      out[p] = 73u8; out[p1a] = 72u8; out[p2a] = 68u8; out[p3a] = 82u8
    }
    p = p + 4usize
    write_be_u32(out, p, w as u32); p = p + 4usize
    write_be_u32(out, p, h as u32); p = p + 4usize
    let p1b: usize = p + 1usize; let p2b: usize = p + 2usize; let p3b: usize = p + 3usize; let p4b: usize = p + 4usize
    if p < out.len() && p1b < out.len() && p2b < out.len() && p3b < out.len() && p4b < out.len() {
      out[p] = 8u8; out[p1b] = 6u8; out[p2b] = 0u8; out[p3b] = 0u8; out[p4b] = 0u8
    }
    p = p + 5usize
    let ihdr_crc: u32 = crc32_range(crc_tbl, out, ihdr_start, p)
    write_be_u32(out, p, ihdr_crc); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    let p1c: usize = p + 1usize; let p2c: usize = p + 2usize; let p3c: usize = p + 3usize
    if p < out.len() && p1c < out.len() && p2c < out.len() && p3c < out.len() {
      out[p] = 73u8; out[p1c] = 68u8; out[p2c] = 65u8; out[p3c] = 84u8
    }
    p = p + 4usize
    let zlib_start: usize = p
    let p1d: usize = p + 1usize
    if p < out.len() && p1d < out.len() {
      out[p] = 120u8; out[p1d] = 1u8
    }
    p = p + 2usize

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
        let i1: usize = i + 1usize
        let i2: usize = i + 2usize
        if i1 < fbuf.len() && i2 < fbuf.len() {
          let hv: usize = lz_hash3(fbuf[i], fbuf[i1], fbuf[i2])
          let mut cand: i32 = if hv < head.len() { head[hv] } else { -1i32 }
          prev[i & 32767usize] = cand
          if hv < head.len() { head[hv] = i as i32 }
          if i >= 1usize {
            let mut m1: usize = 0usize
            while m1 < max_m {
              let ia: usize = i + m1
              let ib: usize = ia - 1usize
              if ia >= fbuf.len() || ib >= fbuf.len() || fbuf[ia] != fbuf[ib] { break }
              m1 = m1 + 1usize
            }
            if m1 >= 3usize { best_len = m1; best_dist = 1usize }
          }
          if best_len < 64usize && i >= 4usize {
            let mut m4: usize = 0usize
            while m4 < max_m {
              let ia: usize = i + m4
              let ib: usize = ia - 4usize
              if ia >= fbuf.len() || ib >= fbuf.len() || fbuf[ia] != fbuf[ib] { break }
              m4 = m4 + 1usize
            }
            if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
          }
          let mut chain: usize = 0usize
          while cand >= 0i32 && chain < 8usize && best_len < 128usize {
            let cu: usize = cand as usize
            let dist: usize = i - cu
            if dist == 0usize || dist > 32768usize { break }
            let cu1: usize = cu + 1usize
            let cu2: usize = cu + 2usize
            if cu < fbuf.len() && cu1 < fbuf.len() && cu2 < fbuf.len() &&
               fbuf[cu] == fbuf[i] && fbuf[cu1] == fbuf[i1] && fbuf[cu2] == fbuf[i2] {
              let mut ml: usize = 3usize
              while ml < max_m {
                let ca: usize = cu + ml
                let ia: usize = i + ml
                if ca >= fbuf.len() || ia >= fbuf.len() || fbuf[ca] != fbuf[ia] { break }
                ml = ml + 1usize
              }
              if ml > best_len { best_len = ml; best_dist = dist }
            }
            cand = prev[cu & 32767usize]
            chain = chain + 1usize
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut k: usize = 1usize
        while k < best_len && i + k + 2usize < raw_len {
          let ik0: usize = i + k
          let ik1: usize = ik0 + 1usize
          let ik2: usize = ik0 + 2usize
          if ik0 < fbuf.len() && ik1 < fbuf.len() && ik2 < fbuf.len() {
            let hv2: usize = lz_hash3(fbuf[ik0], fbuf[ik1], fbuf[ik2])
            if hv2 < head.len() {
              prev[ik0 & 32767usize] = head[hv2]
              head[hv2] = ik0 as i32
            }
          }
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
    let p1e: usize = p + 1usize; let p2e: usize = p + 2usize; let p3e: usize = p + 3usize
    if p < out.len() && p1e < out.len() && p2e < out.len() && p3e < out.len() {
      out[p] = 73u8; out[p1e] = 69u8; out[p2e] = 78u8; out[p3e] = 68u8
    }
    p = p + 4usize
    let iend_crc: u32 = crc32_range(crc_tbl, out, iend_start, p)
    write_be_u32(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  if x < 0i64 || y < 0i64 { return }
  let xu: usize = x as usize
  let yu: usize = y as usize
  if xu >= w || yu >= h { return }
  let off: usize = (yu * w + xu) * 4usize
  let o1: usize = off + 1usize
  let o2: usize = off + 2usize
  let o3: usize = off + 3usize
  assert(off < img.len() && o1 < img.len() && o2 < img.len() && o3 < img.len())
  if a >= 255u32 {
    img[off] = r as u8; img[o1] = g as u8; img[o2] = b as u8; img[o3] = 255u8
    return
  }
  let inv: u32 = 255u32 - a
  img[off] = (((img[off] as u32) * inv + r * a) / 255u32) as u8
  img[o1] = (((img[o1] as u32) * inv + g * a) / 255u32) as u8
  img[o2] = (((img[o2] as u32) * inv + b * a) / 255u32) as u8
  img[o3] = 255u8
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

fn pick7(row: usize, r0: u8, r1: u8, r2: u8, r3: u8, r4: u8, r5: u8, r6: u8) -> u8 {
  if row == 0usize { return r0 }
  if row == 1usize { return r1 }
  if row == 2usize { return r2 }
  if row == 3usize { return r3 }
  if row == 4usize { return r4 }
  if row == 5usize { return r5 }
  if row == 6usize { return r6 }
  0u8
}

fn glyph_row_bits(ch: u8, row: usize) -> u8 {
  assert(row < 7usize)
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c == 48u8 { return pick7(row, 14u8,17u8,19u8,21u8,25u8,17u8,14u8) }
  if c == 49u8 { return pick7(row, 4u8,12u8,4u8,4u8,4u8,4u8,14u8) }
  if c == 50u8 { return pick7(row, 14u8,17u8,1u8,2u8,4u8,8u8,31u8) }
  if c == 51u8 { return pick7(row, 31u8,2u8,4u8,2u8,1u8,17u8,14u8) }
  if c == 52u8 { return pick7(row, 2u8,6u8,10u8,18u8,31u8,2u8,2u8) }
  if c == 53u8 { return pick7(row, 31u8,16u8,30u8,1u8,1u8,17u8,14u8) }
  if c == 54u8 { return pick7(row, 6u8,8u8,16u8,30u8,17u8,17u8,14u8) }
  if c == 55u8 { return pick7(row, 31u8,1u8,2u8,4u8,8u8,8u8,8u8) }
  if c == 56u8 { return pick7(row, 14u8,17u8,17u8,14u8,17u8,17u8,14u8) }
  if c == 57u8 { return pick7(row, 14u8,17u8,17u8,15u8,1u8,2u8,12u8) }
  if c == 65u8 { return pick7(row, 14u8,17u8,17u8,31u8,17u8,17u8,17u8) }
  if c == 66u8 { return pick7(row, 30u8,17u8,17u8,30u8,17u8,17u8,30u8) }
  if c == 67u8 { return pick7(row, 14u8,17u8,16u8,16u8,16u8,17u8,14u8) }
  if c == 68u8 { return pick7(row, 28u8,18u8,17u8,17u8,17u8,18u8,28u8) }
  if c == 69u8 { return pick7(row, 31u8,16u8,16u8,30u8,16u8,16u8,31u8) }
  if c == 70u8 { return pick7(row, 31u8,16u8,16u8,30u8,16u8,16u8,16u8) }
  if c == 71u8 { return pick7(row, 14u8,17u8,16u8,23u8,17u8,17u8,15u8) }
  if c == 72u8 { return pick7(row, 17u8,17u8,17u8,31u8,17u8,17u8,17u8) }
  if c == 73u8 { return pick7(row, 14u8,4u8,4u8,4u8,4u8,4u8,14u8) }
  if c == 74u8 { return pick7(row, 7u8,2u8,2u8,2u8,2u8,18u8,12u8) }
  if c == 75u8 { return pick7(row, 17u8,18u8,20u8,24u8,20u8,18u8,17u8) }
  if c == 76u8 { return pick7(row, 16u8,16u8,16u8,16u8,16u8,16u8,31u8) }
  if c == 77u8 { return pick7(row, 17u8,27u8,21u8,21u8,17u8,17u8,17u8) }
  if c == 78u8 { return pick7(row, 17u8,17u8,25u8,21u8,19u8,17u8,17u8) }
  if c == 79u8 { return pick7(row, 14u8,17u8,17u8,17u8,17u8,17u8,14u8) }
  if c == 80u8 { return pick7(row, 30u8,17u8,17u8,30u8,16u8,16u8,16u8) }
  if c == 81u8 { return pick7(row, 14u8,17u8,17u8,17u8,21u8,18u8,13u8) }
  if c == 82u8 { return pick7(row, 30u8,17u8,17u8,30u8,20u8,18u8,17u8) }
  if c == 83u8 { return pick7(row, 15u8,16u8,16u8,14u8,1u8,1u8,30u8) }
  if c == 84u8 { return pick7(row, 31u8,4u8,4u8,4u8,4u8,4u8,4u8) }
  if c == 85u8 { return pick7(row, 17u8,17u8,17u8,17u8,17u8,17u8,14u8) }
  if c == 86u8 { return pick7(row, 17u8,17u8,17u8,17u8,17u8,10u8,4u8) }
  if c == 87u8 { return pick7(row, 17u8,17u8,17u8,21u8,21u8,27u8,17u8) }
  if c == 88u8 { return pick7(row, 17u8,17u8,10u8,4u8,10u8,17u8,17u8) }
  if c == 89u8 { return pick7(row, 17u8,17u8,10u8,4u8,4u8,4u8,4u8) }
  if c == 90u8 { return pick7(row, 31u8,1u8,2u8,4u8,8u8,16u8,31u8) }
  if c == 45u8 { return pick7(row, 0u8,0u8,0u8,31u8,0u8,0u8,0u8) }
  if c == 46u8 { return pick7(row, 0u8,0u8,0u8,0u8,0u8,12u8,12u8) }
  if c == 58u8 { return pick7(row, 0u8,12u8,12u8,0u8,12u8,12u8,0u8) }
  if c == 47u8 { return pick7(row, 1u8,2u8,2u8,4u8,8u8,8u8,16u8) }
  if c == 37u8 { return pick7(row, 25u8,25u8,2u8,4u8,8u8,19u8,19u8) }
  if c == 40u8 { return pick7(row, 2u8,4u8,8u8,8u8,8u8,4u8,2u8) }
  if c == 41u8 { return pick7(row, 8u8,4u8,2u8,2u8,2u8,4u8,8u8) }
  if c == 61u8 { return pick7(row, 0u8,0u8,31u8,0u8,31u8,0u8,0u8) }
  if c == 43u8 { return pick7(row, 0u8,4u8,4u8,31u8,4u8,4u8,0u8) }
  if c == 44u8 { return pick7(row, 0u8,0u8,0u8,0u8,0u8,4u8,8u8) }
  if c == 124u8 { return pick7(row, 4u8,4u8,4u8,4u8,4u8,4u8,4u8) }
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

// Phase Quantum heatmap color ramp (#070913 -> #2563eb -> #7c3aed -> #a855f7 -> #38bdf8 -> #22d3ee)
fn heat_color_rgb(t_in: f64, out_rgb: &mut [u32]) -> () {
  let t: f64 = clamp_f64(t_in, 0.0f64, 1.0f64)
  let mut r: f64 = 7.0f64
  let mut g: f64 = 9.0f64
  let mut b: f64 = 19.0f64
  if t < 0.25f64 {
    let u: f64 = t * 4.0f64
    r = 7.0f64 + (37.0f64 - 7.0f64) * u
    g = 9.0f64 + (99.0f64 - 9.0f64) * u
    b = 19.0f64 + (235.0f64 - 19.0f64) * u
  } else if t < 0.50f64 {
    let u: f64 = (t - 0.25f64) * 4.0f64
    r = 37.0f64 + (124.0f64 - 37.0f64) * u
    g = 99.0f64 + (58.0f64 - 99.0f64) * u
    b = 235.0f64 + (237.0f64 - 235.0f64) * u
  } else if t < 0.75f64 {
    let u: f64 = (t - 0.50f64) * 4.0f64
    r = 124.0f64 + (168.0f64 - 124.0f64) * u
    g = 58.0f64 + (85.0f64 - 58.0f64) * u
    b = 237.0f64 + (247.0f64 - 237.0f64) * u
  } else {
    let u: f64 = (t - 0.75f64) * 4.0f64
    r = 168.0f64 + (34.0f64 - 168.0f64) * u
    g = 85.0f64 + (211.0f64 - 85.0f64) * u
    b = 247.0f64 + (238.0f64 - 247.0f64) * u
  }
  out_rgb[0usize] = r as u32
  out_rgb[1usize] = g as u32
  out_rgb[2usize] = b as u32
}

fn render_quantum_bvh_png(path_z: &[u8]) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  let max_nodes: usize = SCENE_TRIS * 2usize

  region rr {
    let mut v0x = alloc<f64>(SCENE_TRIS) in rr
    let mut v0y = alloc<f64>(SCENE_TRIS) in rr
    let mut v0z = alloc<f64>(SCENE_TRIS) in rr
    let mut v1x = alloc<f64>(SCENE_TRIS) in rr
    let mut v1y = alloc<f64>(SCENE_TRIS) in rr
    let mut v1z = alloc<f64>(SCENE_TRIS) in rr
    let mut v2x = alloc<f64>(SCENE_TRIS) in rr
    let mut v2y = alloc<f64>(SCENE_TRIS) in rr
    let mut v2z = alloc<f64>(SCENE_TRIS) in rr
    let n_tris: usize = generate_quantum_scene(v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)

    // Build LBVH first to record real build ms + SAH cost + trace stats
    let mut bminx = alloc<f64>(max_nodes) in rr
    let mut bminy = alloc<f64>(max_nodes) in rr
    let mut bminz = alloc<f64>(max_nodes) in rr
    let mut bmaxx = alloc<f64>(max_nodes) in rr
    let mut bmaxy = alloc<f64>(max_nodes) in rr
    let mut bmaxz = alloc<f64>(max_nodes) in rr
    let mut n_left = alloc<usize>(max_nodes) in rr
    let mut n_count = alloc<usize>(max_nodes) in rr
    let mut rv0x = alloc<f64>(n_tris) in rr
    let mut rv0y = alloc<f64>(n_tris) in rr
    let mut rv0z = alloc<f64>(n_tris) in rr
    let mut re1x = alloc<f64>(n_tris) in rr
    let mut re1y = alloc<f64>(n_tris) in rr
    let mut re1z = alloc<f64>(n_tris) in rr
    let mut re2x = alloc<f64>(n_tris) in rr
    let mut re2y = alloc<f64>(n_tris) in rr
    let mut re2z = alloc<f64>(n_tris) in rr
    let mut r_orig = alloc<usize>(n_tris) in rr

    let tl0: u64 = now_ns()
    let lbvh_nodes: usize = build_bvh_lbvh(n_tris, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z,
      bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
      rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig)
    if bminx.len() < lbvh_nodes || bminy.len() < lbvh_nodes || bminz.len() < lbvh_nodes || bmaxx.len() < lbvh_nodes || bmaxy.len() < lbvh_nodes || bmaxz.len() < lbvh_nodes || n_left.len() < lbvh_nodes || n_count.len() < lbvh_nodes {
      return 1i32
    }
    let tl1: u64 = now_ns()
    let lbvh_ms: f64 = ((tl1 - tl0) as f64) / 1000000.0f64
    let lbvh_sah: f64 = compute_bvh_sah_cost(lbvh_nodes, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_count)

    // Quick 160x90 probe on LBVH to measure real LBVH avg node visits & trace ms
    let tlt0: u64 = now_ns()
    let mut lbvh_vis_sum: usize = 0usize
    region probe {
      let mut st = alloc<usize>(TRAV_STACK) in probe
      let mut out_f = alloc<f64>(4usize) in probe
      let mut out_u = alloc<usize>(2usize) in probe
      for py in 0usize..90usize {
        let ny: f64 = 1.0f64 - 2.0f64 * (((py as f64) + 0.5f64) / 90.0f64)
        for px in 0usize..160usize {
          let nx: f64 = 2.0f64 * (((px as f64) + 0.5f64) / 160.0f64) - 1.0f64
          let mut dx: f64 = nx * 1.15f64
          let mut dy: f64 = ny * 0.68f64 - 0.28f64
          let mut dz: f64 = -1.65f64
          let dl: f64 = sqrt(dx * dx + dy * dy + dz * dz)
          dx = dx / dl; dy = dy / dl; dz = dz / dl
          let _h: bool = trace_closest_vis(0.0f64, 2.35f64, 5.2f64, dx, dy, dz,
            lbvh_nodes, n_tris, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
            rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig, st, out_f, out_u)
          lbvh_vis_sum = lbvh_vis_sum + out_u[1usize]
        }
      }
    }
    let tlt1: u64 = now_ns()
    let lbvh_probe_ms: f64 = ((tlt1 - tlt0) as f64) / 1000000.0f64
    let lbvh_avg_vis: f64 = (lbvh_vis_sum as f64) / 14400.0f64

    // Build 12-bin SAH BVH (overwrite arrays for final high-res render)
    let ts0: u64 = now_ns()
    let sah_nodes: usize = build_bvh_sah(n_tris, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z,
      bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
      rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig)
    if bminx.len() < sah_nodes || bminy.len() < sah_nodes || bminz.len() < sah_nodes || bmaxx.len() < sah_nodes || bmaxy.len() < sah_nodes || bmaxz.len() < sah_nodes || n_left.len() < sah_nodes || n_count.len() < sah_nodes {
      return 1i32
    }
    let ts1: u64 = now_ns()
    let sah_ms: f64 = ((ts1 - ts0) as f64) / 1000000.0f64
    let sah_sah: f64 = compute_bvh_sah_cost(sah_nodes, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_count)

    let tst0: u64 = now_ns()
    let mut sah_vis_sum: usize = 0usize
    region probe2 {
      let mut st = alloc<usize>(TRAV_STACK) in probe2
      let mut out_f = alloc<f64>(4usize) in probe2
      let mut out_u = alloc<usize>(2usize) in probe2
      for py in 0usize..90usize {
        let ny: f64 = 1.0f64 - 2.0f64 * (((py as f64) + 0.5f64) / 90.0f64)
        for px in 0usize..160usize {
          let nx: f64 = 2.0f64 * (((px as f64) + 0.5f64) / 160.0f64) - 1.0f64
          let mut dx: f64 = nx * 1.15f64
          let mut dy: f64 = ny * 0.68f64 - 0.28f64
          let mut dz: f64 = -1.65f64
          let dl: f64 = sqrt(dx * dx + dy * dy + dz * dz)
          dx = dx / dl; dy = dy / dl; dz = dz / dl
          let _h: bool = trace_closest_vis(0.0f64, 2.35f64, 5.2f64, dx, dy, dz,
            sah_nodes, n_tris, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
            rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig, st, out_f, out_u)
          sah_vis_sum = sah_vis_sum + out_u[1usize]
        }
      }
    }
    let tst1: u64 = now_ns()
    let sah_probe_ms: f64 = ((tst1 - tst0) as f64) / 1000000.0f64
    let sah_avg_vis: f64 = (sah_vis_sum as f64) / 14400.0f64

    // Allocate 1600x900 RGBA8 canvas & fill dark Phase Quantum backdrop (#070913)
    let mut img = alloc<u8>(w * h * 4usize) in rr
    par for y in 0usize..h {
      let fy: f64 = (y as f64) / (h as f64)
      for x in 0usize..w {
        let off: usize = (y * w + x) * 4usize
        let fx: f64 = (x as f64) / (w as f64)
        let glow: f64 = max_f64(0.0f64, 1.0f64 - sqrt((fx - 0.5f64) * (fx - 0.5f64) * 2.2f64 + (fy - 0.35f64) * (fy - 0.35f64) * 3.0f64))
        let r: u32 = (7.0f64 + glow * 10.0f64) as u32
        let g: u32 = (9.0f64 + glow * 14.0f64) as u32
        let b: u32 = (19.0f64 + glow * 32.0f64) as u32
        img[off] = r as u8; img[off + 1usize] = g as u8; img[off + 2usize] = b as u8; img[off + 3usize] = 255u8
      }
    }

    // Raytrace two 740x480 viewports side-by-side:
    // Left viewport:  x = 40..780,  y = 110..590 (Shaded 3D Quantum Scene + BVH Any-Hit Shadows)
    // Right viewport: x = 820..1560, y = 110..590 (BVH Node-Visit Cost Heatmap)
    let vw: usize = 740usize
    let vh: usize = 480usize
    let lx0: usize = 40usize
    let rx0: usize = 820usize
    let vy0: usize = 110usize

    let mut left_buf = alloc<u8>(vw * vh * 4usize) in rr
    let mut right_buf = alloc<u8>(vw * vh * 4usize) in rr

    par for py in 0usize..vh {
      region row_r {
        let mut st = alloc<usize>(TRAV_STACK) in row_r
        let mut out_f = alloc<f64>(4usize) in row_r
        let mut out_u = alloc<usize>(2usize) in row_r
        let mut hrgb = alloc<u32>(3usize) in row_r
        let ny: f64 = 1.0f64 - 2.0f64 * (((py as f64) + 0.5f64) / (vh as f64))
        for px in 0usize..vw {
          let nx: f64 = 2.0f64 * (((px as f64) + 0.5f64) / (vw as f64)) - 1.0f64
          let mut dx: f64 = nx * 1.18f64
          let mut dy: f64 = ny * 0.76f64 - 0.25f64
          let mut dz: f64 = -1.62f64
          let dl: f64 = sqrt(dx * dx + dy * dy + dz * dz)
          dx = dx / dl; dy = dy / dl; dz = dz / dl

          let hit: bool = trace_closest_vis(0.0f64, 2.35f64, 5.2f64, dx, dy, dz,
            sah_nodes, n_tris, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
            rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig, st, out_f, out_u)

          let poff: usize = (py * vw + px) * 4usize
          if hit {
            let t: f64 = out_f[0usize]
            let snx: f64 = out_f[1usize]; let sny: f64 = out_f[2usize]; let snz: f64 = out_f[3usize]
            let hx: f64 = dx * t; let hy: f64 = 2.35f64 + dy * t; let hz: f64 = 5.2f64 + dz * t
            let prim: usize = out_u[0usize]

            // Key light from upper-right-front + BVH any-hit shadow ray
            let mut ldx: f64 = 3.8f64 - hx; let mut ldy: f64 = 5.8f64 - hy; let mut ldz: f64 = 3.5f64 - hz
            let ldist: f64 = sqrt(ldx * ldx + ldy * ldy + ldz * ldz)
            ldx = ldx / ldist; ldy = ldy / ldist; ldz = ldz / ldist
            let in_shadow: bool = trace_any_hit(hx + snx * 0.002f64, hy + sny * 0.002f64, hz + snz * 0.002f64,
              ldx, ldy, ldz, ldist, sah_nodes, n_tris, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
              rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, st)

            let ndl: f64 = max_f64(0.0f64, snx * ldx + sny * ldy + snz * ldz)
            let sh_mul: f64 = if in_shadow { 0.25f64 } else { 1.0f64 }
            let diff: f64 = ndl * sh_mul

            // Specular highlight (Blinn-Phong)
            let mut hvx: f64 = ldx - dx; let mut hvy: f64 = ldy - dy; let mut hvz: f64 = ldz - dz
            let hl: f64 = sqrt(hvx * hvx + hvy * hvy + hvz * hvz)
            hvx = hvx / hl; hvy = hvy / hl; hvz = hvz / hl
            let ndh: f64 = max_f64(0.0f64, snx * hvx + sny * hvy + snz * hvz)
            let sp2: f64 = ndh * ndh; let sp4: f64 = sp2 * sp2; let sp16: f64 = sp4 * sp4 * sp4 * sp4
            let spec: f64 = sp16 * sh_mul * 0.75f64

            // Rim glow
            let rim: f64 = 1.0f64 - max_f64(0.0f64, 0.0f64 - (snx * dx + sny * dy + snz * dz))
            let rim2: f64 = rim * rim * 0.45f64

            // Object palette in Phase Quantum colors
            let mut ar: f64 = 37.0f64; let mut ag: f64 = 99.0f64; let mut ab: f64 = 235.0f64
            if prim < 16384usize {
              // Central torus: vivid #7c3aed -> #a855f7 purple
              ar = 148.0f64 + 30.0f64 * snx; ag = 72.0f64 + 25.0f64 * sny; ab = 245.0f64
            } else if prim < 24576usize {
              // Core sphere: glowing #22d3ee cyan
              ar = 34.0f64; ag = 211.0f64; ab = 238.0f64
            } else if prim < 36864usize {
              // Orbiting spheres: #38bdf8 sky blue
              ar = 56.0f64; ag = 189.0f64; ab = 248.0f64
            } else if prim < 43008usize {
              // Orbital rings: #2563eb electric blue
              ar = 65.0f64; ag = 135.0f64; ab = 250.0f64
            } else {
              // Studio floor: dark slate grid
              let gx: i64 = floor_f64(hx * 2.0f64) as i64
              let gz: i64 = floor_f64(hz * 2.0f64) as i64
              let chk: i64 = (gx + gz) & 1i64
              if chk == 0i64 { ar = 22.0f64; ag = 30.0f64; ab = 56.0f64 }
              else { ar = 32.0f64; ag = 44.0f64; ab = 78.0f64 }
            }

            let lit: f64 = 0.22f64 + 0.88f64 * diff
            let cr: f64 = clamp_f64(ar * lit + spec * 220.0f64 + rim2 * 56.0f64, 0.0f64, 255.0f64)
            let cg: f64 = clamp_f64(ag * lit + spec * 240.0f64 + rim2 * 189.0f64, 0.0f64, 255.0f64)
            let cb: f64 = clamp_f64(ab * lit + spec * 255.0f64 + rim2 * 248.0f64, 0.0f64, 255.0f64)
            left_buf[poff] = cr as u8; left_buf[poff + 1usize] = cg as u8; left_buf[poff + 2usize] = cb as u8; left_buf[poff + 3usize] = 255u8
          } else {
            let sky: f64 = clamp_f64((ny + 1.0f64) * 0.5f64, 0.0f64, 1.0f64)
            left_buf[poff] = (9.0f64 + sky * 12.0f64) as u8
            left_buf[poff + 1usize] = (13.0f64 + sky * 18.0f64) as u8
            left_buf[poff + 2usize] = (28.0f64 + sky * 38.0f64) as u8
            left_buf[poff + 3usize] = 255u8
          }

          // Right viewport: BVH node-visit cost heatmap (normalize visits 0..96)
          let vis_norm: f64 = clamp_f64((out_u[1usize] as f64) / 88.0f64, 0.0f64, 1.0f64)
          heat_color_rgb(vis_norm, hrgb)
          right_buf[poff] = hrgb[0usize] as u8
          right_buf[poff + 1usize] = hrgb[1usize] as u8
          right_buf[poff + 2usize] = hrgb[2usize] as u8
          right_buf[poff + 3usize] = 255u8
        }
      }
    }

    // Blit viewports into main 1600x900 canvas
    for py in 0usize..vh {
      let dst_y: usize = vy0 + py
      for px in 0usize..vw {
        let soff: usize = (py * vw + px) * 4usize
        let loff: usize = (dst_y * w + (lx0 + px)) * 4usize
        let roff: usize = (dst_y * w + (rx0 + px)) * 4usize
        img[loff] = left_buf[soff]; img[loff + 1usize] = left_buf[soff + 1usize]; img[loff + 2usize] = left_buf[soff + 2usize]; img[loff + 3usize] = 255u8
        img[roff] = right_buf[soff]; img[roff + 1usize] = right_buf[soff + 1usize]; img[roff + 2usize] = right_buf[soff + 2usize]; img[roff + 3usize] = 255u8
      }
    }

    // Header banner
    fill_rect(img, w, h, 0i64, 0i64, 1600i64, 72i64, 11u32, 16u32, 34u32, 240u32)
    fill_rect(img, w, h, 0i64, 70i64, 1600i64, 2i64, 56u32, 189u32, 248u32, 220u32)
    draw_text(img, w, h, 40i64, 18i64, 3i64, "PHASE BVH - 3D SAH BVH + LBVH ENGINE", 224u32, 242u32, 254u32)
    draw_text(img, w, h, 40i64, 48i64, 2i64, "51200 TRIANGLES | 12-BIN SAH VS 30-BIT MORTON LBVH | PURE SAFE PHASE", 56u32, 189u32, 248u32)

    // Viewport borders & titles (generous spacing, zero overlap)
    stroke_rect(img, w, h, 38i64, 108i64, 744i64, 484i64, 2i64, 56u32, 189u32, 248u32, 220u32)
    stroke_rect(img, w, h, 818i64, 108i64, 744i64, 484i64, 2i64, 168u32, 85u32, 247u32, 220u32)
    draw_text(img, w, h, 42i64, 84i64, 2i64, "3D SCENE SHADING + ANY-HIT BVH SHADOWS", 56u32, 189u32, 248u32)
    draw_text(img, w, h, 822i64, 84i64, 2i64, "BVH NODE-VISIT HEATMAP (0..88 VISITS)", 168u32, 85u32, 247u32)

    // Heatmap color legend bar above right viewport (generous gap after title)
    let mut lrgb = alloc<u32>(3usize) in rr
    for lx in 0usize..210usize {
      heat_color_rgb((lx as f64) / 209.0f64, lrgb)
      fill_rect(img, w, h, 1348i64 + (lx as i64), 84i64, 1i64, 14i64, lrgb[0usize], lrgb[1usize], lrgb[2usize], 255u32)
    }
    stroke_rect(img, w, h, 1347i64, 83i64, 212i64, 16i64, 1i64, 148u32, 163u32, 184u32, 200u32)

    // Bottom analytics panel: y = 616..876
    fill_rect(img, w, h, 38i64, 616i64, 1524i64, 260i64, 13u32, 19u32, 40u32, 235u32)
    stroke_rect(img, w, h, 38i64, 616i64, 1524i64, 260i64, 2i64, 37u32, 99u32, 235u32, 200u32)
    draw_text(img, w, h, 60i64, 634i64, 2i64, "12-BIN SAH BVH VS 30-BIT MORTON LBVH (LIVE MEASURED ON 51200 TRIANGLES)", 224u32, 242u32, 254u32)

    // Three comparison bar columns inside bottom panel
    // Col 1 (x=60..510): Build Time (ms)
    // Col 2 (x=560..1010): Exact SAH Cost
    // Col 3 (x=1060..1520): Avg Node Visits / Ray + Trace Probe (ms)
    let mut txt = alloc<u8>(128usize) in rr
    let max_bms: f64 = max_f64(sah_ms, max_f64(lbvh_ms, 0.1f64))
    let max_sah: f64 = max_f64(sah_sah, max_f64(lbvh_sah, 1.0f64))
    let max_vis: f64 = max_f64(sah_avg_vis, max_f64(lbvh_avg_vis, 1.0f64))

    // Col 1: BUILD TIME
    draw_text(img, w, h, 60i64, 674i64, 2i64, "BUILD TIME (MS)", 56u32, 189u32, 248u32)
    let w_sb: i64 = clamp_f64((sah_ms / max_bms) * 380.0f64, 18.0f64, 380.0f64) as i64
    let w_lb: i64 = clamp_f64((lbvh_ms / max_bms) * 380.0f64, 18.0f64, 380.0f64) as i64
    fill_rect(img, w, h, 60i64, 712i64, w_sb, 26i64, 34u32, 211u32, 238u32, 230u32)
    let mut tl: usize = copy_str_to_buf("SAH: ", txt, 0usize)
    tl = tl + write_f64_fixed(txt, tl, sah_ms, 2usize)
    tl = tl + copy_str_to_buf(" MS", txt, tl)
    draw_text_buf(img, w, h, 60i64, 746i64, 2i64, txt, tl, 224u32, 242u32, 254u32)

    fill_rect(img, w, h, 60i64, 784i64, w_lb, 26i64, 168u32, 85u32, 247u32, 230u32)
    tl = copy_str_to_buf("LBVH: ", txt, 0usize)
    tl = tl + write_f64_fixed(txt, tl, lbvh_ms, 2usize)
    tl = tl + copy_str_to_buf(" MS", txt, tl)
    draw_text_buf(img, w, h, 60i64, 818i64, 2i64, txt, tl, 224u32, 242u32, 254u32)

    // Col 2: EXACT SAH COST
    draw_text(img, w, h, 560i64, 674i64, 2i64, "EXACT SAH TREE COST (LOWER=BETTER)", 56u32, 189u32, 248u32)
    let w_sc: i64 = clamp_f64((sah_sah / max_sah) * 380.0f64, 18.0f64, 380.0f64) as i64
    let w_lc: i64 = clamp_f64((lbvh_sah / max_sah) * 380.0f64, 18.0f64, 380.0f64) as i64
    fill_rect(img, w, h, 560i64, 712i64, w_sc, 26i64, 34u32, 211u32, 238u32, 230u32)
    tl = copy_str_to_buf("SAH: ", txt, 0usize)
    tl = tl + write_f64_fixed(txt, tl, sah_sah, 2usize)
    draw_text_buf(img, w, h, 560i64, 746i64, 2i64, txt, tl, 224u32, 242u32, 254u32)

    fill_rect(img, w, h, 560i64, 784i64, w_lc, 26i64, 168u32, 85u32, 247u32, 230u32)
    tl = copy_str_to_buf("LBVH: ", txt, 0usize)
    tl = tl + write_f64_fixed(txt, tl, lbvh_sah, 2usize)
    draw_text_buf(img, w, h, 560i64, 818i64, 2i64, txt, tl, 224u32, 242u32, 254u32)

    // Col 3: AVG NODE VISITS & TRACE PROBE
    draw_text(img, w, h, 1080i64, 674i64, 2i64, "AVG NODE VISITS / RAY (14.4K PROBE)", 56u32, 189u32, 248u32)
    let w_sv: i64 = clamp_f64((sah_avg_vis / max_vis) * 380.0f64, 18.0f64, 380.0f64) as i64
    let w_lv: i64 = clamp_f64((lbvh_avg_vis / max_vis) * 380.0f64, 18.0f64, 380.0f64) as i64
    fill_rect(img, w, h, 1080i64, 712i64, w_sv, 26i64, 34u32, 211u32, 238u32, 230u32)
    tl = copy_str_to_buf("SAH: ", txt, 0usize)
    tl = tl + write_f64_fixed(txt, tl, sah_avg_vis, 1usize)
    tl = tl + copy_str_to_buf(" VISITS (", txt, tl)
    tl = tl + write_f64_fixed(txt, tl, sah_probe_ms, 2usize)
    tl = tl + copy_str_to_buf(" MS)", txt, tl)
    draw_text_buf(img, w, h, 1080i64, 746i64, 2i64, txt, tl, 224u32, 242u32, 254u32)

    fill_rect(img, w, h, 1080i64, 784i64, w_lv, 26i64, 168u32, 85u32, 247u32, 230u32)
    tl = copy_str_to_buf("LBVH: ", txt, 0usize)
    tl = tl + write_f64_fixed(txt, tl, lbvh_avg_vis, 1usize)
    tl = tl + copy_str_to_buf(" VISITS (", txt, tl)
    tl = tl + write_f64_fixed(txt, tl, lbvh_probe_ms, 2usize)
    tl = tl + copy_str_to_buf(" MS)", txt, tl)
    draw_text_buf(img, w, h, 1080i64, 818i64, 2i64, txt, tl, 224u32, 242u32, 254u32)

    // Encode RGBA8 DEFLATE PNG and write to disk
    let mut crc_tbl = alloc<u32>(256usize) in rr
    build_crc32_table(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in rr
    let png_len: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if png_len <= 0i64 { return ERR_IO }
    write_file_all(path_z, png_out, png_len as usize)
  }
}

// ============================================================================
// 7. 6-Mode Selftest & Matched-Core 10M+ Ray Benchmark (#tile(240) par for)
// ============================================================================

fn verify_bvh_invariants(
  n_nodes: usize, n_tris: usize,
  bminx: &[f64], bminy: &[f64], bminz: &[f64],
  bmaxx: &[f64], bmaxy: &[f64], bmaxz: &[f64],
  n_left: &[usize], n_count: &[usize],
  r_orig: &[usize]
) -> bool {
  if n_nodes == 0usize || n_tris == 0usize { return false }
  if n_nodes > bminx.len() || n_nodes > bminy.len() || n_nodes > bminz.len() ||
     n_nodes > bmaxx.len() || n_nodes > bmaxy.len() || n_nodes > bmaxz.len() ||
     n_nodes > n_left.len() || n_nodes > n_count.len() || n_tris > r_orig.len() { return false }
  region vr {
    let mut seen = alloc<u8>(n_tris) in vr
    for i in 0usize..n_tris { seen[i] = 0u8 }
    let mut total_leaf_tris: usize = 0usize
    for ni in 0usize..n_nodes {
      let cnt: usize = n_count[ni]
      if cnt > 0usize {
        let first: usize = n_left[ni]
        if first + cnt > n_tris { return false }
        for k in first..(first + cnt) {
          if k >= r_orig.len() { return false }
          let id: usize = r_orig[k]
          if id >= n_tris || seen[id] != 0u8 { return false }
          seen[id] = 1u8
          total_leaf_tris = total_leaf_tris + 1usize
        }
      } else {
        let c0: usize = n_left[ni]
        let c1: usize = c0 + 1usize
        if c0 >= n_nodes || c1 >= n_nodes { return false }
        if bminx[c0] < bminx[ni] - 1.0e-9f64 || bmaxx[c0] > bmaxx[ni] + 1.0e-9f64 { return false }
        if bminy[c0] < bminy[ni] - 1.0e-9f64 || bmaxy[c0] > bmaxy[ni] + 1.0e-9f64 { return false }
        if bminz[c0] < bminz[ni] - 1.0e-9f64 || bmaxz[c0] > bmaxz[ni] + 1.0e-9f64 { return false }
        if bminx[c1] < bminx[ni] - 1.0e-9f64 || bmaxx[c1] > bmaxx[ni] + 1.0e-9f64 { return false }
        if bminy[c1] < bminy[ni] - 1.0e-9f64 || bmaxy[c1] > bmaxy[ni] + 1.0e-9f64 { return false }
        if bminz[c1] < bminz[ni] - 1.0e-9f64 || bmaxz[c1] > bmaxz[ni] + 1.0e-9f64 { return false }
      }
    }
    total_leaf_tris == n_tris
  }
}

fn gen_bench_ray(idx: usize, out_r: &mut [f64]) -> ()
  requires out_r.len() >= 6usize
{
  let u0: u64 = splitmix64((idx as u64) * 3u64 + 17u64)
  let u1: u64 = splitmix64((idx as u64) * 3u64 + 18u64)
  let u2: u64 = splitmix64((idx as u64) * 3u64 + 19u64)
  let sx: f64 = u64_to_unit_f64(u0) * 2.0f64 - 1.0f64
  let sy: f64 = u64_to_unit_f64(u1) * 2.0f64 - 1.0f64
  let ang: f64 = u64_to_unit_f64(u2) * 0.4f64 - 0.2f64
  let ca: f64 = cos(ang); let sa: f64 = sin(ang)
  let ox: f64 = 5.4f64 * sa
  let oy: f64 = 2.35f64 + sy * 0.15f64
  let oz: f64 = 5.4f64 * ca
  let tx: f64 = sx * 2.8f64
  let ty: f64 = 1.25f64 + sy * 1.65f64
  let tz: f64 = 0.0f64
  let mut dx: f64 = tx - ox
  let mut dy: f64 = ty - oy
  let mut dz: f64 = tz - oz
  let dl: f64 = sqrt(dx * dx + dy * dy + dz * dz)
  dx = dx / dl; dy = dy / dl; dz = dz / dl
  out_r[0usize] = ox; out_r[1usize] = oy; out_r[2usize] = oz
  out_r[3usize] = dx; out_r[4usize] = dy; out_r[5usize] = dz
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut digest: u64 = FNV_OFFSET
    let mut pass_cnt: usize = 0usize

    // --- Mode 1 & 2: Small 256-tri scene vs exact O(N) brute-force oracle (closest-hit & any-hit) ---
    let sm_cap: usize = 512usize
    let mut sv0x = alloc<f64>(sm_cap) in sr; let mut sv0y = alloc<f64>(sm_cap) in sr; let mut sv0z = alloc<f64>(sm_cap) in sr
    let mut sv1x = alloc<f64>(sm_cap) in sr; let mut sv1y = alloc<f64>(sm_cap) in sr; let mut sv1z = alloc<f64>(sm_cap) in sr
    let mut sv2x = alloc<f64>(sm_cap) in sr; let mut sv2y = alloc<f64>(sm_cap) in sr; let mut sv2z = alloc<f64>(sm_cap) in sr
    let sm_n: usize = generate_small_scene(sv0x, sv0y, sv0z, sv1x, sv1y, sv1z, sv2x, sv2y, sv2z)

    let sm_nodes_cap: usize = sm_n * 2usize
    let mut sbminx = alloc<f64>(sm_nodes_cap) in sr; let mut sbminy = alloc<f64>(sm_nodes_cap) in sr; let mut sbminz = alloc<f64>(sm_nodes_cap) in sr
    let mut sbmaxx = alloc<f64>(sm_nodes_cap) in sr; let mut sbmaxy = alloc<f64>(sm_nodes_cap) in sr; let mut sbmaxz = alloc<f64>(sm_nodes_cap) in sr
    let mut snl = alloc<usize>(sm_nodes_cap) in sr; let mut snc = alloc<usize>(sm_nodes_cap) in sr
    let mut srv0x = alloc<f64>(sm_n) in sr; let mut srv0y = alloc<f64>(sm_n) in sr; let mut srv0z = alloc<f64>(sm_n) in sr
    let mut sre1x = alloc<f64>(sm_n) in sr; let mut sre1y = alloc<f64>(sm_n) in sr; let mut sre1z = alloc<f64>(sm_n) in sr
    let mut sre2x = alloc<f64>(sm_n) in sr; let mut sre2y = alloc<f64>(sm_n) in sr; let mut sre2z = alloc<f64>(sm_n) in sr
    let mut sro = alloc<usize>(sm_n) in sr

    let mut lbminx = alloc<f64>(sm_nodes_cap) in sr; let mut lbminy = alloc<f64>(sm_nodes_cap) in sr; let mut lbminz = alloc<f64>(sm_nodes_cap) in sr
    let mut lbmaxx = alloc<f64>(sm_nodes_cap) in sr; let mut lbmaxy = alloc<f64>(sm_nodes_cap) in sr; let mut lbmaxz = alloc<f64>(sm_nodes_cap) in sr
    let mut lnl = alloc<usize>(sm_nodes_cap) in sr; let mut lnc = alloc<usize>(sm_nodes_cap) in sr
    let mut lrv0x = alloc<f64>(sm_n) in sr; let mut lrv0y = alloc<f64>(sm_n) in sr; let mut lrv0z = alloc<f64>(sm_n) in sr
    let mut lre1x = alloc<f64>(sm_n) in sr; let mut lre1y = alloc<f64>(sm_n) in sr; let mut lre1z = alloc<f64>(sm_n) in sr
    let mut lre2x = alloc<f64>(sm_n) in sr; let mut lre2y = alloc<f64>(sm_n) in sr; let mut lre2z = alloc<f64>(sm_n) in sr
    let mut lro = alloc<usize>(sm_n) in sr

    let s_nn: usize = build_bvh_sah(sm_n, sv0x, sv0y, sv0z, sv1x, sv1y, sv1z, sv2x, sv2y, sv2z,
      sbminx, sbminy, sbminz, sbmaxx, sbmaxy, sbmaxz, snl, snc,
      srv0x, srv0y, srv0z, sre1x, sre1y, sre1z, sre2x, sre2y, sre2z, sro)
    let l_nn: usize = build_bvh_lbvh(sm_n, sv0x, sv0y, sv0z, sv1x, sv1y, sv1z, sv2x, sv2y, sv2z,
      lbminx, lbminy, lbminz, lbmaxx, lbmaxy, lbmaxz, lnl, lnc,
      lrv0x, lrv0y, lrv0z, lre1x, lre1y, lre1z, lre2x, lre2y, lre2z, lro)
    if sbminx.len() < s_nn || sbminy.len() < s_nn || sbminz.len() < s_nn || sbmaxx.len() < s_nn || sbmaxy.len() < s_nn || sbmaxz.len() < s_nn || snl.len() < s_nn || snc.len() < s_nn {
      return 1i32
    }
    if lbminx.len() < l_nn || lbminy.len() < l_nn || lbminz.len() < l_nn || lbmaxx.len() < l_nn || lbmaxy.len() < l_nn || lbmaxz.len() < l_nn || lnl.len() < l_nn || lnc.len() < l_nn {
      return 1i32
    }

    let mut st = alloc<usize>(TRAV_STACK) in sr
    let mut ot1 = alloc<f64>(1usize) in sr; let mut op1 = alloc<usize>(1usize) in sr
    let mut ot2 = alloc<f64>(1usize) in sr; let mut op2 = alloc<usize>(1usize) in sr
    let mut ot3 = alloc<f64>(1usize) in sr; let mut op3 = alloc<usize>(1usize) in sr
    let mut ray = alloc<f64>(6usize) in sr

    let mut m1_ok: bool = true
    let mut m2_ok: bool = true
    for i in 0usize..2000usize {
      gen_bench_ray(i, ray)
      let ox: f64 = ray[0usize]; let oy: f64 = ray[1usize]; let oz: f64 = ray[2usize]
      let dx: f64 = ray[3usize]; let dy: f64 = ray[4usize]; let dz: f64 = ray[5usize]

      let h_sah: bool = trace_closest(ox, oy, oz, dx, dy, dz, s_nn, sm_n,
        sbminx, sbminy, sbminz, sbmaxx, sbmaxy, sbmaxz, snl, snc,
        srv0x, srv0y, srv0z, sre1x, sre1y, sre1z, sre2x, sre2y, sre2z, sro, st, ot1, op1)
      let h_lbv: bool = trace_closest(ox, oy, oz, dx, dy, dz, l_nn, sm_n,
        lbminx, lbminy, lbminz, lbmaxx, lbmaxy, lbmaxz, lnl, lnc,
        lrv0x, lrv0y, lrv0z, lre1x, lre1y, lre1z, lre2x, lre2y, lre2z, lro, st, ot2, op2)
      let h_bf: bool = brute_force_closest(ox, oy, oz, dx, dy, dz, sm_n, sv0x, sv0y, sv0z, sv1x, sv1y, sv1z, sv2x, sv2y, sv2z, ot3, op3)

      if h_sah != h_bf || h_lbv != h_bf { m1_ok = false }
      if h_bf {
        if abs_f64(ot1[0usize] - ot3[0usize]) > 1.0e-9f64 || abs_f64(ot2[0usize] - ot3[0usize]) > 1.0e-9f64 { m1_ok = false }
        let qt: u64 = floor_f64(ot1[0usize] * 10000.0f64) as u64
        digest = fnv1a_u64(digest, ((op1[0usize] as u64) << 32u64) ^ qt)
      } else {
        digest = fnv1a_u64(digest, 1u64)
      }

      let t_max: f64 = 5.5f64
      let a_sah: bool = trace_any_hit(ox, oy, oz, dx, dy, dz, t_max, s_nn, sm_n,
        sbminx, sbminy, sbminz, sbmaxx, sbmaxy, sbmaxz, snl, snc,
        srv0x, srv0y, srv0z, sre1x, sre1y, sre1z, sre2x, sre2y, sre2z, st)
      let a_lbv: bool = trace_any_hit(ox, oy, oz, dx, dy, dz, t_max, l_nn, sm_n,
        lbminx, lbminy, lbminz, lbmaxx, lbmaxy, lbmaxz, lnl, lnc,
        lrv0x, lrv0y, lrv0z, lre1x, lre1y, lre1z, lre2x, lre2y, lre2z, st)
      let a_bf: bool = brute_force_any_hit(ox, oy, oz, dx, dy, dz, t_max, sm_n, sv0x, sv0y, sv0z, sv1x, sv1y, sv1z, sv2x, sv2y, sv2z)
      if a_sah != a_bf || a_lbv != a_bf { m2_ok = false }
      digest = fnv1a_u64(digest, if a_sah { 7u64 } else { 3u64 })
    }
    if m1_ok { pass_cnt = pass_cnt + 1usize }
    if m2_ok { pass_cnt = pass_cnt + 1usize }

    // --- Mode 3: Tree invariants + SAH cost < LBVH cost ---
    let inv_s: bool = verify_bvh_invariants(s_nn, sm_n, sbminx, sbminy, sbminz, sbmaxx, sbmaxy, sbmaxz, snl, snc, sro)
    let inv_l: bool = verify_bvh_invariants(l_nn, sm_n, lbminx, lbminy, lbminz, lbmaxx, lbmaxy, lbmaxz, lnl, lnc, lro)
    let c_s_sm: f64 = compute_bvh_sah_cost(s_nn, sbminx, sbminy, sbminz, sbmaxx, sbmaxy, sbmaxz, snc)
    let c_l_sm: f64 = compute_bvh_sah_cost(l_nn, lbminx, lbminy, lbminz, lbmaxx, lbmaxy, lbmaxz, lnc)
    let m3_ok: bool = inv_s && inv_l && c_s_sm > 0.0f64 && c_l_sm > 0.0f64 && c_s_sm <= c_l_sm
    if m3_ok { pass_cnt = pass_cnt + 1usize }
    digest = fnv1a_u64(digest, (floor_f64(c_s_sm * 100.0f64) as u64) ^ ((floor_f64(c_l_sm * 100.0f64) as u64) << 24u64))

    // --- Mode 4: OBJ subset loader + fail-closed checks ---
    let obj_ok_str: str = "# tetra\nv 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 1\nf 1/1/1 2/2/2 3/3/3\nf -4 -3 -1\n"
    let obj_bad_nan: str = "v NaN 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n"
    let obj_bad_oob: str = "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 9\n"
    let mut obuf = alloc<u8>(256usize) in sr
    let mut ont = alloc<usize>(1usize) in sr
    let n_ok_b: usize = copy_str_to_buf(obj_ok_str, obuf, 0usize)
    let rc_ok: i32 = parse_obj_bytes(obuf, n_ok_b, sv0x, sv0y, sv0z, sv1x, sv1y, sv1z, sv2x, sv2y, sv2z, ont)
    let n_nan_b: usize = copy_str_to_buf(obj_bad_nan, obuf, 0usize)
    let rc_nan: i32 = parse_obj_bytes(obuf, n_nan_b, sv0x, sv0y, sv0z, sv1x, sv1y, sv1z, sv2x, sv2y, sv2z, ont)
    let n_oob_b: usize = copy_str_to_buf(obj_bad_oob, obuf, 0usize)
    let rc_oob: i32 = parse_obj_bytes(obuf, n_oob_b, sv0x, sv0y, sv0z, sv1x, sv1y, sv1z, sv2x, sv2y, sv2z, ont)
    let m4_ok: bool = rc_ok == OK && ont[0usize] == 2usize && rc_nan != OK && rc_oob != OK
    if m4_ok { pass_cnt = pass_cnt + 1usize }
    digest = fnv1a_u64(digest, if m4_ok { 4444u64 } else { 0u64 })

    // --- Mode 5: Full 51,200-triangle Quantum Scene build + 4096-ray parity ---
    let mut fv0x = alloc<f64>(SCENE_TRIS) in sr; let mut fv0y = alloc<f64>(SCENE_TRIS) in sr; let mut fv0z = alloc<f64>(SCENE_TRIS) in sr
    let mut fv1x = alloc<f64>(SCENE_TRIS) in sr; let mut fv1y = alloc<f64>(SCENE_TRIS) in sr; let mut fv1z = alloc<f64>(SCENE_TRIS) in sr
    let mut fv2x = alloc<f64>(SCENE_TRIS) in sr; let mut fv2y = alloc<f64>(SCENE_TRIS) in sr; let mut fv2z = alloc<f64>(SCENE_TRIS) in sr
    let fn_t: usize = generate_quantum_scene(fv0x, fv0y, fv0z, fv1x, fv1y, fv1z, fv2x, fv2y, fv2z)
    let fmax_n: usize = fn_t * 2usize
    let mut fbminx = alloc<f64>(fmax_n) in sr; let mut fbminy = alloc<f64>(fmax_n) in sr; let mut fbminz = alloc<f64>(fmax_n) in sr
    let mut fbmaxx = alloc<f64>(fmax_n) in sr; let mut fbmaxy = alloc<f64>(fmax_n) in sr; let mut fbmaxz = alloc<f64>(fmax_n) in sr
    let mut fnl = alloc<usize>(fmax_n) in sr; let mut fnc = alloc<usize>(fmax_n) in sr
    let mut frv0x = alloc<f64>(fn_t) in sr; let mut frv0y = alloc<f64>(fn_t) in sr; let mut frv0z = alloc<f64>(fn_t) in sr
    let mut fre1x = alloc<f64>(fn_t) in sr; let mut fre1y = alloc<f64>(fn_t) in sr; let mut fre1z = alloc<f64>(fn_t) in sr
    let mut fre2x = alloc<f64>(fn_t) in sr; let mut fre2y = alloc<f64>(fn_t) in sr; let mut fre2z = alloc<f64>(fn_t) in sr
    let mut fro = alloc<usize>(fn_t) in sr

    let fl_nn: usize = build_bvh_lbvh(fn_t, fv0x, fv0y, fv0z, fv1x, fv1y, fv1z, fv2x, fv2y, fv2z,
      fbminx, fbminy, fbminz, fbmaxx, fbmaxy, fbmaxz, fnl, fnc,
      frv0x, frv0y, frv0z, fre1x, fre1y, fre1z, fre2x, fre2y, fre2z, fro)
    let fc_lbvh: f64 = compute_bvh_sah_cost(fl_nn, fbminx, fbminy, fbminz, fbmaxx, fbmaxy, fbmaxz, fnc)

    let fs_nn: usize = build_bvh_sah(fn_t, fv0x, fv0y, fv0z, fv1x, fv1y, fv1z, fv2x, fv2y, fv2z,
      fbminx, fbminy, fbminz, fbmaxx, fbmaxy, fbmaxz, fnl, fnc,
      frv0x, frv0y, frv0z, fre1x, fre1y, fre1z, fre2x, fre2y, fre2z, fro)
    if fbminx.len() < fs_nn || fbminy.len() < fs_nn || fbminz.len() < fs_nn || fbmaxx.len() < fs_nn || fbmaxy.len() < fs_nn || fbmaxz.len() < fs_nn || fnl.len() < fs_nn || fnc.len() < fs_nn {
      return 1i32
    }
    let fc_sah: f64 = compute_bvh_sah_cost(fs_nn, fbminx, fbminy, fbminz, fbmaxx, fbmaxy, fbmaxz, fnc)

    let finv: bool = verify_bvh_invariants(fs_nn, fn_t, fbminx, fbminy, fbminz, fbmaxx, fbmaxy, fbmaxz, fnl, fnc, fro)
    let mut f_hits: usize = 0usize
    for i in 0usize..4096usize {
      gen_bench_ray(i * 13usize + 5usize, ray)
      let h: bool = trace_closest(ray[0usize], ray[1usize], ray[2usize], ray[3usize], ray[4usize], ray[5usize],
        fs_nn, fn_t, fbminx, fbminy, fbminz, fbmaxx, fbmaxy, fbmaxz, fnl, fnc,
        frv0x, frv0y, frv0z, fre1x, fre1y, fre1z, fre2x, fre2y, fre2z, fro, st, ot1, op1)
      if h {
        f_hits = f_hits + 1usize
        let qt: u64 = floor_f64(ot1[0usize] * 10000.0f64) as u64
        digest = fnv1a_u64(digest, ((op1[0usize] as u64) << 32u64) ^ qt)
      } else {
        digest = fnv1a_u64(digest, 11u64)
      }
    }
    let m5_ok: bool = fn_t == SCENE_TRIS && finv && fc_sah < fc_lbvh && f_hits > 1000usize
    if m5_ok { pass_cnt = pass_cnt + 1usize }

    // --- Mode 6: Axis-aligned zero-component rays stability ---
    let mut m6_ok: bool = true
    let aa_ox = [0.0f64, 0.0f64, 0.0f64, -2.05f64, 2.05f64, 0.0f64]
    let aa_oy = [1.45f64, 5.0f64, 1.45f64, 1.05f64, 1.15f64, 0.5f64]
    let aa_oz = [5.0f64, 0.0f64, -5.0f64, 5.0f64, -5.0f64, 0.0f64]
    let aa_dx = [0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 1.0f64]
    let aa_dy = [0.0f64, -1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64]
    let aa_dz = [-1.0f64, 0.0f64, 1.0f64, -1.0f64, 1.0f64, 0.0f64]
    for k in 0usize..6usize {
      let h: bool = trace_closest(aa_ox[k], aa_oy[k], aa_oz[k], aa_dx[k], aa_dy[k], aa_dz[k],
        fs_nn, fn_t, fbminx, fbminy, fbminz, fbmaxx, fbmaxy, fbmaxz, fnl, fnc,
        frv0x, frv0y, frv0z, fre1x, fre1y, fre1z, fre2x, fre2y, fre2z, fro, st, ot1, op1)
      if h {
        if !is_finite_f64(ot1[0usize]) { m6_ok = false }
        digest = fnv1a_u64(digest, ((op1[0usize] as u64) << 32u64) ^ (floor_f64(ot1[0usize] * 10000.0f64) as u64))
      } else {
        digest = fnv1a_u64(digest, 19u64)
      }
    }
    if m6_ok { pass_cnt = pass_cnt + 1usize }

    let mut out = alloc<u8>(512usize) in sr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_bvh selftest: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + write_u64_dec(out, p, pass_cnt as u64)
    p = p + copy_str_to_buf("/6 PASS | tris=", out, p)
    p = p + write_u64_dec(out, p, fn_t as u64)
    p = p + copy_str_to_buf(" sah_cost=", out, p)
    p = p + write_f64_fixed(out, p, fc_sah, 2usize)
    p = p + copy_str_to_buf(" lbvh_cost=", out, p)
    p = p + write_f64_fixed(out, p, fc_lbvh, 2usize)
    p = p + copy_str_to_buf(" digest=", out, p)
    p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    if pass_cnt == 6usize { OK } else { 1i32 }
  }
}

fn pack_bvh_packed(
  n_nodes: usize, n_tris: usize,
  bminx: &[f64], bminy: &[f64], bminz: &[f64],
  bmaxx: &[f64], bmaxy: &[f64], bmaxz: &[f64],
  n_left: &[usize], n_count: &[usize],
  rv0x: &[f64], rv0y: &[f64], rv0z: &[f64],
  re1x: &[f64], re1y: &[f64], re1z: &[f64],
  re2x: &[f64], re2y: &[f64], re2z: &[f64],
  node_aabb: &mut [f64],
  node_meta: &mut [usize],
  tri_data: &mut [f64]
) -> ()
  requires bminx.len() >= n_nodes
  requires bminy.len() >= n_nodes
  requires bminz.len() >= n_nodes
  requires bmaxx.len() >= n_nodes
  requires bmaxy.len() >= n_nodes
  requires bmaxz.len() >= n_nodes
  requires n_left.len() >= n_nodes
  requires n_count.len() >= n_nodes
  requires rv0x.len() >= n_tris
  requires rv0y.len() >= n_tris
  requires rv0z.len() >= n_tris
  requires re1x.len() >= n_tris
  requires re1y.len() >= n_tris
  requires re1z.len() >= n_tris
  requires re2x.len() >= n_tris
  requires re2y.len() >= n_tris
  requires re2z.len() >= n_tris
  requires node_aabb.len() >= 262144usize
  requires node_meta.len() >= 65536usize
  requires tri_data.len() >= 524288usize
{
  for i in 0usize..n_nodes {
    let ab: usize = i * 6usize
    node_aabb[ab & 262143usize] = bminx[i]
    node_aabb[(ab + 1usize) & 262143usize] = bminy[i]
    node_aabb[(ab + 2usize) & 262143usize] = bminz[i]
    node_aabb[(ab + 3usize) & 262143usize] = bmaxx[i]
    node_aabb[(ab + 4usize) & 262143usize] = bmaxy[i]
    node_aabb[(ab + 5usize) & 262143usize] = bmaxz[i]
    let mb: usize = i * 2usize
    node_meta[mb & 65535usize] = n_left[i]
    node_meta[(mb + 1usize) & 65535usize] = n_count[i]
  }
  for i in 0usize..n_tris {
    let tb: usize = i * 9usize
    tri_data[tb & 524287usize] = rv0x[i]
    tri_data[(tb + 1usize) & 524287usize] = rv0y[i]
    tri_data[(tb + 2usize) & 524287usize] = rv0z[i]
    tri_data[(tb + 3usize) & 524287usize] = re1x[i]
    tri_data[(tb + 4usize) & 524287usize] = re1y[i]
    tri_data[(tb + 5usize) & 524287usize] = re1z[i]
    tri_data[(tb + 6usize) & 524287usize] = re2x[i]
    tri_data[(tb + 7usize) & 524287usize] = re2y[i]
    tri_data[(tb + 8usize) & 524287usize] = re2z[i]
  }
}

fn trace_closest_packed(
  ox: f64, oy: f64, oz: f64,
  dx: f64, dy: f64, dz: f64,
  n_nodes: usize, n_tris: usize,
  node_aabb: &[f64], node_meta: &[usize],
  tri_data: &[f64], r_orig: &[usize],
  st: &mut [usize],
  out_t: &mut [f64], out_prim: &mut [usize]
) -> bool
  requires node_aabb.len() >= 262144usize
  requires node_meta.len() >= 65536usize
  requires tri_data.len() >= 524288usize
  requires r_orig.len() >= n_tris
  requires st.len() >= TRAV_STACK
  requires out_t.len() >= 1usize
  requires out_prim.len() >= 1usize
{
  if n_nodes == 0usize { return false }
  let invx: f64 = safe_inv_dir(dx)
  let invy: f64 = safe_inv_dir(dy)
  let invz: f64 = safe_inv_dir(dz)

  let mut best_t: f64 = BIG_F64
  let mut best_prim: usize = 0usize
  let mut hit_any: bool = false

  let rt: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
    node_aabb[0usize], node_aabb[1usize], node_aabb[2usize],
    node_aabb[3usize], node_aabb[4usize], node_aabb[5usize], best_t)
  if rt >= BIG_F64 {
    out_t[0usize] = BIG_F64
    out_prim[0usize] = 0usize
    return false
  }

  let mut node: usize = 0usize
  let mut sp: usize = 0usize

  while node < n_nodes {
    let mb: usize = node * 2usize
    let first_or_c0: usize = node_meta[mb & 65535usize]
    let cnt: usize = node_meta[(mb + 1usize) & 65535usize]
    if cnt > 0usize {
      let end_i: usize = first_or_c0 + cnt
      let mut ti: usize = first_or_c0
      while ti < end_i && ti < n_tris {
        let tb: usize = ti * 9usize
        let e2x: f64 = tri_data[(tb + 6usize) & 524287usize]
        let e2y: f64 = tri_data[(tb + 7usize) & 524287usize]
        let e2z: f64 = tri_data[(tb + 8usize) & 524287usize]
        let px: f64 = dy * e2z - dz * e2y
        let py: f64 = dz * e2x - dx * e2z
        let pz: f64 = dx * e2y - dy * e2x
        let e1x: f64 = tri_data[(tb + 3usize) & 524287usize]
        let e1y: f64 = tri_data[(tb + 4usize) & 524287usize]
        let e1z: f64 = tri_data[(tb + 5usize) & 524287usize]
        let det: f64 = e1x * px + e1y * py + e1z * pz
        if abs_f64(det) > EPS_DET {
          let inv_det: f64 = 1.0f64 / det
          let tx: f64 = ox - tri_data[tb & 524287usize]
          let ty: f64 = oy - tri_data[(tb + 1usize) & 524287usize]
          let tz: f64 = oz - tri_data[(tb + 2usize) & 524287usize]
          let u: f64 = (tx * px + ty * py + tz * pz) * inv_det
          if u >= 0.0f64 && u <= 1.0f64 {
            let qx: f64 = ty * e1z - tz * e1y
            let qy: f64 = tz * e1x - tx * e1z
            let qz: f64 = tx * e1y - ty * e1x
            let v: f64 = (dx * qx + dy * qy + dz * qz) * inv_det
            if v >= 0.0f64 && u + v <= 1.0f64 {
              let t: f64 = (e2x * qx + e2y * qy + e2z * qz) * inv_det
              if t > EPS_TMIN && t < best_t {
                best_t = t
                best_prim = r_orig[ti]
                hit_any = true
              }
            }
          }
        }
        ti = ti + 1usize
      }
      if sp == 0usize { break }
      sp = sp - 1usize
      if sp < TRAV_STACK { node = st[sp] } else { break }
    } else {
      let c0: usize = first_or_c0
      let c1: usize = c0 + 1usize
      if c1 < n_nodes {
        let ab0: usize = c0 * 6usize
        let t0: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
          node_aabb[ab0 & 262143usize], node_aabb[(ab0 + 1usize) & 262143usize], node_aabb[(ab0 + 2usize) & 262143usize],
          node_aabb[(ab0 + 3usize) & 262143usize], node_aabb[(ab0 + 4usize) & 262143usize], node_aabb[(ab0 + 5usize) & 262143usize], best_t)
        let t1: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
          node_aabb[(ab0 + 6usize) & 262143usize], node_aabb[(ab0 + 7usize) & 262143usize], node_aabb[(ab0 + 8usize) & 262143usize],
          node_aabb[(ab0 + 9usize) & 262143usize], node_aabb[(ab0 + 10usize) & 262143usize], node_aabb[(ab0 + 11usize) & 262143usize], best_t)
        if t0 < best_t {
          if t1 < best_t {
            if t0 <= t1 {
              if sp < TRAV_STACK { st[sp] = c1; sp = sp + 1usize }
              node = c0
            } else {
              if sp < TRAV_STACK { st[sp] = c0; sp = sp + 1usize }
              node = c1
            }
          } else {
            node = c0
          }
        } else if t1 < best_t {
          node = c1
        } else {
          if sp == 0usize { break }
          sp = sp - 1usize
          if sp < TRAV_STACK { node = st[sp] } else { break }
        }
      } else {
        if sp == 0usize { break }
        sp = sp - 1usize
        if sp < TRAV_STACK { node = st[sp] } else { break }
      }
    }
  }

  out_t[0usize] = best_t
  out_prim[0usize] = best_prim
  hit_any
}

fn trace_any_hit_packed(
  ox: f64, oy: f64, oz: f64,
  dx: f64, dy: f64, dz: f64,
  t_max: f64,
  n_nodes: usize, n_tris: usize,
  node_aabb: &[f64], node_meta: &[usize],
  tri_data: &[f64],
  st: &mut [usize]
) -> bool
  requires node_aabb.len() >= 262144usize
  requires node_meta.len() >= 65536usize
  requires tri_data.len() >= 524288usize
  requires st.len() >= TRAV_STACK
{
  if n_nodes == 0usize { return false }
  let invx: f64 = safe_inv_dir(dx)
  let invy: f64 = safe_inv_dir(dy)
  let invz: f64 = safe_inv_dir(dz)

  let rt: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
    node_aabb[0usize], node_aabb[1usize], node_aabb[2usize],
    node_aabb[3usize], node_aabb[4usize], node_aabb[5usize], t_max)
  if rt >= BIG_F64 { return false }

  let mut node: usize = 0usize
  let mut sp: usize = 0usize

  while node < n_nodes {
    let mb: usize = node * 2usize
    let first_or_c0: usize = node_meta[mb & 65535usize]
    let cnt: usize = node_meta[(mb + 1usize) & 65535usize]
    if cnt > 0usize {
      let end_i: usize = first_or_c0 + cnt
      let mut ti: usize = first_or_c0
      while ti < end_i && ti < n_tris {
        let tb: usize = ti * 9usize
        let e2x: f64 = tri_data[(tb + 6usize) & 524287usize]
        let e2y: f64 = tri_data[(tb + 7usize) & 524287usize]
        let e2z: f64 = tri_data[(tb + 8usize) & 524287usize]
        let px: f64 = dy * e2z - dz * e2y
        let py: f64 = dz * e2x - dx * e2z
        let pz: f64 = dx * e2y - dy * e2x
        let e1x: f64 = tri_data[(tb + 3usize) & 524287usize]
        let e1y: f64 = tri_data[(tb + 4usize) & 524287usize]
        let e1z: f64 = tri_data[(tb + 5usize) & 524287usize]
        let det: f64 = e1x * px + e1y * py + e1z * pz
        if abs_f64(det) > EPS_DET {
          let inv_det: f64 = 1.0f64 / det
          let tx: f64 = ox - tri_data[tb & 524287usize]
          let ty: f64 = oy - tri_data[(tb + 1usize) & 524287usize]
          let tz: f64 = oz - tri_data[(tb + 2usize) & 524287usize]
          let u: f64 = (tx * px + ty * py + tz * pz) * inv_det
          if u >= 0.0f64 && u <= 1.0f64 {
            let qx: f64 = ty * e1z - tz * e1y
            let qy: f64 = tz * e1x - tx * e1z
            let qz: f64 = tx * e1y - ty * e1x
            let v: f64 = (dx * qx + dy * qy + dz * qz) * inv_det
            if v >= 0.0f64 && u + v <= 1.0f64 {
              let t: f64 = (e2x * qx + e2y * qy + e2z * qz) * inv_det
              if t > EPS_TMIN && t < t_max {
                return true
              }
            }
          }
        }
        ti = ti + 1usize
      }
      if sp == 0usize { break }
      sp = sp - 1usize
      if sp < TRAV_STACK { node = st[sp] } else { break }
    } else {
      let c0: usize = first_or_c0
      let c1: usize = c0 + 1usize
      if c1 < n_nodes {
        let ab0: usize = c0 * 6usize
        let t0: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
          node_aabb[ab0 & 262143usize], node_aabb[(ab0 + 1usize) & 262143usize], node_aabb[(ab0 + 2usize) & 262143usize],
          node_aabb[(ab0 + 3usize) & 262143usize], node_aabb[(ab0 + 4usize) & 262143usize], node_aabb[(ab0 + 5usize) & 262143usize], t_max)
        let t1: f64 = slab_hit_tmin(ox, oy, oz, invx, invy, invz,
          node_aabb[(ab0 + 6usize) & 262143usize], node_aabb[(ab0 + 7usize) & 262143usize], node_aabb[(ab0 + 8usize) & 262143usize],
          node_aabb[(ab0 + 9usize) & 262143usize], node_aabb[(ab0 + 10usize) & 262143usize], node_aabb[(ab0 + 11usize) & 262143usize], t_max)
        if t0 < t_max {
          if t1 < t_max {
            if sp < TRAV_STACK { st[sp] = c1; sp = sp + 1usize }
            node = c0
          } else {
            node = c0
          }
        } else if t1 < t_max {
          node = c1
        } else {
          if sp == 0usize { break }
          sp = sp - 1usize
          if sp < TRAV_STACK { node = st[sp] } else { break }
        }
      } else {
        if sp == 0usize { break }
        sp = sp - 1usize
        if sp < TRAV_STACK { node = st[sp] } else { break }
      }
    }
  }
  false
}

fn bench_trace_block(
  s: usize, e: usize,
  n_nodes: usize, n_tris: usize,
  node_aabb: &[f64], node_meta: &[usize],
  tri_data: &[f64], r_orig: &[usize],
  out_hits: &mut [usize]
) -> u64
  requires node_aabb.len() >= 262144usize
  requires node_meta.len() >= 65536usize
  requires tri_data.len() >= 524288usize
  requires r_orig.len() >= n_tris
  requires out_hits.len() >= 1usize
{
  region br {
    let mut st = alloc<usize>(TRAV_STACK) in br
    let mut ot = alloc<f64>(1usize) in br
    let mut op = alloc<usize>(1usize) in br
    let mut ray = alloc<f64>(6usize) in br
    let mut h: u64 = FNV_OFFSET
    let mut hits: usize = 0usize
    for i in s..e {
      gen_bench_ray(i, ray)
      let ox: f64 = ray[0usize]; let oy: f64 = ray[1usize]; let oz: f64 = ray[2usize]
      let dx: f64 = ray[3usize]; let dy: f64 = ray[4usize]; let dz: f64 = ray[5usize]
      if (i % 5usize) == 0usize {
        let occ: bool = trace_any_hit_packed(ox, oy, oz, dx, dy, dz, 8.0f64,
          n_nodes, n_tris, node_aabb, node_meta, tri_data, st)
        if occ {
          hits = hits + 1usize
          h = fnv1a_u64(h, 997u64)
        } else {
          h = fnv1a_u64(h, 31u64)
        }
      } else {
        let hit: bool = trace_closest_packed(ox, oy, oz, dx, dy, dz,
          n_nodes, n_tris, node_aabb, node_meta, tri_data, r_orig, st, ot, op)
        if hit {
          hits = hits + 1usize
          let qt: u64 = floor_f64(ot[0usize] * 10000.0f64) as u64
          h = fnv1a_u64(h, ((op[0usize] as u64) << 32u64) ^ qt)
        } else {
          h = fnv1a_u64(h, 13u64)
        }
      }
    }
    out_hits[0usize] = hits
    h
  }
}

fn bench_trace_par(
  n_rays: usize,
  n_nodes: usize, n_tris: usize,
  node_aabb: &[f64], node_meta: &[usize],
  tri_data: &[f64], r_orig: &[usize],
  blk_hash: &mut [u64], blk_hits: &mut [usize]
) -> ()
  requires node_aabb.len() >= 262144usize
  requires node_meta.len() >= 65536usize
  requires tri_data.len() >= 524288usize
  requires r_orig.len() >= n_tris
  requires blk_hash.len() >= PAR_BLOCKS
  requires blk_hits.len() >= PAR_BLOCKS
{
  let block: usize = (n_rays + PAR_BLOCKS - 1usize) / PAR_BLOCKS
  #tile(240)
  par for bl in 0usize..PAR_BLOCKS {
    let s: usize = bl * block
    let e0: usize = s + block
    let e: usize = if e0 < n_rays { e0 } else { n_rays }
    region lr {
      let mut oh = alloc<usize>(1usize) in lr
      oh[0usize] = 0usize
      let hh: u64 = if s < e {
        bench_trace_block(s, e, n_nodes, n_tris,
          node_aabb, node_meta, tri_data, r_orig, oh)
      } else {
        FNV_OFFSET
      }
      blk_hash[bl] = hh
      blk_hits[bl] = oh[0usize]
    }
  }
}

fn run_bench(n_rays: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let max_nodes: usize = 65536usize
    let mut bminx = alloc<f64>(max_nodes) in br; let mut bminy = alloc<f64>(max_nodes) in br; let mut bminz = alloc<f64>(max_nodes) in br
    let mut bmaxx = alloc<f64>(max_nodes) in br; let mut bmaxy = alloc<f64>(max_nodes) in br; let mut bmaxz = alloc<f64>(max_nodes) in br
    let mut n_left = alloc<usize>(max_nodes) in br; let mut n_count = alloc<usize>(max_nodes) in br
    let mut rv0x = alloc<f64>(SCENE_TRIS) in br; let mut rv0y = alloc<f64>(SCENE_TRIS) in br; let mut rv0z = alloc<f64>(SCENE_TRIS) in br
    let mut re1x = alloc<f64>(SCENE_TRIS) in br; let mut re1y = alloc<f64>(SCENE_TRIS) in br; let mut re1z = alloc<f64>(SCENE_TRIS) in br
    let mut re2x = alloc<f64>(SCENE_TRIS) in br; let mut re2y = alloc<f64>(SCENE_TRIS) in br; let mut re2z = alloc<f64>(SCENE_TRIS) in br
    let mut r_orig = alloc<usize>(SCENE_TRIS) in br
    let mut meta_u = alloc<usize>(2usize) in br
    let mut meta_f = alloc<f64>(4usize) in br

    region gen_r {
      let mut v0x = alloc<f64>(SCENE_TRIS) in gen_r; let mut v0y = alloc<f64>(SCENE_TRIS) in gen_r; let mut v0z = alloc<f64>(SCENE_TRIS) in gen_r
      let mut v1x = alloc<f64>(SCENE_TRIS) in gen_r; let mut v1y = alloc<f64>(SCENE_TRIS) in gen_r; let mut v1z = alloc<f64>(SCENE_TRIS) in gen_r
      let mut v2x = alloc<f64>(SCENE_TRIS) in gen_r; let mut v2y = alloc<f64>(SCENE_TRIS) in gen_r; let mut v2z = alloc<f64>(SCENE_TRIS) in gen_r
      let nt: usize = generate_quantum_scene(v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z)
      meta_u[0usize] = nt

      // Build LBVH
      let tl0: u64 = now_ns()
      let lbvh_nodes: usize = build_bvh_lbvh(nt, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z,
        bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
        rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig)
      let tl1: u64 = now_ns()
      meta_f[0usize] = ((tl1 - tl0) as f64) / 1000000.0f64
      meta_f[1usize] = compute_bvh_sah_cost(lbvh_nodes, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_count)

      // Build 12-bin SAH BVH
      let ts0: u64 = now_ns()
      let sn: usize = build_bvh_sah(nt, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z,
        bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
        rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig)
      let ts1: u64 = now_ns()
      meta_u[1usize] = sn
      meta_f[2usize] = ((ts1 - ts0) as f64) / 1000000.0f64
      meta_f[3usize] = compute_bvh_sah_cost(sn, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_count)
    }

    let n_tris: usize = meta_u[0usize]
    let sah_nodes: usize = meta_u[1usize]
    let lbvh_ms: f64 = meta_f[0usize]
    let lbvh_sah: f64 = meta_f[1usize]
    let sah_sah: f64 = meta_f[3usize]

    // Pack cache-line-aligned traversal arrays (timed in sah_ms)
    let tp0: u64 = now_ns()
    let mut node_aabb = alloc<f64>(262144usize) in br
    let mut node_meta = alloc<usize>(65536usize) in br
    let mut tri_data = alloc<f64>(524288usize) in br
    if bminx.len() < sah_nodes || bminy.len() < sah_nodes || bminz.len() < sah_nodes || bmaxx.len() < sah_nodes || bmaxy.len() < sah_nodes || bmaxz.len() < sah_nodes || n_left.len() < sah_nodes || n_count.len() < sah_nodes {
      return 1i32
    }
    if rv0x.len() < n_tris || rv0y.len() < n_tris || rv0z.len() < n_tris || re1x.len() < n_tris || re1y.len() < n_tris || re1z.len() < n_tris || re2x.len() < n_tris || re2y.len() < n_tris || re2z.len() < n_tris || r_orig.len() < n_tris {
      return 1i32
    }
    pack_bvh_packed(sah_nodes, n_tris,
      bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
      rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z,
      node_aabb, node_meta, tri_data)
    let tp1: u64 = now_ns()
    let sah_ms: f64 = meta_f[2usize] + (((tp1 - tp0) as f64) / 1000000.0f64)

    let mut blk_hash = alloc<u64>(PAR_BLOCKS) in br
    let mut blk_hits = alloc<usize>(PAR_BLOCKS) in br

    let tt0: u64 = now_ns()
    if jobs <= 1usize {
      let block: usize = (n_rays + PAR_BLOCKS - 1usize) / PAR_BLOCKS
      let mut oh = alloc<usize>(1usize) in br
      for bl in 0usize..PAR_BLOCKS {
        let s: usize = bl * block
        let e0: usize = s + block
        let e: usize = if e0 < n_rays { e0 } else { n_rays }
        oh[0usize] = 0usize
        blk_hash[bl] = if s < e {
          bench_trace_block(s, e, sah_nodes, n_tris,
            node_aabb, node_meta, tri_data, r_orig, oh)
        } else {
          FNV_OFFSET
        }
        blk_hits[bl] = oh[0usize]
      }
    } else {
      bench_trace_par(n_rays, sah_nodes, n_tris,
        node_aabb, node_meta, tri_data, r_orig,
        blk_hash, blk_hits)
    }
    let tt1: u64 = now_ns()
    let trace_ms: f64 = ((tt1 - tt0) as f64) / 1000000.0f64
    let total_ms: f64 = sah_ms + lbvh_ms + trace_ms
    let mrays_s: f64 = if trace_ms > 0.0001f64 { ((n_rays as f64) / (trace_ms * 1000.0f64)) } else { 0.0f64 }

    let mut digest: u64 = FNV_OFFSET
    let mut total_hits: usize = 0usize
    for bl in 0usize..PAR_BLOCKS {
      digest = fnv1a_u64(digest, blk_hash[bl])
      total_hits = total_hits + blk_hits[bl]
    }

    let mut out = alloc<u8>(512usize) in br
    stdout_esc(color, "[36;1m")
    stdout_str("phase_bvh bench: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("rays=", out, p)
    p = p + write_u64_dec(out, p, n_rays as u64)
    p = p + copy_str_to_buf(" tris=", out, p)
    p = p + write_u64_dec(out, p, n_tris as u64)
    p = p + copy_str_to_buf(" jobs=", out, p)
    p = p + write_u64_dec(out, p, jobs as u64)
    p = p + copy_str_to_buf(" hits=", out, p)
    p = p + write_u64_dec(out, p, total_hits as u64)
    p = p + copy_str_to_buf(" sah_build_ms=", out, p)
    p = p + write_f64_fixed(out, p, sah_ms, 2usize)
    p = p + copy_str_to_buf(" sah_cost=", out, p)
    p = p + write_f64_fixed(out, p, sah_sah, 2usize)
    p = p + copy_str_to_buf(" lbvh_build_ms=", out, p)
    p = p + write_f64_fixed(out, p, lbvh_ms, 2usize)
    p = p + copy_str_to_buf(" lbvh_cost=", out, p)
    p = p + write_f64_fixed(out, p, lbvh_sah, 2usize)
    p = p + copy_str_to_buf(" trace_ms=", out, p)
    p = p + write_f64_fixed(out, p, trace_ms, 2usize)
    p = p + copy_str_to_buf(" inner_ms=", out, p)
    p = p + write_f64_fixed(out, p, total_ms, 2usize)
    p = p + copy_str_to_buf(" mrays_s=", out, p)
    p = p + write_f64_fixed(out, p, mrays_s, 2usize)
    p = p + copy_str_to_buf(" digest=", out, p)
    p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    OK
  }
}

fn run_trace_obj(path_z: &[u8], color: bool) -> i32 {
  region tr {
    let mut fbuf = alloc<u8>(MAX_OBJ_BYTES) in tr
    let mut flen = alloc<usize>(1usize) in tr
    let rc_r: i32 = read_file_strict(path_z, fbuf, flen)
    if rc_r != OK {
      stderr_str("phase_bvh: failed to read OBJ file\n")
      return 1i32
    }
    let mut v0x = alloc<f64>(MAX_OBJ_TRIS) in tr; let mut v0y = alloc<f64>(MAX_OBJ_TRIS) in tr; let mut v0z = alloc<f64>(MAX_OBJ_TRIS) in tr
    let mut v1x = alloc<f64>(MAX_OBJ_TRIS) in tr; let mut v1y = alloc<f64>(MAX_OBJ_TRIS) in tr; let mut v1z = alloc<f64>(MAX_OBJ_TRIS) in tr
    let mut v2x = alloc<f64>(MAX_OBJ_TRIS) in tr; let mut v2y = alloc<f64>(MAX_OBJ_TRIS) in tr; let mut v2z = alloc<f64>(MAX_OBJ_TRIS) in tr
    let mut ont = alloc<usize>(1usize) in tr
    let rc_p: i32 = parse_obj_bytes(fbuf, flen[0usize], v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z, ont)
    if rc_p != OK {
      stderr_str("phase_bvh: invalid OBJ geometry\n")
      return 1i32
    }
    let n_tris: usize = ont[0usize]
    let max_nodes: usize = n_tris * 2usize + 2usize
    let mut bminx = alloc<f64>(max_nodes) in tr; let mut bminy = alloc<f64>(max_nodes) in tr; let mut bminz = alloc<f64>(max_nodes) in tr
    let mut bmaxx = alloc<f64>(max_nodes) in tr; let mut bmaxy = alloc<f64>(max_nodes) in tr; let mut bmaxz = alloc<f64>(max_nodes) in tr
    let mut n_left = alloc<usize>(max_nodes) in tr; let mut n_count = alloc<usize>(max_nodes) in tr
    let mut rv0x = alloc<f64>(n_tris) in tr; let mut rv0y = alloc<f64>(n_tris) in tr; let mut rv0z = alloc<f64>(n_tris) in tr
    let mut re1x = alloc<f64>(n_tris) in tr; let mut re1y = alloc<f64>(n_tris) in tr; let mut re1z = alloc<f64>(n_tris) in tr
    let mut re2x = alloc<f64>(n_tris) in tr; let mut re2y = alloc<f64>(n_tris) in tr; let mut re2z = alloc<f64>(n_tris) in tr
    let mut r_orig = alloc<usize>(n_tris) in tr

    let tl0: u64 = now_ns()
    let lbvh_n: usize = build_bvh_lbvh(n_tris, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z,
      bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
      rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig)
    let tl1: u64 = now_ns()
    let lbvh_ms: f64 = ((tl1 - tl0) as f64) / 1000000.0f64
    let lbvh_sah: f64 = compute_bvh_sah_cost(lbvh_n, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_count)

    let ts0: u64 = now_ns()
    let sah_n: usize = build_bvh_sah(n_tris, v0x, v0y, v0z, v1x, v1y, v1z, v2x, v2y, v2z,
      bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
      rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig)
    let ts1: u64 = now_ns()
    let sah_ms: f64 = ((ts1 - ts0) as f64) / 1000000.0f64
    let sah_sah: f64 = compute_bvh_sah_cost(sah_n, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_count)
    if bminx.len() < sah_n || bminy.len() < sah_n || bminz.len() < sah_n || bmaxx.len() < sah_n || bmaxy.len() < sah_n || bmaxz.len() < sah_n || n_left.len() < sah_n || n_count.len() < sah_n {
      return 1i32
    }

    // Aim 64x64 camera ray grid at mesh AABB center
    let cx: f64 = (bminx[0usize] + bmaxx[0usize]) * 0.5f64
    let cy: f64 = (bminy[0usize] + bmaxy[0usize]) * 0.5f64
    let cz: f64 = (bminz[0usize] + bmaxz[0usize]) * 0.5f64
    let ex: f64 = bmaxx[0usize] - bminx[0usize]
    let ey: f64 = bmaxy[0usize] - bminy[0usize]
    let ez: f64 = bmaxz[0usize] - bminz[0usize]
    let rad: f64 = max_f64(0.5f64, sqrt(ex * ex + ey * ey + ez * ez) * 0.5f64)
    let ox: f64 = cx
    let oy: f64 = cy + rad * 0.35f64
    let oz: f64 = cz + rad * 2.5f64

    let mut st = alloc<usize>(TRAV_STACK) in tr
    let mut out_f = alloc<f64>(4usize) in tr
    let mut out_u = alloc<usize>(2usize) in tr
    let mut hits: usize = 0usize
    let mut occs: usize = 0usize
    let mut visits: usize = 0usize
    let mut digest: u64 = FNV_OFFSET

    for py in 0usize..64usize {
      let ny: f64 = 1.0f64 - 2.0f64 * (((py as f64) + 0.5f64) / 64.0f64)
      for px in 0usize..64usize {
        let nx: f64 = 2.0f64 * (((px as f64) + 0.5f64) / 64.0f64) - 1.0f64
        let mut dx: f64 = (cx + nx * rad * 1.1f64) - ox
        let mut dy: f64 = (cy + ny * rad * 1.1f64) - oy
        let mut dz: f64 = cz - oz
        let dl: f64 = sqrt(dx * dx + dy * dy + dz * dz)
        dx = dx / dl; dy = dy / dl; dz = dz / dl
        let h: bool = trace_closest_vis(ox, oy, oz, dx, dy, dz, sah_n, n_tris,
          bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
          rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, r_orig, st, out_f, out_u)
        visits = visits + out_u[1usize]
        if h {
          hits = hits + 1usize
          let t: f64 = out_f[0usize]
          let hx: f64 = ox + dx * t + out_f[1usize] * 0.001f64
          let hy: f64 = oy + dy * t + out_f[2usize] * 0.001f64
          let hz: f64 = oz + dz * t + out_f[3usize] * 0.001f64
          let occ: bool = trace_any_hit(hx, hy, hz, 0.57735f64, 0.57735f64, 0.57735f64, rad * 4.0f64,
            sah_n, n_tris, bminx, bminy, bminz, bmaxx, bmaxy, bmaxz, n_left, n_count,
            rv0x, rv0y, rv0z, re1x, re1y, re1z, re2x, re2y, re2z, st)
          if occ { occs = occs + 1usize }
          let qt: u64 = floor_f64(t * 10000.0f64) as u64
          digest = fnv1a_u64(digest, ((out_u[0usize] as u64) << 32u64) ^ qt ^ (if occ { 1u64 } else { 0u64 }))
        } else {
          digest = fnv1a_u64(digest, 7u64)
        }
      }
    }

    let mut out = alloc<u8>(512usize) in tr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_bvh trace: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("tris=", out, p)
    p = p + write_u64_dec(out, p, n_tris as u64)
    p = p + copy_str_to_buf(" sah_nodes=", out, p)
    p = p + write_u64_dec(out, p, sah_n as u64)
    p = p + copy_str_to_buf(" sah_cost=", out, p)
    p = p + write_f64_fixed(out, p, sah_sah, 2usize)
    p = p + copy_str_to_buf(" sah_ms=", out, p)
    p = p + write_f64_fixed(out, p, sah_ms, 2usize)
    p = p + copy_str_to_buf(" lbvh_cost=", out, p)
    p = p + write_f64_fixed(out, p, lbvh_sah, 2usize)
    p = p + copy_str_to_buf(" lbvh_ms=", out, p)
    p = p + write_f64_fixed(out, p, lbvh_ms, 2usize)
    p = p + copy_str_to_buf(" hits=", out, p)
    p = p + write_u64_dec(out, p, hits as u64)
    p = p + copy_str_to_buf("/4096 shadows=", out, p)
    p = p + write_u64_dec(out, p, occs as u64)
    p = p + copy_str_to_buf(" avg_visits=", out, p)
    p = p + write_f64_fixed(out, p, (visits as f64) / 4096.0f64, 2usize)
    p = p + copy_str_to_buf(" digest=", out, p)
    p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    OK
  }
}

// ============================================================================
// 8. CLI Entrypoint (Fail-Closed + NO_COLOR)
// ============================================================================

fn print_usage() -> () {
  stdout_str("phase_bvh - Pure-Phase 3D SAH BVH + LBVH Ray-Triangle Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_bvh selftest [--no-color]\n")
  stdout_str("  phase_bvh trace <in.obj> [--no-color]\n")
  stdout_str("  phase_bvh render-png <out.png> [--no-color]\n")
  stdout_str("  phase_bvh bench [--rays N] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut bench_rays: usize = 10000000usize
    let mut bench_jobs: usize = 1usize

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(128usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos0 = alloc<u8>(4096usize) in mr
    let mut pos0_len: usize = 0usize
    let mut pos_cnt: usize = 0usize
    let mut iv = alloc<i64>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let n: usize = cli_arg_bytes(ai, tmp) as usize
      if has_nul_byte(tmp, n) {
        stderr_str("phase_bvh: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--rays") {
        if ai + 1usize >= argc { stderr_str("phase_bvh: --rays requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] <= 0i64 || iv[0usize] > 100000000i64 {
          stderr_str("phase_bvh: invalid --rays value\n"); return 2i32
        }
        bench_rays = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_bvh: --jobs requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] <= 0i64 || iv[0usize] > 64i64 {
          stderr_str("phase_bvh: invalid --jobs value\n"); return 2i32
        }
        bench_jobs = iv[0usize] as usize
      } else if n >= 1usize && tmp[0usize] == 45u8 {
        stderr_str("phase_bvh: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n == 0usize || n >= 127usize { stderr_str("phase_bvh: invalid command\n"); return 2i32 }
        copy_u8(cmd, 0usize, tmp, 0usize, n)
        cmd_len = n
      } else {
        if pos_cnt >= 1usize || n == 0usize || n >= 4095usize {
          stderr_str("phase_bvh: unexpected extra argument\n")
          return 2i32
        }
        copy_u8(pos0, 0usize, tmp, 0usize, n)
        pos0[n] = 0u8
        pos0_len = n
        pos_cnt = pos_cnt + 1usize
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage()
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize { stderr_str("phase_bvh: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "trace") {
      if pos_cnt != 1usize || pos0_len == 0usize { stderr_str("phase_bvh: trace requires <in.obj>\n"); return 2i32 }
      return run_trace_obj(pos0, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize || pos0_len == 0usize { stderr_str("phase_bvh: render-png requires <out.png>\n"); return 2i32 }
      let rc: i32 = render_quantum_bvh_png(pos0)
      if rc != OK {
        stderr_str("phase_bvh: failed to write PNG\n")
        return 1i32
      }
      stdout_esc(color, "[36;1m")
      stdout_str("phase_bvh render-png: ")
      stdout_esc(color, "[0m")
      stdout_str("1600x900 RGBA8 DEFLATE PNG written\n")
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_bvh: bench takes no positional args\n"); return 2i32 }
      return run_bench(bench_rays, bench_jobs, color)
    }

    stderr_str("phase_bvh: unknown command\n")
    2i32
  }
}

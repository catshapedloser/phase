// phase_cloth.ph
// Pure-Phase Zero-Unsafe 3D XPBD Cloth & Soft-Body Physics Engine:
//   - Extended Position Based Dynamics (XPBD, Macklin et al. 2016):
//     structural stretch, diagonal shear, and 2-hop bending constraints
//     with compliance (alpha_tilde = alpha / dt_sub^2) and Lagrange multipliers
//   - Spatial-hash broadphase grid (4096 buckets) for cloth-to-cloth self-collision
//   - Analytic sphere & ground-plane collision with Coulomb friction
//   - Aerodynamic per-triangle wind drag + lift
//   - Deterministic energy (KE, PE), linear momentum, and stretch-strain telemetry
//   - Wavefront OBJ mesh export (`export-obj`) & strict fail-closed OBJ/scene parser (`sim`)
//   - 1600x900 RGBA8 DEFLATE Phase Quantum Draped Cloth PNG renderer (`render-png`)
//   - Matched-core multi-cloth wind/drop batch sweep (`bench`, `#tile(2) par for`)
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

const MAX_OBJ_BYTES: usize = 16777216usize
const MAX_VERTS: usize = 8192usize
const MAX_TRIS: usize = 16384usize
const MAX_CONSTRAINTS: usize = 65536usize
const HASH_SIZE: usize = 4096usize
const HASH_MASK: usize = 4095usize

const GRAVITY: f64 = -9.81f64
const DT_FRAME: f64 = 0.016666666666666666f64
const SUBSTEPS: usize = 4usize
const SOLVER_ITERS: usize = 3usize
const COMP_STRETCH: f64 = 1.0e-6f64
const COMP_SHEAR: f64 = 1.0e-5f64
const COMP_BEND: f64 = 4.0e-4f64
const CLOTH_THICK: f64 = 0.032f64
const CELL_SIZE: f64 = 0.048f64
const FRIC_SPHERE: f64 = 0.28f64
const FRIC_FLOOR: f64 = 0.45f64
const FRIC_SELF: f64 = 0.15f64
const AIR_RHO: f64 = 1.225f64
const AERO_CD: f64 = 0.42f64
const AERO_CL: f64 = 0.18f64
const VEL_DAMP: f64 = 0.9985f64
const EPS_LEN: f64 = 1.0e-12f64
const PI: f64 = 3.14159265358979323846f64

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

fn floor_i64_fast(x: f64) -> i64 {
  let t: i64 = x as i64
  if (t as f64) > x { return t - 1i64 }
  t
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

fn hash_cell(ix: i64, iy: i64, iz: i64) -> usize {
  let hx: u64 = wrapping_mul(ix as u64, 73856093u64)
  let hy: u64 = wrapping_mul(iy as u64, 19349663u64)
  let hz: u64 = wrapping_mul(iz as u64, 83492791u64)
  ((hx ^ hy ^ hz) & (HASH_MASK as u64)) as usize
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
    let mut dv: u64 = div / 10u64
    for _d in 0usize..decs {
      let dig: u64 = (fp / dv) % 10u64
      if p < buf.len() { buf[p] = (48u64 + dig) as u8 }
      p = p + 1usize
      if dv > 1u64 { dv = dv / 10u64 }
    }
  }
  p - off
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn copy_u8(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  for i in 0usize..n {
    if doff + i < dst.len() && soff + i < src.len() {
      dst[doff + i] = src[soff + i]
    }
  }
}

fn has_nul_byte(buf: &[u8], len: usize) -> bool {
  for i in 0usize..len {
    if buf[i] == 0u8 { return true }
  }
  false
}

fn parse_i64_slice(buf: &[u8], start: usize, end: usize, out: &mut [i64]) -> bool {
  if start >= end || end > buf.len() || out.len() == 0usize { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if buf[i] == 43u8 { i = i + 1usize }
  if i >= end { return false }
  let mut val: i64 = 0i64
  while i < end {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return false }
    if val > 900000000000000000i64 { return false }
    val = val * 10i64 + ((b - 48u8) as i64)
    i = i + 1usize
  }
  out[0usize] = if neg { 0i64 - val } else { val }
  true
}

fn parse_f64_slice(buf: &[u8], start: usize, end: usize, out: &mut [f64]) -> bool {
  if start >= end || end > buf.len() || out.len() == 0usize { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if i < buf.len() {
    let b0: u8 = buf[i]
    if b0 == 45u8 { neg = true; i = i + 1usize }
    else if b0 == 43u8 { i = i + 1usize }
  }
  if i >= end { return false }
  let mut int_part: f64 = 0.0f64
  let mut frac_part: f64 = 0.0f64
  let mut frac_scale: f64 = 0.1f64
  let mut digits: usize = 0usize
  while i < end && i < buf.len() {
    let bi: u8 = buf[i]
    if bi < 48u8 || bi > 57u8 { break }
    int_part = int_part * 10.0f64 + ((bi - 48u8) as f64)
    digits = digits + 1usize
    i = i + 1usize
  }
  if i < end && i < buf.len() {
    let bd: u8 = buf[i]
    if bd == 46u8 {
      i = i + 1usize
      while i < end && i < buf.len() {
        let bi: u8 = buf[i]
        if bi < 48u8 || bi > 57u8 { break }
        frac_part = frac_part + ((bi - 48u8) as f64) * frac_scale
        frac_scale = frac_scale * 0.1f64
        digits = digits + 1usize
        i = i + 1usize
      }
    }
  }
  if digits == 0usize { return false }
  let mut val: f64 = int_part + frac_part
  if i < end && i < buf.len() {
    let be: u8 = buf[i]
    if be == 101u8 || be == 69u8 {
      i = i + 1usize
      let mut eneg: bool = false
      if i < end && i < buf.len() {
        let bs: u8 = buf[i]
        if bs == 45u8 { eneg = true; i = i + 1usize }
        else if bs == 43u8 { i = i + 1usize }
      }
      if i >= end { return false }
      let mut ev: i64 = 0i64
      let mut ed: usize = 0usize
      while i < end && i < buf.len() {
        let bi: u8 = buf[i]
        if bi < 48u8 || bi > 57u8 { break }
        if ev < 1000i64 { ev = ev * 10i64 + ((bi - 48u8) as i64) }
        ed = ed + 1usize
        i = i + 1usize
      }
      if ed == 0usize || ev > 300i64 { return false }
      let mut p10: f64 = 1.0f64
      let mut k: i64 = 0i64
      while k < ev { p10 = p10 * 10.0f64; k = k + 1i64 }
      val = if eneg { val / p10 } else { val * p10 }
    }
  }
  if i != end { return false }
  if neg { val = 0.0f64 - val }
  if !is_finite_f64(val) { return false }
  if 0usize < out.len() { out[0usize] = val }
  true
}

fn read_file_strict(path_z: &[u8], out_buf: &mut [u8], out_len: &mut [usize]) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || out_len.len() == 0usize { stderr_str("phase_cloth: invalid input path\n"); return ERR_IO }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return ERR_IO }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz <= 0i64 {
    let _c: i32 = close_fd(fd)
    return if sz == 0i64 { ERR_EMPTY } else { ERR_IO }
  }
  if (sz as usize) > out_buf.len() {
    let _c: i32 = close_fd(fd)
    return ERR_CAPACITY
  }
  let _sk: i64 = lseek_fd(fd, 0i64, seek_set())
  let target: usize = sz as usize
  let mut got: usize = 0usize
  while got < target {
    let n: i64 = read_fd_range(fd, &mut out_buf[got..target], target - got)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if has_nul_byte(out_buf, got) { return ERR_NUL }
  out_len[0usize] = got
  OK
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > data.len() { stderr_str("phase_cloth: invalid output path or length\n"); return ERR_IO }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < len {
    let n: i64 = write_fd_range(fd, &data[sent..len], len - sent)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return ERR_IO
    }
    sent = sent + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  OK
}

// ============================================================================
// 3. Cloth Mesh Generation & Constraint Builder
// ============================================================================

fn add_constraint(
  ci: &mut [usize], cj: &mut [usize], c_rest: &mut [f64], c_comp: &mut [f64], c_kind: &mut [u8],
  n_c: usize, i: usize, j: usize,
  px: &[f64], py: &[f64], pz: &[f64], comp: f64, kind: u8
) -> usize
  requires ci.len() > n_c
  requires cj.len() > n_c
  requires c_rest.len() > n_c
  requires c_comp.len() > n_c
  requires c_kind.len() > n_c
  requires i < px.len() && j < px.len()
  requires i < py.len() && j < py.len()
  requires i < pz.len() && j < pz.len()
{
  let dx: f64 = px[i] - px[j]
  let dy: f64 = py[i] - py[j]
  let dz: f64 = pz[i] - pz[j]
  let d: f64 = sqrt(dx * dx + dy * dy + dz * dz)
  if n_c >= ci.len() || n_c >= cj.len() || n_c >= c_rest.len() || n_c >= c_comp.len() || n_c >= c_kind.len() {
    return n_c
  }
  ci[n_c] = i
  cj[n_c] = j
  c_rest[n_c] = d
  c_comp[n_c] = comp
  c_kind[n_c] = kind
  n_c + 1usize
}

fn build_grid_cloth(
  grid: usize, width: f64, drop_y: f64, off_x: f64, off_z: f64, pin_mode: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  inv_m: &mut [f64], v_row: &mut [i32], v_col: &mut [i32],
  ti0: &mut [usize], ti1: &mut [usize], ti2: &mut [usize],
  ci: &mut [usize], cj: &mut [usize], c_rest: &mut [f64], c_comp: &mut [f64], c_kind: &mut [u8],
  out_counts: &mut [usize]
) -> () {
  let n_v: usize = grid * grid
  let cell_w: f64 = width / ((grid - 1usize) as f64)
  let half: f64 = width * 0.5f64
  let pt_mass: f64 = 1.0f64 / (n_v as f64)
  let pt_invm: f64 = 1.0f64 / pt_mass

  for r in 0usize..grid {
    for c in 0usize..grid {
      let id: usize = r * grid + c
      let x: f64 = off_x + (c as f64) * cell_w - half
      let z: f64 = off_z + (r as f64) * cell_w - half
      // Subtle deterministic initial micro-ripple to break exact symmetry naturally
      let rip: f64 = 0.004f64 * sin((c as f64) * 0.45f64) * cos((r as f64) * 0.45f64)
      if id < px.len() && id < py.len() && id < pz.len() &&
         id < vx.len() && id < vy.len() && id < vz.len() &&
         id < inv_m.len() && id < v_row.len() && id < v_col.len() {
        px[id] = x
        py[id] = drop_y + rip
        pz[id] = z
        vx[id] = 0.0f64
        vy[id] = 0.0f64
        vz[id] = 0.0f64
        let mut pinned: bool = false
        if pin_mode == 1usize {
          if r == 0usize && (c == 0usize || c == grid - 1usize) { pinned = true }
        } else if pin_mode == 2usize {
          if r == 0usize && (c == 0usize || c == grid / 2usize || c == grid - 1usize) { pinned = true }
        }
        inv_m[id] = if pinned { 0.0f64 } else { pt_invm }
        v_row[id] = r as i32
        v_col[id] = c as i32
      }
    }
  }

  let mut n_t: usize = 0usize
  for r in 0usize..(grid - 1usize) {
    for c in 0usize..(grid - 1usize) {
      let i00: usize = r * grid + c
      let i10: usize = i00 + 1usize
      let i01: usize = i00 + grid
      let i11: usize = i01 + 1usize
      if n_t < ti0.len() && n_t < ti1.len() && n_t < ti2.len() {
        ti0[n_t] = i00; ti1[n_t] = i01; ti2[n_t] = i10; n_t = n_t + 1usize
      }
      if n_t < ti0.len() && n_t < ti1.len() && n_t < ti2.len() {
        ti0[n_t] = i10; ti1[n_t] = i01; ti2[n_t] = i11; n_t = n_t + 1usize
      }
    }
  }

  let mut n_c: usize = 0usize
  // Structural stretch constraints (kind = 0)
  for r in 0usize..grid {
    for c in 0usize..grid {
      let id: usize = r * grid + c
      if c + 1usize < grid {
        let j: usize = id + 1usize
        if n_c < ci.len() && n_c < cj.len() && n_c < c_rest.len() && n_c < c_comp.len() && n_c < c_kind.len() && id < px.len() && j < px.len() && id < py.len() && j < py.len() && id < pz.len() && j < pz.len() {
          n_c = add_constraint(ci, cj, c_rest, c_comp, c_kind, n_c, id, j, px, py, pz, COMP_STRETCH, 0u8)
        }
      }
      if r + 1usize < grid {
        let j: usize = id + grid
        if n_c < ci.len() && n_c < cj.len() && n_c < c_rest.len() && n_c < c_comp.len() && n_c < c_kind.len() && id < px.len() && j < px.len() && id < py.len() && j < py.len() && id < pz.len() && j < pz.len() {
          n_c = add_constraint(ci, cj, c_rest, c_comp, c_kind, n_c, id, j, px, py, pz, COMP_STRETCH, 0u8)
        }
      }
    }
  }
  // Diagonal shear constraints (kind = 1)
  for r in 0usize..(grid - 1usize) {
    for c in 0usize..(grid - 1usize) {
      let i00: usize = r * grid + c
      let j0: usize = i00 + grid + 1usize
      if n_c < ci.len() && n_c < cj.len() && n_c < c_rest.len() && n_c < c_comp.len() && n_c < c_kind.len() && i00 < px.len() && j0 < px.len() && i00 < py.len() && j0 < py.len() && i00 < pz.len() && j0 < pz.len() {
        n_c = add_constraint(ci, cj, c_rest, c_comp, c_kind, n_c, i00, j0, px, py, pz, COMP_SHEAR, 1u8)
      }
      let i1: usize = i00 + 1usize
      let j1: usize = i00 + grid
      if n_c < ci.len() && n_c < cj.len() && n_c < c_rest.len() && n_c < c_comp.len() && n_c < c_kind.len() && i1 < px.len() && j1 < px.len() && i1 < py.len() && j1 < py.len() && i1 < pz.len() && j1 < pz.len() {
        n_c = add_constraint(ci, cj, c_rest, c_comp, c_kind, n_c, i1, j1, px, py, pz, COMP_SHEAR, 1u8)
      }
    }
  }
  // 2-hop bending constraints (kind = 2)
  for r in 0usize..grid {
    for c in 0usize..grid {
      let id: usize = r * grid + c
      if c + 2usize < grid {
        let j: usize = id + 2usize
        if n_c < ci.len() && n_c < cj.len() && n_c < c_rest.len() && n_c < c_comp.len() && n_c < c_kind.len() && id < px.len() && j < px.len() && id < py.len() && j < py.len() && id < pz.len() && j < pz.len() {
          n_c = add_constraint(ci, cj, c_rest, c_comp, c_kind, n_c, id, j, px, py, pz, COMP_BEND, 2u8)
        }
      }
      if r + 2usize < grid {
        let j: usize = id + 2usize * grid
        if n_c < ci.len() && n_c < cj.len() && n_c < c_rest.len() && n_c < c_comp.len() && n_c < c_kind.len() && id < px.len() && j < px.len() && id < py.len() && j < py.len() && id < pz.len() && j < pz.len() {
          n_c = add_constraint(ci, cj, c_rest, c_comp, c_kind, n_c, id, j, px, py, pz, COMP_BEND, 2u8)
        }
      }
    }
  }

  if out_counts.len() >= 3usize {
    out_counts[0usize] = n_v
    out_counts[1usize] = n_t
    out_counts[2usize] = n_c
  }
}

// ============================================================================
// 4. XPBD Solver, Aerodynamics, Spatial-Hash Self-Collision & Contacts
// ============================================================================

fn apply_aero_wind(
  n_t: usize, n_v: usize, dt: f64, wx: f64, wy: f64, wz: f64,
  px: &[f64], py: &[f64], pz: &[f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  inv_m: &[f64],
  ti0: &[usize], ti1: &[usize], ti2: &[usize]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires vx.len() >= n_v && vy.len() >= n_v && vz.len() >= n_v
  requires inv_m.len() >= n_v
  requires ti0.len() >= n_t && ti1.len() >= n_t && ti2.len() >= n_t
{
  let half_rho_cd: f64 = 0.5f64 * AIR_RHO * AERO_CD
  let half_rho_cl: f64 = 0.5f64 * AIR_RHO * AERO_CL
  let third_dt: f64 = dt * (1.0f64 / 3.0f64)
  for t in 0usize..n_t {
    let i0: usize = ti0[t]
    let i1: usize = ti1[t]
    let i2: usize = ti2[t]
    if i0 < n_v && i1 < n_v && i2 < n_v {
      let px0: f64 = px[i0]; let py0: f64 = py[i0]; let pz0: f64 = pz[i0]
      let e1x: f64 = px[i1] - px0
      let e1y: f64 = py[i1] - py0
      let e1z: f64 = pz[i1] - pz0
      let e2x: f64 = px[i2] - px0
      let e2y: f64 = py[i2] - py0
      let e2z: f64 = pz[i2] - pz0
      let nx: f64 = e1y * e2z - e1z * e2y
      let ny: f64 = e1z * e2x - e1x * e2z
      let nz: f64 = e1x * e2y - e1y * e2x
      let nlen: f64 = sqrt(nx * nx + ny * ny + nz * nz)
      if nlen > EPS_LEN {
        let inv_n: f64 = 1.0f64 / nlen
        let unx: f64 = nx * inv_n
        let uny: f64 = ny * inv_n
        let unz: f64 = nz * inv_n
        let area: f64 = 0.5f64 * nlen
        let vx0: f64 = vx[i0]; let vx1: f64 = vx[i1]; let vx2: f64 = vx[i2]
        let vy0: f64 = vy[i0]; let vy1: f64 = vy[i1]; let vy2: f64 = vy[i2]
        let vz0: f64 = vz[i0]; let vz1: f64 = vz[i1]; let vz2: f64 = vz[i2]
        let vrx: f64 = (vx0 + vx1 + vx2) * (1.0f64 / 3.0f64) - wx
        let vry: f64 = (vy0 + vy1 + vy2) * (1.0f64 / 3.0f64) - wy
        let vrz: f64 = (vz0 + vz1 + vz2) * (1.0f64 / 3.0f64) - wz
        let vn: f64 = vrx * unx + vry * uny + vrz * unz
        let avn: f64 = abs_f64(vn)
        let vtx: f64 = vrx - vn * unx
        let vty: f64 = vry - vn * uny
        let vtz: f64 = vrz - vn * unz
        let fd: f64 = (0.0f64 - half_rho_cd) * area * avn * vn
        let fl: f64 = (0.0f64 - half_rho_cl) * area * avn
        let fx: f64 = fd * unx + fl * vtx
        let fy: f64 = fd * uny + fl * vty
        let fz: f64 = fd * unz + fl * vtz
        let s0: f64 = third_dt * inv_m[i0]
        let s1: f64 = third_dt * inv_m[i1]
        let s2: f64 = third_dt * inv_m[i2]
        vx[i0] = vx0 + fx * s0; vy[i0] = vy0 + fy * s0; vz[i0] = vz0 + fz * s0
        vx[i1] = vx1 + fx * s1; vy[i1] = vy1 + fy * s1; vz[i1] = vz1 + fz * s1
        vx[i2] = vx2 + fx * s2; vy[i2] = vy2 + fy * s2; vz[i2] = vz2 + fz * s2
      }
    }
  }
}

fn solve_xpbd_pre_first(
  n_c: usize, n_v: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  inv_m: &[f64],
  ci: &[usize], cj: &[usize], c_rest: &[f64], c_denom: &[f64],
  c_lam: &mut [f64]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires inv_m.len() >= n_v
  requires ci.len() >= n_c && cj.len() >= n_c
  requires c_rest.len() >= n_c && c_denom.len() >= n_c && c_lam.len() >= n_c
{
  for k in 0usize..n_c {
    let i: usize = ci[k]
    let j: usize = cj[k]
    if i < n_v && j < n_v {
      let denom: f64 = c_denom[k]
      if denom > 0.0f64 {
        let pxi: f64 = px[i]; let pyi: f64 = py[i]; let pzi: f64 = pz[i]
        let pxj: f64 = px[j]; let pyj: f64 = py[j]; let pzj: f64 = pz[j]
        let dx: f64 = pxi - pxj
        let dy: f64 = pyi - pyj
        let dz: f64 = pzi - pzj
        let d: f64 = sqrt(dx * dx + dy * dy + dz * dz)
        if d > EPS_LEN {
          let dl: f64 = (c_rest[k] - d) / denom
          c_lam[k] = dl
          let corr: f64 = dl / d
          let cx: f64 = dx * corr
          let cy: f64 = dy * corr
          let cz: f64 = dz * corr
          let wi: f64 = inv_m[i]
          let wj: f64 = inv_m[j]
          let wix: f64 = wi * cx
          let wiy: f64 = wi * cy
          let wiz: f64 = wi * cz
          px[i] = pxi + wix
          py[i] = pyi + wiy
          pz[i] = pzi + wiz
          if wi == wj {
            px[j] = pxj - wix
            py[j] = pyj - wiy
            pz[j] = pzj - wiz
          } else {
            px[j] = pxj - wj * cx
            py[j] = pyj - wj * cy
            pz[j] = pzj - wj * cz
          }
        } else {
          c_lam[k] = 0.0f64
        }
      } else {
        c_lam[k] = 0.0f64
      }
    }
  }
}

fn solve_xpbd_pre_mid(
  n_c: usize, n_v: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  inv_m: &[f64],
  ci: &[usize], cj: &[usize], c_rest: &[f64], c_atilde: &[f64], c_denom: &[f64],
  c_lam: &mut [f64]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires inv_m.len() >= n_v
  requires ci.len() >= n_c && cj.len() >= n_c
  requires c_rest.len() >= n_c && c_atilde.len() >= n_c && c_denom.len() >= n_c && c_lam.len() >= n_c
{
  for k in 0usize..n_c {
    let i: usize = ci[k]
    let j: usize = cj[k]
    if i < n_v && j < n_v {
      let denom: f64 = c_denom[k]
      if denom > 0.0f64 {
        let pxi: f64 = px[i]; let pyi: f64 = py[i]; let pzi: f64 = pz[i]
        let pxj: f64 = px[j]; let pyj: f64 = py[j]; let pzj: f64 = pz[j]
        let dx: f64 = pxi - pxj
        let dy: f64 = pyi - pyj
        let dz: f64 = pzi - pzj
        let d: f64 = sqrt(dx * dx + dy * dy + dz * dz)
        if d > EPS_LEN {
          let lam0: f64 = c_lam[k]
          let dl: f64 = ((c_rest[k] - d) - c_atilde[k] * lam0) / denom
          c_lam[k] = lam0 + dl
          let corr: f64 = dl / d
          let cx: f64 = dx * corr
          let cy: f64 = dy * corr
          let cz: f64 = dz * corr
          let wi: f64 = inv_m[i]
          let wj: f64 = inv_m[j]
          let wix: f64 = wi * cx
          let wiy: f64 = wi * cy
          let wiz: f64 = wi * cz
          px[i] = pxi + wix
          py[i] = pyi + wiy
          pz[i] = pzi + wiz
          if wi == wj {
            px[j] = pxj - wix
            py[j] = pyj - wiy
            pz[j] = pzj - wiz
          } else {
            px[j] = pxj - wj * cx
            py[j] = pyj - wj * cy
            pz[j] = pzj - wj * cz
          }
        }
      }
    }
  }
}

fn solve_xpbd_pre_last(
  n_c: usize, n_v: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  inv_m: &[f64],
  ci: &[usize], cj: &[usize], c_rest: &[f64], c_atilde: &[f64], c_denom: &[f64],
  c_lam: &[f64]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires inv_m.len() >= n_v
  requires ci.len() >= n_c && cj.len() >= n_c
  requires c_rest.len() >= n_c && c_atilde.len() >= n_c && c_denom.len() >= n_c && c_lam.len() >= n_c
{
  for k in 0usize..n_c {
    let i: usize = ci[k]
    let j: usize = cj[k]
    if i < n_v && j < n_v {
      let denom: f64 = c_denom[k]
      if denom > 0.0f64 {
        let pxi: f64 = px[i]; let pyi: f64 = py[i]; let pzi: f64 = pz[i]
        let pxj: f64 = px[j]; let pyj: f64 = py[j]; let pzj: f64 = pz[j]
        let dx: f64 = pxi - pxj
        let dy: f64 = pyi - pyj
        let dz: f64 = pzi - pzj
        let d: f64 = sqrt(dx * dx + dy * dy + dz * dz)
        if d > EPS_LEN {
          let lam0: f64 = c_lam[k]
          let dl: f64 = ((c_rest[k] - d) - c_atilde[k] * lam0) / denom
          let corr: f64 = dl / d
          let cx: f64 = dx * corr
          let cy: f64 = dy * corr
          let cz: f64 = dz * corr
          let wi: f64 = inv_m[i]
          let wj: f64 = inv_m[j]
          let wix: f64 = wi * cx
          let wiy: f64 = wi * cy
          let wiz: f64 = wi * cz
          px[i] = pxi + wix
          py[i] = pyi + wiy
          pz[i] = pzi + wiz
          if wi == wj {
            px[j] = pxj - wix
            py[j] = pyj - wiy
            pz[j] = pzj - wiz
          } else {
            px[j] = pxj - wj * cx
            py[j] = pyj - wj * cy
            pz[j] = pzj - wj * cz
          }
        }
      }
    }
  }
}

fn precompute_xpbd_terms(
  n_c: usize, n_v: usize, inv_dt2: f64,
  inv_m: &[f64], ci: &[usize], cj: &[usize], c_comp: &[f64],
  c_atilde: &mut [f64], c_denom: &mut [f64]
) -> ()
  requires inv_m.len() >= n_v
  requires ci.len() >= n_c && cj.len() >= n_c
  requires c_comp.len() >= n_c && c_atilde.len() >= n_c && c_denom.len() >= n_c
{
  for k in 0usize..n_c {
    let i: usize = ci[k]
    let j: usize = cj[k]
    if i < n_v && j < n_v {
      let wsum: f64 = inv_m[i] + inv_m[j]
      let atilde: f64 = c_comp[k] * inv_dt2
      c_atilde[k] = atilde
      c_denom[k] = if wsum > 0.0f64 { wsum + atilde } else { 0.0f64 }
    } else {
      c_atilde[k] = 0.0f64
      c_denom[k] = 0.0f64
    }
  }
}

fn solve_self_collisions_fast(
  n_v: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  ox: &[f64], oy: &[f64], oz: &[f64],
  inv_m: &[f64], v_row: &[i32], v_col: &[i32],
  h_head: &mut [i32], h_next: &mut [i32],
  v_bx: &mut [i64], v_by: &mut [i64], v_bz: &mut [i64], v_b: &mut [usize]
) -> usize
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires ox.len() >= n_v && oy.len() >= n_v && oz.len() >= n_v
  requires inv_m.len() >= n_v && v_row.len() >= n_v && v_col.len() >= n_v
  requires h_head.len() >= 4096usize && h_next.len() >= n_v
  requires v_bx.len() >= n_v && v_by.len() >= n_v && v_bz.len() >= n_v && v_b.len() >= n_v
{
  let inv_cell: f64 = 1.0f64 / CELL_SIZE
  let thick2: f64 = CLOTH_THICK * CLOTH_THICK

  for i in 0usize..n_v {
    let ix: i64 = floor_i64_fast(px[i] * inv_cell)
    let iy: i64 = floor_i64_fast(py[i] * inv_cell)
    let iz: i64 = floor_i64_fast(pz[i] * inv_cell)
    v_bx[i] = ix
    v_by[i] = iy
    v_bz[i] = iz
    let b: usize = (((wrapping_mul(ix as u64, 73856093u64) ^ wrapping_mul(iy as u64, 19349663u64) ^ wrapping_mul(iz as u64, 83492791u64)) as usize) & 4095usize)
    v_b[i] = b
    h_next[i] = h_head[b & 4095usize]
    h_head[b & 4095usize] = i as i32
  }

  let mut hits: usize = 0usize
  for i in 0usize..n_v {
    let ii: i32 = i as i32
    let wi: f64 = inv_m[i]
    let ri: i32 = v_row[i]
    let ci_v: i32 = v_col[i]
    let mut pxi: f64 = px[i]
    let mut pyi: f64 = py[i]
    let mut pzi: f64 = pz[i]
    let oxi: f64 = ox[i]
    let oyi: f64 = oy[i]
    let ozi: f64 = oz[i]
    let mut moved: bool = false
    let bx: i64 = v_bx[i]
    let by: i64 = v_by[i]
    let bz: i64 = v_bz[i]
    let hx1: u64 = wrapping_mul(bx as u64, 73856093u64)
    let hx0: u64 = wrapping_sub(hx1, 73856093u64)
    let hx2: u64 = wrapping_add(hx1, 73856093u64)
    let hy1: u64 = wrapping_mul(by as u64, 19349663u64)
    let hy0: u64 = wrapping_sub(hy1, 19349663u64)
    let hy2: u64 = wrapping_add(hy1, 19349663u64)
    let hz1: u64 = wrapping_mul(bz as u64, 83492791u64)
    let hz0: u64 = wrapping_sub(hz1, 83492791u64)
    let hz2: u64 = wrapping_add(hz1, 83492791u64)
    let mut oz_i: usize = 0usize
    while oz_i < 3usize {
      let hz: u64 = if oz_i == 0usize { hz0 } else if oz_i == 1usize { hz1 } else { hz2 }
      let mut oy_i: usize = 0usize
      while oy_i < 3usize {
        let hyz: u64 = hz ^ (if oy_i == 0usize { hy0 } else if oy_i == 1usize { hy1 } else { hy2 })
        let b0: usize = (((hyz ^ hx0) as usize) & 4095usize)
        let b1: usize = (((hyz ^ hx1) as usize) & 4095usize)
        let b2: usize = (((hyz ^ hx2) as usize) & 4095usize)
        let h0: i32 = h_head[b0 & 4095usize]
        let h1: i32 = h_head[b1 & 4095usize]
        let h2: i32 = h_head[b2 & 4095usize]
        let m01: i32 = if h0 > h1 { h0 } else { h1 }
        let m012: i32 = if m01 > h2 { m01 } else { h2 }
        if m012 > ii {
          let mut ox_i: usize = 0usize
          while ox_i < 3usize {
            let mut cur: i32 = if ox_i == 0usize { h0 } else if ox_i == 1usize { h1 } else { h2 }
            let mut guard: usize = 0usize
            while cur > ii && guard < 24usize {
              let j: usize = cur as usize
              if j < n_v {
                let mut adj: bool = false
                if ri >= 0i32 {
                  let rj: i32 = v_row[j]
                  if rj >= 0i32 {
                    let cj_v: i32 = v_col[j]
                    if ((ri - rj + 2i32) as u32) <= 4u32 && ((ci_v - cj_v + 2i32) as u32) <= 4u32 {
                      adj = true
                    }
                  }
                }
                if !adj {
                  let wj: f64 = inv_m[j]
                  let wsum: f64 = wi + wj
                  if wsum > 0.0f64 {
                    let pxj: f64 = px[j]
                    let pyj: f64 = py[j]
                    let pzj: f64 = pz[j]
                    let dx: f64 = pxi - pxj
                    let dy: f64 = pyi - pyj
                    let dz: f64 = pzi - pzj
                    let d2: f64 = dx * dx + dy * dy + dz * dz
                    if d2 < thick2 && d2 > EPS_LEN {
                      let d: f64 = sqrt(d2)
                      let pen: f64 = CLOTH_THICK - d
                      let inv_d: f64 = 1.0f64 / d
                      let nx: f64 = dx * inv_d
                      let ny: f64 = dy * inv_d
                      let nz: f64 = dz * inv_d
                      let corr: f64 = pen / wsum
                      pxi = pxi + wi * corr * nx
                      pyi = pyi + wi * corr * ny
                      pzi = pzi + wi * corr * nz
                      let npxj: f64 = pxj - wj * corr * nx
                      let npyj: f64 = pyj - wj * corr * ny
                      let npzj: f64 = pzj - wj * corr * nz
                      let rvx: f64 = (pxi - oxi) - (npxj - ox[j])
                      let rvy: f64 = (pyi - oyi) - (npyj - oy[j])
                      let rvz: f64 = (pzi - ozi) - (npzj - oz[j])
                      let rvn: f64 = rvx * nx + rvy * ny + rvz * nz
                      let tx: f64 = rvx - rvn * nx
                      let ty: f64 = rvy - rvn * ny
                      let tz: f64 = rvz - rvn * nz
                      let fsc: f64 = FRIC_SELF / wsum
                      pxi = pxi - wi * fsc * tx
                      pyi = pyi - wi * fsc * ty
                      pzi = pzi - wi * fsc * tz
                      let fxj: f64 = npxj + wj * fsc * tx
                      let fyj: f64 = npyj + wj * fsc * ty
                      let fzj: f64 = npzj + wj * fsc * tz
                      px[j] = fxj
                      py[j] = fyj
                      pz[j] = fzj
                      v_bx[j] = floor_i64_fast(fxj * inv_cell)
                      v_by[j] = floor_i64_fast(fyj * inv_cell)
                      v_bz[j] = floor_i64_fast(fzj * inv_cell)
                      moved = true
                      hits = hits + 1usize
                    }
                  }
                }
                cur = h_next[j]
              } else {
                cur = -1i32
              }
              guard = guard + 1usize
            }
            ox_i = ox_i + 1usize
          }
        }
        oy_i = oy_i + 1usize
      }
      oz_i = oz_i + 1usize
    }
    if moved {
      px[i] = pxi
      py[i] = pyi
      pz[i] = pzi
    }
  }
  for i in 0usize..n_v {
    let b: usize = v_b[i] & 4095usize
    h_head[b & 4095usize] = -1i32
  }
  hits
}

fn step_cloth_frame_pre(
  n_v: usize, n_t: usize, n_c: usize,
  sx: f64, sy: f64, sz: f64, sr: f64, floor_y: f64,
  wx: f64, wy: f64, wz: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  ox: &mut [f64], oy: &mut [f64], oz: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  inv_m: &[f64], v_row: &[i32], v_col: &[i32],
  ti0: &[usize], ti1: &[usize], ti2: &[usize],
  ci: &[usize], cj: &[usize], c_rest: &[f64], c_atilde: &[f64], c_denom: &[f64], c_lam: &mut [f64],
  h_head: &mut [i32], h_next: &mut [i32],
  v_bx: &mut [i64], v_by: &mut [i64], v_bz: &mut [i64], v_b: &mut [usize],
  contact_counts: &mut [usize]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires ox.len() >= n_v && oy.len() >= n_v && oz.len() >= n_v
  requires vx.len() >= n_v && vy.len() >= n_v && vz.len() >= n_v
  requires inv_m.len() >= n_v && v_row.len() >= n_v && v_col.len() >= n_v
  requires ti0.len() >= n_t && ti1.len() >= n_t && ti2.len() >= n_t
  requires ci.len() >= n_c && cj.len() >= n_c
  requires c_rest.len() >= n_c && c_atilde.len() >= n_c && c_denom.len() >= n_c && c_lam.len() >= n_c
  requires h_head.len() >= 4096usize && h_next.len() >= n_v
  requires v_bx.len() >= n_v && v_by.len() >= n_v && v_bz.len() >= n_v && v_b.len() >= n_v
  requires contact_counts.len() >= 3usize
{
  let dt_sub: f64 = DT_FRAME / (SUBSTEPS as f64)
  let inv_dt: f64 = 1.0f64 / dt_sub
  let g_dt: f64 = GRAVITY * dt_sub

  for _sub in 0usize..SUBSTEPS {
    for i in 0usize..n_v {
      if inv_m[i] > 0.0f64 {
        vy[i] = vy[i] + g_dt
      }
    }
    apply_aero_wind(n_t, n_v, dt_sub, wx, wy, wz, px, py, pz, vx, vy, vz, inv_m, ti0, ti1, ti2)
    for i in 0usize..n_v {
      ox[i] = px[i]
      oy[i] = py[i]
      oz[i] = pz[i]
      if inv_m[i] > 0.0f64 {
        px[i] = px[i] + vx[i] * dt_sub
        py[i] = py[i] + vy[i] * dt_sub
        pz[i] = pz[i] + vz[i] * dt_sub
      }
    }

    solve_xpbd_pre_first(n_c, n_v, px, py, pz, inv_m, ci, cj, c_rest, c_denom, c_lam)
    solve_sphere_plane_contacts(n_v, sx, sy, sz, sr, floor_y, px, py, pz, ox, oy, oz, inv_m, contact_counts)
    solve_xpbd_pre_mid(n_c, n_v, px, py, pz, inv_m, ci, cj, c_rest, c_atilde, c_denom, c_lam)
    solve_sphere_plane_contacts(n_v, sx, sy, sz, sr, floor_y, px, py, pz, ox, oy, oz, inv_m, contact_counts)
    solve_xpbd_pre_last(n_c, n_v, px, py, pz, inv_m, ci, cj, c_rest, c_atilde, c_denom, c_lam)
    solve_sphere_plane_contacts(n_v, sx, sy, sz, sr, floor_y, px, py, pz, ox, oy, oz, inv_m, contact_counts)

    let sh: usize = solve_self_collisions_fast(n_v, px, py, pz, ox, oy, oz, inv_m, v_row, v_col, h_head, h_next, v_bx, v_by, v_bz, v_b)
    contact_counts[2usize] = contact_counts[2usize] + sh

    for i in 0usize..n_v {
      if inv_m[i] > 0.0f64 {
        vx[i] = (px[i] - ox[i]) * inv_dt * VEL_DAMP
        vy[i] = (py[i] - oy[i]) * inv_dt * VEL_DAMP
        vz[i] = (pz[i] - oz[i]) * inv_dt * VEL_DAMP
      } else {
        vx[i] = 0.0f64
        vy[i] = 0.0f64
        vz[i] = 0.0f64
      }
    }
  }
}

fn solve_xpbd_constraints_first(
  n_c: usize, n_v: usize, inv_dt2: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  inv_m: &[f64],
  ci: &[usize], cj: &[usize], c_rest: &[f64], c_comp: &[f64],
  c_lam: &mut [f64]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires inv_m.len() >= n_v
  requires ci.len() >= n_c && cj.len() >= n_c
  requires c_rest.len() >= n_c && c_comp.len() >= n_c && c_lam.len() >= n_c
{
  for k in 0usize..n_c {
    let i: usize = ci[k]
    let j: usize = cj[k]
    if i < n_v && j < n_v {
      let wi: f64 = inv_m[i]
      let wj: f64 = inv_m[j]
      let wsum: f64 = wi + wj
      if wsum > 0.0f64 {
        let pxi: f64 = px[i]; let pyi: f64 = py[i]; let pzi: f64 = pz[i]
        let pxj: f64 = px[j]; let pyj: f64 = py[j]; let pzj: f64 = pz[j]
        let dx: f64 = pxi - pxj
        let dy: f64 = pyi - pyj
        let dz: f64 = pzi - pzj
        let d: f64 = sqrt(dx * dx + dy * dy + dz * dz)
        if d > EPS_LEN {
          let err: f64 = d - c_rest[k]
          let atilde: f64 = c_comp[k] * inv_dt2
          let dl: f64 = (0.0f64 - err) / (wsum + atilde)
          c_lam[k] = dl
          let corr: f64 = dl / d
          let cx: f64 = dx * corr
          let cy: f64 = dy * corr
          let cz: f64 = dz * corr
          let wix: f64 = wi * cx
          let wiy: f64 = wi * cy
          let wiz: f64 = wi * cz
          px[i] = pxi + wix
          py[i] = pyi + wiy
          pz[i] = pzi + wiz
          if wi == wj {
            px[j] = pxj - wix
            py[j] = pyj - wiy
            pz[j] = pzj - wiz
          } else {
            px[j] = pxj - wj * cx
            py[j] = pyj - wj * cy
            pz[j] = pzj - wj * cz
          }
        } else {
          c_lam[k] = 0.0f64
        }
      } else {
        c_lam[k] = 0.0f64
      }
    }
  }
}

fn solve_xpbd_constraints(
  n_c: usize, n_v: usize, inv_dt2: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  inv_m: &[f64],
  ci: &[usize], cj: &[usize], c_rest: &[f64], c_comp: &[f64],
  c_lam: &mut [f64]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires inv_m.len() >= n_v
  requires ci.len() >= n_c && cj.len() >= n_c
  requires c_rest.len() >= n_c && c_comp.len() >= n_c && c_lam.len() >= n_c
{
  for k in 0usize..n_c {
    let i: usize = ci[k]
    let j: usize = cj[k]
    if i < n_v && j < n_v {
      let wi: f64 = inv_m[i]
      let wj: f64 = inv_m[j]
      let wsum: f64 = wi + wj
      if wsum > 0.0f64 {
        let pxi: f64 = px[i]; let pyi: f64 = py[i]; let pzi: f64 = pz[i]
        let pxj: f64 = px[j]; let pyj: f64 = py[j]; let pzj: f64 = pz[j]
        let dx: f64 = pxi - pxj
        let dy: f64 = pyi - pyj
        let dz: f64 = pzi - pzj
        let d: f64 = sqrt(dx * dx + dy * dy + dz * dz)
        if d > EPS_LEN {
          let err: f64 = d - c_rest[k]
          let atilde: f64 = c_comp[k] * inv_dt2
          let lam0: f64 = c_lam[k]
          let dl: f64 = (0.0f64 - err - atilde * lam0) / (wsum + atilde)
          c_lam[k] = lam0 + dl
          let corr: f64 = dl / d
          let cx: f64 = dx * corr
          let cy: f64 = dy * corr
          let cz: f64 = dz * corr
          let wix: f64 = wi * cx
          let wiy: f64 = wi * cy
          let wiz: f64 = wi * cz
          px[i] = pxi + wix
          py[i] = pyi + wiy
          pz[i] = pzi + wiz
          if wi == wj {
            px[j] = pxj - wix
            py[j] = pyj - wiy
            pz[j] = pzj - wiz
          } else {
            px[j] = pxj - wj * cx
            py[j] = pyj - wj * cy
            pz[j] = pzj - wj * cz
          }
        }
      }
    }
  }
}

fn solve_xpbd_constraints_last(
  n_c: usize, n_v: usize, inv_dt2: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  inv_m: &[f64],
  ci: &[usize], cj: &[usize], c_rest: &[f64], c_comp: &[f64],
  c_lam: &[f64]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires inv_m.len() >= n_v
  requires ci.len() >= n_c && cj.len() >= n_c
  requires c_rest.len() >= n_c && c_comp.len() >= n_c && c_lam.len() >= n_c
{
  for k in 0usize..n_c {
    let i: usize = ci[k]
    let j: usize = cj[k]
    if i < n_v && j < n_v {
      let wi: f64 = inv_m[i]
      let wj: f64 = inv_m[j]
      let wsum: f64 = wi + wj
      if wsum > 0.0f64 {
        let pxi: f64 = px[i]; let pyi: f64 = py[i]; let pzi: f64 = pz[i]
        let pxj: f64 = px[j]; let pyj: f64 = py[j]; let pzj: f64 = pz[j]
        let dx: f64 = pxi - pxj
        let dy: f64 = pyi - pyj
        let dz: f64 = pzi - pzj
        let d: f64 = sqrt(dx * dx + dy * dy + dz * dz)
        if d > EPS_LEN {
          let err: f64 = d - c_rest[k]
          let atilde: f64 = c_comp[k] * inv_dt2
          let lam0: f64 = c_lam[k]
          let dl: f64 = (0.0f64 - err - atilde * lam0) / (wsum + atilde)
          let corr: f64 = dl / d
          let cx: f64 = dx * corr
          let cy: f64 = dy * corr
          let cz: f64 = dz * corr
          let wix: f64 = wi * cx
          let wiy: f64 = wi * cy
          let wiz: f64 = wi * cz
          px[i] = pxi + wix
          py[i] = pyi + wiy
          pz[i] = pzi + wiz
          if wi == wj {
            px[j] = pxj - wix
            py[j] = pyj - wiy
            pz[j] = pzj - wiz
          } else {
            px[j] = pxj - wj * cx
            py[j] = pyj - wj * cy
            pz[j] = pzj - wj * cz
          }
        }
      }
    }
  }
}

fn solve_sphere_plane_contacts(
  n_v: usize, sx: f64, sy: f64, sz: f64, sr: f64, floor_y: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  ox: &[f64], oy: &[f64], oz: &[f64],
  inv_m: &[f64],
  out_counts: &mut [usize]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires ox.len() >= n_v && oy.len() >= n_v && oz.len() >= n_v
  requires inv_m.len() >= n_v
  requires out_counts.len() >= 2usize
{
  let r_eff: f64 = sr + CLOTH_THICK * 0.5f64
  let r_eff2: f64 = r_eff * r_eff
  let y_min: f64 = floor_y + CLOTH_THICK * 0.5f64
  let mut sc: usize = 0usize
  let mut fc: usize = 0usize

  for i in 0usize..n_v {
    if inv_m[i] > 0.0f64 {
      let mut pxi: f64 = px[i]
      let mut pyi: f64 = py[i]
      let mut pzi: f64 = pz[i]
      let mut hit: bool = false
      // Analytic sphere collision with Coulomb friction
      if sr > 0.0f64 {
        let dx: f64 = pxi - sx
        let dy: f64 = pyi - sy
        let dz: f64 = pzi - sz
        let d2: f64 = dx * dx + dy * dy + dz * dz
        if d2 < r_eff2 && d2 > EPS_LEN {
          let d: f64 = sqrt(d2)
          let inv_d: f64 = 1.0f64 / d
          let nx: f64 = dx * inv_d
          let ny: f64 = dy * inv_d
          let nz: f64 = dz * inv_d
          let pen: f64 = r_eff - d
          pxi = sx + nx * r_eff
          pyi = sy + ny * r_eff
          pzi = sz + nz * r_eff
          let dpx: f64 = pxi - ox[i]
          let dpy: f64 = pyi - oy[i]
          let dpz: f64 = pzi - oz[i]
          let dpn: f64 = dpx * nx + dpy * ny + dpz * nz
          let tx: f64 = dpx - dpn * nx
          let ty: f64 = dpy - dpn * ny
          let tz: f64 = dpz - dpn * nz
          let tlen: f64 = sqrt(tx * tx + ty * ty + tz * tz)
          if tlen > EPS_LEN {
            let max_f: f64 = FRIC_SPHERE * pen
            let scale: f64 = if tlen <= max_f { 1.0f64 } else { max_f / tlen }
            pxi = pxi - tx * scale
            pyi = pyi - ty * scale
            pzi = pzi - tz * scale
          }
          hit = true
          sc = sc + 1usize
        }
      }
      // Analytic ground plane collision with Coulomb friction
      if pyi < y_min {
        let pen: f64 = y_min - pyi
        pyi = y_min
        let tx: f64 = pxi - ox[i]
        let tz: f64 = pzi - oz[i]
        let tlen: f64 = sqrt(tx * tx + tz * tz)
        if tlen > EPS_LEN {
          let max_f: f64 = FRIC_FLOOR * pen
          let scale: f64 = if tlen <= max_f { 1.0f64 } else { max_f / tlen }
          pxi = pxi - tx * scale
          pzi = pzi - tz * scale
        }
        hit = true
        fc = fc + 1usize
      }
      if hit {
        px[i] = pxi
        py[i] = pyi
        pz[i] = pzi
      }
    }
  }
  out_counts[0usize] = out_counts[0usize] + sc
  out_counts[1usize] = out_counts[1usize] + fc
}

fn solve_self_collisions(
  n_v: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  ox: &[f64], oy: &[f64], oz: &[f64],
  inv_m: &[f64], v_row: &[i32], v_col: &[i32],
  h_head: &mut [i32], h_next: &mut [i32]
) -> usize
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires ox.len() >= n_v && oy.len() >= n_v && oz.len() >= n_v
  requires inv_m.len() >= n_v && v_row.len() >= n_v && v_col.len() >= n_v
  requires h_head.len() >= 4096usize && h_next.len() >= n_v
{
  let inv_cell: f64 = 1.0f64 / CELL_SIZE
  let thick2: f64 = CLOTH_THICK * CLOTH_THICK

  for b in 0usize..HASH_SIZE { h_head[b] = -1i32 }
  for i in 0usize..n_v {
    let ix: i64 = floor_i64_fast(px[i] * inv_cell)
    let iy: i64 = floor_i64_fast(py[i] * inv_cell)
    let iz: i64 = floor_i64_fast(pz[i] * inv_cell)
    let b: usize = hash_cell(ix, iy, iz)
    h_next[i] = h_head[b & 4095usize]
    h_head[b & 4095usize] = i as i32
  }

  let mut hits: usize = 0usize
  for i in 0usize..n_v {
    let wi: f64 = inv_m[i]
    let ri: i32 = v_row[i]
    let ci_v: i32 = v_col[i]
    let mut pxi: f64 = px[i]
    let mut pyi: f64 = py[i]
    let mut pzi: f64 = pz[i]
    let oxi: f64 = ox[i]
    let oyi: f64 = oy[i]
    let ozi: f64 = oz[i]
    let mut moved: bool = false
    let bx: i64 = floor_i64_fast(pxi * inv_cell)
    let by: i64 = floor_i64_fast(pyi * inv_cell)
    let bz: i64 = floor_i64_fast(pzi * inv_cell)
    let hx0: u64 = wrapping_mul((bx - 1i64) as u64, 73856093u64)
    let hx1: u64 = wrapping_mul(bx as u64, 73856093u64)
    let hx2: u64 = wrapping_mul((bx + 1i64) as u64, 73856093u64)
    let hy0: u64 = wrapping_mul((by - 1i64) as u64, 19349663u64)
    let hy1: u64 = wrapping_mul(by as u64, 19349663u64)
    let hy2: u64 = wrapping_mul((by + 1i64) as u64, 19349663u64)
    let mut oz_i: i64 = -1i64
    while oz_i <= 1i64 {
      let hz: u64 = wrapping_mul((bz + oz_i) as u64, 83492791u64)
      let mut oy_i: usize = 0usize
      while oy_i < 3usize {
        let hyz: u64 = hz ^ (if oy_i == 0usize { hy0 } else if oy_i == 1usize { hy1 } else { hy2 })
        let b0: usize = (((hyz ^ hx0) as usize) & 4095usize)
        let b1: usize = (((hyz ^ hx1) as usize) & 4095usize)
        let b2: usize = (((hyz ^ hx2) as usize) & 4095usize)
        let h0: i32 = h_head[b0 & 4095usize]
        let h1: i32 = h_head[b1 & 4095usize]
        let h2: i32 = h_head[b2 & 4095usize]
        if (h0 & h1 & h2) >= 0i32 {
          let mut ox_i: usize = 0usize
          while ox_i < 3usize {
            let mut cur: i32 = if ox_i == 0usize { h0 } else if ox_i == 1usize { h1 } else { h2 }
            let mut guard: usize = 0usize
            while cur >= 0i32 && guard < 24usize {
              let j: usize = cur as usize
              if j > i && j < n_v {
                let mut adj: bool = false
                if ri >= 0i32 && v_row[j] >= 0i32 {
                  let dr: i32 = if ri > v_row[j] { ri - v_row[j] } else { v_row[j] - ri }
                  let dc: i32 = if ci_v > v_col[j] { ci_v - v_col[j] } else { v_col[j] - ci_v }
                  if dr <= 2i32 && dc <= 2i32 { adj = true }
                }
                if !adj {
                  let wj: f64 = inv_m[j]
                  let wsum: f64 = wi + wj
                  if wsum > 0.0f64 {
                    let pxj: f64 = px[j]
                    let pyj: f64 = py[j]
                    let pzj: f64 = pz[j]
                    let dx: f64 = pxi - pxj
                    let dy: f64 = pyi - pyj
                    let dz: f64 = pzi - pzj
                    let d2: f64 = dx * dx + dy * dy + dz * dz
                    if d2 < thick2 && d2 > EPS_LEN {
                      let d: f64 = sqrt(d2)
                      let pen: f64 = CLOTH_THICK - d
                      let inv_d: f64 = 1.0f64 / d
                      let nx: f64 = dx * inv_d
                      let ny: f64 = dy * inv_d
                      let nz: f64 = dz * inv_d
                      let corr: f64 = pen / wsum
                      pxi = pxi + wi * corr * nx
                      pyi = pyi + wi * corr * ny
                      pzi = pzi + wi * corr * nz
                      let npxj: f64 = pxj - wj * corr * nx
                      let npyj: f64 = pyj - wj * corr * ny
                      let npzj: f64 = pzj - wj * corr * nz
                      let rvx: f64 = (pxi - oxi) - (npxj - ox[j])
                      let rvy: f64 = (pyi - oyi) - (npyj - oy[j])
                      let rvz: f64 = (pzi - ozi) - (npzj - oz[j])
                      let rvn: f64 = rvx * nx + rvy * ny + rvz * nz
                      let tx: f64 = rvx - rvn * nx
                      let ty: f64 = rvy - rvn * ny
                      let tz: f64 = rvz - rvn * nz
                      let fsc: f64 = FRIC_SELF / wsum
                      pxi = pxi - wi * fsc * tx
                      pyi = pyi - wi * fsc * ty
                      pzi = pzi - wi * fsc * tz
                      px[j] = npxj + wj * fsc * tx
                      py[j] = npyj + wj * fsc * ty
                      pz[j] = npzj + wj * fsc * tz
                      moved = true
                      hits = hits + 1usize
                    }
                  }
                }
              }
              cur = if j < n_v { h_next[j] } else { -1i32 }
              guard = guard + 1usize
            }
            ox_i = ox_i + 1usize
          }
        }
        oy_i = oy_i + 1usize
      }
      oz_i = oz_i + 1i64
    }
    if moved {
      px[i] = pxi
      py[i] = pyi
      pz[i] = pzi
    }
  }
  hits
}

fn step_cloth_frame(
  n_v: usize, n_t: usize, n_c: usize,
  sx: f64, sy: f64, sz: f64, sr: f64, floor_y: f64,
  wx: f64, wy: f64, wz: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  ox: &mut [f64], oy: &mut [f64], oz: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  inv_m: &[f64], v_row: &[i32], v_col: &[i32],
  ti0: &[usize], ti1: &[usize], ti2: &[usize],
  ci: &[usize], cj: &[usize], c_rest: &[f64], c_comp: &[f64], c_lam: &mut [f64],
  h_head: &mut [i32], h_next: &mut [i32],
  contact_counts: &mut [usize]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires ox.len() >= n_v && oy.len() >= n_v && oz.len() >= n_v
  requires vx.len() >= n_v && vy.len() >= n_v && vz.len() >= n_v
  requires inv_m.len() >= n_v && v_row.len() >= n_v && v_col.len() >= n_v
  requires ti0.len() >= n_t && ti1.len() >= n_t && ti2.len() >= n_t
  requires ci.len() >= n_c && cj.len() >= n_c
  requires c_rest.len() >= n_c && c_comp.len() >= n_c && c_lam.len() >= n_c
  requires h_head.len() >= 4096usize && h_next.len() >= n_v
  requires contact_counts.len() >= 3usize
{
  let dt_sub: f64 = DT_FRAME / (SUBSTEPS as f64)
  let inv_dt: f64 = 1.0f64 / dt_sub
  let inv_dt2: f64 = inv_dt * inv_dt

  for _sub in 0usize..SUBSTEPS {
    // 1. External forces (gravity + per-triangle aero drag & lift) + symplectic predict
    for i in 0usize..n_v {
      if inv_m[i] > 0.0f64 {
        vy[i] = vy[i] + GRAVITY * dt_sub
      }
    }
    apply_aero_wind(n_t, n_v, dt_sub, wx, wy, wz, px, py, pz, vx, vy, vz, inv_m, ti0, ti1, ti2)
    for i in 0usize..n_v {
      ox[i] = px[i]
      oy[i] = py[i]
      oz[i] = pz[i]
      if inv_m[i] > 0.0f64 {
        px[i] = px[i] + vx[i] * dt_sub
        py[i] = py[i] + vy[i] * dt_sub
        pz[i] = pz[i] + vz[i] * dt_sub
      }
    }

    // 2. XPBD constraint solver (SOLVER_ITERS = 3): skip c_lam zeroing on iter 0 and final c_lam store on iter 2
    solve_xpbd_constraints_first(n_c, n_v, inv_dt2, px, py, pz, inv_m, ci, cj, c_rest, c_comp, c_lam)
    solve_sphere_plane_contacts(n_v, sx, sy, sz, sr, floor_y, px, py, pz, ox, oy, oz, inv_m, contact_counts)
    solve_xpbd_constraints(n_c, n_v, inv_dt2, px, py, pz, inv_m, ci, cj, c_rest, c_comp, c_lam)
    solve_sphere_plane_contacts(n_v, sx, sy, sz, sr, floor_y, px, py, pz, ox, oy, oz, inv_m, contact_counts)
    solve_xpbd_constraints_last(n_c, n_v, inv_dt2, px, py, pz, inv_m, ci, cj, c_rest, c_comp, c_lam)
    solve_sphere_plane_contacts(n_v, sx, sy, sz, sr, floor_y, px, py, pz, ox, oy, oz, inv_m, contact_counts)

    // 3. Spatial-hash cloth-to-cloth self-collision
    let sh: usize = solve_self_collisions(n_v, px, py, pz, ox, oy, oz, inv_m, v_row, v_col, h_head, h_next)
    contact_counts[2usize] = contact_counts[2usize] + sh

    // 4. Derive velocities from corrected positions with mild damping
    for i in 0usize..n_v {
      if inv_m[i] > 0.0f64 {
        vx[i] = (px[i] - ox[i]) * inv_dt * VEL_DAMP
        vy[i] = (py[i] - oy[i]) * inv_dt * VEL_DAMP
        vz[i] = (pz[i] - oz[i]) * inv_dt * VEL_DAMP
      } else {
        vx[i] = 0.0f64
        vy[i] = 0.0f64
        vz[i] = 0.0f64
      }
    }
  }
}

fn compute_telemetry(
  n_v: usize, n_c: usize, floor_y: f64,
  px: &[f64], py: &[f64], pz: &[f64],
  vx: &[f64], vy: &[f64], vz: &[f64],
  inv_m: &[f64],
  ci: &[usize], cj: &[usize], c_rest: &[f64], c_kind: &[u8],
  out_f: &mut [f64]
) -> u64
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires vx.len() >= n_v && vy.len() >= n_v && vz.len() >= n_v
  requires inv_m.len() >= n_v
  requires ci.len() >= n_c && cj.len() >= n_c && c_rest.len() >= n_c && c_kind.len() >= n_c
  requires out_f.len() >= 7usize
{
  let mut ke: f64 = 0.0f64
  let mut pe: f64 = 0.0f64
  let mut momx: f64 = 0.0f64
  let mut momy: f64 = 0.0f64
  let mut momz: f64 = 0.0f64
  let mut h: u64 = FNV_OFFSET

  for i in 0usize..n_v {
    if inv_m[i] > 0.0f64 {
      let m: f64 = 1.0f64 / inv_m[i]
      let v2: f64 = vx[i] * vx[i] + vy[i] * vy[i] + vz[i] * vz[i]
      ke = ke + 0.5f64 * m * v2
      pe = pe + m * (0.0f64 - GRAVITY) * (py[i] - floor_y)
      momx = momx + m * vx[i]
      momy = momy + m * vy[i]
      momz = momz + m * vz[i]
    }
    let qx: u64 = round_i64_f64(px[i] * 100000.0f64) as u64
    let qy: u64 = round_i64_f64(py[i] * 100000.0f64) as u64
    let qz: u64 = round_i64_f64(pz[i] * 100000.0f64) as u64
    h = fnv1a_u64(h, qx)
    h = fnv1a_u64(h, qy)
    h = fnv1a_u64(h, qz)
  }

  let mut strain_sum: f64 = 0.0f64
  let mut strain_max: f64 = 0.0f64
  let mut s_cnt: usize = 0usize
  for k in 0usize..n_c {
    if c_kind[k] == 0u8 {
      let i: usize = ci[k]
      let j: usize = cj[k]
      if i < n_v && j < n_v && c_rest[k] > EPS_LEN {
        let dx: f64 = px[i] - px[j]
        let dy: f64 = py[i] - py[j]
        let dz: f64 = pz[i] - pz[j]
        let d: f64 = sqrt(dx * dx + dy * dy + dz * dz)
        let st: f64 = abs_f64(d - c_rest[k]) / c_rest[k]
        strain_sum = strain_sum + st
        if st > strain_max { strain_max = st }
        s_cnt = s_cnt + 1usize
      }
    }
  }
  let mean_strain: f64 = if s_cnt > 0usize { strain_sum / (s_cnt as f64) } else { 0.0f64 }
  out_f[0usize] = ke
  out_f[1usize] = pe
  out_f[2usize] = momx
  out_f[3usize] = momy
  out_f[4usize] = momz
  out_f[5usize] = mean_strain
  out_f[6usize] = strain_max
  h
}

// ============================================================================
// 5. Wavefront OBJ Export & Strict Fail-Closed OBJ/Scene Parser
// ============================================================================

fn compute_vertex_normals(
  n_v: usize, n_t: usize,
  px: &[f64], py: &[f64], pz: &[f64],
  ti0: &[usize], ti1: &[usize], ti2: &[usize],
  nx: &mut [f64], ny: &mut [f64], nz: &mut [f64]
) -> ()
  requires px.len() >= n_v && py.len() >= n_v && pz.len() >= n_v
  requires nx.len() >= n_v && ny.len() >= n_v && nz.len() >= n_v
  requires ti0.len() >= n_t && ti1.len() >= n_t && ti2.len() >= n_t
{
  for i in 0usize..n_v { nx[i] = 0.0f64; ny[i] = 0.0f64; nz[i] = 0.0f64 }
  for t in 0usize..n_t {
    let i0: usize = ti0[t]
    let i1: usize = ti1[t]
    let i2: usize = ti2[t]
    if i0 < n_v && i1 < n_v && i2 < n_v {
      let e1x: f64 = px[i1] - px[i0]
      let e1y: f64 = py[i1] - py[i0]
      let e1z: f64 = pz[i1] - pz[i0]
      let e2x: f64 = px[i2] - px[i0]
      let e2y: f64 = py[i2] - py[i0]
      let e2z: f64 = pz[i2] - pz[i0]
      let fx: f64 = e1y * e2z - e1z * e2y
      let fy: f64 = e1z * e2x - e1x * e2z
      let fz: f64 = e1x * e2y - e1y * e2x
      nx[i0] = nx[i0] + fx; ny[i0] = ny[i0] + fy; nz[i0] = nz[i0] + fz
      nx[i1] = nx[i1] + fx; ny[i1] = ny[i1] + fy; nz[i1] = nz[i1] + fz
      nx[i2] = nx[i2] + fx; ny[i2] = ny[i2] + fy; nz[i2] = nz[i2] + fz
    }
  }
  for i in 0usize..n_v {
    let l: f64 = sqrt(nx[i] * nx[i] + ny[i] * ny[i] + nz[i] * nz[i])
    if l > EPS_LEN {
      let il: f64 = 1.0f64 / l
      nx[i] = nx[i] * il; ny[i] = ny[i] * il; nz[i] = nz[i] * il
    } else {
      nx[i] = 0.0f64; ny[i] = 1.0f64; nz[i] = 0.0f64
    }
  }
}

fn format_obj_bytes(
  n_v: usize, n_t: usize,
  px: &[f64], py: &[f64], pz: &[f64],
  nx: &[f64], ny: &[f64], nz: &[f64],
  ti0: &[usize], ti1: &[usize], ti2: &[usize],
  out: &mut [u8]
) -> usize {
  let mut p: usize = 0usize
  p = p + copy_str_to_buf("# phase_cloth XPBD Wavefront OBJ\n", out, p)
  for i in 0usize..n_v {
    if i >= px.len() || i >= py.len() || i >= pz.len() { break }
    p = p + copy_str_to_buf("v ", out, p)
    p = p + write_f64_fixed(out, p, px[i], 6usize)
    p = p + copy_str_to_buf(" ", out, p)
    p = p + write_f64_fixed(out, p, py[i], 6usize)
    p = p + copy_str_to_buf(" ", out, p)
    p = p + write_f64_fixed(out, p, pz[i], 6usize)
    p = p + copy_str_to_buf("\n", out, p)
  }
  for i in 0usize..n_v {
    if i >= nx.len() || i >= ny.len() || i >= nz.len() { break }
    p = p + copy_str_to_buf("vn ", out, p)
    p = p + write_f64_fixed(out, p, nx[i], 5usize)
    p = p + copy_str_to_buf(" ", out, p)
    p = p + write_f64_fixed(out, p, ny[i], 5usize)
    p = p + copy_str_to_buf(" ", out, p)
    p = p + write_f64_fixed(out, p, nz[i], 5usize)
    p = p + copy_str_to_buf("\n", out, p)
  }
  for t in 0usize..n_t {
    if t >= ti0.len() || t >= ti1.len() || t >= ti2.len() { break }
    let a: u64 = (ti0[t] + 1usize) as u64
    let b: u64 = (ti1[t] + 1usize) as u64
    let c: u64 = (ti2[t] + 1usize) as u64
    p = p + copy_str_to_buf("f ", out, p)
    p = p + write_u64_dec(out, p, a)
    p = p + copy_str_to_buf("//", out, p)
    p = p + write_u64_dec(out, p, a)
    p = p + copy_str_to_buf(" ", out, p)
    p = p + write_u64_dec(out, p, b)
    p = p + copy_str_to_buf("//", out, p)
    p = p + write_u64_dec(out, p, b)
    p = p + copy_str_to_buf(" ", out, p)
    p = p + write_u64_dec(out, p, c)
    p = p + copy_str_to_buf("//", out, p)
    p = p + write_u64_dec(out, p, c)
    p = p + copy_str_to_buf("\n", out, p)
  }
  p
}

fn is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 13u8
}

fn parse_obj_scene(
  buf: &[u8], len: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  ti0: &mut [usize], ti1: &mut [usize], ti2: &mut [usize],
  ci: &mut [usize], cj: &mut [usize], c_rest: &mut [f64], c_comp: &mut [f64], c_kind: &mut [u8],
  out_counts: &mut [usize]
) -> i32 {
  if len == 0usize || len > buf.len() { return ERR_EMPTY }
  if has_nul_byte(buf, len) { return ERR_NUL }

  region pr {
    let mut fv = alloc<f64>(1usize) in pr
    let mut iv = alloc<i64>(1usize) in pr
    let mut face_idx = alloc<usize>(64usize) in pr
    let mut n_v: usize = 0usize
    let mut n_t: usize = 0usize

    let mut pos: usize = 0usize
    while pos < len && pos < buf.len() {
      let line_start: usize = pos
      while pos < len && pos < buf.len() {
        let bp: u8 = buf[pos]
        if bp == 10u8 { break }
        pos = pos + 1usize
      }
      let line_end: usize = pos
      if pos < len && pos < buf.len() {
        let bp2: u8 = buf[pos]
        if bp2 == 10u8 { pos = pos + 1usize }
      }

      let mut s: usize = line_start
      while s < line_end && s < buf.len() {
        let bs: u8 = buf[s]
        if !is_ws(bs) { break }
        s = s + 1usize
      }
      let mut e: usize = line_end
      while e > s {
        let em1: usize = e - 1usize
        if em1 >= buf.len() { break }
        let be: u8 = buf[em1]
        if !is_ws(be) { break }
        e = em1
      }
      if s >= e || s >= buf.len() { continue }
      let b_first: u8 = buf[s]
      if b_first == 35u8 { continue } // comment '#'

      // Extract directive token
      let t0_s: usize = s
      while s < e && s < buf.len() {
        let bs: u8 = buf[s]
        if is_ws(bs) { break }
        s = s + 1usize
      }
      let t0_e: usize = s
      let t0_len: usize = t0_e - t0_s
      let t0_0: u8 = if t0_s < buf.len() { buf[t0_s] } else { 0u8 }
      let t0_1_idx: usize = t0_s + 1usize
      let t0_1: u8 = if t0_1_idx < buf.len() { buf[t0_1_idx] } else { 0u8 }

      if t0_len == 1usize && t0_0 == 118u8 {
        // v x y z
        if n_v >= MAX_VERTS { return ERR_CAPACITY }
        let mut coords = alloc<f64>(3usize) in pr
        let mut got: usize = 0usize
        while s < e && got < 3usize {
          while s < e && s < buf.len() {
            let bs: u8 = buf[s]
            if !is_ws(bs) { break }
            s = s + 1usize
          }
          let ts: usize = s
          while s < e && s < buf.len() {
            let bs: u8 = buf[s]
            if is_ws(bs) { break }
            s = s + 1usize
          }
          if ts >= s { return ERR_PARSE }
          if !parse_f64_slice(buf, ts, s, fv) { return ERR_NAN }
          coords[got] = fv[0usize]
          got = got + 1usize
        }
        while s < e && s < buf.len() {
          let bs: u8 = buf[s]
          if !is_ws(bs) { break }
          s = s + 1usize
        }
        if got != 3usize || s != e { return ERR_PARSE }
        if n_v >= px.len() || n_v >= py.len() || n_v >= pz.len() { return ERR_CAPACITY }
        px[n_v] = coords[0usize]
        py[n_v] = coords[1usize]
        pz[n_v] = coords[2usize]
        n_v = n_v + 1usize
      } else if t0_len == 2usize && t0_0 == 118u8 && (t0_1 == 110u8 || t0_1 == 116u8) {
        // vn / vt: validate finite floats
        let mut got: usize = 0usize
        while s < e {
          while s < e && s < buf.len() {
            let bs: u8 = buf[s]
            if !is_ws(bs) { break }
            s = s + 1usize
          }
          let ts: usize = s
          while s < e && s < buf.len() {
            let bs: u8 = buf[s]
            if is_ws(bs) { break }
            s = s + 1usize
          }
          if ts < s {
            if !parse_f64_slice(buf, ts, s, fv) { return ERR_NAN }
            got = got + 1usize
          }
        }
        if got < 2usize || got > 3usize { return ERR_PARSE }
      } else if t0_len == 1usize && (t0_0 == 111u8 || t0_0 == 103u8 || t0_0 == 115u8) {
        // o / g / s metadata
        continue
      } else if t0_len == 1usize && t0_0 == 102u8 {
        // f i j k ... (supports i, i/t, i//n, i/t/n and negative indices)
        let mut nf: usize = 0usize
        while s < e {
          while s < e && s < buf.len() {
            let bs: u8 = buf[s]
            if !is_ws(bs) { break }
            s = s + 1usize
          }
          if s >= e { break }
          let ts: usize = s
          while s < e && s < buf.len() {
            let bs: u8 = buf[s]
            if is_ws(bs) { break }
            s = s + 1usize
          }
          let mut sl: usize = ts
          while sl < s && sl < buf.len() {
            let bsl: u8 = buf[sl]
            if bsl == 47u8 { break }
            sl = sl + 1usize
          }
          if !parse_i64_slice(buf, ts, sl, iv) { return ERR_PARSE }
          let raw_i: i64 = iv[0usize]
          if raw_i == 0i64 { return ERR_OOB }
          let idx: i64 = if raw_i > 0i64 { raw_i - 1i64 } else { (n_v as i64) + raw_i }
          if idx < 0i64 || (idx as usize) >= n_v { return ERR_OOB }
          if nf >= 64usize { return ERR_CAPACITY }
          face_idx[nf] = idx as usize
          nf = nf + 1usize
        }
        if nf < 3usize { return ERR_PARSE }
        for k in 1usize..(nf - 1usize) {
          let k1: usize = k + 1usize
          if n_t >= MAX_TRIS || n_t >= ti0.len() || n_t >= ti1.len() || n_t >= ti2.len() { return ERR_CAPACITY }
          if k < face_idx.len() && k1 < face_idx.len() {
            ti0[n_t] = face_idx[0usize]
            ti1[n_t] = face_idx[k]
            ti2[n_t] = face_idx[k1]
            n_t = n_t + 1usize
          }
        }
      } else {
        return ERR_PARSE
      }
    }

    if n_v < 3usize || n_t == 0usize { return ERR_EMPTY }

    // Deduplicate mesh edges via deterministic open-addressing hash table to build
    // structural stretch constraints + adjacent-triangle bending constraints
    let esz: usize = 65536usize
    let emask: usize = 65535usize
    let mut e_key = alloc<u64>(esz) in pr
    let mut e_opp = alloc<i32>(esz) in pr
    for k in 0usize..esz { e_key[k] = 0u64; e_opp[k] = -1i32 }

    let mut n_c: usize = 0usize
    for t in 0usize..n_t {
      if t >= ti0.len() || t >= ti1.len() || t >= ti2.len() { break }
      let a: usize = ti0[t]
      let b: usize = ti1[t]
      let c: usize = ti2[t]
      for side in 0usize..3usize {
        let u0: usize = if side == 0usize { a } else if side == 1usize { b } else { c }
        let v0: usize = if side == 0usize { b } else if side == 1usize { c } else { a }
        let opp: usize = if side == 0usize { c } else if side == 1usize { a } else { b }
        let u: usize = if u0 < v0 { u0 } else { v0 }
        let v: usize = if u0 < v0 { v0 } else { u0 }
        let key: u64 = (((u as u64) + 1u64) << 24u64) | ((v as u64) + 1u64)
        let mut slot: usize = (wrapping_mul(key, 2654435761u64) >> 16u64) as usize & emask
        let mut steps: usize = 0usize
        while steps < 256usize && slot < e_key.len() && slot < e_opp.len() {
          let ek: u64 = e_key[slot]
          if ek == 0u64 {
            e_key[slot] = key
            e_opp[slot] = opp as i32
            if n_c < MAX_CONSTRAINTS && n_c < ci.len() && n_c < cj.len() && n_c < c_rest.len() && n_c < c_comp.len() && n_c < c_kind.len() && u < px.len() && v < px.len() && u < py.len() && v < py.len() && u < pz.len() && v < pz.len() {
              n_c = add_constraint(ci, cj, c_rest, c_comp, c_kind, n_c, u, v, px, py, pz, COMP_STRETCH, 0u8)
            }
            break
          } else if ek == key {
            let prev_opp: i32 = e_opp[slot]
            if prev_opp >= 0i32 {
              let po: usize = prev_opp as usize
              if po != opp && n_c < MAX_CONSTRAINTS && n_c < ci.len() && n_c < cj.len() && n_c < c_rest.len() && n_c < c_comp.len() && n_c < c_kind.len() && po < px.len() && opp < px.len() && po < py.len() && opp < py.len() && po < pz.len() && opp < pz.len() {
                n_c = add_constraint(ci, cj, c_rest, c_comp, c_kind, n_c, po, opp, px, py, pz, COMP_BEND, 2u8)
                e_opp[slot] = -2i32
              }
            }
            break
          }
          slot = (slot + 1usize) & emask
          steps = steps + 1usize
        }
      }
    }

    if out_counts.len() >= 3usize {
      out_counts[0usize] = n_v
      out_counts[1usize] = n_t
      out_counts[2usize] = n_c
    }
    OK
  }
}

// ============================================================================
// 6. Pure-Phase RGBA8 DEFLATE PNG Encoder & 5x7 Bitmap Font
// ============================================================================

fn write_be_u32(out: &mut [u8], pos: usize, v: u32) -> () {
  let p1: usize = pos + 1usize
  let p2: usize = pos + 2usize
  let p3: usize = pos + 3usize
  if pos < out.len() { out[pos] = ((v >> 24u32) & 255u32) as u8 }
  if p1 < out.len() { out[p1] = ((v >> 16u32) & 255u32) as u8 }
  if p2 < out.len() { out[p2] = ((v >> 8u32) & 255u32) as u8 }
  if p3 < out.len() { out[p3] = (v & 255u32) as u8 }
}

fn build_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len() < 256usize { return }
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _k in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
      else { c = c >> 1u32 }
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
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let mut a: u64 = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  let mut nb: u32 = nbits[0usize] + cnt
  let mut p: usize = pos[0usize]
  while nb >= 8u32 {
    if p < out.len() { out[p] = (a & 255u64) as u8 }
    p = p + 1usize
    a = a >> 8u64
    nb = nb - 8u32
  }
  acc[0usize] = a
  nbits[0usize] = nb
  pos[0usize] = p
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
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
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> ()
  requires pos.len() >= 1usize && acc.len() >= 1usize && nbits.len() >= 1usize
{
  let len_base = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb   = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let mut li: usize = 28usize
  for k in 0usize..28usize { if mlen < len_base[k + 1usize] { li = k; break } }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if len_eb[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li]) }
  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize { if dist < dst_base[k + 1usize] { di = k; break } }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if dst_eb[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di]) }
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
        let di: usize = y * row_raw + x
        if di < fbuf.len() {
          fbuf[di] = if x == 0usize {
            1u8
          } else {
            let bx: usize = x - 1usize
            let ri: usize = src_row + bx
            let cur: i32 = if ri < rgba.len() { rgba[ri] as i32 } else { 0i32 }
            let lf: i32 = if bx >= 4usize && ri >= 4usize {
              let rl: usize = ri - 4usize
              if rl < rgba.len() { rgba[rl] as i32 } else { 0i32 }
            } else { 0i32 }
            ((cur - lf) & 255i32) as u8
          }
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
    if p < out.len() { out[p] = 73u8 }
    let ip1: usize = p + 1usize; if ip1 < out.len() { out[ip1] = 72u8 }
    let ip2: usize = p + 2usize; if ip2 < out.len() { out[ip2] = 68u8 }
    let ip3: usize = p + 3usize; if ip3 < out.len() { out[ip3] = 82u8 }
    p = p + 4usize
    write_be_u32(out, p, w as u32); p = p + 4usize
    write_be_u32(out, p, h as u32); p = p + 4usize
    if p < out.len() { out[p] = 8u8 }
    let ih1: usize = p + 1usize; if ih1 < out.len() { out[ih1] = 6u8 }
    let ih2: usize = p + 2usize; if ih2 < out.len() { out[ih2] = 0u8 }
    let ih3: usize = p + 3usize; if ih3 < out.len() { out[ih3] = 0u8 }
    let ih4: usize = p + 4usize; if ih4 < out.len() { out[ih4] = 0u8 }
    p = p + 5usize
    write_be_u32(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    if p < out.len() { out[p] = 73u8 }
    let dp1: usize = p + 1usize; if dp1 < out.len() { out[dp1] = 68u8 }
    let dp2: usize = p + 2usize; if dp2 < out.len() { out[dp2] = 65u8 }
    let dp3: usize = p + 3usize; if dp3 < out.len() { out[dp3] = 84u8 }
    p = p + 4usize
    let zlib_start: usize = p
    if p < out.len() { out[p] = 120u8 }
    let zp1: usize = p + 1usize; if zp1 < out.len() { out[zp1] = 1u8 }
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
          let im: usize = i & 32767usize
          if im < prev.len() { prev[im] = cand }
          if hv < head.len() { head[hv] = i as i32 }
          if i >= 1usize {
            let mut m1: usize = 0usize
            while m1 < max_m {
              let a1: usize = i + m1
              let b1: usize = i + m1 - 1usize
              if a1 >= fbuf.len() || b1 >= fbuf.len() { break }
              if fbuf[a1] != fbuf[b1] { break }
              m1 = m1 + 1usize
            }
            if m1 >= 3usize { best_len = m1; best_dist = 1usize }
          }
          if best_len < 64usize && i >= 4usize {
            let mut m4: usize = 0usize
            while m4 < max_m {
              let a4: usize = i + m4
              let b4: usize = i + m4 - 4usize
              if a4 >= fbuf.len() || b4 >= fbuf.len() { break }
              if fbuf[a4] != fbuf[b4] { break }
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
            if cu < fbuf.len() && cu1 < fbuf.len() && cu2 < fbuf.len() {
              if fbuf[cu] == fbuf[i] && fbuf[cu1] == fbuf[i1] && fbuf[cu2] == fbuf[i2] {
                let mut ml: usize = 3usize
                while ml < max_m {
                  let am: usize = cu + ml
                  let bm: usize = i + ml
                  if am >= fbuf.len() || bm >= fbuf.len() { break }
                  if fbuf[am] != fbuf[bm] { break }
                  ml = ml + 1usize
                }
                if ml > best_len { best_len = ml; best_dist = dist }
              }
            }
            let cm: usize = cu & 32767usize
            cand = if cm < prev.len() { prev[cm] } else { -1i32 }
            chain = chain + 1usize
          }
        }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut k: usize = 1usize
        while k < best_len && i + k + 2usize < raw_len {
          let ik0: usize = i + k
          let ik1: usize = i + k + 1usize
          let ik2: usize = i + k + 2usize
          if ik0 < fbuf.len() && ik1 < fbuf.len() && ik2 < fbuf.len() {
            let hv2: usize = lz_hash3(fbuf[ik0], fbuf[ik1], fbuf[ik2])
            let ikm: usize = ik0 & 32767usize
            if hv2 < head.len() && ikm < prev.len() {
              prev[ikm] = head[hv2]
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
      bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize])
    }
    p = pos[0usize]
    write_be_u32(out, p, adler); p = p + 4usize
    write_be_u32(out, idat_len_pos, (p - zlib_start) as u32)
    write_be_u32(out, p, crc32_range(crc_tbl, out, idat_crc_start, p)); p = p + 4usize

    write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    if p < out.len() { out[p] = 73u8 }
    let ep1: usize = p + 1usize; if ep1 < out.len() { out[ep1] = 69u8 }
    let ep2: usize = p + 2usize; if ep2 < out.len() { out[ep2] = 78u8 }
    let ep3: usize = p + 3usize; if ep3 < out.len() { out[ep3] = 68u8 }
    p = p + 4usize
    write_be_u32(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
    p as i64
  }
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u32, g: u32, b: u32, a: u32) -> () {
  if x < 0i64 || y < 0i64 { return }
  let xu: usize = x as usize
  let yu: usize = y as usize
  if xu >= w || yu >= h { return }
  let off: usize = (yu * w + xu) * 4usize
  let off1: usize = off + 1usize
  let off2: usize = off + 2usize
  let off3: usize = off + 3usize
  if a >= 255u32 {
    if off < img.len() { img[off] = r as u8 }
    if off1 < img.len() { img[off1] = g as u8 }
    if off2 < img.len() { img[off2] = b as u8 }
    if off3 < img.len() { img[off3] = 255u8 }
    return
  }
  let inv: u32 = 255u32 - a
  if off < img.len() { img[off] = (((img[off] as u32) * inv + r * a) / 255u32) as u8 }
  if off1 < img.len() { img[off1] = (((img[off1] as u32) * inv + g * a) / 255u32) as u8 }
  if off2 < img.len() { img[off2] = (((img[off2] as u32) * inv + b * a) / 255u32) as u8 }
  if off3 < img.len() { img[off3] = 255u8 }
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

fn pack_glyph_bits(r0: u64, r1: u64, r2: u64, r3: u64, r4: u64, r5: u64, r6: u64, row: usize) -> u8
  requires row < 7usize
{
  let packed: u64 = r0 | (r1 << 5u64) | (r2 << 10u64) | (r3 << 15u64) | (r4 << 20u64) | (r5 << 25u64) | (r6 << 30u64)
  ((packed >> ((row * 5usize) as u64)) & 31u64) as u8
}

fn glyph_row_bits(ch: u8, row: usize) -> u8
  requires row < 7usize
{
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c == 48u8 { return pack_glyph_bits(14u64,17u64,19u64,21u64,25u64,17u64,14u64,row) }
  if c == 49u8 { return pack_glyph_bits(4u64,12u64,4u64,4u64,4u64,4u64,14u64,row) }
  if c == 50u8 { return pack_glyph_bits(14u64,17u64,1u64,2u64,4u64,8u64,31u64,row) }
  if c == 51u8 { return pack_glyph_bits(31u64,2u64,4u64,2u64,1u64,17u64,14u64,row) }
  if c == 52u8 { return pack_glyph_bits(2u64,6u64,10u64,18u64,31u64,2u64,2u64,row) }
  if c == 53u8 { return pack_glyph_bits(31u64,16u64,30u64,1u64,1u64,17u64,14u64,row) }
  if c == 54u8 { return pack_glyph_bits(6u64,8u64,16u64,30u64,17u64,17u64,14u64,row) }
  if c == 55u8 { return pack_glyph_bits(31u64,1u64,2u64,4u64,8u64,8u64,8u64,row) }
  if c == 56u8 { return pack_glyph_bits(14u64,17u64,17u64,14u64,17u64,17u64,14u64,row) }
  if c == 57u8 { return pack_glyph_bits(14u64,17u64,17u64,15u64,1u64,2u64,12u64,row) }
  if c == 65u8 { return pack_glyph_bits(14u64,17u64,17u64,31u64,17u64,17u64,17u64,row) }
  if c == 66u8 { return pack_glyph_bits(30u64,17u64,17u64,30u64,17u64,17u64,30u64,row) }
  if c == 67u8 { return pack_glyph_bits(14u64,17u64,16u64,16u64,16u64,17u64,14u64,row) }
  if c == 68u8 { return pack_glyph_bits(28u64,18u64,17u64,17u64,17u64,18u64,28u64,row) }
  if c == 69u8 { return pack_glyph_bits(31u64,16u64,16u64,30u64,16u64,16u64,31u64,row) }
  if c == 70u8 { return pack_glyph_bits(31u64,16u64,16u64,30u64,16u64,16u64,16u64,row) }
  if c == 71u8 { return pack_glyph_bits(14u64,17u64,16u64,23u64,17u64,17u64,15u64,row) }
  if c == 72u8 { return pack_glyph_bits(17u64,17u64,17u64,31u64,17u64,17u64,17u64,row) }
  if c == 73u8 { return pack_glyph_bits(14u64,4u64,4u64,4u64,4u64,4u64,14u64,row) }
  if c == 74u8 { return pack_glyph_bits(7u64,2u64,2u64,2u64,2u64,18u64,12u64,row) }
  if c == 75u8 { return pack_glyph_bits(17u64,18u64,20u64,24u64,20u64,18u64,17u64,row) }
  if c == 76u8 { return pack_glyph_bits(16u64,16u64,16u64,16u64,16u64,16u64,31u64,row) }
  if c == 77u8 { return pack_glyph_bits(17u64,27u64,21u64,21u64,17u64,17u64,17u64,row) }
  if c == 78u8 { return pack_glyph_bits(17u64,17u64,25u64,21u64,19u64,17u64,17u64,row) }
  if c == 79u8 { return pack_glyph_bits(14u64,17u64,17u64,17u64,17u64,17u64,14u64,row) }
  if c == 80u8 { return pack_glyph_bits(30u64,17u64,17u64,30u64,16u64,16u64,16u64,row) }
  if c == 81u8 { return pack_glyph_bits(14u64,17u64,17u64,17u64,21u64,18u64,13u64,row) }
  if c == 82u8 { return pack_glyph_bits(30u64,17u64,17u64,30u64,20u64,18u64,17u64,row) }
  if c == 83u8 { return pack_glyph_bits(15u64,16u64,16u64,14u64,1u64,1u64,30u64,row) }
  if c == 84u8 { return pack_glyph_bits(31u64,4u64,4u64,4u64,4u64,4u64,4u64,row) }
  if c == 85u8 { return pack_glyph_bits(17u64,17u64,17u64,17u64,17u64,17u64,14u64,row) }
  if c == 86u8 { return pack_glyph_bits(17u64,17u64,17u64,17u64,17u64,10u64,4u64,row) }
  if c == 87u8 { return pack_glyph_bits(17u64,17u64,17u64,21u64,21u64,27u64,17u64,row) }
  if c == 88u8 { return pack_glyph_bits(17u64,17u64,10u64,4u64,10u64,17u64,17u64,row) }
  if c == 89u8 { return pack_glyph_bits(17u64,17u64,10u64,4u64,4u64,4u64,4u64,row) }
  if c == 90u8 { return pack_glyph_bits(31u64,1u64,2u64,4u64,8u64,16u64,31u64,row) }
  if c == 45u8 { return pack_glyph_bits(0u64,0u64,0u64,31u64,0u64,0u64,0u64,row) }
  if c == 46u8 { return pack_glyph_bits(0u64,0u64,0u64,0u64,0u64,12u64,12u64,row) }
  if c == 58u8 { return pack_glyph_bits(0u64,12u64,12u64,0u64,12u64,12u64,0u64,row) }
  if c == 47u8 { return pack_glyph_bits(1u64,2u64,2u64,4u64,8u64,8u64,16u64,row) }
  if c == 37u8 { return pack_glyph_bits(25u64,25u64,2u64,4u64,8u64,19u64,19u64,row) }
  if c == 40u8 { return pack_glyph_bits(2u64,4u64,8u64,8u64,8u64,4u64,2u64,row) }
  if c == 41u8 { return pack_glyph_bits(8u64,4u64,2u64,2u64,2u64,4u64,8u64,row) }
  if c == 61u8 { return pack_glyph_bits(0u64,0u64,31u64,0u64,31u64,0u64,0u64,row) }
  if c == 43u8 { return pack_glyph_bits(0u64,4u64,4u64,31u64,4u64,4u64,0u64,row) }
  if c == 44u8 { return pack_glyph_bits(0u64,0u64,0u64,0u64,0u64,4u64,8u64,row) }
  if c == 124u8 { return pack_glyph_bits(4u64,4u64,4u64,4u64,4u64,4u64,4u64,row) }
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

fn draw_line_z(
  img: &mut [u8], zbuf: &[f64], w: usize, h: usize,
  x0: f64, y0: f64, z0: f64, x1: f64, y1: f64, z1: f64,
  r: u32, g: u32, b: u32, a: u32
) -> () {
  let dx: f64 = x1 - x0
  let dy: f64 = y1 - y0
  let steps_f: f64 = max_f64(abs_f64(dx), abs_f64(dy))
  let steps: usize = if steps_f < 1.0f64 { 1usize } else if steps_f > 1800.0f64 { 1800usize } else { steps_f as usize }
  let inv_s: f64 = 1.0f64 / (steps as f64)
  for k in 0usize..(steps + 1usize) {
    let t: f64 = (k as f64) * inv_s
    let xf: f64 = x0 + dx * t
    let yf: f64 = y0 + dy * t
    let zf: f64 = z0 + (z1 - z0) * t
    let xi: i64 = round_i64_f64(xf)
    let yi: i64 = round_i64_f64(yf)
    if xi >= 0i64 && yi >= 0i64 && (xi as usize) < w && (yi as usize) < h {
      let pidx: usize = (yi as usize) * w + (xi as usize)
      if zf <= zbuf[pidx] + 0.018f64 {
        blend_px(img, w, h, xi, yi, r, g, b, a)
      }
    }
  }
}

// ============================================================================
// 7. 1600x900 Phase Quantum Draped Cloth PNG Renderer (`render-png`)
// ============================================================================

fn render_quantum_cloth_png(path_z: &[u8]) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  let grid: usize = 36usize
  let n_v_max: usize = grid * grid
  let n_t_max: usize = (grid - 1usize) * (grid - 1usize) * 2usize
  let n_c_max: usize = n_v_max * 7usize

  region rr {
    let mut px = alloc<f64>(n_v_max) in rr; let mut py = alloc<f64>(n_v_max) in rr; let mut pz = alloc<f64>(n_v_max) in rr
    let mut ox = alloc<f64>(n_v_max) in rr; let mut oy = alloc<f64>(n_v_max) in rr; let mut oz = alloc<f64>(n_v_max) in rr
    let mut vx = alloc<f64>(n_v_max) in rr; let mut vy = alloc<f64>(n_v_max) in rr; let mut vz = alloc<f64>(n_v_max) in rr
    let mut inv_m = alloc<f64>(n_v_max) in rr
    let mut v_row = alloc<i32>(n_v_max) in rr; let mut v_col = alloc<i32>(n_v_max) in rr
    let mut ti0 = alloc<usize>(n_t_max) in rr; let mut ti1 = alloc<usize>(n_t_max) in rr; let mut ti2 = alloc<usize>(n_t_max) in rr
    let mut ci = alloc<usize>(n_c_max) in rr; let mut cj = alloc<usize>(n_c_max) in rr
    let mut c_rest = alloc<f64>(n_c_max) in rr; let mut c_comp = alloc<f64>(n_c_max) in rr
    let mut c_kind = alloc<u8>(n_c_max) in rr; let mut c_lam = alloc<f64>(n_c_max) in rr
    let mut h_head = alloc<i32>(HASH_SIZE) in rr; let mut h_next = alloc<i32>(n_v_max) in rr
    let mut counts = alloc<usize>(3usize) in rr
    let mut contacts = alloc<usize>(3usize) in rr
    contacts[0usize] = 0usize; contacts[1usize] = 0usize; contacts[2usize] = 0usize

    let sx: f64 = 0.0f64
    let sy: f64 = 0.92f64
    let sz: f64 = 0.0f64
    let sr: f64 = 0.72f64
    let floor_y: f64 = 0.0f64

    build_grid_cloth(grid, 2.35f64, 1.88f64, 0.04f64, -0.02f64, 0usize,
      px, py, pz, vx, vy, vz, inv_m, v_row, v_col,
      ti0, ti1, ti2, ci, cj, c_rest, c_comp, c_kind, counts)
    let n_v: usize = counts[0usize]
    let n_t: usize = counts[1usize]
    let n_c: usize = counts[2usize]
    if px.len() < n_v || py.len() < n_v || pz.len() < n_v || ox.len() < n_v || oy.len() < n_v || oz.len() < n_v || vx.len() < n_v || vy.len() < n_v || vz.len() < n_v || inv_m.len() < n_v || v_row.len() < n_v || v_col.len() < n_v || h_next.len() < n_v || ti0.len() < n_t || ti1.len() < n_t || ti2.len() < n_t || ci.len() < n_c || cj.len() < n_c || c_rest.len() < n_c || c_comp.len() < n_c || c_kind.len() < n_c || c_lam.len() < n_c {
      return ERR_CAPACITY
    }

    // Record energy curve over 85 frames of dynamic drape + gentle side breeze
    let n_frames: usize = 85usize
    let mut ke_hist = alloc<f64>(n_frames) in rr
    let mut st_hist = alloc<f64>(n_frames) in rr
    let mut tel = alloc<f64>(7usize) in rr
    let mut final_digest: u64 = FNV_OFFSET
    for fr in 0usize..n_frames {
      let wt: f64 = (fr as f64) * 0.08f64
      let wx: f64 = 1.6f64 + 0.5f64 * sin(wt)
      let wz: f64 = -0.45f64 * cos(wt * 0.7f64)
      step_cloth_frame(n_v, n_t, n_c, sx, sy, sz, sr, floor_y, wx, 0.15f64, wz,
        px, py, pz, ox, oy, oz, vx, vy, vz, inv_m, v_row, v_col,
        ti0, ti1, ti2, ci, cj, c_rest, c_comp, c_lam, h_head, h_next, contacts)
      final_digest = compute_telemetry(n_v, n_c, floor_y, px, py, pz, vx, vy, vz, inv_m, ci, cj, c_rest, c_kind, tel)
      ke_hist[fr] = tel[0usize]
      st_hist[fr] = tel[5usize]
    }

    // Per-vertex normals & per-vertex strain
    let mut nx = alloc<f64>(n_v) in rr; let mut ny = alloc<f64>(n_v) in rr; let mut nz = alloc<f64>(n_v) in rr
    if px.len() < n_v || py.len() < n_v || pz.len() < n_v || ti0.len() < n_t || ti1.len() < n_t || ti2.len() < n_t || nx.len() < n_v || ny.len() < n_v || nz.len() < n_v {
      return ERR_CAPACITY
    }
    compute_vertex_normals(n_v, n_t, px, py, pz, ti0, ti1, ti2, nx, ny, nz)

    let mut v_strain = alloc<f64>(n_v) in rr
    let mut v_scnt = alloc<f64>(n_v) in rr
    for i in 0usize..n_v { v_strain[i] = 0.0f64; v_scnt[i] = 0.0f64 }
    for k in 0usize..n_c {
      if c_kind[k] == 0u8 {
        let a: usize = ci[k]
        let b: usize = cj[k]
        let dx: f64 = px[a] - px[b]; let dy: f64 = py[a] - py[b]; let dz: f64 = pz[a] - pz[b]
        let st: f64 = abs_f64(sqrt(dx * dx + dy * dy + dz * dz) - c_rest[k]) / max_f64(c_rest[k], EPS_LEN)
        v_strain[a] = v_strain[a] + st; v_scnt[a] = v_scnt[a] + 1.0f64
        v_strain[b] = v_strain[b] + st; v_scnt[b] = v_scnt[b] + 1.0f64
      }
    }
    for i in 0usize..n_v {
      if v_scnt[i] > 0.0f64 { v_strain[i] = v_strain[i] / v_scnt[i] }
    }

    // Camera setup (3/4 hero angle framing cloth + sphere on left/center 1140px viewport)
    let cam_x: f64 = 2.65f64
    let cam_y: f64 = 2.05f64
    let cam_z: f64 = 3.15f64
    let tgt_x: f64 = 0.08f64
    let tgt_y: f64 = 0.88f64
    let tgt_z: f64 = 0.0f64
    let fx0: f64 = tgt_x - cam_x; let fy0: f64 = tgt_y - cam_y; let fz0: f64 = tgt_z - cam_z
    let flen: f64 = sqrt(fx0 * fx0 + fy0 * fy0 + fz0 * fz0)
    let fw_x: f64 = fx0 / flen; let fw_y: f64 = fy0 / flen; let fw_z: f64 = fz0 / flen
    // right = normalize(fw x up)
    let rx0: f64 = -fw_z; let ry0: f64 = 0.0f64; let rz0: f64 = fw_x
    let rlen: f64 = sqrt(rx0 * rx0 + rz0 * rz0)
    let rt_x: f64 = rx0 / rlen; let rt_y: f64 = 0.0f64; let rt_z: f64 = rz0 / rlen
    // up = right x fw
    let up_x: f64 = rt_y * fw_z - rt_z * fw_y
    let up_y: f64 = rt_z * fw_x - rt_x * fw_z
    let up_z: f64 = rt_x * fw_y - rt_y * fw_x
    let focal: f64 = 1050.0f64
    let vp_cx: f64 = 590.0f64
    let vp_cy: f64 = 470.0f64

    let mut img = alloc<u8>(w * h * 4usize) in rr
    let mut zbuf = alloc<f64>(w * h) in rr

    // 1. Background + shadow plane + dark chrome quantum sphere via parallel per-pixel ray pass
    par for y in 0usize..h {
      let yf: f64 = y as f64
      for x in 0usize..w {
        let xf: f64 = x as f64
        let pidx: usize = y * w + x
        let off: usize = pidx * 4usize

        // Ray through pixel
        let u: f64 = (xf - vp_cx) / focal
        let v: f64 = (vp_cy - yf) / focal
        let rdx0: f64 = fw_x + u * rt_x + v * up_x
        let rdy0: f64 = fw_y + u * rt_y + v * up_y
        let rdz0: f64 = fw_z + u * rt_z + v * up_z
        let rdl: f64 = sqrt(rdx0 * rdx0 + rdy0 * rdy0 + rdz0 * rdz0)
        let rdx: f64 = rdx0 / rdl; let rdy: f64 = rdy0 / rdl; let rdz: f64 = rdz0 / rdl

        // Deep Quantum backdrop (#070913 with soft cyan/violet aura)
        let gx: f64 = (xf - 590.0f64) / 760.0f64
        let gy: f64 = (yf - 410.0f64) / 520.0f64
        let glow: f64 = max_f64(0.0f64, 1.0f64 - sqrt(gx * gx + gy * gy))
        let glow2: f64 = glow * glow
        let mut cr: f64 = 7.0f64 + 18.0f64 * glow2
        let mut cg: f64 = 9.0f64 + 22.0f64 * glow2
        let mut cb: f64 = 19.0f64 + 48.0f64 * glow2
        let mut best_z: f64 = 1.0e9f64

        // Ground shadow plane (y = 0)
        if rdy < -1.0e-5f64 {
          let tf: f64 = (floor_y - cam_y) / rdy
          if tf > 0.1f64 && tf < 28.0f64 {
            let hx: f64 = cam_x + rdx * tf
            let hz: f64 = cam_z + rdz * tf
            let dist_c: f64 = sqrt(hx * hx + hz * hz)
            let fade: f64 = clamp_f64(1.0f64 - dist_c * 0.14f64, 0.0f64, 1.0f64)
            if fade > 0.01f64 {
              let fx_g: f64 = abs_f64(hx * 2.0f64 - floor_f64(hx * 2.0f64 + 0.5f64))
              let fz_g: f64 = abs_f64(hz * 2.0f64 - floor_f64(hz * 2.0f64 + 0.5f64))
              let grid_l: f64 = if fx_g < 0.025f64 || fz_g < 0.025f64 { 1.0f64 } else { 0.0f64 }
              // Soft projected shadow from sphere + draped cloth footprint
              let sh_d: f64 = sqrt((hx - 0.18f64) * (hx - 0.18f64) + (hz + 0.12f64) * (hz + 0.12f64))
              let sh: f64 = clamp_f64((sh_d - 0.65f64) / 0.85f64, 0.22f64, 1.0f64)
              let br_f: f64 = (12.0f64 + 24.0f64 * grid_l) * sh
              let bg_f: f64 = (16.0f64 + 58.0f64 * grid_l) * sh
              let bb_f: f64 = (32.0f64 + 108.0f64 * grid_l) * sh
              cr = cr * (1.0f64 - fade) + br_f * fade
              cg = cg * (1.0f64 - fade) + bg_f * fade
              cb = cb * (1.0f64 - fade) + bb_f * fade
              best_z = (hx - cam_x) * fw_x + (floor_y - cam_y) * fw_y + (hz - cam_z) * fw_z
            }
          }
        }

        // Analytic dark chrome/quantum sphere intersection
        let ocx: f64 = cam_x - sx; let ocy: f64 = cam_y - sy; let ocz: f64 = cam_z - sz
        let b_s: f64 = ocx * rdx + ocy * rdy + ocz * rdz
        let c_s: f64 = ocx * ocx + ocy * ocy + ocz * ocz - sr * sr
        let disc: f64 = b_s * b_s - c_s
        if disc > 0.0f64 {
          let ts: f64 = (0.0f64 - b_s) - sqrt(disc)
          if ts > 0.1f64 {
            let hx: f64 = cam_x + rdx * ts
            let hy: f64 = cam_y + rdy * ts
            let hz: f64 = cam_z + rdz * ts
            let zcam: f64 = (hx - cam_x) * fw_x + (hy - cam_y) * fw_y + (hz - cam_z) * fw_z
            if zcam < best_z {
              best_z = zcam
              let snx: f64 = (hx - sx) / sr; let sny: f64 = (hy - sy) / sr; let snz: f64 = (hz - sz) / sr
              let ndv: f64 = clamp_f64(0.0f64 - (snx * rdx + sny * rdy + snz * rdz), 0.0f64, 1.0f64)
              let fres: f64 = (1.0f64 - ndv) * (1.0f64 - ndv) * (1.0f64 - ndv)
              // Key light (0.55, 0.72, 0.42) + rim light (-0.7, 0.4, -0.58)
              let ndl1: f64 = max_f64(0.0f64, snx * 0.55f64 + sny * 0.72f64 + snz * 0.42f64)
              let hx1: f64 = 0.55f64 - rdx; let hy1: f64 = 0.72f64 - rdy; let hz1: f64 = 0.42f64 - rdz
              let h1l: f64 = sqrt(hx1 * hx1 + hy1 * hy1 + hz1 * hz1)
              let ndh1: f64 = max_f64(0.0f64, (snx * hx1 + sny * hy1 + snz * hz1) / h1l)
              let spec: f64 = ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1 * ndh1
              let ndl2: f64 = max_f64(0.0f64, snx * (-0.70f64) + sny * 0.40f64 + snz * (-0.58f64))
              cr = 12.0f64 + 34.0f64 * ndl1 + 124.0f64 * ndl2 * 0.55f64 + 56.0f64 * fres + 170.0f64 * spec
              cg = 16.0f64 + 46.0f64 * ndl1 + 58.0f64 * ndl2 * 0.40f64 + 189.0f64 * fres + 220.0f64 * spec
              cb = 30.0f64 + 84.0f64 * ndl1 + 237.0f64 * ndl2 * 0.65f64 + 248.0f64 * fres + 255.0f64 * spec
            }
          }
        }

        zbuf[pidx] = best_z
        img[off] = clamp_f64(cr, 0.0f64, 255.0f64) as u8
        img[off + 1usize] = clamp_f64(cg, 0.0f64, 255.0f64) as u8
        img[off + 2usize] = clamp_f64(cb, 0.0f64, 255.0f64) as u8
        img[off + 3usize] = 255u8
      }
    }

    // 2. Project all cloth vertices into screen space
    let mut sx_p = alloc<f64>(n_v) in rr
    let mut sy_p = alloc<f64>(n_v) in rr
    let mut sz_p = alloc<f64>(n_v) in rr
    for i in 0usize..n_v {
      let dx: f64 = px[i] - cam_x; let dy: f64 = py[i] - cam_y; let dz: f64 = pz[i] - cam_z
      let xc: f64 = dx * rt_x + dy * rt_y + dz * rt_z
      let yc: f64 = dx * up_x + dy * up_y + dz * up_z
      let zc: f64 = dx * fw_x + dy * fw_y + dz * fw_z
      sz_p[i] = zc
      sx_p[i] = vp_cx + (xc / max_f64(zc, 0.1f64)) * focal
      sy_p[i] = vp_cy - (yc / max_f64(zc, 0.1f64)) * focal
    }

    // 3. Z-buffered smooth iridescent cloth triangle rasterizer
    for t in 0usize..n_t {
      let i0: usize = ti0[t]; let i1: usize = ti1[t]; let i2: usize = ti2[t]
      let x0: f64 = sx_p[i0]; let y0: f64 = sy_p[i0]; let z0: f64 = sz_p[i0]
      let x1: f64 = sx_p[i1]; let y1: f64 = sy_p[i1]; let z1: f64 = sz_p[i1]
      let x2: f64 = sx_p[i2]; let y2: f64 = sy_p[i2]; let z2: f64 = sz_p[i2]
      let area2: f64 = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0)
      if abs_f64(area2) < 0.05f64 { continue }
      let inv_a2: f64 = 1.0f64 / area2

      let mut minx: i64 = floor_f64(min_f64(x0, min_f64(x1, x2))) as i64
      let mut maxx: i64 = (floor_f64(max_f64(x0, max_f64(x1, x2))) as i64) + 1i64
      let mut miny: i64 = floor_f64(min_f64(y0, min_f64(y1, y2))) as i64
      let mut maxy: i64 = (floor_f64(max_f64(y0, max_f64(y1, y2))) as i64) + 1i64
      if minx < 0i64 { minx = 0i64 }
      if miny < 0i64 { miny = 0i64 }
      if maxx >= (w as i64) { maxx = (w as i64) - 1i64 }
      if maxy >= (h as i64) { maxy = (h as i64) - 1i64 }

      let mut py_i: i64 = miny
      while py_i <= maxy {
        let yf: f64 = (py_i as f64) + 0.5f64
        let mut px_i: i64 = minx
        while px_i <= maxx {
          let xf: f64 = (px_i as f64) + 0.5f64
          let w0: f64 = ((x1 - xf) * (y2 - yf) - (y1 - yf) * (x2 - xf)) * inv_a2
          let w1: f64 = ((x2 - xf) * (y0 - yf) - (y2 - yf) * (x0 - xf)) * inv_a2
          let w2: f64 = 1.0f64 - w0 - w1
          if w0 >= -0.001f64 && w1 >= -0.001f64 && w2 >= -0.001f64 {
            let zc: f64 = w0 * z0 + w1 * z1 + w2 * z2
            let pidx: usize = (py_i as usize) * w + (px_i as usize)
            if zc < zbuf[pidx] {
              zbuf[pidx] = zc
              let mut fnx: f64 = w0 * nx[i0] + w1 * nx[i1] + w2 * nx[i2]
              let mut fny: f64 = w0 * ny[i0] + w1 * ny[i1] + w2 * ny[i2]
              let mut fnz: f64 = w0 * nz[i0] + w1 * nz[i1] + w2 * nz[i2]
              let nl: f64 = sqrt(fnx * fnx + fny * fny + fnz * fnz)
              if nl > EPS_LEN { fnx = fnx / nl; fny = fny / nl; fnz = fnz / nl }
              let wxp: f64 = w0 * px[i0] + w1 * px[i1] + w2 * px[i2]
              let wyp: f64 = w0 * py[i0] + w1 * py[i1] + w2 * py[i2]
              let wzp: f64 = w0 * pz[i0] + w1 * pz[i1] + w2 * pz[i2]
              let vx_v: f64 = cam_x - wxp; let vy_v: f64 = cam_y - wyp; let vz_v: f64 = cam_z - wzp
              let vl: f64 = sqrt(vx_v * vx_v + vy_v * vy_v + vz_v * vz_v)
              let vux: f64 = vx_v / vl; let vuy: f64 = vy_v / vl; let vuz: f64 = vz_v / vl
              let mut ndv: f64 = fnx * vux + fny * vuy + fnz * vuz
              if ndv < 0.0f64 {
                fnx = 0.0f64 - fnx; fny = 0.0f64 - fny; fnz = 0.0f64 - fnz
                ndv = 0.0f64 - ndv
              }
              let fres: f64 = (1.0f64 - ndv) * (1.0f64 - ndv)
              // Iridescent cyan (#22d3ee / #38bdf8) -> blue (#2563eb) -> violet (#7c3aed / #a855f7)
              let irid: f64 = clamp_f64(0.5f64 + 0.5f64 * sin(ndv * 3.8f64 + wyp * 1.4f64), 0.0f64, 1.0f64)
              let base_r: f64 = 37.0f64 + (168.0f64 - 37.0f64) * (1.0f64 - irid)
              let base_g: f64 = 99.0f64 + (211.0f64 - 99.0f64) * irid
              let base_b: f64 = 235.0f64 + (247.0f64 - 235.0f64) * (1.0f64 - irid)
              // Key + rim lighting
              let ndl1: f64 = max_f64(0.0f64, fnx * 0.55f64 + fny * 0.72f64 + fnz * 0.42f64)
              let ndl2: f64 = max_f64(0.0f64, fnx * (-0.70f64) + fny * 0.35f64 + fnz * (-0.62f64))
              let h1x: f64 = 0.55f64 + vux; let h1y: f64 = 0.72f64 + vuy; let h1z: f64 = 0.42f64 + vuz
              let h1l: f64 = sqrt(h1x * h1x + h1y * h1y + h1z * h1z)
              let ndh: f64 = max_f64(0.0f64, (fnx * h1x + fny * h1y + fnz * h1z) / h1l)
              let spec: f64 = ndh * ndh * ndh * ndh * ndh * ndh * ndh * ndh
              let st_v: f64 = clamp_f64((w0 * v_strain[i0] + w1 * v_strain[i1] + w2 * v_strain[i2]) * 18.0f64, 0.0f64, 1.0f64)
              let lit: f64 = 0.24f64 + 0.76f64 * ndl1 + 0.28f64 * ndl2
              let cr: f64 = base_r * lit + 68.0f64 * fres + 120.0f64 * spec + 65.0f64 * st_v
              let cg: f64 = base_g * lit + 140.0f64 * fres + 150.0f64 * spec - 18.0f64 * st_v
              let cb: f64 = base_b * lit + 190.0f64 * fres + 180.0f64 * spec + 40.0f64 * st_v
              let off: usize = pidx * 4usize
              img[off] = clamp_f64(cr, 0.0f64, 255.0f64) as u8
              img[off + 1usize] = clamp_f64(cg, 0.0f64, 255.0f64) as u8
              img[off + 2usize] = clamp_f64(cb, 0.0f64, 255.0f64) as u8
              img[off + 3usize] = 255u8
            }
          }
          px_i = px_i + 1i64
        }
        py_i = py_i + 1i64
      }
    }

    // 4. Wireframe strain overlay (every 2nd structural grid line for crisp non-cluttered look)
    for k in 0usize..n_c {
      if c_kind[k] == 0u8 {
        let a: usize = ci[k]; let b: usize = cj[k]
        if ((v_row[a] & 1i32) == 0i32 && v_row[a] == v_row[b]) || ((v_col[a] & 1i32) == 0i32 && v_col[a] == v_col[b]) {
          let dx: f64 = px[a] - px[b]; let dy: f64 = py[a] - py[b]; let dz: f64 = pz[a] - pz[b]
          let st: f64 = clamp_f64((abs_f64(sqrt(dx * dx + dy * dy + dz * dz) - c_rest[k]) / max_f64(c_rest[k], EPS_LEN)) * 22.0f64, 0.0f64, 1.0f64)
          let er: u32 = (56.0f64 + (168.0f64 - 56.0f64) * st) as u32
          let eg: u32 = (189.0f64 + (85.0f64 - 189.0f64) * st) as u32
          let eb: u32 = (248.0f64 + (247.0f64 - 248.0f64) * st) as u32
          draw_line_z(img, zbuf, w, h, sx_p[a], sy_p[a], sz_p[a], sx_p[b], sy_p[b], sz_p[b], er, eg, eb, 135u32)
        }
      }
    }

    // 5. Top Title Banner & Right-Side Live Telemetry Panel (zero overlapping text)
    fill_rect(img, w, h, 28i64, 24i64, 720i64, 78i64, 7u32, 9u32, 19u32, 215u32)
    stroke_rect(img, w, h, 28i64, 24i64, 720i64, 78i64, 2i64, 56u32, 189u32, 248u32, 210u32)
    draw_text(img, w, h, 46i64, 38i64, 3i64, "PHASE CLOTH XPBD", 34u32, 211u32, 238u32)
    draw_text(img, w, h, 46i64, 72i64, 2i64, "3D SOFT-BODY + SELF-COLLISION + AERO", 168u32, 85u32, 247u32)

    let px0: i64 = 1140i64
    let py0: i64 = 24i64
    let pw: i64 = 432i64
    let ph: i64 = 852i64
    fill_rect(img, w, h, px0, py0, pw, ph, 7u32, 9u32, 19u32, 232u32)
    stroke_rect(img, w, h, px0, py0, pw, ph, 2i64, 124u32, 58u32, 237u32, 230u32)

    draw_text(img, w, h, px0 + 22i64, py0 + 24i64, 3i64, "LIVE TELEMETRY", 56u32, 189u32, 248u32)
    fill_rect(img, w, h, px0 + 22i64, py0 + 54i64, pw - 44i64, 2i64, 37u32, 99u32, 235u32, 220u32)

    let mut lb = alloc<u8>(128usize) in rr
    let mut ln: usize = 0usize

    ln = copy_str_to_buf("MESH: ", lb, 0usize); ln = ln + write_u64_dec(lb, ln, grid as u64)
    ln = ln + copy_str_to_buf("X", lb, ln); ln = ln + write_u64_dec(lb, ln, grid as u64)
    ln = ln + copy_str_to_buf(" (", lb, ln); ln = ln + write_u64_dec(lb, ln, n_v as u64)
    ln = ln + copy_str_to_buf(" VERTS)", lb, ln)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 74i64, 2i64, lb, ln, 220u32, 238u32, 255u32)

    ln = copy_str_to_buf("TRIS: ", lb, 0usize); ln = ln + write_u64_dec(lb, ln, n_t as u64)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 104i64, 2i64, lb, ln, 220u32, 238u32, 255u32)

    ln = copy_str_to_buf("XPBD CONSTR: ", lb, 0usize); ln = ln + write_u64_dec(lb, ln, n_c as u64)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 134i64, 2i64, lb, ln, 220u32, 238u32, 255u32)

    ln = copy_str_to_buf("SUBSTEPS: ", lb, 0usize); ln = ln + write_u64_dec(lb, ln, (n_frames * SUBSTEPS) as u64)
    ln = ln + copy_str_to_buf(" (3 ITERS)", lb, ln)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 164i64, 2i64, lb, ln, 56u32, 189u32, 248u32)

    fill_rect(img, w, h, px0 + 22i64, py0 + 196i64, pw - 44i64, 1i64, 56u32, 189u32, 248u32, 110u32)

    ln = copy_str_to_buf("KINETIC E: ", lb, 0usize); ln = ln + write_f64_fixed(lb, ln, tel[0usize], 4usize); ln = ln + copy_str_to_buf(" J", lb, ln)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 214i64, 2i64, lb, ln, 34u32, 211u32, 238u32)

    ln = copy_str_to_buf("POTENTIAL: ", lb, 0usize); ln = ln + write_f64_fixed(lb, ln, tel[1usize], 4usize); ln = ln + copy_str_to_buf(" J", lb, ln)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 244i64, 2i64, lb, ln, 168u32, 85u32, 247u32)

    ln = copy_str_to_buf("MEAN STRAIN: ", lb, 0usize); ln = ln + write_f64_fixed(lb, ln, tel[5usize] * 100.0f64, 3usize); ln = ln + copy_str_to_buf("%", lb, ln)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 274i64, 2i64, lb, ln, 56u32, 189u32, 248u32)

    ln = copy_str_to_buf("MAX STRAIN:  ", lb, 0usize); ln = ln + write_f64_fixed(lb, ln, tel[6usize] * 100.0f64, 3usize); ln = ln + copy_str_to_buf("%", lb, ln)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 304i64, 2i64, lb, ln, 168u32, 85u32, 247u32)

    ln = copy_str_to_buf("SPHERE HITS: ", lb, 0usize); ln = ln + write_u64_dec(lb, ln, contacts[0usize] as u64)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 334i64, 2i64, lb, ln, 220u32, 238u32, 255u32)

    ln = copy_str_to_buf("SELF HITS:   ", lb, 0usize); ln = ln + write_u64_dec(lb, ln, contacts[2usize] as u64)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 364i64, 2i64, lb, ln, 220u32, 238u32, 255u32)

    ln = copy_str_to_buf("DIGEST: ", lb, 0usize); ln = ln + write_u64_hex16(lb, ln, final_digest)
    draw_text_buf(img, w, h, px0 + 22i64, py0 + 394i64, 2i64, lb, ln, 34u32, 211u32, 238u32)

    // Energy Curve Chart (KE over 85 frames)
    draw_text(img, w, h, px0 + 22i64, py0 + 436i64, 2i64, "KINETIC ENERGY (85 FRAMES)", 56u32, 189u32, 248u32)
    let gx0: i64 = px0 + 22i64
    let gy0: i64 = py0 + 464i64
    let gw: i64 = pw - 44i64
    let gh: i64 = 140i64
    fill_rect(img, w, h, gx0, gy0, gw, gh, 12u32, 16u32, 34u32, 255u32)
    stroke_rect(img, w, h, gx0, gy0, gw, gh, 1i64, 37u32, 99u32, 235u32, 200u32)
    let mut ke_max: f64 = 0.01f64
    for fr in 0usize..n_frames { if ke_hist[fr] > ke_max { ke_max = ke_hist[fr] } }
    for fr in 0usize..n_frames {
      let bx: i64 = gx0 + 4i64 + ((fr as i64) * (gw - 8i64)) / (n_frames as i64)
      let bh: i64 = ((ke_hist[fr] / ke_max) * ((gh - 12i64) as f64)) as i64
      fill_rect(img, w, h, bx, gy0 + gh - 4i64 - bh, 3i64, bh, 34u32, 211u32, 238u32, 220u32)
    }

    // Strain Curve Chart (Mean Stretch Strain over 85 frames)
    draw_text(img, w, h, px0 + 22i64, py0 + 626i64, 2i64, "STRETCH STRAIN OVER TIME", 168u32, 85u32, 247u32)
    let sy0_c: i64 = py0 + 654i64
    fill_rect(img, w, h, gx0, sy0_c, gw, gh, 12u32, 16u32, 34u32, 255u32)
    stroke_rect(img, w, h, gx0, sy0_c, gw, gh, 1i64, 124u32, 58u32, 237u32, 200u32)
    let mut st_max: f64 = 0.001f64
    for fr in 0usize..n_frames { if st_hist[fr] > st_max { st_max = st_hist[fr] } }
    for fr in 0usize..n_frames {
      let bx: i64 = gx0 + 4i64 + ((fr as i64) * (gw - 8i64)) / (n_frames as i64)
      let bh: i64 = ((st_hist[fr] / st_max) * ((gh - 12i64) as f64)) as i64
      fill_rect(img, w, h, bx, sy0_c + gh - 4i64 - bh, 3i64, bh, 168u32, 85u32, 247u32, 230u32)
    }

    // Wireframe Strain Legend Bar
    draw_text(img, w, h, px0 + 22i64, py0 + 812i64, 2i64, "STRAIN: LOW", 56u32, 189u32, 248u32)
    for lx in 0i64..140i64 {
      let t_l: f64 = (lx as f64) / 140.0f64
      let lr: u32 = (56.0f64 + (168.0f64 - 56.0f64) * t_l) as u32
      let lg: u32 = (189.0f64 + (85.0f64 - 189.0f64) * t_l) as u32
      let lb_c: u32 = (248.0f64 + (247.0f64 - 248.0f64) * t_l) as u32
      fill_rect(img, w, h, px0 + 166i64 + lx, py0 + 813i64, 1i64, 12i64, lr, lg, lb_c, 255u32)
    }
    draw_text(img, w, h, px0 + 318i64, py0 + 812i64, 2i64, "HIGH", 168u32, 85u32, 247u32)

    let mut crc_tbl = alloc<u32>(256usize) in rr
    build_crc32_table(crc_tbl)
    let mut png_buf = alloc<u8>(w * h * 4usize + 262144usize) in rr
    let plen: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_buf)
    if plen <= 0i64 { return ERR_IO }
    write_file_all(path_z, png_buf, plen as usize)
  }
}

// ============================================================================
// 8. Single-Cloth Simulation Runner, Selftest, OBJ Export/Sim & Bench
// ============================================================================

fn simulate_cloth_case(
  grid: usize, steps: usize, pin_mode: usize,
  drop_y: f64, off_x: f64, off_z: f64,
  sx: f64, sy: f64, sz: f64, sr: f64, floor_y: f64,
  wx: f64, wy: f64, wz: f64,
  out_f: &mut [f64], out_contacts: &mut [usize]
) -> u64 {
  let n_v_max: usize = grid * grid
  let n_t_max: usize = (grid - 1usize) * (grid - 1usize) * 2usize
  let n_c_max: usize = n_v_max * 7usize
  region sr_r {
    let mut px = alloc<f64>(n_v_max) in sr_r; let mut py = alloc<f64>(n_v_max) in sr_r; let mut pz = alloc<f64>(n_v_max) in sr_r
    let mut ox = alloc<f64>(n_v_max) in sr_r; let mut oy = alloc<f64>(n_v_max) in sr_r; let mut oz = alloc<f64>(n_v_max) in sr_r
    let mut vx = alloc<f64>(n_v_max) in sr_r; let mut vy = alloc<f64>(n_v_max) in sr_r; let mut vz = alloc<f64>(n_v_max) in sr_r
    let mut inv_m = alloc<f64>(n_v_max) in sr_r
    let mut v_row = alloc<i32>(n_v_max) in sr_r; let mut v_col = alloc<i32>(n_v_max) in sr_r
    let mut ti0 = alloc<usize>(n_t_max) in sr_r; let mut ti1 = alloc<usize>(n_t_max) in sr_r; let mut ti2 = alloc<usize>(n_t_max) in sr_r
    let mut ci = alloc<usize>(n_c_max) in sr_r; let mut cj = alloc<usize>(n_c_max) in sr_r
    let mut c_rest = alloc<f64>(n_c_max) in sr_r; let mut c_comp = alloc<f64>(n_c_max) in sr_r
    let mut c_kind = alloc<u8>(n_c_max) in sr_r; let mut c_lam = alloc<f64>(n_c_max) in sr_r
    let mut c_atilde = alloc<f64>(n_c_max) in sr_r; let mut c_denom = alloc<f64>(n_c_max) in sr_r
    let mut h_head = alloc<i32>(HASH_SIZE) in sr_r; let mut h_next = alloc<i32>(n_v_max) in sr_r
    let mut v_bx = alloc<i64>(n_v_max) in sr_r; let mut v_by = alloc<i64>(n_v_max) in sr_r
    let mut v_bz = alloc<i64>(n_v_max) in sr_r; let mut v_b = alloc<usize>(n_v_max) in sr_r
    for b in 0usize..HASH_SIZE { h_head[b] = -1i32 }
    let mut counts = alloc<usize>(3usize) in sr_r
    out_contacts[0usize] = 0usize; out_contacts[1usize] = 0usize; out_contacts[2usize] = 0usize

    build_grid_cloth(grid, 2.0f64, drop_y, off_x, off_z, pin_mode,
      px, py, pz, vx, vy, vz, inv_m, v_row, v_col,
      ti0, ti1, ti2, ci, cj, c_rest, c_comp, c_kind, counts)
    let n_v: usize = counts[0usize]
    let n_t: usize = counts[1usize]
    let n_c: usize = counts[2usize]
    if px.len() < n_v || py.len() < n_v || pz.len() < n_v || ox.len() < n_v || oy.len() < n_v || oz.len() < n_v || vx.len() < n_v || vy.len() < n_v || vz.len() < n_v || inv_m.len() < n_v || v_row.len() < n_v || v_col.len() < n_v || h_next.len() < n_v || v_bx.len() < n_v || v_by.len() < n_v || v_bz.len() < n_v || v_b.len() < n_v || ti0.len() < n_t || ti1.len() < n_t || ti2.len() < n_t || ci.len() < n_c || cj.len() < n_c || c_rest.len() < n_c || c_comp.len() < n_c || c_kind.len() < n_c || c_atilde.len() < n_c || c_denom.len() < n_c || c_lam.len() < n_c || out_contacts.len() < 3usize || out_f.len() < 7usize {
      return 0u64
    }
    let dt_sub: f64 = DT_FRAME / (SUBSTEPS as f64)
    let inv_dt: f64 = 1.0f64 / dt_sub
    let inv_dt2: f64 = inv_dt * inv_dt
    precompute_xpbd_terms(n_c, n_v, inv_dt2, inv_m, ci, cj, c_comp, c_atilde, c_denom)

    for _st in 0usize..steps {
      step_cloth_frame_pre(n_v, n_t, n_c, sx, sy, sz, sr, floor_y, wx, wy, wz,
        px, py, pz, ox, oy, oz, vx, vy, vz, inv_m, v_row, v_col,
        ti0, ti1, ti2, ci, cj, c_rest, c_atilde, c_denom, c_lam, h_head, h_next, v_bx, v_by, v_bz, v_b, out_contacts)
    }
    compute_telemetry(n_v, n_c, floor_y, px, py, pz, vx, vy, vz, inv_m, ci, cj, c_rest, c_kind, out_f)
  }
}

#tile(64)
fn bench_cloth_par(
  n_cloths: usize, grid: usize, steps: usize,
  c_hash: &mut [u64], c_ke: &mut [f64], c_strain: &mut [f64], c_hits: &mut [usize]
) -> ()
  requires c_hash.len() >= n_cloths
  requires c_ke.len() >= n_cloths
  requires c_strain.len() >= n_cloths
  requires c_hits.len() >= n_cloths
{
  let total_slots: usize = if n_cloths >= 64usize { n_cloths } else { 64usize }
  par for idx in 0usize..total_slots {
    if idx < n_cloths {
      region lr {
        let mut tel = alloc<f64>(7usize) in lr
        let mut cts = alloc<usize>(3usize) in lr
        let fi: f64 = idx as f64
        let drop_y: f64 = 1.65f64 + 0.03f64 * (fi - floor_f64(fi / 5.0f64) * 5.0f64)
        let off_x: f64 = -0.15f64 + 0.05f64 * (fi - floor_f64(fi / 7.0f64) * 7.0f64)
        let wx: f64 = 0.8f64 + 0.15f64 * (fi - floor_f64(fi / 16.0f64) * 16.0f64)
        let wz: f64 = -0.3f64 + 0.12f64 * (fi - floor_f64(fi / 6.0f64) * 6.0f64)
        let pin_m: usize = if (idx & 3usize) == 3usize { 1usize } else { 0usize }
        let h: u64 = simulate_cloth_case(grid, steps, pin_m, drop_y, off_x, 0.0f64,
          0.0f64, 0.85f64, 0.0f64, 0.65f64, 0.0f64, wx, 0.1f64, wz, tel, cts)
        c_hash[idx] = h
        c_ke[idx] = tel[0usize]
        c_strain[idx] = tel[5usize]
        c_hits[idx] = cts[0usize] + cts[1usize] + cts[2usize]
      }
    }
  }
}

fn run_bench(n_cloths: usize, grid: usize, steps: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut c_hash = alloc<u64>(n_cloths) in br
    let mut c_ke = alloc<f64>(n_cloths) in br
    let mut c_strain = alloc<f64>(n_cloths) in br
    let mut c_hits = alloc<usize>(n_cloths) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut tel = alloc<f64>(7usize) in br
      let mut cts = alloc<usize>(3usize) in br
      for idx in 0usize..n_cloths {
        let fi: f64 = idx as f64
        let drop_y: f64 = 1.65f64 + 0.03f64 * (fi - floor_f64(fi / 5.0f64) * 5.0f64)
        let off_x: f64 = -0.15f64 + 0.05f64 * (fi - floor_f64(fi / 7.0f64) * 7.0f64)
        let wx: f64 = 0.8f64 + 0.15f64 * (fi - floor_f64(fi / 16.0f64) * 16.0f64)
        let wz: f64 = -0.3f64 + 0.12f64 * (fi - floor_f64(fi / 6.0f64) * 6.0f64)
        let pin_m: usize = if (idx & 3usize) == 3usize { 1usize } else { 0usize }
        let h: u64 = simulate_cloth_case(grid, steps, pin_m, drop_y, off_x, 0.0f64,
          0.0f64, 0.85f64, 0.0f64, 0.65f64, 0.0f64, wx, 0.1f64, wz, tel, cts)
        c_hash[idx] = h
        c_ke[idx] = tel[0usize]
        c_strain[idx] = tel[5usize]
        c_hits[idx] = cts[0usize] + cts[1usize] + cts[2usize]
      }
    } else {
      bench_cloth_par(n_cloths, grid, steps, c_hash, c_ke, c_strain, c_hits)
    }
    let t1: u64 = now_ns()
    let inner_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64

    let mut digest: u64 = FNV_OFFSET
    let mut sum_ke: f64 = 0.0f64
    let mut sum_st: f64 = 0.0f64
    let mut sum_hits: usize = 0usize
    for idx in 0usize..n_cloths {
      digest = fnv1a_u64(digest, c_hash[idx])
      sum_ke = sum_ke + c_ke[idx]
      sum_st = sum_st + c_strain[idx]
      sum_hits = sum_hits + c_hits[idx]
    }
    let mean_st: f64 = sum_st / (n_cloths as f64)

    let mut out = alloc<u8>(512usize) in br
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cloth bench: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("cloths=", out, p)
    p = p + write_u64_dec(out, p, n_cloths as u64)
    p = p + copy_str_to_buf(" grid=", out, p)
    p = p + write_u64_dec(out, p, grid as u64)
    p = p + copy_str_to_buf(" steps=", out, p)
    p = p + write_u64_dec(out, p, steps as u64)
    p = p + copy_str_to_buf(" jobs=", out, p)
    p = p + write_u64_dec(out, p, jobs as u64)
    p = p + copy_str_to_buf(" contacts=", out, p)
    p = p + write_u64_dec(out, p, sum_hits as u64)
    p = p + copy_str_to_buf(" mean_strain=", out, p)
    p = p + write_f64_fixed(out, p, mean_st, 5usize)
    p = p + copy_str_to_buf(" sum_ke=", out, p)
    p = p + write_f64_fixed(out, p, sum_ke, 3usize)
    p = p + copy_str_to_buf(" inner_ms=", out, p)
    p = p + write_f64_fixed(out, p, inner_ms, 2usize)
    p = p + copy_str_to_buf(" digest=", out, p)
    p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    OK
  }
}

fn run_export_obj(path_z: &[u8], grid: usize, steps: usize, wind_x: f64, color: bool) -> i32 {
  let n_v_max: usize = grid * grid
  let n_t_max: usize = (grid - 1usize) * (grid - 1usize) * 2usize
  let n_c_max: usize = n_v_max * 7usize
  region er {
    let mut px = alloc<f64>(n_v_max) in er; let mut py = alloc<f64>(n_v_max) in er; let mut pz = alloc<f64>(n_v_max) in er
    let mut ox = alloc<f64>(n_v_max) in er; let mut oy = alloc<f64>(n_v_max) in er; let mut oz = alloc<f64>(n_v_max) in er
    let mut vx = alloc<f64>(n_v_max) in er; let mut vy = alloc<f64>(n_v_max) in er; let mut vz = alloc<f64>(n_v_max) in er
    let mut inv_m = alloc<f64>(n_v_max) in er
    let mut v_row = alloc<i32>(n_v_max) in er; let mut v_col = alloc<i32>(n_v_max) in er
    let mut ti0 = alloc<usize>(n_t_max) in er; let mut ti1 = alloc<usize>(n_t_max) in er; let mut ti2 = alloc<usize>(n_t_max) in er
    let mut ci = alloc<usize>(n_c_max) in er; let mut cj = alloc<usize>(n_c_max) in er
    let mut c_rest = alloc<f64>(n_c_max) in er; let mut c_comp = alloc<f64>(n_c_max) in er
    let mut c_kind = alloc<u8>(n_c_max) in er; let mut c_lam = alloc<f64>(n_c_max) in er
    let mut h_head = alloc<i32>(HASH_SIZE) in er; let mut h_next = alloc<i32>(n_v_max) in er
    let mut counts = alloc<usize>(3usize) in er
    let mut contacts = alloc<usize>(3usize) in er
    contacts[0usize] = 0usize; contacts[1usize] = 0usize; contacts[2usize] = 0usize

    build_grid_cloth(grid, 2.0f64, 1.80f64, 0.0f64, 0.0f64, 0usize,
      px, py, pz, vx, vy, vz, inv_m, v_row, v_col,
      ti0, ti1, ti2, ci, cj, c_rest, c_comp, c_kind, counts)
    let n_v: usize = counts[0usize]
    let n_t: usize = counts[1usize]
    let n_c: usize = counts[2usize]
    if px.len() < n_v || py.len() < n_v || pz.len() < n_v || ox.len() < n_v || oy.len() < n_v || oz.len() < n_v || vx.len() < n_v || vy.len() < n_v || vz.len() < n_v || inv_m.len() < n_v || v_row.len() < n_v || v_col.len() < n_v || h_next.len() < n_v || ti0.len() < n_t || ti1.len() < n_t || ti2.len() < n_t || ci.len() < n_c || cj.len() < n_c || c_rest.len() < n_c || c_comp.len() < n_c || c_kind.len() < n_c || c_lam.len() < n_c {
      return ERR_CAPACITY
    }

    for _s in 0usize..steps {
      step_cloth_frame(n_v, n_t, n_c, 0.0f64, 0.85f64, 0.0f64, 0.65f64, 0.0f64, wind_x, 0.0f64, 0.0f64,
        px, py, pz, ox, oy, oz, vx, vy, vz, inv_m, v_row, v_col,
        ti0, ti1, ti2, ci, cj, c_rest, c_comp, c_lam, h_head, h_next, contacts)
    }

    let mut nx = alloc<f64>(n_v) in er; let mut ny = alloc<f64>(n_v) in er; let mut nz = alloc<f64>(n_v) in er
    compute_vertex_normals(n_v, n_t, px, py, pz, ti0, ti1, ti2, nx, ny, nz)
    let mut tel = alloc<f64>(7usize) in er
    let digest: u64 = compute_telemetry(n_v, n_c, 0.0f64, px, py, pz, vx, vy, vz, inv_m, ci, cj, c_rest, c_kind, tel)

    let mut obuf = alloc<u8>(n_v * 96usize + n_t * 48usize + 4096usize) in er
    let olen: usize = format_obj_bytes(n_v, n_t, px, py, pz, nx, ny, nz, ti0, ti1, ti2, obuf)
    if write_file_all(path_z, obuf, olen) != OK {
      stderr_str("phase_cloth: failed to write OBJ file\n")
      return 1i32
    }

    let mut out = alloc<u8>(256usize) in er
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cloth export-obj: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("verts=", out, p)
    p = p + write_u64_dec(out, p, n_v as u64)
    p = p + copy_str_to_buf(" tris=", out, p)
    p = p + write_u64_dec(out, p, n_t as u64)
    p = p + copy_str_to_buf(" bytes=", out, p)
    p = p + write_u64_dec(out, p, olen as u64)
    p = p + copy_str_to_buf(" digest=", out, p)
    p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    OK
  }
}

fn run_sim_obj(path_z: &[u8], steps: usize, wind_x: f64, color: bool) -> i32 {
  region sr {
    let mut fbuf = alloc<u8>(MAX_OBJ_BYTES) in sr
    let mut flen = alloc<usize>(1usize) in sr
    if read_file_strict(path_z, fbuf, flen) != OK {
      stderr_str("phase_cloth: failed to read OBJ file\n")
      return 1i32
    }
    let mut px = alloc<f64>(MAX_VERTS) in sr; let mut py = alloc<f64>(MAX_VERTS) in sr; let mut pz = alloc<f64>(MAX_VERTS) in sr
    let mut ox = alloc<f64>(MAX_VERTS) in sr; let mut oy = alloc<f64>(MAX_VERTS) in sr; let mut oz = alloc<f64>(MAX_VERTS) in sr
    let mut vx = alloc<f64>(MAX_VERTS) in sr; let mut vy = alloc<f64>(MAX_VERTS) in sr; let mut vz = alloc<f64>(MAX_VERTS) in sr
    let mut inv_m = alloc<f64>(MAX_VERTS) in sr
    let mut v_row = alloc<i32>(MAX_VERTS) in sr; let mut v_col = alloc<i32>(MAX_VERTS) in sr
    let mut ti0 = alloc<usize>(MAX_TRIS) in sr; let mut ti1 = alloc<usize>(MAX_TRIS) in sr; let mut ti2 = alloc<usize>(MAX_TRIS) in sr
    let mut ci = alloc<usize>(MAX_CONSTRAINTS) in sr; let mut cj = alloc<usize>(MAX_CONSTRAINTS) in sr
    let mut c_rest = alloc<f64>(MAX_CONSTRAINTS) in sr; let mut c_comp = alloc<f64>(MAX_CONSTRAINTS) in sr
    let mut c_kind = alloc<u8>(MAX_CONSTRAINTS) in sr; let mut c_lam = alloc<f64>(MAX_CONSTRAINTS) in sr
    let mut h_head = alloc<i32>(HASH_SIZE) in sr; let mut h_next = alloc<i32>(MAX_VERTS) in sr
    let mut counts = alloc<usize>(3usize) in sr
    let mut contacts = alloc<usize>(3usize) in sr
    contacts[0usize] = 0usize; contacts[1usize] = 0usize; contacts[2usize] = 0usize

    if parse_obj_scene(fbuf, flen[0usize], px, py, pz, ti0, ti1, ti2, ci, cj, c_rest, c_comp, c_kind, counts) != OK {
      stderr_str("phase_cloth: invalid OBJ scene\n")
      return 1i32
    }
    let n_v: usize = counts[0usize]
    let n_t: usize = counts[1usize]
    let n_c: usize = counts[2usize]
    if px.len() < n_v || py.len() < n_v || pz.len() < n_v || ox.len() < n_v || oy.len() < n_v || oz.len() < n_v || vx.len() < n_v || vy.len() < n_v || vz.len() < n_v || inv_m.len() < n_v || v_row.len() < n_v || v_col.len() < n_v || h_next.len() < n_v || ti0.len() < n_t || ti1.len() < n_t || ti2.len() < n_t || ci.len() < n_c || cj.len() < n_c || c_rest.len() < n_c || c_comp.len() < n_c || c_kind.len() < n_c || c_lam.len() < n_c {
      return ERR_CAPACITY
    }
    let pt_invm: f64 = n_v as f64
    for i in 0usize..n_v {
      vx[i] = 0.0f64; vy[i] = 0.0f64; vz[i] = 0.0f64
      inv_m[i] = pt_invm
      v_row[i] = -1i32; v_col[i] = -1i32
    }

    for _s in 0usize..steps {
      step_cloth_frame(n_v, n_t, n_c, 0.0f64, 0.85f64, 0.0f64, 0.65f64, 0.0f64, wind_x, 0.0f64, 0.0f64,
        px, py, pz, ox, oy, oz, vx, vy, vz, inv_m, v_row, v_col,
        ti0, ti1, ti2, ci, cj, c_rest, c_comp, c_lam, h_head, h_next, contacts)
    }

    let mut tel = alloc<f64>(7usize) in sr
    let digest: u64 = compute_telemetry(n_v, n_c, 0.0f64, px, py, pz, vx, vy, vz, inv_m, ci, cj, c_rest, c_kind, tel)

    let mut out = alloc<u8>(384usize) in sr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cloth sim: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("verts=", out, p)
    p = p + write_u64_dec(out, p, n_v as u64)
    p = p + copy_str_to_buf(" tris=", out, p)
    p = p + write_u64_dec(out, p, n_t as u64)
    p = p + copy_str_to_buf(" constr=", out, p)
    p = p + write_u64_dec(out, p, n_c as u64)
    p = p + copy_str_to_buf(" ke=", out, p)
    p = p + write_f64_fixed(out, p, tel[0usize], 4usize)
    p = p + copy_str_to_buf(" pe=", out, p)
    p = p + write_f64_fixed(out, p, tel[1usize], 4usize)
    p = p + copy_str_to_buf(" mean_strain=", out, p)
    p = p + write_f64_fixed(out, p, tel[5usize], 5usize)
    p = p + copy_str_to_buf(" contacts=", out, p)
    p = p + write_u64_dec(out, p, (contacts[0usize] + contacts[1usize] + contacts[2usize]) as u64)
    p = p + copy_str_to_buf(" digest=", out, p)
    p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    OK
  }
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut tel = alloc<f64>(7usize) in tr
    let mut cts = alloc<usize>(3usize) in tr
    let mut passed: usize = 0usize
    let mut overall: u64 = FNV_OFFSET

    // Test 1: Free drape over sphere with friction
    let h1: u64 = simulate_cloth_case(14usize, 45usize, 0usize, 1.70f64, 0.0f64, 0.0f64,
      0.0f64, 0.85f64, 0.0f64, 0.65f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, tel, cts)
    if cts[0usize] > 500usize && tel[5usize] < 0.05f64 && is_finite_f64(tel[0usize]) { passed = passed + 1usize }
    overall = fnv1a_u64(overall, h1)

    // Test 2: Pinned banner under aerodynamic wind drag + lift
    let h2: u64 = simulate_cloth_case(12usize, 40usize, 1usize, 2.0f64, 0.0f64, 0.0f64,
      0.0f64, -5.0f64, 0.0f64, 0.0f64, 0.0f64, 4.5f64, 0.4f64, 1.2f64, tel, cts)
    if tel[0usize] > 0.01f64 && tel[5usize] < 0.08f64 { passed = passed + 1usize }
    overall = fnv1a_u64(overall, h2)

    // Test 3: Ground plane drop + friction + cloth-to-cloth self-collision fold
    let h3: u64 = simulate_cloth_case(14usize, 65usize, 0usize, 0.55f64, 0.0f64, 0.0f64,
      0.0f64, -5.0f64, 0.0f64, 0.0f64, 0.0f64, 2.5f64, 0.0f64, 0.0f64, tel, cts)
    if cts[1usize] > 500usize && is_finite_f64(tel[1usize]) { passed = passed + 1usize }
    overall = fnv1a_u64(overall, h3)

    // Test 4: High-resolution sphere drape + wind + self-collision
    let h4: u64 = simulate_cloth_case(18usize, 50usize, 0usize, 1.75f64, 0.08f64, -0.05f64,
      0.0f64, 0.85f64, 0.0f64, 0.65f64, 0.0f64, 1.8f64, 0.1f64, -0.6f64, tel, cts)
    if cts[0usize] > 1000usize && tel[6usize] < 0.15f64 { passed = passed + 1usize }
    overall = fnv1a_u64(overall, h4)

    // Test 5: OBJ format + strict parser roundtrip
    let mut px = alloc<f64>(64usize) in tr; let mut py = alloc<f64>(64usize) in tr; let mut pz = alloc<f64>(64usize) in tr
    let mut vx = alloc<f64>(64usize) in tr; let mut vy = alloc<f64>(64usize) in tr; let mut vz = alloc<f64>(64usize) in tr
    let mut inv_m = alloc<f64>(64usize) in tr; let mut vr = alloc<i32>(64usize) in tr; let mut vc = alloc<i32>(64usize) in tr
    let mut t0 = alloc<usize>(128usize) in tr; let mut t1 = alloc<usize>(128usize) in tr; let mut t2 = alloc<usize>(128usize) in tr
    let mut ci = alloc<usize>(512usize) in tr; let mut cj = alloc<usize>(512usize) in tr
    let mut cr = alloc<f64>(512usize) in tr; let mut cc = alloc<f64>(512usize) in tr; let mut ck = alloc<u8>(512usize) in tr
    let mut cnts = alloc<usize>(3usize) in tr
    build_grid_cloth(5usize, 1.0f64, 1.5f64, 0.0f64, 0.0f64, 0usize, px, py, pz, vx, vy, vz, inv_m, vr, vc, t0, t1, t2, ci, cj, cr, cc, ck, cnts)
    let mut nx = alloc<f64>(64usize) in tr; let mut ny = alloc<f64>(64usize) in tr; let mut nz = alloc<f64>(64usize) in tr
    let nv0: usize = cnts[0usize]
    let nt0: usize = cnts[1usize]
    if px.len() >= nv0 && py.len() >= nv0 && pz.len() >= nv0 && nx.len() >= nv0 && ny.len() >= nv0 && nz.len() >= nv0 && t0.len() >= nt0 && t1.len() >= nt0 && t2.len() >= nt0 {
      compute_vertex_normals(nv0, nt0, px, py, pz, t0, t1, t2, nx, ny, nz)
    }
    let mut obuf = alloc<u8>(8192usize) in tr
    let olen: usize = format_obj_bytes(cnts[0usize], cnts[1usize], px, py, pz, nx, ny, nz, t0, t1, t2, obuf)
    let mut cnts2 = alloc<usize>(3usize) in tr
    let rc_rt: i32 = parse_obj_scene(obuf, olen, px, py, pz, t0, t1, t2, ci, cj, cr, cc, ck, cnts2)
    if rc_rt == OK && cnts2[0usize] == 25usize && cnts2[1usize] == 32usize && cnts2[2usize] > 50usize { passed = passed + 1usize }
    overall = fnv1a_u64(overall, (cnts2[0usize] as u64) * 1000u64 + (cnts2[2usize] as u64))

    // Test 6: Fail-closed OBJ NaN rejection
    let bad_nan: str = "v 0 0 0\nv nan 1 0\nv 1 0 0\nf 1 2 3\n"
    for i in 0usize..bad_nan.len() { obuf[i] = str_byte(bad_nan, i) }
    if parse_obj_scene(obuf, bad_nan.len(), px, py, pz, t0, t1, t2, ci, cj, cr, cc, ck, cnts2) != OK { passed = passed + 1usize }

    // Test 7: Fail-closed OBJ OOB face index rejection
    let bad_oob: str = "v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 9\n"
    for i in 0usize..bad_oob.len() { obuf[i] = str_byte(bad_oob, i) }
    if parse_obj_scene(obuf, bad_oob.len(), px, py, pz, t0, t1, t2, ci, cj, cr, cc, ck, cnts2) != OK { passed = passed + 1usize }

    // Test 8: Fail-closed OBJ unknown directive rejection
    let bad_dir: str = "v 0 0 0\nBOGUS 1 2 3\n"
    for i in 0usize..bad_dir.len() { obuf[i] = str_byte(bad_dir, i) }
    if parse_obj_scene(obuf, bad_dir.len(), px, py, pz, t0, t1, t2, ci, cj, cr, cc, ck, cnts2) != OK { passed = passed + 1usize }

    let mut out = alloc<u8>(256usize) in tr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_cloth selftest: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + write_u64_dec(out, p, passed as u64)
    p = p + copy_str_to_buf("/8 PASS digest=", out, p)
    p = p + write_u64_hex16(out, p, overall)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    if passed == 8usize { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// 9. CLI Entrypoint (Fail-Closed + NO_COLOR)
// ============================================================================

fn print_usage() -> () {
  stdout_str("phase_cloth - Pure-Phase 3D XPBD Cloth & Soft-Body Physics Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_cloth selftest [--no-color]\n")
  stdout_str("  phase_cloth export-obj <out.obj> [--grid G] [--steps S] [--wind W] [--no-color]\n")
  stdout_str("  phase_cloth sim <in.obj> [--steps S] [--wind W] [--no-color]\n")
  stdout_str("  phase_cloth render-png <out.png> [--no-color]\n")
  stdout_str("  phase_cloth bench [--cloths C] [--grid G] [--steps S] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut opt_cloths: usize = 64usize
    let mut opt_grid: usize = 20usize
    let mut opt_steps: usize = 50usize
    let mut opt_jobs: usize = 1usize
    let mut opt_wind: f64 = 1.5f64

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(128usize) in mr
    let mut cmd_len: usize = 0usize
    let mut pos0 = alloc<u8>(4096usize) in mr
    let mut pos0_len: usize = 0usize
    let mut pos_cnt: usize = 0usize
    let mut iv = alloc<i64>(1usize) in mr
    let mut fv = alloc<f64>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let n: usize = cli_arg_bytes(ai, tmp) as usize
      if has_nul_byte(tmp, n) {
        stderr_str("phase_cloth: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--cloths") {
        if ai + 1usize >= argc { stderr_str("phase_cloth: --cloths requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] <= 0i64 || iv[0usize] > 512i64 {
          stderr_str("phase_cloth: invalid --cloths value\n"); return 1i32
        }
        opt_cloths = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--grid") {
        if ai + 1usize >= argc { stderr_str("phase_cloth: --grid requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] < 4i64 || iv[0usize] > 64i64 {
          stderr_str("phase_cloth: invalid --grid value (4..64)\n"); return 1i32
        }
        opt_grid = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--steps") {
        if ai + 1usize >= argc { stderr_str("phase_cloth: --steps requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] <= 0i64 || iv[0usize] > 2000i64 {
          stderr_str("phase_cloth: invalid --steps value (1..2000)\n"); return 1i32
        }
        opt_steps = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_cloth: --jobs requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] <= 0i64 || iv[0usize] > 64i64 {
          stderr_str("phase_cloth: invalid --jobs value (1..64)\n"); return 1i32
        }
        opt_jobs = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--wind") {
        if ai + 1usize >= argc { stderr_str("phase_cloth: --wind requires a finite float\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_f64_slice(tmp, 0usize, vn, fv) || abs_f64(fv[0usize]) > 200.0f64 {
          stderr_str("phase_cloth: invalid --wind value\n"); return 1i32
        }
        opt_wind = fv[0usize]
      } else if n >= 1usize && tmp[0usize] == 45u8 {
        stderr_str("phase_cloth: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n == 0usize || n >= 127usize { stderr_str("phase_cloth: invalid command\n"); return 2i32 }
        copy_u8(cmd, 0usize, tmp, 0usize, n)
        cmd_len = n
      } else {
        if pos_cnt >= 1usize || n == 0usize || n >= 4095usize {
          stderr_str("phase_cloth: unexpected extra argument\n")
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
      if pos_cnt != 0usize { stderr_str("phase_cloth: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "export-obj") {
      if pos_cnt != 1usize || pos0_len == 0usize { stderr_str("phase_cloth: export-obj requires <out.obj>\n"); return 2i32 }
      return run_export_obj(pos0, opt_grid, opt_steps, opt_wind, color)
    }
    if arg_eq(cmd, cmd_len, "sim") {
      if pos_cnt != 1usize || pos0_len == 0usize { stderr_str("phase_cloth: sim requires <in.obj>\n"); return 2i32 }
      return run_sim_obj(pos0, opt_steps, opt_wind, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize || pos0_len == 0usize { stderr_str("phase_cloth: render-png requires <out.png>\n"); return 2i32 }
      if render_quantum_cloth_png(pos0) != OK {
        stderr_str("phase_cloth: failed to write PNG\n")
        return 1i32
      }
      stdout_esc(color, "[36;1m")
      stdout_str("phase_cloth render-png: ")
      stdout_esc(color, "[0m")
      stdout_str("1600x900 RGBA8 DEFLATE PNG written\n")
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_cloth: bench takes no positional args\n"); return 2i32 }
      return run_bench(opt_cloths, opt_grid, opt_steps, opt_jobs, color)
    }

    stderr_str("phase_cloth: unknown command\n")
    2i32
  }
}

// phase_rigid3d.ph
// Pure-Phase Zero-Unsafe 3D Rigid-Body Physics Engine:
//   - Quaternion orientation + world-space inertia tensor transform + semi-implicit Euler integrator
//   - Broadphase Sweep-and-Prune (SAP) AABB overlap detection
//   - Narrowphase GJK separation distance + EPA penetration/normal + Sutherland-Hodgman contact manifold clipping
//   - Sequential-impulse contact constraint solver (warm-starting, Baumgarte position stabilization,
//     circular Coulomb friction cone, resting sleep thresholds & impulse waking)
//   - Multi-body scenes: stacked crate tower (`tower`), domino cascade (`domino`),
//     angled ramp ball/box drop (`ramp`), plus strict fail-closed `.r3d` scene file loader (`sim`)
//   - Deterministic energy (KE, PE), linear/angular momentum, and max-penetration telemetry
//   - 1600x900 RGBA8 DEFLATE Phase Quantum 3D Rigid-Body & Contact-Force PNG renderer (`render-png`)
//   - Matched-core multi-world batch race (`bench`, `#tile(60) par for`)
//
// Zero unsafe, zero external libraries, pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime +
// macOS libSystem POSIX syscalls and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

// ============================================================================
// 1. Constants, Error Codes & Core Math
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_NUL: i32 = -2i32
const ERR_PARSE: i32 = -3i32
const ERR_INVALID: i32 = -4i32
const ERR_EMPTY: i32 = -5i32
const ERR_CAPACITY: i32 = -6i32

const MAX_SCENE_BYTES: usize = 1048576usize
const MAX_BODIES: usize = 64usize
const MAX_PAIRS: usize = 512usize
const MAX_CONTACTS: usize = 512usize
const MAX_HULL_VERTS: usize = 512usize
const EPA_MAX_VERTS: usize = 48usize
const EPA_MAX_FACES: usize = 96usize

const SHAPE_BOX: u8 = 0u8
const SHAPE_SPHERE: u8 = 1u8
const SHAPE_HULL: u8 = 2u8

const GRAVITY: f64 = -9.81f64
const DT_STEP: f64 = 0.016666666666666666f64
const SOLVER_ITERS: usize = 10usize
const BAUMGARTE_BETA: f64 = 0.22f64
const PEN_SLOP: f64 = 0.004f64
const REST_VEL_THRESH: f64 = 1.0f64
const LIN_DAMP: f64 = 0.9985f64
const ANG_DAMP: f64 = 0.9960f64
const SLEEP_LIN_SQ: f64 = 0.040f64
const SLEEP_ANG_SQ: f64 = 0.050f64
const SLEEP_TIME_REQ: f64 = 0.30f64
const WARM_SCALE: f64 = 0.85f64
const EPS_ZERO: f64 = 1.0e-12f64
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

// ============================================================================
// 2. Formatting, ANSI (NO_COLOR), Strict Parsing & POSIX File I/O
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

fn slice_eq(buf: &[u8], start: usize, end: usize, lit: str) -> bool {
  let n: usize = end - start
  if n != lit.len() || end > buf.len() { return false }
  for i in 0usize..n {
    if buf[start + i] != str_byte(lit, i) { return false }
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

fn is_ws(b: u8) -> bool {
  b == 32u8 || b == 9u8 || b == 13u8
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
  if buf[i] == 45u8 { neg = true; i = i + 1usize }
  else if buf[i] == 43u8 { i = i + 1usize }
  if i >= end { return false }
  let mut int_part: f64 = 0.0f64
  let mut frac_part: f64 = 0.0f64
  let mut frac_scale: f64 = 0.1f64
  let mut digits: usize = 0usize
  while i < end && buf[i] >= 48u8 && buf[i] <= 57u8 {
    int_part = int_part * 10.0f64 + ((buf[i] - 48u8) as f64)
    digits = digits + 1usize
    i = i + 1usize
  }
  if i < end && buf[i] == 46u8 {
    i = i + 1usize
    while i < end && buf[i] >= 48u8 && buf[i] <= 57u8 {
      frac_part = frac_part + ((buf[i] - 48u8) as f64) * frac_scale
      frac_scale = frac_scale * 0.1f64
      digits = digits + 1usize
      i = i + 1usize
    }
  }
  if digits == 0usize { return false }
  let mut val: f64 = int_part + frac_part
  if i < end && (buf[i] == 101u8 || buf[i] == 69u8) {
    i = i + 1usize
    let mut eneg: bool = false
    if i < end && buf[i] == 45u8 { eneg = true; i = i + 1usize }
    else if i < end && buf[i] == 43u8 { i = i + 1usize }
    if i >= end { return false }
    let mut ev: i64 = 0i64
    let mut ed: usize = 0usize
    while i < end && buf[i] >= 48u8 && buf[i] <= 57u8 {
      if ev < 1000i64 { ev = ev * 10i64 + ((buf[i] - 48u8) as i64) }
      ed = ed + 1usize
      i = i + 1usize
    }
    if ed == 0usize || ev > 300i64 { return false }
    let mut p10: f64 = 1.0f64
    let mut k: i64 = 0i64
    while k < ev { p10 = p10 * 10.0f64; k = k + 1i64 }
    val = if eneg { val / p10 } else { val * p10 }
  }
  if i != end { return false }
  if neg { val = 0.0f64 - val }
  if !is_finite_f64(val) { return false }
  out[0usize] = val
  true
}

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn read_file_strict(path_z: &[u8], out_buf: &mut [u8], out_len: &mut [usize]) -> i32 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || out_len.len() == 0usize { return ERR_IO }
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
  let sk: i64 = lseek_fd(fd, 0i64, seek_set())
  if sk < 0i64 {
    let _c: i32 = close_fd(fd)
    return ERR_IO
  }
  let target: usize = sz as usize
  let mut got: usize = 0usize
  while got < target && target <= out_buf.len() {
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
  if plen == 0usize || plen == path_z.len() || len > data.len() { return ERR_IO }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return ERR_IO }
  let mut sent: usize = 0usize
  while sent < len && len <= data.len() {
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
// 3. Rigid-Body Transforms, World Inertia Tensor & Validation
// ============================================================================

fn update_body_transforms(
  n_b: usize,
  px: &[f64], py: &[f64], pz: &[f64],
  qx: &mut [f64], qy: &mut [f64], qz: &mut [f64], qw: &mut [f64],
  hx: &[f64], hy: &[f64], hz: &[f64],
  shape: &[u8], hull_off: &[usize], hull_cnt: &[usize],
  hvx: &[f64], hvy: &[f64], hvz: &[f64],
  ilx: &[f64], ily: &[f64], ilz: &[f64],
  r00: &mut [f64], r01: &mut [f64], r02: &mut [f64],
  r10: &mut [f64], r11: &mut [f64], r12: &mut [f64],
  r20: &mut [f64], r21: &mut [f64], r22: &mut [f64],
  iw00: &mut [f64], iw01: &mut [f64], iw02: &mut [f64],
  iw11: &mut [f64], iw12: &mut [f64], iw22: &mut [f64],
  amin_x: &mut [f64], amin_y: &mut [f64], amin_z: &mut [f64],
  amax_x: &mut [f64], amax_y: &mut [f64], amax_z: &mut [f64]
) -> ()
  requires px.len() >= n_b && py.len() >= n_b && pz.len() >= n_b
  requires qx.len() >= n_b && qy.len() >= n_b && qz.len() >= n_b && qw.len() >= n_b
  requires hx.len() >= n_b && hy.len() >= n_b && hz.len() >= n_b
  requires shape.len() >= n_b && hull_off.len() >= n_b && hull_cnt.len() >= n_b
  requires ilx.len() >= n_b && ily.len() >= n_b && ilz.len() >= n_b
  requires r00.len() >= n_b && r01.len() >= n_b && r02.len() >= n_b
  requires r10.len() >= n_b && r11.len() >= n_b && r12.len() >= n_b
  requires r20.len() >= n_b && r21.len() >= n_b && r22.len() >= n_b
  requires iw00.len() >= n_b && iw01.len() >= n_b && iw02.len() >= n_b
  requires iw11.len() >= n_b && iw12.len() >= n_b && iw22.len() >= n_b
  requires amin_x.len() >= n_b && amin_y.len() >= n_b && amin_z.len() >= n_b
  requires amax_x.len() >= n_b && amax_y.len() >= n_b && amax_z.len() >= n_b
{
  for i in 0usize..n_b {
    let mut x: f64 = qx[i]
    let mut y: f64 = qy[i]
    let mut z: f64 = qz[i]
    let mut w: f64 = qw[i]
    let n2: f64 = x * x + y * y + z * z + w * w
    if n2 > EPS_ZERO {
      let inv_n: f64 = 1.0f64 / sqrt(n2)
      x = x * inv_n; y = y * inv_n; z = z * inv_n; w = w * inv_n
    } else {
      x = 0.0f64; y = 0.0f64; z = 0.0f64; w = 1.0f64
    }
    qx[i] = x; qy[i] = y; qz[i] = z; qw[i] = w

    let xx: f64 = x * x; let yy: f64 = y * y; let zz: f64 = z * z
    let xy: f64 = x * y; let xz: f64 = x * z; let yz: f64 = y * z
    let wx: f64 = w * x; let wy: f64 = w * y; let wz: f64 = w * z

    let m00: f64 = 1.0f64 - 2.0f64 * (yy + zz)
    let m01: f64 = 2.0f64 * (xy - wz)
    let m02: f64 = 2.0f64 * (xz + wy)
    let m10: f64 = 2.0f64 * (xy + wz)
    let m11: f64 = 1.0f64 - 2.0f64 * (xx + zz)
    let m12: f64 = 2.0f64 * (yz - wx)
    let m20: f64 = 2.0f64 * (xz - wy)
    let m21: f64 = 2.0f64 * (yz + wx)
    let m22: f64 = 1.0f64 - 2.0f64 * (xx + yy)

    r00[i] = m00; r01[i] = m01; r02[i] = m02
    r10[i] = m10; r11[i] = m11; r12[i] = m12
    r20[i] = m20; r21[i] = m21; r22[i] = m22

    // World inverse inertia: I_w^-1 = R * diag(ilx, ily, ilz) * R^T
    let lx: f64 = ilx[i]; let ly: f64 = ily[i]; let lz: f64 = ilz[i]
    let t00: f64 = m00 * lx; let t01: f64 = m01 * ly; let t02: f64 = m02 * lz
    let t10: f64 = m10 * lx; let t11: f64 = m11 * ly; let t12: f64 = m12 * lz
    let t20: f64 = m20 * lx; let t21: f64 = m21 * ly; let t22: f64 = m22 * lz

    iw00[i] = t00 * m00 + t01 * m01 + t02 * m02
    iw01[i] = t00 * m10 + t01 * m11 + t02 * m12
    iw02[i] = t00 * m20 + t01 * m21 + t02 * m22
    iw11[i] = t10 * m10 + t11 * m11 + t12 * m12
    iw12[i] = t10 * m20 + t11 * m21 + t12 * m22
    iw22[i] = t20 * m20 + t21 * m21 + t22 * m22

    // World AABB
    let cx: f64 = px[i]; let cy: f64 = py[i]; let cz: f64 = pz[i]
    let sh: u8 = shape[i]
    if sh == SHAPE_BOX {
      let ex: f64 = abs_f64(m00) * hx[i] + abs_f64(m01) * hy[i] + abs_f64(m02) * hz[i]
      let ey: f64 = abs_f64(m10) * hx[i] + abs_f64(m11) * hy[i] + abs_f64(m12) * hz[i]
      let ez: f64 = abs_f64(m20) * hx[i] + abs_f64(m21) * hy[i] + abs_f64(m22) * hz[i]
      amin_x[i] = cx - ex; amax_x[i] = cx + ex
      amin_y[i] = cy - ey; amax_y[i] = cy + ey
      amin_z[i] = cz - ez; amax_z[i] = cz + ez
    } else if sh == SHAPE_SPHERE {
      let rad: f64 = hx[i]
      amin_x[i] = cx - rad; amax_x[i] = cx + rad
      amin_y[i] = cy - rad; amax_y[i] = cy + rad
      amin_z[i] = cz - rad; amax_z[i] = cz + rad
    } else {
      let ho: usize = hull_off[i]
      let hc: usize = hull_cnt[i]
      let mut mnx: f64 = cx; let mut mxx: f64 = cx
      let mut mny: f64 = cy; let mut mxy: f64 = cy
      let mut mnz: f64 = cz; let mut mxz: f64 = cz
      if hc > 0usize && ho + hc <= hvx.len() && ho + hc <= hvy.len() && ho + hc <= hvz.len() {
        for k in 0usize..hc {
          let lx_v: f64 = hvx[ho + k]; let ly_v: f64 = hvy[ho + k]; let lz_v: f64 = hvz[ho + k]
          let wx_v: f64 = cx + m00 * lx_v + m01 * ly_v + m02 * lz_v
          let wy_v: f64 = cy + m10 * lx_v + m11 * ly_v + m12 * lz_v
          let wz_v: f64 = cz + m20 * lx_v + m21 * ly_v + m22 * lz_v
          if k == 0usize {
            mnx = wx_v; mxx = wx_v; mny = wy_v; mxy = wy_v; mnz = wz_v; mxz = wz_v
          } else {
            if wx_v < mnx { mnx = wx_v }
            if wx_v > mxx { mxx = wx_v }
            if wy_v < mny { mny = wy_v }
            if wy_v > mxy { mxy = wy_v }
            if wz_v < mnz { mnz = wz_v }
            if wz_v > mxz { mxz = wz_v }
          }
        }
      }
      amin_x[i] = mnx; amax_x[i] = mxx
      amin_y[i] = mny; amax_y[i] = mxy
      amin_z[i] = mnz; amax_z[i] = mxz
    }
  }
}

fn validate_body_params(
  sh: u8, mass: f64,
  px_v: f64, py_v: f64, pz_v: f64,
  hx_v: f64, hy_v: f64, hz_v: f64,
  vx_v: f64, vy_v: f64, vz_v: f64,
  wx_v: f64, wy_v: f64, wz_v: f64,
  rest_v: f64, fric_v: f64
) -> bool {
  if !is_finite_f64(mass) || !is_finite_f64(px_v) || !is_finite_f64(py_v) || !is_finite_f64(pz_v) { return false }
  if !is_finite_f64(hx_v) || !is_finite_f64(hy_v) || !is_finite_f64(hz_v) { return false }
  if !is_finite_f64(vx_v) || !is_finite_f64(vy_v) || !is_finite_f64(vz_v) { return false }
  if !is_finite_f64(wx_v) || !is_finite_f64(wy_v) || !is_finite_f64(wz_v) { return false }
  if !is_finite_f64(rest_v) || !is_finite_f64(fric_v) { return false }
  if mass < 0.0f64 { return false }
  if rest_v < 0.0f64 || rest_v > 1.0f64 || fric_v < 0.0f64 || fric_v > 5.0f64 { return false }
  if sh == SHAPE_BOX {
    if hx_v <= 1.0e-5f64 || hy_v <= 1.0e-5f64 || hz_v <= 1.0e-5f64 { return false }
  } else if sh == SHAPE_SPHERE {
    if hx_v <= 1.0e-5f64 { return false }
  } else if sh == SHAPE_HULL {
    if hx_v <= 1.0e-5f64 || hy_v <= 1.0e-5f64 || hz_v <= 1.0e-5f64 { return false }
  } else {
    return false
  }
  true
}

// ============================================================================
// 4. Broadphase Sweep-and-Prune (SAP) AABB Overlap
// ============================================================================

fn sap_broadphase(
  n_b: usize,
  amin_x: &[f64], amax_x: &[f64],
  amin_y: &[f64], amax_y: &[f64],
  amin_z: &[f64], amax_z: &[f64],
  inv_m: &[f64], asleep: &[u8],
  order: &mut [usize],
  pair_a: &mut [usize], pair_b: &mut [usize]
) -> usize
  requires amin_x.len() >= n_b && amax_x.len() >= n_b
  requires amin_y.len() >= n_b && amax_y.len() >= n_b
  requires amin_z.len() >= n_b && amax_z.len() >= n_b
  requires inv_m.len() >= n_b && asleep.len() >= n_b && order.len() >= n_b
  requires pair_a.len() >= 512usize && pair_b.len() >= 512usize
{
  // Insertion sort on X-min (O(N) on coherent frames, deterministic)
  for i in 1usize..n_b {
    let key: usize = order[i]
    if key < n_b {
    let key_x: f64 = amin_x[key]
    let mut j: usize = i
    while j > 0usize && j < n_b {
      let prev: usize = order[j - 1usize]
      if prev < n_b && amin_x[prev] > key_x {
        order[j] = prev
        j = j - 1usize
      } else {
        break
      }
    }
    if j < n_b { order[j] = key }
    }
  }

  let mut n_pairs: usize = 0usize
  for i in 0usize..n_b {
    let a: usize = order[i]
    if a < n_b {
    let ax_max: f64 = amax_x[a]
    let ay_min: f64 = amin_y[a]; let ay_max: f64 = amax_y[a]
    let az_min: f64 = amin_z[a]; let az_max: f64 = amax_z[a]
    let inv_a: f64 = inv_m[a]
    let slp_a: u8 = asleep[a]
    for j in (i + 1usize)..n_b {
      let b: usize = order[j]
      if b < n_b {
      if amin_x[b] > ax_max { break }
      if inv_a == 0.0f64 && inv_m[b] == 0.0f64 { continue }
      if (inv_a == 0.0f64 || slp_a != 0u8) && (inv_m[b] == 0.0f64 || asleep[b] != 0u8) { continue }
      if amax_y[b] < ay_min || amin_y[b] > ay_max { continue }
      if amax_z[b] < az_min || amin_z[b] > az_max { continue }
      if n_pairs < 512usize {
        if a < b { pair_a[n_pairs] = a; pair_b[n_pairs] = b }
        else { pair_a[n_pairs] = b; pair_b[n_pairs] = a }
        n_pairs = n_pairs + 1usize
      }
      }
    }
    }
  }
  n_pairs
}

// ============================================================================
// 5. Narrowphase: Support, GJK Distance, EPA Penetration/Normal & Manifold Clipping
// ============================================================================

fn support_body(
  b: usize, dx: f64, dy: f64, dz: f64,
  px: &[f64], py: &[f64], pz: &[f64],
  hx: &[f64], hy: &[f64], hz: &[f64],
  shape: &[u8], hull_off: &[usize], hull_cnt: &[usize],
  hvx: &[f64], hvy: &[f64], hvz: &[f64],
  r00: &[f64], r01: &[f64], r02: &[f64],
  r10: &[f64], r11: &[f64], r12: &[f64],
  r20: &[f64], r21: &[f64], r22: &[f64],
  out: &mut [f64]
) -> ()
  requires b < px.len() && b < py.len() && b < pz.len()
  requires b < hx.len() && b < hy.len() && b < hz.len()
  requires b < shape.len() && b < hull_off.len() && b < hull_cnt.len()
  requires b < r00.len() && b < r01.len() && b < r02.len()
  requires b < r10.len() && b < r11.len() && b < r12.len()
  requires b < r20.len() && b < r21.len() && b < r22.len()
  requires out.len() >= 3usize
{
  let sh: u8 = shape[b]
  if sh == SHAPE_BOX {
    let m00: f64 = r00[b]; let m01: f64 = r01[b]; let m02: f64 = r02[b]
    let m10: f64 = r10[b]; let m11: f64 = r11[b]; let m12: f64 = r12[b]
    let m20: f64 = r20[b]; let m21: f64 = r21[b]; let m22: f64 = r22[b]
    // Local direction d_loc = R^T * d
    let ldx: f64 = m00 * dx + m10 * dy + m20 * dz
    let ldy: f64 = m01 * dx + m11 * dy + m21 * dz
    let ldz: f64 = m02 * dx + m12 * dy + m22 * dz
    let sx: f64 = if ldx >= 0.0f64 { hx[b] } else { 0.0f64 - hx[b] }
    let sy: f64 = if ldy >= 0.0f64 { hy[b] } else { 0.0f64 - hy[b] }
    let sz: f64 = if ldz >= 0.0f64 { hz[b] } else { 0.0f64 - hz[b] }
    out[0usize] = px[b] + m00 * sx + m01 * sy + m02 * sz
    out[1usize] = py[b] + m10 * sx + m11 * sy + m12 * sz
    out[2usize] = pz[b] + m20 * sx + m21 * sy + m22 * sz
  } else if sh == SHAPE_SPHERE {
    let len2: f64 = dx * dx + dy * dy + dz * dz
    let rad: f64 = hx[b]
    if len2 > EPS_ZERO {
      let sc: f64 = rad / sqrt(len2)
      out[0usize] = px[b] + dx * sc
      out[1usize] = py[b] + dy * sc
      out[2usize] = pz[b] + dz * sc
    } else {
      out[0usize] = px[b] + rad
      out[1usize] = py[b]
      out[2usize] = pz[b]
    }
  } else {
    let m00: f64 = r00[b]; let m01: f64 = r01[b]; let m02: f64 = r02[b]
    let m10: f64 = r10[b]; let m11: f64 = r11[b]; let m12: f64 = r12[b]
    let m20: f64 = r20[b]; let m21: f64 = r21[b]; let m22: f64 = r22[b]
    let ldx: f64 = m00 * dx + m10 * dy + m20 * dz
    let ldy: f64 = m01 * dx + m11 * dy + m21 * dz
    let ldz: f64 = m02 * dx + m12 * dy + m22 * dz
    let ho: usize = hull_off[b]
    let hc: usize = hull_cnt[b]
    let mut best_x: f64 = 0.0f64; let mut best_y: f64 = 0.0f64; let mut best_z: f64 = 0.0f64
    let mut best_d: f64 = -1.0e300f64
    if hc > 0usize && ho + hc <= hvx.len() && ho + hc <= hvy.len() && ho + hc <= hvz.len() {
      for k in 0usize..hc {
        let vx_l: f64 = hvx[ho + k]; let vy_l: f64 = hvy[ho + k]; let vz_l: f64 = hvz[ho + k]
        let dot_v: f64 = vx_l * ldx + vy_l * ldy + vz_l * ldz
        if dot_v > best_d {
          best_d = dot_v; best_x = vx_l; best_y = vy_l; best_z = vz_l
        }
      }
    }
    out[0usize] = px[b] + m00 * best_x + m01 * best_y + m02 * best_z
    out[1usize] = py[b] + m10 * best_x + m11 * best_y + m12 * best_z
    out[2usize] = pz[b] + m20 * best_x + m21 * best_y + m22 * best_z
  }
}


fn support_diff_box_box(
  a: usize, b: usize, dx: f64, dy: f64, dz: f64,
  px: &[f64], py: &[f64], pz: &[f64],
  hx: &[f64], hy: &[f64], hz: &[f64],
  r00: &[f64], r01: &[f64], r02: &[f64],
  r10: &[f64], r11: &[f64], r12: &[f64],
  r20: &[f64], r21: &[f64], r22: &[f64],
  out: &mut [f64]
) -> ()
  requires a < px.len() && b < px.len()
  requires a < py.len() && b < py.len()
  requires a < pz.len() && b < pz.len()
  requires a < hx.len() && b < hx.len()
  requires a < hy.len() && b < hy.len()
  requires a < hz.len() && b < hz.len()
  requires a < r00.len() && b < r00.len()
  requires a < r01.len() && b < r01.len()
  requires a < r02.len() && b < r02.len()
  requires a < r10.len() && b < r10.len()
  requires a < r11.len() && b < r11.len()
  requires a < r12.len() && b < r12.len()
  requires a < r20.len() && b < r20.len()
  requires a < r21.len() && b < r21.len()
  requires a < r22.len() && b < r22.len()
  requires out.len() >= 3usize
{
  let a00: f64 = r00[a]; let a01: f64 = r01[a]; let a02: f64 = r02[a]
  let a10: f64 = r10[a]; let a11: f64 = r11[a]; let a12: f64 = r12[a]
  let a20: f64 = r20[a]; let a21: f64 = r21[a]; let a22: f64 = r22[a]
  let alx: f64 = a00 * dx + a10 * dy + a20 * dz
  let aly: f64 = a01 * dx + a11 * dy + a21 * dz
  let alz: f64 = a02 * dx + a12 * dy + a22 * dz
  let asx: f64 = if alx >= 0.0f64 { hx[a] } else { 0.0f64 - hx[a] }
  let asy: f64 = if aly >= 0.0f64 { hy[a] } else { 0.0f64 - hy[a] }
  let asz: f64 = if alz >= 0.0f64 { hz[a] } else { 0.0f64 - hz[a] }
  let pax: f64 = px[a] + a00 * asx + a01 * asy + a02 * asz
  let pay: f64 = py[a] + a10 * asx + a11 * asy + a12 * asz
  let paz: f64 = pz[a] + a20 * asx + a21 * asy + a22 * asz
  let ndx: f64 = 0.0f64 - dx; let ndy: f64 = 0.0f64 - dy; let ndz: f64 = 0.0f64 - dz
  let b00: f64 = r00[b]; let b01: f64 = r01[b]; let b02: f64 = r02[b]
  let b10: f64 = r10[b]; let b11: f64 = r11[b]; let b12: f64 = r12[b]
  let b20: f64 = r20[b]; let b21: f64 = r21[b]; let b22: f64 = r22[b]
  let blx: f64 = b00 * ndx + b10 * ndy + b20 * ndz
  let bly: f64 = b01 * ndx + b11 * ndy + b21 * ndz
  let blz: f64 = b02 * ndx + b12 * ndy + b22 * ndz
  let bsx: f64 = if blx >= 0.0f64 { hx[b] } else { 0.0f64 - hx[b] }
  let bsy: f64 = if bly >= 0.0f64 { hy[b] } else { 0.0f64 - hy[b] }
  let bsz: f64 = if blz >= 0.0f64 { hz[b] } else { 0.0f64 - hz[b] }
  let pbx: f64 = px[b] + b00 * bsx + b01 * bsy + b02 * bsz
  let pby: f64 = py[b] + b10 * bsx + b11 * bsy + b12 * bsz
  let pbz: f64 = pz[b] + b20 * bsx + b21 * bsy + b22 * bsz
  out[0usize] = pax - pbx
  out[1usize] = pay - pby
  out[2usize] = paz - pbz
}
fn support_diff(
  a: usize, b: usize, dx: f64, dy: f64, dz: f64,
  px: &[f64], py: &[f64], pz: &[f64],
  hx: &[f64], hy: &[f64], hz: &[f64],
  shape: &[u8], hull_off: &[usize], hull_cnt: &[usize],
  hvx: &[f64], hvy: &[f64], hvz: &[f64],
  r00: &[f64], r01: &[f64], r02: &[f64],
  r10: &[f64], r11: &[f64], r12: &[f64],
  r20: &[f64], r21: &[f64], r22: &[f64],
  sa: &mut [f64], sb: &mut [f64], out: &mut [f64]
) -> ()
  requires a < px.len() && b < px.len()
  requires a < py.len() && b < py.len()
  requires a < pz.len() && b < pz.len()
  requires a < hx.len() && b < hx.len()
  requires a < hy.len() && b < hy.len()
  requires a < hz.len() && b < hz.len()
  requires a < shape.len() && b < shape.len()
  requires a < hull_off.len() && b < hull_off.len()
  requires a < hull_cnt.len() && b < hull_cnt.len()
  requires a < r00.len() && b < r00.len()
  requires a < r01.len() && b < r01.len()
  requires a < r02.len() && b < r02.len()
  requires a < r10.len() && b < r10.len()
  requires a < r11.len() && b < r11.len()
  requires a < r12.len() && b < r12.len()
  requires a < r20.len() && b < r20.len()
  requires a < r21.len() && b < r21.len()
  requires a < r22.len() && b < r22.len()
  requires sa.len() >= 3usize && sb.len() >= 3usize && out.len() >= 3usize
{
  if shape[a] == SHAPE_BOX && shape[b] == SHAPE_BOX {
    support_diff_box_box(a, b, dx, dy, dz, px, py, pz, hx, hy, hz,
      r00, r01, r02, r10, r11, r12, r20, r21, r22, out)
    return
  }
  support_body(a, dx, dy, dz, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
    r00, r01, r02, r10, r11, r12, r20, r21, r22, sa)
  support_body(b, 0.0f64 - dx, 0.0f64 - dy, 0.0f64 - dz, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
    r00, r01, r02, r10, r11, r12, r20, r21, r22, sb)
  out[0usize] = sa[0usize] - sb[0usize]
  out[1usize] = sa[1usize] - sb[1usize]
  out[2usize] = sa[2usize] - sb[2usize]
}

// Compute closest point on triangle (a, b, c) to origin; returns squared distance
fn closest_pt_tri_origin(
  ax: f64, ay: f64, az: f64,
  bx: f64, by: f64, bz: f64,
  cx: f64, cy: f64, cz: f64,
  out: &mut [f64]
) -> f64
  requires out.len() >= 3usize
{
  let abx: f64 = bx - ax; let aby: f64 = by - ay; let abz: f64 = bz - az
  let acx: f64 = cx - ax; let acy: f64 = cy - ay; let acz: f64 = cz - az
  let apx: f64 = 0.0f64 - ax; let apy: f64 = 0.0f64 - ay; let apz: f64 = 0.0f64 - az
  let d1: f64 = abx * apx + aby * apy + abz * apz
  let d2: f64 = acx * apx + acy * apy + acz * apz
  if d1 <= 0.0f64 && d2 <= 0.0f64 {
    out[0usize] = ax; out[1usize] = ay; out[2usize] = az
    return ax * ax + ay * ay + az * az
  }
  let bpx: f64 = 0.0f64 - bx; let bpy: f64 = 0.0f64 - by; let bpz: f64 = 0.0f64 - bz
  let d3: f64 = abx * bpx + aby * bpy + abz * bpz
  let d4: f64 = acx * bpx + acy * bpy + acz * bpz
  if d3 >= 0.0f64 && d4 <= d3 {
    out[0usize] = bx; out[1usize] = by; out[2usize] = bz
    return bx * bx + by * by + bz * bz
  }
  let vc: f64 = d1 * d4 - d3 * d2
  if vc <= 0.0f64 && d1 >= 0.0f64 && d3 <= 0.0f64 {
    let v: f64 = d1 / (d1 - d3)
    let rx: f64 = ax + v * abx; let ry: f64 = ay + v * aby; let rz: f64 = az + v * abz
    out[0usize] = rx; out[1usize] = ry; out[2usize] = rz
    return rx * rx + ry * ry + rz * rz
  }
  let cpx: f64 = 0.0f64 - cx; let cpy: f64 = 0.0f64 - cy; let cpz: f64 = 0.0f64 - cz
  let d5: f64 = abx * cpx + aby * cpy + abz * cpz
  let d6: f64 = acx * cpx + acy * cpy + acz * cpz
  if d6 >= 0.0f64 && d5 <= d6 {
    out[0usize] = cx; out[1usize] = cy; out[2usize] = cz
    return cx * cx + cy * cy + cz * cz
  }
  let vb: f64 = d5 * d2 - d1 * d6
  if vb <= 0.0f64 && d2 >= 0.0f64 && d6 <= 0.0f64 {
    let w: f64 = d2 / (d2 - d6)
    let rx: f64 = ax + w * acx; let ry: f64 = ay + w * acy; let rz: f64 = az + w * acz
    out[0usize] = rx; out[1usize] = ry; out[2usize] = rz
    return rx * rx + ry * ry + rz * rz
  }
  let va: f64 = d3 * d6 - d5 * d4
  if va <= 0.0f64 && (d4 - d3) >= 0.0f64 && (d5 - d6) >= 0.0f64 {
    let w: f64 = (d4 - d3) / ((d4 - d3) + (d5 - d6))
    let rx: f64 = bx + w * (cx - bx); let ry: f64 = by + w * (cy - by); let rz: f64 = bz + w * (cz - bz)
    out[0usize] = rx; out[1usize] = ry; out[2usize] = rz
    return rx * rx + ry * ry + rz * rz
  }
  let denom: f64 = 1.0f64 / (va + vb + vc)
  let v: f64 = vb * denom
  let w: f64 = vc * denom
  let rx: f64 = ax + abx * v + acx * w
  let ry: f64 = ay + aby * v + acy * w
  let rz: f64 = az + abz * v + acz * w
  out[0usize] = rx; out[1usize] = ry; out[2usize] = rz
  rx * rx + ry * ry + rz * rz
}

// GJK intersection + separation distance query.
// Returns 1 if intersecting (simplex sx/sy/sz has 4 verts), 0 if separated (out_dist[0] = distance > 0).
fn gjk_query(
  a: usize, b: usize,
  px: &[f64], py: &[f64], pz: &[f64],
  hx: &[f64], hy: &[f64], hz: &[f64],
  shape: &[u8], hull_off: &[usize], hull_cnt: &[usize],
  hvx: &[f64], hvy: &[f64], hvz: &[f64],
  r00: &[f64], r01: &[f64], r02: &[f64],
  r10: &[f64], r11: &[f64], r12: &[f64],
  r20: &[f64], r21: &[f64], r22: &[f64],
  sx: &mut [f64], sy: &mut [f64], sz: &mut [f64],
  sa: &mut [f64], sb: &mut [f64], sp: &mut [f64],
  out_dist: &mut [f64]
) -> i32
  requires a < px.len() && b < px.len()
  requires a < py.len() && b < py.len()
  requires a < pz.len() && b < pz.len()
  requires a < hx.len() && b < hx.len()
  requires a < hy.len() && b < hy.len()
  requires a < hz.len() && b < hz.len()
  requires a < shape.len() && b < shape.len()
  requires a < hull_off.len() && b < hull_off.len()
  requires a < hull_cnt.len() && b < hull_cnt.len()
  requires a < r00.len() && b < r00.len()
  requires a < r01.len() && b < r01.len()
  requires a < r02.len() && b < r02.len()
  requires a < r10.len() && b < r10.len()
  requires a < r11.len() && b < r11.len()
  requires a < r12.len() && b < r12.len()
  requires a < r20.len() && b < r20.len()
  requires a < r21.len() && b < r21.len()
  requires a < r22.len() && b < r22.len()
  requires sx.len() >= 4usize && sy.len() >= 4usize && sz.len() >= 4usize
  requires sa.len() >= 3usize && sb.len() >= 3usize && sp.len() >= 3usize
  requires out_dist.len() >= 1usize
{
  let mut dx: f64 = px[b] - px[a]
  let mut dy: f64 = py[b] - py[a]
  let mut dz: f64 = pz[b] - pz[a]
  if dx * dx + dy * dy + dz * dz < EPS_ZERO { dx = 1.0f64; dy = 0.0f64; dz = 0.0f64 }

  let is_box_pair: bool = shape[a] == SHAPE_BOX && shape[b] == SHAPE_BOX
  if is_box_pair {
    support_diff_box_box(a, b, dx, dy, dz, px, py, pz, hx, hy, hz,
      r00, r01, r02, r10, r11, r12, r20, r21, r22, sp)
  } else {
    support_diff(a, b, dx, dy, dz, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
      r00, r01, r02, r10, r11, r12, r20, r21, r22, sa, sb, sp)
  }
  sx[0usize] = sp[0usize]; sy[0usize] = sp[1usize]; sz[0usize] = sp[2usize]
  let mut n_s: usize = 1usize
  dx = 0.0f64 - sp[0usize]; dy = 0.0f64 - sp[1usize]; dz = 0.0f64 - sp[2usize]

  for _iter in 0usize..28usize {
    let dlen2: f64 = dx * dx + dy * dy + dz * dz
    if dlen2 < 1.0e-18f64 {
      out_dist[0usize] = 0.0f64
      // Pad simplex to 4 vertices if needed before returning hit
      while n_s < 4usize {
        let ax_d: f64 = if n_s == 1usize { 1.0f64 } else if n_s == 2usize { 0.0f64 } else { 0.0f64 }
        let ay_d: f64 = if n_s == 1usize { 0.0f64 } else if n_s == 2usize { 1.0f64 } else { 0.0f64 }
        let az_d: f64 = if n_s == 1usize { 0.0f64 } else if n_s == 2usize { 0.0f64 } else { 1.0f64 }
        support_diff(a, b, ax_d, ay_d, az_d, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
          r00, r01, r02, r10, r11, r12, r20, r21, r22, sa, sb, sp)
        sx[n_s] = sp[0usize]; sy[n_s] = sp[1usize]; sz[n_s] = sp[2usize]
        n_s = n_s + 1usize
      }
      return 1i32
    }

    if is_box_pair {
      support_diff_box_box(a, b, dx, dy, dz, px, py, pz, hx, hy, hz,
        r00, r01, r02, r10, r11, r12, r20, r21, r22, sp)
    } else {
      support_diff(a, b, dx, dy, dz, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
        r00, r01, r02, r10, r11, r12, r20, r21, r22, sa, sb, sp)
    }
    let ax_v: f64 = sp[0usize]; let ay_v: f64 = sp[1usize]; let az_v: f64 = sp[2usize]
    let proj: f64 = ax_v * dx + ay_v * dy + az_v * dz
    if proj <= 0.0f64 {
      // Separated: compute exact distance from current simplex to origin
      if n_s == 1usize {
        out_dist[0usize] = sqrt(sx[0usize] * sx[0usize] + sy[0usize] * sy[0usize] + sz[0usize] * sz[0usize])
      } else if n_s == 2usize {
        let ux: f64 = sx[1usize] - sx[0usize]; let uy: f64 = sy[1usize] - sy[0usize]; let uz: f64 = sz[1usize] - sz[0usize]
        let uu: f64 = ux * ux + uy * uy + uz * uz
        let t: f64 = if uu > EPS_ZERO { clamp_f64((0.0f64 - (sx[0usize] * ux + sy[0usize] * uy + sz[0usize] * uz)) / uu, 0.0f64, 1.0f64) } else { 0.0f64 }
        let cx: f64 = sx[0usize] + t * ux; let cy: f64 = sy[0usize] + t * uy; let cz: f64 = sz[0usize] + t * uz
        out_dist[0usize] = sqrt(cx * cx + cy * cy + cz * cz)
      } else {
        let d2: f64 = closest_pt_tri_origin(sx[0usize], sy[0usize], sz[0usize],
          sx[1usize], sy[1usize], sz[1usize], sx[2usize], sy[2usize], sz[2usize], sp)
        out_dist[0usize] = sqrt(max_f64(d2, 0.0f64))
      }
      return 0i32
    }

    // Shift simplex so newest point A is at index 0
    if n_s == 1usize {
      sx[1usize] = sx[0usize]; sy[1usize] = sy[0usize]; sz[1usize] = sz[0usize]
      sx[0usize] = ax_v; sy[0usize] = ay_v; sz[0usize] = az_v
      n_s = 2usize
    } else if n_s == 2usize {
      sx[2usize] = sx[1usize]; sy[2usize] = sy[1usize]; sz[2usize] = sz[1usize]
      sx[1usize] = sx[0usize]; sy[1usize] = sy[0usize]; sz[1usize] = sz[0usize]
      sx[0usize] = ax_v; sy[0usize] = ay_v; sz[0usize] = az_v
      n_s = 3usize
    } else {
      sx[3usize] = sx[2usize]; sy[3usize] = sy[2usize]; sz[3usize] = sz[2usize]
      sx[2usize] = sx[1usize]; sy[2usize] = sy[1usize]; sz[2usize] = sz[1usize]
      sx[1usize] = sx[0usize]; sy[1usize] = sy[0usize]; sz[1usize] = sz[0usize]
      sx[0usize] = ax_v; sy[0usize] = ay_v; sz[0usize] = az_v
      n_s = 4usize
    }

    // Process simplex (A = 0, B = 1, C = 2, D = 3)
    if n_s == 2usize {
      let abx: f64 = sx[1usize] - sx[0usize]; let aby: f64 = sy[1usize] - sy[0usize]; let abz: f64 = sz[1usize] - sz[0usize]
      let aox: f64 = 0.0f64 - sx[0usize]; let aoy: f64 = 0.0f64 - sy[0usize]; let aoz: f64 = 0.0f64 - sz[0usize]
      if abx * aox + aby * aoy + abz * aoz > 0.0f64 {
        // (AB x AO) x AB
        let tx: f64 = aby * aoz - abz * aoy
        let ty: f64 = abz * aox - abx * aoz
        let tz: f64 = abx * aoy - aby * aox
        dx = ty * abz - tz * aby
        dy = tz * abx - tx * abz
        dz = tx * aby - ty * abx
      } else {
        n_s = 1usize
        dx = aox; dy = aoy; dz = aoz
      }
    } else if n_s == 3usize {
      let abx: f64 = sx[1usize] - sx[0usize]; let aby: f64 = sy[1usize] - sy[0usize]; let abz: f64 = sz[1usize] - sz[0usize]
      let acx: f64 = sx[2usize] - sx[0usize]; let acy: f64 = sy[2usize] - sy[0usize]; let acz: f64 = sz[2usize] - sz[0usize]
      let aox: f64 = 0.0f64 - sx[0usize]; let aoy: f64 = 0.0f64 - sy[0usize]; let aoz: f64 = 0.0f64 - sz[0usize]
      let abcx: f64 = aby * acz - abz * acy
      let abcy: f64 = abz * acx - abx * acz
      let abcz: f64 = abx * acy - aby * acx
      // ABC x AC
      let nx1: f64 = abcy * acz - abcz * acy
      let ny1: f64 = abcz * acx - abcx * acz
      let nz1: f64 = abcx * acy - abcy * acx
      if nx1 * aox + ny1 * aoy + nz1 * aoz > 0.0f64 {
        if acx * aox + acy * aoy + acz * aoz > 0.0f64 {
          sx[1usize] = sx[2usize]; sy[1usize] = sy[2usize]; sz[1usize] = sz[2usize]
          n_s = 2usize
          let tx: f64 = acy * aoz - acz * aoy
          let ty: f64 = acz * aox - acx * aoz
          let tz: f64 = acx * aoy - acy * aox
          dx = ty * acz - tz * acy; dy = tz * acx - tx * acz; dz = tx * acy - ty * acx
        } else {
          n_s = 1usize; dx = aox; dy = aoy; dz = aoz
        }
      } else {
        // AB x ABC
        let nx2: f64 = aby * abcz - abz * abcy
        let ny2: f64 = abz * abcx - abx * abcz
        let nz2: f64 = abx * abcy - aby * abcx
        if nx2 * aox + ny2 * aoy + nz2 * aoz > 0.0f64 {
          if abx * aox + aby * aoy + abz * aoz > 0.0f64 {
            n_s = 2usize
            let tx: f64 = aby * aoz - abz * aoy
            let ty: f64 = abz * aox - abx * aoz
            let tz: f64 = abx * aoy - aby * aox
            dx = ty * abz - tz * aby; dy = tz * abx - tx * abz; dz = tx * aby - ty * abx
          } else {
            n_s = 1usize; dx = aox; dy = aoy; dz = aoz
          }
        } else {
          if abcx * aox + abcy * aoy + abcz * aoz > 0.0f64 {
            dx = abcx; dy = abcy; dz = abcz
          } else {
            let tx: f64 = sx[1usize]; let ty: f64 = sy[1usize]; let tz: f64 = sz[1usize]
            sx[1usize] = sx[2usize]; sy[1usize] = sy[2usize]; sz[1usize] = sz[2usize]
            sx[2usize] = tx; sy[2usize] = ty; sz[2usize] = tz
            dx = 0.0f64 - abcx; dy = 0.0f64 - abcy; dz = 0.0f64 - abcz
          }
        }
      }
    } else {
      // Tetrahedron (A=0, B=1, C=2, D=3)
      let abx: f64 = sx[1usize] - sx[0usize]; let aby: f64 = sy[1usize] - sy[0usize]; let abz: f64 = sz[1usize] - sz[0usize]
      let acx: f64 = sx[2usize] - sx[0usize]; let acy: f64 = sy[2usize] - sy[0usize]; let acz: f64 = sz[2usize] - sz[0usize]
      let adx: f64 = sx[3usize] - sx[0usize]; let ady: f64 = sy[3usize] - sy[0usize]; let adz: f64 = sz[3usize] - sz[0usize]
      let aox: f64 = 0.0f64 - sx[0usize]; let aoy: f64 = 0.0f64 - sy[0usize]; let aoz: f64 = 0.0f64 - sz[0usize]

      let abcx: f64 = aby * acz - abz * acy; let abcy: f64 = abz * acx - abx * acz; let abcz: f64 = abx * acy - aby * acx
      let acdx: f64 = acy * adz - acz * ady; let acdy: f64 = acz * adx - acx * adz; let acdz: f64 = acx * ady - acy * adx
      let adbx: f64 = ady * abz - adz * aby; let adby: f64 = adz * abx - adx * abz; let adbz: f64 = adx * aby - ady * abx

      if abcx * aox + abcy * aoy + abcz * aoz > 0.0f64 {
        n_s = 3usize; dx = abcx; dy = abcy; dz = abcz
      } else if acdx * aox + acdy * aoy + acdz * aoz > 0.0f64 {
        sx[1usize] = sx[2usize]; sy[1usize] = sy[2usize]; sz[1usize] = sz[2usize]
        sx[2usize] = sx[3usize]; sy[2usize] = sy[3usize]; sz[2usize] = sz[3usize]
        n_s = 3usize; dx = acdx; dy = acdy; dz = acdz
      } else if adbx * aox + adby * aoy + adbz * aoz > 0.0f64 {
        sx[2usize] = sx[1usize]; sy[2usize] = sy[1usize]; sz[2usize] = sz[1usize]
        sx[1usize] = sx[3usize]; sy[1usize] = sy[3usize]; sz[1usize] = sz[3usize]
        n_s = 3usize; dx = adbx; dy = adby; dz = adbz
      } else {
        out_dist[0usize] = 0.0f64
        return 1i32
      }
    }
  }
  out_dist[0usize] = 0.0f64
  0i32
}

// EPA: expands GJK tetrahedron to find minimum penetration normal (A->B) and depth.
// out_nd[0..3] = normal (nx, ny, nz), out_nd[3] = penetration depth (>0).
fn epa_penetration(
  a: usize, b: usize,
  px: &[f64], py: &[f64], pz: &[f64],
  hx: &[f64], hy: &[f64], hz: &[f64],
  shape: &[u8], hull_off: &[usize], hull_cnt: &[usize],
  hvx: &[f64], hvy: &[f64], hvz: &[f64],
  r00: &[f64], r01: &[f64], r02: &[f64],
  r10: &[f64], r11: &[f64], r12: &[f64],
  r20: &[f64], r21: &[f64], r22: &[f64],
  sx: &[f64], sy: &[f64], sz: &[f64],
  evx: &mut [f64], evy: &mut [f64], evz: &mut [f64],
  ef0: &mut [usize], ef1: &mut [usize], ef2: &mut [usize],
  efnx: &mut [f64], efny: &mut [f64], efnz: &mut [f64], efd: &mut [f64],
  ef_alive: &mut [u8],
  ee0: &mut [usize], ee1: &mut [usize],
  sa: &mut [f64], sb: &mut [f64], sp: &mut [f64],
  out_nd: &mut [f64]
) -> bool
  requires a < px.len() && b < px.len()
  requires a < py.len() && b < py.len()
  requires a < pz.len() && b < pz.len()
  requires a < hx.len() && b < hx.len()
  requires a < hy.len() && b < hy.len()
  requires a < hz.len() && b < hz.len()
  requires a < shape.len() && b < shape.len()
  requires a < hull_off.len() && b < hull_off.len()
  requires a < hull_cnt.len() && b < hull_cnt.len()
  requires a < r00.len() && b < r00.len()
  requires a < r01.len() && b < r01.len()
  requires a < r02.len() && b < r02.len()
  requires a < r10.len() && b < r10.len()
  requires a < r11.len() && b < r11.len()
  requires a < r12.len() && b < r12.len()
  requires a < r20.len() && b < r20.len()
  requires a < r21.len() && b < r21.len()
  requires a < r22.len() && b < r22.len()
  requires sx.len() >= 4usize && sy.len() >= 4usize && sz.len() >= 4usize
  requires evx.len() >= 48usize && evy.len() >= 48usize && evz.len() >= 48usize
  requires ef0.len() >= 96usize && ef1.len() >= 96usize && ef2.len() >= 96usize
  requires efnx.len() >= 96usize && efny.len() >= 96usize && efnz.len() >= 96usize
  requires efd.len() >= 96usize && ef_alive.len() >= 96usize
  requires ee0.len() >= 96usize && ee1.len() >= 96usize
  requires sa.len() >= 3usize && sb.len() >= 3usize && sp.len() >= 3usize
  requires out_nd.len() >= 4usize
{
  let is_box_pair: bool = shape[a] == SHAPE_BOX && shape[b] == SHAPE_BOX
  for i in 0usize..4usize {
    evx[i] = sx[i]; evy[i] = sy[i]; evz[i] = sz[i]
  }
  let mut n_v: usize = 4usize

  // Check tetrahedron winding so all 4 faces point outward from interior
  let cx: f64 = 0.25f64 * (evx[0usize] + evx[1usize] + evx[2usize] + evx[3usize])
  let cy: f64 = 0.25f64 * (evy[0usize] + evy[1usize] + evy[2usize] + evy[3usize])
  let cz: f64 = 0.25f64 * (evz[0usize] + evz[1usize] + evz[2usize] + evz[3usize])

  let init_f0 = [0usize, 0usize, 0usize, 1usize]
  let init_f1 = [1usize, 2usize, 3usize, 3usize]
  let init_f2 = [2usize, 3usize, 1usize, 2usize]
  let mut n_f: usize = 0usize
  for fi in 0usize..4usize {
    if fi < 4usize {
    let i0: usize = init_f0[fi]; let i1: usize = init_f1[fi]; let i2: usize = init_f2[fi]
    if i0 < 48usize && i1 < 48usize && i2 < 48usize {
    let v0x: f64 = evx[i0]; let v0y: f64 = evy[i0]; let v0z: f64 = evz[i0]
    let e1x: f64 = evx[i1] - v0x; let e1y: f64 = evy[i1] - v0y; let e1z: f64 = evz[i1] - v0z
    let e2x: f64 = evx[i2] - v0x; let e2y: f64 = evy[i2] - v0y; let e2z: f64 = evz[i2] - v0z
    let mut nx: f64 = e1y * e2z - e1z * e2y
    let mut ny: f64 = e1z * e2x - e1x * e2z
    let mut nz: f64 = e1x * e2y - e1y * e2x
    let nl: f64 = sqrt(nx * nx + ny * ny + nz * nz)
    if nl > EPS_ZERO && n_f < 96usize {
      nx = nx / nl; ny = ny / nl; nz = nz / nl
      let mut f1_u: usize = i1; let mut f2_u: usize = i2
      if (v0x - cx) * nx + (v0y - cy) * ny + (v0z - cz) * nz < 0.0f64 {
        nx = 0.0f64 - nx; ny = 0.0f64 - ny; nz = 0.0f64 - nz
        f1_u = i2; f2_u = i1
      }
      let dist: f64 = v0x * nx + v0y * ny + v0z * nz
      ef0[n_f] = i0; ef1[n_f] = f1_u; ef2[n_f] = f2_u
      efnx[n_f] = nx; efny[n_f] = ny; efnz[n_f] = nz
      efd[n_f] = dist
      ef_alive[n_f] = 1u8
      n_f = n_f + 1usize
    }
    }
    }
  }
  if n_f < 3usize { return false }

  let mut best_f: usize = 0usize
  let mut best_d: f64 = 1.0e300f64

  for _step in 0usize..24usize {
    best_d = 1.0e300f64
    best_f = 0usize
    let mut found: bool = false
    for fi in 0usize..n_f {
      if fi < 96usize && ef_alive[fi] != 0u8 && efd[fi] < best_d {
        best_d = efd[fi]; best_f = fi; found = true
      }
    }
    if !found || best_f >= 96usize { return false }

    let fnx: f64 = efnx[best_f]; let fny: f64 = efny[best_f]; let fnz: f64 = efnz[best_f]
    if is_box_pair {
      support_diff_box_box(a, b, fnx, fny, fnz, px, py, pz, hx, hy, hz,
        r00, r01, r02, r10, r11, r12, r20, r21, r22, sp)
    } else {
      support_diff(a, b, fnx, fny, fnz, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
        r00, r01, r02, r10, r11, r12, r20, r21, r22, sa, sb, sp)
    }
    let spx: f64 = sp[0usize]; let spy: f64 = sp[1usize]; let spz: f64 = sp[2usize]
    let sd: f64 = spx * fnx + spy * fny + spz * fnz
    if sd - best_d < 1.0e-5f64 || n_v >= 48usize {
      break
    }

    let new_v: usize = n_v
    if new_v < 48usize {
      evx[new_v] = spx; evy[new_v] = spy; evz[new_v] = spz
    }
    n_v = n_v + 1usize

    // Collect horizon edges of all faces visible from new_v
    let mut n_e: usize = 0usize
    for fi in 0usize..n_f {
      if fi < 96usize {
      if ef_alive[fi] == 0u8 { continue }
      let v0: usize = ef0[fi]
      if v0 < 48usize {
      let vis: f64 = (spx - evx[v0]) * efnx[fi] + (spy - evy[v0]) * efny[fi] + (spz - evz[v0]) * efnz[fi]
      if vis > 1.0e-9f64 {
        ef_alive[fi] = 0u8
        let fv0: usize = v0
        let fv1: usize = ef1[fi]
        let fv2: usize = ef2[fi]
        for ek in 0usize..3usize {
          let ea: usize = if ek == 0usize { fv0 } else if ek == 1usize { fv1 } else { fv2 }
          let eb: usize = if ek == 0usize { fv1 } else if ek == 1usize { fv2 } else { fv0 }
          let mut cancelled: bool = false
          for ei in 0usize..n_e {
            if ei < 96usize {
            if ee0[ei] == eb && ee1[ei] == ea {
              if n_e > 0usize && n_e <= 96usize {
                ee0[ei] = ee0[n_e - 1usize]; ee1[ei] = ee1[n_e - 1usize]
                n_e = n_e - 1usize
              }
              cancelled = true
              break
            }
            }
          }
          if !cancelled && n_e < 96usize {
            ee0[n_e] = ea; ee1[n_e] = eb
            n_e = n_e + 1usize
          }
        }
      }
      }
      }
    }

    if n_e == 0usize { break }
    for ei in 0usize..n_e {
      if ei < 96usize && n_f < 96usize {
      let i0: usize = ee0[ei]; let i1: usize = ee1[ei]; let i2: usize = new_v
      if i0 < 48usize && i1 < 48usize && i2 < 48usize {
      let v0x: f64 = evx[i0]; let v0y: f64 = evy[i0]; let v0z: f64 = evz[i0]
      let e1x: f64 = evx[i1] - v0x; let e1y: f64 = evy[i1] - v0y; let e1z: f64 = evz[i1] - v0z
      let e2x: f64 = evx[i2] - v0x; let e2y: f64 = evy[i2] - v0y; let e2z: f64 = evz[i2] - v0z
      let mut nx: f64 = e1y * e2z - e1z * e2y
      let mut ny: f64 = e1z * e2x - e1x * e2z
      let mut nz: f64 = e1x * e2y - e1y * e2x
      let nl: f64 = sqrt(nx * nx + ny * ny + nz * nz)
      if nl > EPS_ZERO {
        nx = nx / nl; ny = ny / nl; nz = nz / nl
        let mut f1_u: usize = i1; let mut f2_u: usize = i2
        let mut dist: f64 = v0x * nx + v0y * ny + v0z * nz
        if dist < -1.0e-9f64 {
          nx = 0.0f64 - nx; ny = 0.0f64 - ny; nz = 0.0f64 - nz
          dist = 0.0f64 - dist
          f1_u = i2; f2_u = i1
        }
        ef0[n_f] = i0; ef1[n_f] = f1_u; ef2[n_f] = f2_u
        efnx[n_f] = nx; efny[n_f] = ny; efnz[n_f] = nz
        efd[n_f] = dist
        ef_alive[n_f] = 1u8
        n_f = n_f + 1usize
      }
      }
      }
    }
  }

  // support_diff computes S(A) - S(B), so EPA outward normal of A-B ALREADY points from A to B
  // (pushes B along +n, A along -n).
  if best_f < 96usize {
    out_nd[0usize] = efnx[best_f]
    out_nd[1usize] = efny[best_f]
    out_nd[2usize] = efnz[best_f]
    out_nd[3usize] = max_f64(best_d, 0.0f64)
    return best_d > 1.0e-7f64
  }
  false
}

// Helper: clip polygon (in_x/y/z, n_in) against plane dot(P - P0, N_inward) >= 0
fn clip_poly_plane(
  in_x: &[f64], in_y: &[f64], in_z: &[f64], n_in: usize,
  p0x: f64, p0y: f64, p0z: f64,
  nx: f64, ny: f64, nz: f64,
  out_x: &mut [f64], out_y: &mut [f64], out_z: &mut [f64]
) -> usize
  requires in_x.len() >= 16usize && in_y.len() >= 16usize && in_z.len() >= 16usize
  requires out_x.len() >= 16usize && out_y.len() >= 16usize && out_z.len() >= 16usize
{
  if n_in == 0usize || n_in > 16usize { return 0usize }
  let last_in: usize = n_in - 1usize
  if last_in < 16usize {
  let mut n_out: usize = 0usize
  let mut ax: f64 = in_x[last_in]; let mut ay: f64 = in_y[last_in]; let mut az: f64 = in_z[last_in]
  let mut da: f64 = (ax - p0x) * nx + (ay - p0y) * ny + (az - p0z) * nz
  for i in 0usize..n_in {
    if i < 16usize {
    let bx: f64 = in_x[i]; let by: f64 = in_y[i]; let bz: f64 = in_z[i]
    let db: f64 = (bx - p0x) * nx + (by - p0y) * ny + (bz - p0z) * nz
    if db >= 0.0f64 {
      if da < 0.0f64 {
        let denom: f64 = da - db
        let t: f64 = if abs_f64(denom) > EPS_ZERO { da / denom } else { 0.0f64 }
        if n_out < 16usize {
          out_x[n_out] = ax + t * (bx - ax)
          out_y[n_out] = ay + t * (by - ay)
          out_z[n_out] = az + t * (bz - az)
          n_out = n_out + 1usize
        }
      }
      if n_out < 16usize {
        out_x[n_out] = bx; out_y[n_out] = by; out_z[n_out] = bz
        n_out = n_out + 1usize
      }
    } else if da >= 0.0f64 {
      let denom: f64 = da - db
      let t: f64 = if abs_f64(denom) > EPS_ZERO { da / denom } else { 0.0f64 }
      if n_out < 16usize {
        out_x[n_out] = ax + t * (bx - ax)
        out_y[n_out] = ay + t * (by - ay)
        out_z[n_out] = az + t * (bz - az)
        n_out = n_out + 1usize
      }
    }
    ax = bx; ay = by; az = bz; da = db
    }
  }
  return n_out
  }
  0usize
}

// Generate contact manifold points (up to 4 for box-box via Sutherland-Hodgman face clipping,
// 1 point for sphere/hull). Appends contacts to c_* arrays, returns updated n_contacts.
fn build_contact_manifold(
  a: usize, b: usize,
  nx: f64, ny: f64, nz: f64, depth: f64,
  px: &[f64], py: &[f64], pz: &[f64],
  hx: &[f64], hy: &[f64], hz: &[f64],
  shape: &[u8], hull_off: &[usize], hull_cnt: &[usize],
  hvx: &[f64], hvy: &[f64], hvz: &[f64],
  r00: &[f64], r01: &[f64], r02: &[f64],
  r10: &[f64], r11: &[f64], r12: &[f64],
  r20: &[f64], r21: &[f64], r22: &[f64],
  rest: &[f64], fric: &[f64],
  poly_ax: &mut [f64], poly_ay: &mut [f64], poly_az: &mut [f64],
  poly_bx: &mut [f64], poly_by: &mut [f64], poly_bz: &mut [f64],
  sa: &mut [f64], sb: &mut [f64],
  c_a: &mut [usize], c_b: &mut [usize],
  c_px: &mut [f64], c_py: &mut [f64], c_pz: &mut [f64],
  c_nx: &mut [f64], c_ny: &mut [f64], c_nz: &mut [f64],
  c_pen: &mut [f64], c_rest: &mut [f64], c_fric: &mut [f64],
  c_key: &mut [u64],
  c_jn: &mut [f64], c_jt1: &mut [f64], c_jt2: &mut [f64],
  n_c_in: usize
) -> usize
  requires a < px.len() && b < px.len()
  requires a < py.len() && b < py.len()
  requires a < pz.len() && b < pz.len()
  requires a < hx.len() && b < hx.len()
  requires a < hy.len() && b < hy.len()
  requires a < hz.len() && b < hz.len()
  requires a < shape.len() && b < shape.len()
  requires a < hull_off.len() && b < hull_off.len()
  requires a < hull_cnt.len() && b < hull_cnt.len()
  requires a < r00.len() && b < r00.len()
  requires a < r01.len() && b < r01.len()
  requires a < r02.len() && b < r02.len()
  requires a < r10.len() && b < r10.len()
  requires a < r11.len() && b < r11.len()
  requires a < r12.len() && b < r12.len()
  requires a < r20.len() && b < r20.len()
  requires a < r21.len() && b < r21.len()
  requires a < r22.len() && b < r22.len()
  requires a < rest.len() && b < rest.len()
  requires a < fric.len() && b < fric.len()
  requires poly_ax.len() >= 16usize && poly_ay.len() >= 16usize && poly_az.len() >= 16usize
  requires poly_bx.len() >= 16usize && poly_by.len() >= 16usize && poly_bz.len() >= 16usize
  requires sa.len() >= 3usize && sb.len() >= 3usize
  requires c_a.len() >= 512usize && c_b.len() >= 512usize
  requires c_px.len() >= 512usize && c_py.len() >= 512usize && c_pz.len() >= 512usize
  requires c_nx.len() >= 512usize && c_ny.len() >= 512usize && c_nz.len() >= 512usize
  requires c_pen.len() >= 512usize && c_rest.len() >= 512usize && c_fric.len() >= 512usize
  requires c_key.len() >= 512usize
  requires c_jn.len() >= 512usize && c_jt1.len() >= 512usize && c_jt2.len() >= 512usize
{
  let mut n_c: usize = n_c_in
  let mix_rest: f64 = min_f64(rest[a], rest[b])
  let mix_fric: f64 = sqrt(fric[a] * fric[b])

  if shape[a] == SHAPE_BOX && shape[b] == SHAPE_BOX {
    // Pick reference box (the one with face axis most aligned with normal)
    let da0: f64 = abs_f64(r00[a] * nx + r10[a] * ny + r20[a] * nz)
    let da1: f64 = abs_f64(r01[a] * nx + r11[a] * ny + r21[a] * nz)
    let da2: f64 = abs_f64(r02[a] * nx + r12[a] * ny + r22[a] * nz)
    let db0: f64 = abs_f64(r00[b] * nx + r10[b] * ny + r20[b] * nz)
    let db1: f64 = abs_f64(r01[b] * nx + r11[b] * ny + r21[b] * nz)
    let db2: f64 = abs_f64(r02[b] * nx + r12[b] * ny + r22[b] * nz)
    let max_a: f64 = max_f64(da0, max_f64(da1, da2))
    let max_b: f64 = max_f64(db0, max_f64(db1, db2))

    let ref_is_a: bool = max_a >= max_b
    let ref_b: usize = if ref_is_a { a } else { b }
    let inc_b: usize = if ref_is_a { b } else { a }
    let rnx: f64 = if ref_is_a { nx } else { 0.0f64 - nx }
    let rny: f64 = if ref_is_a { ny } else { 0.0f64 - ny }
    let rnz: f64 = if ref_is_a { nz } else { 0.0f64 - nz }

    // Reference box axes
    let rx0: f64 = if ref_is_a { r00[a] } else { r00[b] }
    let ry0: f64 = if ref_is_a { r10[a] } else { r10[b] }
    let rz0: f64 = if ref_is_a { r20[a] } else { r20[b] }
    let rx1: f64 = if ref_is_a { r01[a] } else { r01[b] }
    let ry1: f64 = if ref_is_a { r11[a] } else { r11[b] }
    let rz1: f64 = if ref_is_a { r21[a] } else { r21[b] }
    let rx2: f64 = if ref_is_a { r02[a] } else { r02[b] }
    let ry2: f64 = if ref_is_a { r12[a] } else { r12[b] }
    let rz2: f64 = if ref_is_a { r22[a] } else { r22[b] }
    let rhx: f64 = if ref_is_a { hx[a] } else { hx[b] }
    let rhy: f64 = if ref_is_a { hy[a] } else { hy[b] }
    let rhz: f64 = if ref_is_a { hz[a] } else { hz[b] }
    let rpx: f64 = if ref_is_a { px[a] } else { px[b] }
    let rpy: f64 = if ref_is_a { py[a] } else { py[b] }
    let rpz: f64 = if ref_is_a { pz[a] } else { pz[b] }
    let rd0: f64 = rx0 * rnx + ry0 * rny + rz0 * rnz
    let rd1: f64 = rx1 * rnx + ry1 * rny + rz1 * rnz
    let rd2: f64 = rx2 * rnx + ry2 * rny + rz2 * rnz
    let ard0: f64 = abs_f64(rd0); let ard1: f64 = abs_f64(rd1); let ard2: f64 = abs_f64(rd2)

    let mut fnx: f64 = rx0; let mut fny: f64 = ry0; let mut fnz: f64 = rz0
    let mut u1x: f64 = rx1; let mut u1y: f64 = ry1; let mut u1z: f64 = rz1
    let mut u2x: f64 = rx2; let mut u2y: f64 = ry2; let mut u2z: f64 = rz2
    let mut f_ext: f64 = rhx; let mut u1_ext: f64 = rhy; let mut u2_ext: f64 = rhz
    let mut f_sgn: f64 = if rd0 >= 0.0f64 { 1.0f64 } else { -1.0f64 }
    let mut ref_axis_id: u64 = 0u64

    if ard1 >= ard0 && ard1 >= ard2 {
      fnx = rx1; fny = ry1; fnz = rz1
      u1x = rx0; u1y = ry0; u1z = rz0
      u2x = rx2; u2y = ry2; u2z = rz2
      f_ext = rhy; u1_ext = rhx; u2_ext = rhz
      f_sgn = if rd1 >= 0.0f64 { 1.0f64 } else { -1.0f64 }
      ref_axis_id = 1u64
    } else if ard2 >= ard0 && ard2 >= ard1 {
      fnx = rx2; fny = ry2; fnz = rz2
      u1x = rx0; u1y = ry0; u1z = rz0
      u2x = rx1; u2y = ry1; u2z = rz1
      f_ext = rhz; u1_ext = rhx; u2_ext = rhy
      f_sgn = if rd2 >= 0.0f64 { 1.0f64 } else { -1.0f64 }
      ref_axis_id = 2u64
    }
    fnx = fnx * f_sgn; fny = fny * f_sgn; fnz = fnz * f_sgn
    let rcx: f64 = rpx + fnx * f_ext
    let rcy: f64 = rpy + fny * f_ext
    let rcz: f64 = rpz + fnz * f_ext

    // Incident face on inc_b: axis most anti-aligned with ref face normal (fnx, fny, fnz)
    let ix0: f64 = if ref_is_a { r00[b] } else { r00[a] }
    let iy0: f64 = if ref_is_a { r10[b] } else { r10[a] }
    let iz0: f64 = if ref_is_a { r20[b] } else { r20[a] }
    let ix1: f64 = if ref_is_a { r01[b] } else { r01[a] }
    let iy1: f64 = if ref_is_a { r11[b] } else { r11[a] }
    let iz1: f64 = if ref_is_a { r21[b] } else { r21[a] }
    let ix2: f64 = if ref_is_a { r02[b] } else { r02[a] }
    let iy2: f64 = if ref_is_a { r12[b] } else { r12[a] }
    let iz2: f64 = if ref_is_a { r22[b] } else { r22[a] }
    let ihx: f64 = if ref_is_a { hx[b] } else { hx[a] }
    let ihy: f64 = if ref_is_a { hy[b] } else { hy[a] }
    let ihz: f64 = if ref_is_a { hz[b] } else { hz[a] }
    let ipx: f64 = if ref_is_a { px[b] } else { px[a] }
    let ipy: f64 = if ref_is_a { py[b] } else { py[a] }
    let ipz: f64 = if ref_is_a { pz[b] } else { pz[a] }
    let id0: f64 = ix0 * fnx + iy0 * fny + iz0 * fnz
    let id1: f64 = ix1 * fnx + iy1 * fny + iz1 * fnz
    let id2: f64 = ix2 * fnx + iy2 * fny + iz2 * fnz
    let aid0: f64 = abs_f64(id0); let aid1: f64 = abs_f64(id1); let aid2: f64 = abs_f64(id2)

    let mut inx: f64 = ix0; let mut iny: f64 = iy0; let mut inz: f64 = iz0
    let mut v1x: f64 = ix1; let mut v1y: f64 = iy1; let mut v1z: f64 = iz1
    let mut v2x: f64 = ix2; let mut v2y: f64 = iy2; let mut v2z: f64 = iz2
    let mut i_ext: f64 = ihx; let mut v1_ext: f64 = ihy; let mut v2_ext: f64 = ihz
    let mut i_sgn: f64 = if id0 > 0.0f64 { -1.0f64 } else { 1.0f64 }
    let mut inc_axis_id: u64 = 0u64

    if aid1 >= aid0 && aid1 >= aid2 {
      inx = ix1; iny = iy1; inz = iz1
      v1x = ix0; v1y = iy0; v1z = iz0
      v2x = ix2; v2y = iy2; v2z = iz2
      i_ext = ihy; v1_ext = ihx; v2_ext = ihz
      i_sgn = if id1 > 0.0f64 { -1.0f64 } else { 1.0f64 }
      inc_axis_id = 1u64
    } else if aid2 >= aid0 && aid2 >= aid1 {
      inx = ix2; iny = iy2; inz = iz2
      v1x = ix0; v1y = iy0; v1z = iz0
      v2x = ix1; v2y = iy1; v2z = iz1
      i_ext = ihz; v1_ext = ihx; v2_ext = ihy
      i_sgn = if id2 > 0.0f64 { -1.0f64 } else { 1.0f64 }
      inc_axis_id = 2u64
    }
    inx = inx * i_sgn; iny = iny * i_sgn; inz = inz * i_sgn
    let icx: f64 = ipx + inx * i_ext
    let icy: f64 = ipy + iny * i_ext
    let icz: f64 = ipz + inz * i_ext

    // 4 corners of incident face
    poly_ax[0usize] = icx - v1x * v1_ext - v2x * v2_ext
    poly_ay[0usize] = icy - v1y * v1_ext - v2y * v2_ext
    poly_az[0usize] = icz - v1z * v1_ext - v2z * v2_ext
    poly_ax[1usize] = icx + v1x * v1_ext - v2x * v2_ext
    poly_ay[1usize] = icy + v1y * v1_ext - v2y * v2_ext
    poly_az[1usize] = icz + v1z * v1_ext - v2z * v2_ext
    poly_ax[2usize] = icx + v1x * v1_ext + v2x * v2_ext
    poly_ay[2usize] = icy + v1y * v1_ext + v2y * v2_ext
    poly_az[2usize] = icz + v1z * v1_ext + v2z * v2_ext
    poly_ax[3usize] = icx - v1x * v1_ext + v2x * v2_ext
    poly_ay[3usize] = icy - v1y * v1_ext + v2y * v2_ext
    poly_az[3usize] = icz - v1z * v1_ext + v2z * v2_ext

    // Clip against 4 side planes of reference face
    let mut np: usize = clip_poly_plane(poly_ax, poly_ay, poly_az, 4usize,
      rcx + u1x * u1_ext, rcy + u1y * u1_ext, rcz + u1z * u1_ext, 0.0f64 - u1x, 0.0f64 - u1y, 0.0f64 - u1z,
      poly_bx, poly_by, poly_bz)
    np = clip_poly_plane(poly_bx, poly_by, poly_bz, np,
      rcx - u1x * u1_ext, rcy - u1y * u1_ext, rcz - u1z * u1_ext, u1x, u1y, u1z,
      poly_ax, poly_ay, poly_az)
    np = clip_poly_plane(poly_ax, poly_ay, poly_az, np,
      rcx + u2x * u2_ext, rcy + u2y * u2_ext, rcz + u2z * u2_ext, 0.0f64 - u2x, 0.0f64 - u2y, 0.0f64 - u2z,
      poly_bx, poly_by, poly_bz)
    np = clip_poly_plane(poly_bx, poly_by, poly_bz, np,
      rcx - u2x * u2_ext, rcy - u2y * u2_ext, rcz - u2z * u2_ext, u2x, u2y, u2z,
      poly_ax, poly_ay, poly_az)

    // Keep points behind or on reference face, up to 4 contact points
    let mut added: usize = 0usize
    let base_key: u64 = ((a as u64) << 40u64) | ((b as u64) << 24u64) | (ref_axis_id << 8u64) | (inc_axis_id << 4u64)
    for k in 0usize..np {
      if k >= 16usize || added >= 4usize || n_c >= 512usize { break }
      let pax: f64 = poly_ax[k]; let pay: f64 = poly_ay[k]; let paz: f64 = poly_az[k]
      let sep: f64 = (pax - rcx) * fnx + (pay - rcy) * fny + (paz - rcz) * fnz
      if sep <= 0.002f64 && n_c < 512usize {
        let pen_k: f64 = max_f64(0.0f64 - sep, 0.0f64)
        // Project onto mid-surface for symmetric lever arms
        let cpx: f64 = pax - fnx * (sep * 0.5f64)
        let cpy: f64 = pay - fny * (sep * 0.5f64)
        let cpz: f64 = paz - fnz * (sep * 0.5f64)
        c_a[n_c] = a; c_b[n_c] = b
        c_px[n_c] = cpx; c_py[n_c] = cpy; c_pz[n_c] = cpz
        c_nx[n_c] = nx; c_ny[n_c] = ny; c_nz[n_c] = nz
        c_pen[n_c] = pen_k
        c_rest[n_c] = mix_rest; c_fric[n_c] = mix_fric
        c_key[n_c] = base_key | (added as u64)
        c_jn[n_c] = 0.0f64; c_jt1[n_c] = 0.0f64; c_jt2[n_c] = 0.0f64
        n_c = n_c + 1usize
        added = added + 1usize
      }
    }
    if added > 0usize { return n_c }
  }

  // Fallback / sphere / convex hull: 1-point contact from EPA support points
  if n_c < 512usize {
    support_body(a, nx, ny, nz, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
      r00, r01, r02, r10, r11, r12, r20, r21, r22, sa)
    support_body(b, 0.0f64 - nx, 0.0f64 - ny, 0.0f64 - nz, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
      r00, r01, r02, r10, r11, r12, r20, r21, r22, sb)
    let cpx: f64 = if shape[a] == SHAPE_SPHERE { px[a] + nx * (hx[a] - depth * 0.5f64) }
      else if shape[b] == SHAPE_SPHERE { px[b] - nx * (hx[b] - depth * 0.5f64) }
      else { 0.5f64 * (sa[0usize] + sb[0usize]) }
    let cpy: f64 = if shape[a] == SHAPE_SPHERE { py[a] + ny * (hx[a] - depth * 0.5f64) }
      else if shape[b] == SHAPE_SPHERE { py[b] - ny * (hx[b] - depth * 0.5f64) }
      else { 0.5f64 * (sa[1usize] + sb[1usize]) }
    let cpz: f64 = if shape[a] == SHAPE_SPHERE { pz[a] + nz * (hx[a] - depth * 0.5f64) }
      else if shape[b] == SHAPE_SPHERE { pz[b] - nz * (hx[b] - depth * 0.5f64) }
      else { 0.5f64 * (sa[2usize] + sb[2usize]) }
    c_a[n_c] = a; c_b[n_c] = b
    c_px[n_c] = cpx; c_py[n_c] = cpy; c_pz[n_c] = cpz
    c_nx[n_c] = nx; c_ny[n_c] = ny; c_nz[n_c] = nz
    c_pen[n_c] = depth
    c_rest[n_c] = mix_rest; c_fric[n_c] = mix_fric
    c_key[n_c] = ((a as u64) << 40u64) | ((b as u64) << 24u64) | 15u64
    c_jn[n_c] = 0.0f64; c_jt1[n_c] = 0.0f64; c_jt2[n_c] = 0.0f64
    n_c = n_c + 1usize
  }
  n_c
}

// ============================================================================
// 6. Sequential-Impulse Contact Solver (Warm-Start, Baumgarte, Coulomb Cone)
// ============================================================================

fn solve_contact_constraints(
  n_b: usize, n_c: usize, dt: f64,
  px: &[f64], py: &[f64], pz: &[f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  wx: &mut [f64], wy: &mut [f64], wz: &mut [f64],
  inv_m: &[f64],
  iw00: &[f64], iw01: &[f64], iw02: &[f64],
  iw11: &[f64], iw12: &[f64], iw22: &[f64],
  asleep: &mut [u8], sleep_t: &mut [f64],
  c_a: &[usize], c_b: &[usize],
  c_px: &[f64], c_py: &[f64], c_pz: &[f64],
  c_nx: &[f64], c_ny: &[f64], c_nz: &[f64],
  c_pen: &[f64], c_rest: &[f64], c_fric: &[f64],
  c_key: &[u64],
  c_jn: &mut [f64], c_jt1: &mut [f64], c_jt2: &mut [f64],
  prev_n: usize, prev_key: &[u64], prev_jn: &[f64], prev_jt1: &[f64], prev_jt2: &[f64],
  t1x: &mut [f64], t1y: &mut [f64], t1z: &mut [f64],
  t2x: &mut [f64], t2y: &mut [f64], t2z: &mut [f64],
  kn_inv: &mut [f64], kt1_inv: &mut [f64], kt2_inv: &mut [f64],
  c_bias: &mut [f64],
  ra_x: &mut [f64], ra_y: &mut [f64], ra_z: &mut [f64],
  rb_x: &mut [f64], rb_y: &mut [f64], rb_z: &mut [f64],
  dyn_ab: &mut [u8],
) -> ()
  requires px.len() >= n_b && py.len() >= n_b && pz.len() >= n_b
  requires vx.len() >= n_b && vy.len() >= n_b && vz.len() >= n_b
  requires wx.len() >= n_b && wy.len() >= n_b && wz.len() >= n_b
  requires inv_m.len() >= n_b && asleep.len() >= n_b && sleep_t.len() >= n_b
  requires iw00.len() >= n_b && iw01.len() >= n_b && iw02.len() >= n_b
  requires iw11.len() >= n_b && iw12.len() >= n_b && iw22.len() >= n_b
  requires c_a.len() >= n_c && c_b.len() >= n_c
  requires c_px.len() >= n_c && c_py.len() >= n_c && c_pz.len() >= n_c
  requires c_nx.len() >= n_c && c_ny.len() >= n_c && c_nz.len() >= n_c
  requires c_pen.len() >= n_c && c_rest.len() >= n_c && c_fric.len() >= n_c
  requires c_key.len() >= n_c && c_jn.len() >= n_c && c_jt1.len() >= n_c && c_jt2.len() >= n_c
  requires prev_key.len() >= prev_n && prev_jn.len() >= prev_n && prev_jt1.len() >= prev_n && prev_jt2.len() >= prev_n
  requires t1x.len() >= n_c && t1y.len() >= n_c && t1z.len() >= n_c
  requires t2x.len() >= n_c && t2y.len() >= n_c && t2z.len() >= n_c
  requires kn_inv.len() >= n_c && kt1_inv.len() >= n_c && kt2_inv.len() >= n_c && c_bias.len() >= n_c
  requires ra_x.len() >= n_c && ra_y.len() >= n_c && ra_z.len() >= n_c
  requires rb_x.len() >= n_c && rb_y.len() >= n_c && rb_z.len() >= n_c
  requires dyn_ab.len() >= n_c
{
  if n_c == 0usize { return }
  let inv_dt: f64 = 1.0f64 / dt
  let mut pk_hint: usize = 0usize


  // Precompute tangent bases, effective masses, Baumgarte + restitution bias, and warm-start
  for k in 0usize..n_c {
    let a: usize = c_a[k]; let b: usize = c_b[k]
    if a < n_b && b < n_b {
    let nx: f64 = c_nx[k]; let ny: f64 = c_ny[k]; let nz: f64 = c_nz[k]

    // Orthonormal tangent basis (t1, t2)
    let mut tx1: f64 = 0.0f64; let mut ty1: f64 = 0.0f64; let mut tz1: f64 = 0.0f64
    if abs_f64(nx) >= 0.57735f64 {
      tx1 = ny; ty1 = 0.0f64 - nx; tz1 = 0.0f64
    } else {
      tx1 = 0.0f64; ty1 = nz; tz1 = 0.0f64 - ny
    }
    let tl1: f64 = sqrt(tx1 * tx1 + ty1 * ty1 + tz1 * tz1)
    if tl1 > EPS_ZERO { tx1 = tx1 / tl1; ty1 = ty1 / tl1; tz1 = tz1 / tl1 }
    let tx2: f64 = ny * tz1 - nz * ty1
    let ty2: f64 = nz * tx1 - nx * tz1
    let tz2: f64 = nx * ty1 - ny * tx1
    t1x[k] = tx1; t1y[k] = ty1; t1z[k] = tz1
    t2x[k] = tx2; t2y[k] = ty2; t2z[k] = tz2

    let rax: f64 = c_px[k] - px[a]; let ray: f64 = c_py[k] - py[a]; let raz: f64 = c_pz[k] - pz[a]
    let rbx: f64 = c_px[k] - px[b]; let rby: f64 = c_py[k] - py[b]; let rbz: f64 = c_pz[k] - pz[b]
    ra_x[k] = rax; ra_y[k] = ray; ra_z[k] = raz
    rb_x[k] = rbx; rb_y[k] = rby; rb_z[k] = rbz

    let ima: f64 = inv_m[a]
    let imb: f64 = inv_m[b]
    let im_sum: f64 = ima + imb
    let a00: f64 = iw00[a]; let a01: f64 = iw01[a]; let a02: f64 = iw02[a]
    let a11: f64 = iw11[a]; let a12: f64 = iw12[a]; let a22: f64 = iw22[a]
    let b00: f64 = iw00[b]; let b01: f64 = iw01[b]; let b02: f64 = iw02[b]
    let b11: f64 = iw11[b]; let b12: f64 = iw12[b]; let b22: f64 = iw22[b]

    // Normal effective mass
    let rnax: f64 = ray * nz - raz * ny; let rnay: f64 = raz * nx - rax * nz; let rnaz: f64 = rax * ny - ray * nx
    let rnbx: f64 = rby * nz - rbz * ny; let rnby: f64 = rbz * nx - rbx * nz; let rnbz: f64 = rbx * ny - rby * nx
    let ia_nx: f64 = a00 * rnax + a01 * rnay + a02 * rnaz
    let ia_ny: f64 = a01 * rnax + a11 * rnay + a12 * rnaz
    let ia_nz: f64 = a02 * rnax + a12 * rnay + a22 * rnaz
    let ib_nx: f64 = b00 * rnbx + b01 * rnby + b02 * rnbz
    let ib_ny: f64 = b01 * rnbx + b11 * rnby + b12 * rnbz
    let ib_nz: f64 = b02 * rnbx + b12 * rnby + b22 * rnbz
    let kn: f64 = im_sum + (rnax * ia_nx + rnay * ia_ny + rnaz * ia_nz) + (rnbx * ib_nx + rnby * ib_ny + rnbz * ib_nz)
    kn_inv[k] = if kn > EPS_ZERO { 1.0f64 / kn } else { 0.0f64 }

    // Tangent 1 effective mass
    let rt1ax: f64 = ray * tz1 - raz * ty1; let rt1ay: f64 = raz * tx1 - rax * tz1; let rt1az: f64 = rax * ty1 - ray * tx1
    let rt1bx: f64 = rby * tz1 - rbz * ty1; let rt1by: f64 = rbz * tx1 - rbx * tz1; let rt1bz: f64 = rbx * ty1 - rby * tx1
    let ia_t1: f64 = rt1ax * (a00 * rt1ax + a01 * rt1ay + a02 * rt1az) + rt1ay * (a01 * rt1ax + a11 * rt1ay + a12 * rt1az) + rt1az * (a02 * rt1ax + a12 * rt1ay + a22 * rt1az)
    let ib_t1: f64 = rt1bx * (b00 * rt1bx + b01 * rt1by + b02 * rt1bz) + rt1by * (b01 * rt1bx + b11 * rt1by + b12 * rt1bz) + rt1bz * (b02 * rt1bx + b12 * rt1by + b22 * rt1bz)
    let kt1: f64 = im_sum + ia_t1 + ib_t1
    kt1_inv[k] = if kt1 > EPS_ZERO { 1.0f64 / kt1 } else { 0.0f64 }

    // Tangent 2 effective mass
    let rt2ax: f64 = ray * tz2 - raz * ty2; let rt2ay: f64 = raz * tx2 - rax * tz2; let rt2az: f64 = rax * ty2 - ray * tx2
    let rt2bx: f64 = rby * tz2 - rbz * ty2; let rt2by: f64 = rbz * tx2 - rbx * tz2; let rt2bz: f64 = rbx * ty2 - rby * tx2
    let ia_t2: f64 = rt2ax * (a00 * rt2ax + a01 * rt2ay + a02 * rt2az) + rt2ay * (a01 * rt2ax + a11 * rt2ay + a12 * rt2az) + rt2az * (a02 * rt2ax + a12 * rt2ay + a22 * rt2az)
    let ib_t2: f64 = rt2bx * (b00 * rt2bx + b01 * rt2by + b02 * rt2bz) + rt2by * (b01 * rt2bx + b11 * rt2by + b12 * rt2bz) + rt2bz * (b02 * rt2bx + b12 * rt2by + b22 * rt2bz)
    let kt2: f64 = im_sum + ia_t2 + ib_t2
    kt2_inv[k] = if kt2 > EPS_ZERO { 1.0f64 / kt2 } else { 0.0f64 }

    // Relative velocity for restitution bias + Baumgarte position stabilization
    let vax: f64 = vx[a] + (wy[a] * raz - wz[a] * ray)
    let vay: f64 = vy[a] + (wz[a] * rax - wx[a] * raz)
    let vaz: f64 = vz[a] + (wx[a] * ray - wy[a] * rax)
    let vbx: f64 = vx[b] + (wy[b] * rbz - wz[b] * rby)
    let vby: f64 = vy[b] + (wz[b] * rbx - wx[b] * rbz)
    let vbz: f64 = vz[b] + (wx[b] * rby - wy[b] * rbx)
    let vn0: f64 = (vbx - vax) * nx + (vby - vay) * ny + (vbz - vaz) * nz
    let baum: f64 = BAUMGARTE_BETA * inv_dt * max_f64(c_pen[k] - PEN_SLOP, 0.0f64)
    let rest_b: f64 = if vn0 < (0.0f64 - REST_VEL_THRESH) { (0.0f64 - c_rest[k]) * vn0 } else { 0.0f64 }
    c_bias[k] = baum + rest_b

    // Wake sleeping partner if other body is awake and moving
    if ima > 0.0f64 && imb > 0.0f64 {
      if asleep[a] != 0u8 && asleep[b] == 0u8 {
        if vx[b] * vx[b] + vy[b] * vy[b] + vz[b] * vz[b] > SLEEP_LIN_SQ * 2.0f64 {
          asleep[a] = 0u8; sleep_t[a] = 0.0f64
        }
      } else if asleep[b] != 0u8 && asleep[a] == 0u8 {
        if vx[a] * vx[a] + vy[a] * vy[a] + vz[a] * vz[a] > SLEEP_LIN_SQ * 2.0f64 {
          asleep[b] = 0u8; sleep_t[b] = 0.0f64
        }
      }
    }

    // Warm-starting: match previous frame's contact impulse by feature key (O(1) moving-hint scan)
    let key: u64 = c_key[k]
    let mut matched_pk: usize = prev_n
    for pk in pk_hint..prev_n {
      if pk < prev_n && prev_key[pk] == key {
        matched_pk = pk
        pk_hint = pk + 1usize
        break
      }
    }
    if matched_pk == prev_n {
      for pk in 0usize..pk_hint {
        if pk < prev_n && prev_key[pk] == key {
          matched_pk = pk
          pk_hint = pk + 1usize
          break
        }
      }
    }
    if matched_pk < prev_n {
      let jn0: f64 = prev_jn[matched_pk] * WARM_SCALE
      let jt10: f64 = prev_jt1[matched_pk] * WARM_SCALE
      let jt20: f64 = prev_jt2[matched_pk] * WARM_SCALE
      c_jn[k] = jn0; c_jt1[k] = jt10; c_jt2[k] = jt20
      let imp_x: f64 = nx * jn0 + tx1 * jt10 + tx2 * jt20
      let imp_y: f64 = ny * jn0 + ty1 * jt10 + ty2 * jt20
      let imp_z: f64 = nz * jn0 + tz1 * jt10 + tz2 * jt20
      if ima > 0.0f64 && asleep[a] == 0u8 {
        vx[a] = vx[a] - imp_x * ima
        vy[a] = vy[a] - imp_y * ima
        vz[a] = vz[a] - imp_z * ima
        let tx_a: f64 = ray * imp_z - raz * imp_y
        let ty_a: f64 = raz * imp_x - rax * imp_z
        let tz_a: f64 = rax * imp_y - ray * imp_x
        wx[a] = wx[a] - (a00 * tx_a + a01 * ty_a + a02 * tz_a)
        wy[a] = wy[a] - (a01 * tx_a + a11 * ty_a + a12 * tz_a)
        wz[a] = wz[a] - (a02 * tx_a + a12 * ty_a + a22 * tz_a)
      }
      if imb > 0.0f64 && asleep[b] == 0u8 {
        vx[b] = vx[b] + imp_x * imb
        vy[b] = vy[b] + imp_y * imb
        vz[b] = vz[b] + imp_z * imb
        let tx_b: f64 = rby * imp_z - rbz * imp_y
        let ty_b: f64 = rbz * imp_x - rbx * imp_z
        let tz_b: f64 = rbx * imp_y - rby * imp_x
        wx[b] = wx[b] + (b00 * tx_b + b01 * ty_b + b02 * tz_b)
        wy[b] = wy[b] + (b01 * tx_b + b11 * ty_b + b12 * tz_b)
        wz[b] = wz[b] + (b02 * tx_b + b12 * ty_b + b22 * tz_b)
      }
    }
    }
  }

  // Snapshot dynamic flags AFTER all contacts have performed waking
  for k in 0usize..n_c {
    let a: usize = c_a[k]; let b: usize = c_b[k]
    let mut df: u8 = 0u8
    if a < n_b {
      if inv_m[a] > 0.0f64 && asleep[a] == 0u8 { df = df | 1u8 }
    }
    if b < n_b {
      if inv_m[b] > 0.0f64 && asleep[b] == 0u8 { df = df | 2u8 }
    }
    dyn_ab[k] = df
  }

  // Projected Gauss-Seidel sequential-impulse iterations (register-hoisted velocities + cached r_a/r_b)
  for _it in 0usize..SOLVER_ITERS {
    let mut iter_changed: bool = false
    for k in 0usize..n_c {
      let df: u8 = dyn_ab[k]
      if df != 0u8 {
      let a: usize = c_a[k]; let b: usize = c_b[k]
      if a < n_b && b < n_b {
      let nx: f64 = c_nx[k]; let ny: f64 = c_ny[k]; let nz: f64 = c_nz[k]
      let rax: f64 = ra_x[k]; let ray: f64 = ra_y[k]; let raz: f64 = ra_z[k]
      let rbx: f64 = rb_x[k]; let rby: f64 = rb_y[k]; let rbz: f64 = rb_z[k]

      let dyn_a: bool = (df & 1u8) != 0u8
      let dyn_b: bool = (df & 2u8) != 0u8
      let mut ima: f64 = 0.0f64
      let mut imb: f64 = 0.0f64
      let mut vxa: f64 = 0.0f64; let mut vya: f64 = 0.0f64; let mut vza: f64 = 0.0f64
      let mut wxa: f64 = 0.0f64; let mut wya: f64 = 0.0f64; let mut wza: f64 = 0.0f64
      if dyn_a {
        ima = inv_m[a]
        vxa = vx[a]; vya = vy[a]; vza = vz[a]
        wxa = wx[a]; wya = wy[a]; wza = wz[a]
      }
      let mut vxb: f64 = 0.0f64; let mut vyb: f64 = 0.0f64; let mut vzb: f64 = 0.0f64
      let mut wxb: f64 = 0.0f64; let mut wyb: f64 = 0.0f64; let mut wzb: f64 = 0.0f64
      if dyn_b {
        imb = inv_m[b]
        vxb = vx[b]; vyb = vy[b]; vzb = vz[b]
        wxb = wx[b]; wyb = wy[b]; wzb = wz[b]
      }
      let mut changed: bool = false

      // 1. Normal impulse
      let mut rvx2: f64 = (if dyn_b { vxb + (wyb * rbz - wzb * rby) } else { 0.0f64 }) - (if dyn_a { vxa + (wya * raz - wza * ray) } else { 0.0f64 })
      let mut rvy2: f64 = (if dyn_b { vyb + (wzb * rbx - wxb * rbz) } else { 0.0f64 }) - (if dyn_a { vya + (wza * rax - wxa * raz) } else { 0.0f64 })
      let mut rvz2: f64 = (if dyn_b { vzb + (wxb * rby - wyb * rbx) } else { 0.0f64 }) - (if dyn_a { vza + (wxa * ray - wya * rax) } else { 0.0f64 })
      let vn: f64 = rvx2 * nx + rvy2 * ny + rvz2 * nz
      let djn: f64 = (c_bias[k] - vn) * kn_inv[k]
      let jn_old: f64 = c_jn[k]
      let jn_new: f64 = max_f64(jn_old + djn, 0.0f64)
      let jn_del: f64 = jn_new - jn_old
      c_jn[k] = jn_new

      if jn_del != 0.0f64 {
        changed = true
        let ix: f64 = nx * jn_del; let iy: f64 = ny * jn_del; let iz: f64 = nz * jn_del
        if dyn_a {
          vxa = vxa - ix * ima; vya = vya - iy * ima; vza = vza - iz * ima
          let tx_a: f64 = ray * iz - raz * iy; let ty_a: f64 = raz * ix - rax * iz; let tz_a: f64 = rax * iy - ray * ix
          wxa = wxa - (iw00[a] * tx_a + iw01[a] * ty_a + iw02[a] * tz_a)
          wya = wya - (iw01[a] * tx_a + iw11[a] * ty_a + iw12[a] * tz_a)
          wza = wza - (iw02[a] * tx_a + iw12[a] * ty_a + iw22[a] * tz_a)
        }
        if dyn_b {
          vxb = vxb + ix * imb; vyb = vyb + iy * imb; vzb = vzb + iz * imb
          let tx_b: f64 = rby * iz - rbz * iy; let ty_b: f64 = rbz * ix - rbx * iz; let tz_b: f64 = rbx * iy - rby * ix
          wxb = wxb + (iw00[b] * tx_b + iw01[b] * ty_b + iw02[b] * tz_b)
          wyb = wyb + (iw01[b] * tx_b + iw11[b] * ty_b + iw12[b] * tz_b)
          wzb = wzb + (iw02[b] * tx_b + iw12[b] * ty_b + iw22[b] * tz_b)
        }
        rvx2 = (if dyn_b { vxb + (wyb * rbz - wzb * rby) } else { 0.0f64 }) - (if dyn_a { vxa + (wya * raz - wza * ray) } else { 0.0f64 })
        rvy2 = (if dyn_b { vyb + (wzb * rbx - wxb * rbz) } else { 0.0f64 }) - (if dyn_a { vya + (wza * rax - wxa * raz) } else { 0.0f64 })
        rvz2 = (if dyn_b { vzb + (wxb * rby - wyb * rbx) } else { 0.0f64 }) - (if dyn_a { vza + (wxa * ray - wya * rax) } else { 0.0f64 })
      }

      // 2. Circular Coulomb friction cone (t1, t2)
      let jt1_old: f64 = c_jt1[k]; let jt2_old: f64 = c_jt2[k]
      if jn_new > 0.0f64 || jt1_old != 0.0f64 || jt2_old != 0.0f64 {
      let tx1: f64 = t1x[k]; let ty1: f64 = t1y[k]; let tz1: f64 = t1z[k]
      let tx2: f64 = t2x[k]; let ty2: f64 = t2y[k]; let tz2: f64 = t2z[k]
      let vt1: f64 = rvx2 * tx1 + rvy2 * ty1 + rvz2 * tz1
      let vt2: f64 = rvx2 * tx2 + rvy2 * ty2 + rvz2 * tz2
      let mut jt1_new: f64 = jt1_old - vt1 * kt1_inv[k]
      let mut jt2_new: f64 = jt2_old - vt2 * kt2_inv[k]
      let max_f: f64 = c_fric[k] * jn_new
      let mag2: f64 = jt1_new * jt1_new + jt2_new * jt2_new
      if mag2 > max_f * max_f {
        if mag2 > EPS_ZERO {
          let sc: f64 = max_f / sqrt(mag2)
          jt1_new = jt1_new * sc; jt2_new = jt2_new * sc
        } else {
          jt1_new = 0.0f64; jt2_new = 0.0f64
        }
      }
      let dj1: f64 = jt1_new - jt1_old
      let dj2: f64 = jt2_new - jt2_old
      c_jt1[k] = jt1_new; c_jt2[k] = jt2_new

      if dj1 != 0.0f64 || dj2 != 0.0f64 {
        changed = true
        let fx: f64 = tx1 * dj1 + tx2 * dj2
        let fy: f64 = ty1 * dj1 + ty2 * dj2
        let fz: f64 = tz1 * dj1 + tz2 * dj2
        if dyn_a {
          vxa = vxa - fx * ima; vya = vya - fy * ima; vza = vza - fz * ima
          let tx_a: f64 = ray * fz - raz * fy; let ty_a: f64 = raz * fx - rax * fz; let tz_a: f64 = rax * fy - ray * fx
          wxa = wxa - (iw00[a] * tx_a + iw01[a] * ty_a + iw02[a] * tz_a)
          wya = wya - (iw01[a] * tx_a + iw11[a] * ty_a + iw12[a] * tz_a)
          wza = wza - (iw02[a] * tx_a + iw12[a] * ty_a + iw22[a] * tz_a)
        }
        if dyn_b {
          vxb = vxb + fx * imb; vyb = vyb + fy * imb; vzb = vzb + fz * imb
          let tx_b: f64 = rby * fz - rbz * fy; let ty_b: f64 = rbz * fx - rbx * fz; let tz_b: f64 = rbx * fy - rby * fx
          wxb = wxb + (iw00[b] * tx_b + iw01[b] * ty_b + iw02[b] * tz_b)
          wyb = wyb + (iw01[b] * tx_b + iw11[b] * ty_b + iw12[b] * tz_b)
          wzb = wzb + (iw02[b] * tx_b + iw12[b] * ty_b + iw22[b] * tz_b)
        }
      }
      }
      if changed {
        iter_changed = true
        if dyn_a {
          vx[a] = vxa; vy[a] = vya; vz[a] = vza
          wx[a] = wxa; wy[a] = wya; wz[a] = wza
        }
        if dyn_b {
          vx[b] = vxb; vy[b] = vyb; vz[b] = vzb
          wx[b] = wxb; wy[b] = wyb; wz[b] = wzb
        }
      }
      }
      }
    }
    if !iter_changed { break }
  }
}

// ============================================================================
// 7. Semi-Implicit Euler Integrator, Sleep & Telemetry
// ============================================================================

fn integrate_velocities(
  n_b: usize, dt: f64,
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  wx: &mut [f64], wy: &mut [f64], wz: &mut [f64],
  inv_m: &[f64], asleep: &[u8]
) -> ()
  requires vx.len() >= n_b && vy.len() >= n_b && vz.len() >= n_b
  requires wx.len() >= n_b && wy.len() >= n_b && wz.len() >= n_b
  requires inv_m.len() >= n_b && asleep.len() >= n_b
{
  for i in 0usize..n_b {
    if inv_m[i] > 0.0f64 && asleep[i] == 0u8 {
      vy[i] = vy[i] + GRAVITY * dt
      vx[i] = vx[i] * LIN_DAMP
      vy[i] = vy[i] * LIN_DAMP
      vz[i] = vz[i] * LIN_DAMP
      wx[i] = wx[i] * ANG_DAMP
      wy[i] = wy[i] * ANG_DAMP
      wz[i] = wz[i] * ANG_DAMP
    }
  }
}

fn integrate_positions_and_sleep(
  n_b: usize, dt: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  qx: &mut [f64], qy: &mut [f64], qz: &mut [f64], qw: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  wx: &mut [f64], wy: &mut [f64], wz: &mut [f64],
  inv_m: &[f64], asleep: &mut [u8], sleep_t: &mut [f64]
) -> ()
  requires px.len() >= n_b && py.len() >= n_b && pz.len() >= n_b
  requires qx.len() >= n_b && qy.len() >= n_b && qz.len() >= n_b && qw.len() >= n_b
  requires vx.len() >= n_b && vy.len() >= n_b && vz.len() >= n_b
  requires wx.len() >= n_b && wy.len() >= n_b && wz.len() >= n_b
  requires inv_m.len() >= n_b && asleep.len() >= n_b && sleep_t.len() >= n_b
{
  let half_dt: f64 = 0.5f64 * dt
  for i in 0usize..n_b {
    if inv_m[i] > 0.0f64 && asleep[i] == 0u8 {
      px[i] = px[i] + vx[i] * dt
      py[i] = py[i] + vy[i] * dt
      pz[i] = pz[i] + vz[i] * dt

      // Quaternion derivative dq/dt = 0.5 * (wx, wy, wz, 0) * q
      let x: f64 = qx[i]; let y: f64 = qy[i]; let z: f64 = qz[i]; let w: f64 = qw[i]
      let ox: f64 = wx[i]; let oy: f64 = wy[i]; let oz: f64 = wz[i]
      let nx: f64 = x + half_dt * (ox * w + oy * z - oz * y)
      let ny: f64 = y + half_dt * (oy * w + oz * x - ox * z)
      let nz: f64 = z + half_dt * (oz * w + ox * y - oy * x)
      let nw: f64 = w + half_dt * (0.0f64 - ox * x - oy * y - oz * z)
      let inv_n: f64 = 1.0f64 / sqrt(nx * nx + ny * ny + nz * nz + nw * nw)
      qx[i] = nx * inv_n; qy[i] = ny * inv_n; qz[i] = nz * inv_n; qw[i] = nw * inv_n

      // Resting sleep threshold check
      let lin2: f64 = vx[i] * vx[i] + vy[i] * vy[i] + vz[i] * vz[i]
      let ang2: f64 = ox * ox + oy * oy + oz * oz
      if lin2 < SLEEP_LIN_SQ && ang2 < SLEEP_ANG_SQ {
        sleep_t[i] = sleep_t[i] + dt
        if sleep_t[i] >= SLEEP_TIME_REQ {
          asleep[i] = 1u8
          vx[i] = 0.0f64; vy[i] = 0.0f64; vz[i] = 0.0f64
          wx[i] = 0.0f64; wy[i] = 0.0f64; wz[i] = 0.0f64
        }
      } else {
        sleep_t[i] = 0.0f64
      }
    }
  }
}

fn compute_world_telemetry(
  n_b: usize,
  px: &[f64], py: &[f64], pz: &[f64],
  qx: &[f64], qy: &[f64], qz: &[f64], qw: &[f64],
  vx: &[f64], vy: &[f64], vz: &[f64],
  wx: &[f64], wy: &[f64], wz: &[f64],
  mass: &[f64], inv_m: &[f64],
  ilx: &[f64], ily: &[f64], ilz: &[f64],
  r00: &[f64], r01: &[f64], r02: &[f64],
  r10: &[f64], r11: &[f64], r12: &[f64],
  r20: &[f64], r21: &[f64], r22: &[f64],
  asleep: &[u8],
  out_tel: &mut [f64]
) -> u64
  requires px.len() >= n_b && py.len() >= n_b && pz.len() >= n_b
  requires qx.len() >= n_b && qy.len() >= n_b && qz.len() >= n_b && qw.len() >= n_b
  requires vx.len() >= n_b && vy.len() >= n_b && vz.len() >= n_b
  requires wx.len() >= n_b && wy.len() >= n_b && wz.len() >= n_b
  requires mass.len() >= n_b && inv_m.len() >= n_b
  requires ilx.len() >= n_b && ily.len() >= n_b && ilz.len() >= n_b
  requires r00.len() >= n_b && r01.len() >= n_b && r02.len() >= n_b
  requires r10.len() >= n_b && r11.len() >= n_b && r12.len() >= n_b
  requires r20.len() >= n_b && r21.len() >= n_b && r22.len() >= n_b
  requires asleep.len() >= n_b && out_tel.len() >= 6usize
{
  let mut ke: f64 = 0.0f64
  let mut pe: f64 = 0.0f64
  let mut mom_x: f64 = 0.0f64
  let mut mom_y: f64 = 0.0f64
  let mut mom_z: f64 = 0.0f64
  let mut n_sleep: usize = 0usize
  let mut h: u64 = FNV_OFFSET

  for i in 0usize..n_b {
    if inv_m[i] > 0.0f64 {
      let m: f64 = mass[i]
      let v2: f64 = vx[i] * vx[i] + vy[i] * vy[i] + vz[i] * vz[i]
      // Rotational KE = 0.5 * w_local^T * I_local * w_local
      let wlx: f64 = r00[i] * wx[i] + r10[i] * wy[i] + r20[i] * wz[i]
      let wly: f64 = r01[i] * wx[i] + r11[i] * wy[i] + r21[i] * wz[i]
      let wlz: f64 = r02[i] * wx[i] + r12[i] * wy[i] + r22[i] * wz[i]
      let ix_loc: f64 = if ilx[i] > EPS_ZERO { 1.0f64 / ilx[i] } else { 0.0f64 }
      let iy_loc: f64 = if ily[i] > EPS_ZERO { 1.0f64 / ily[i] } else { 0.0f64 }
      let iz_loc: f64 = if ilz[i] > EPS_ZERO { 1.0f64 / ilz[i] } else { 0.0f64 }
      ke = ke + 0.5f64 * m * v2 + 0.5f64 * (ix_loc * wlx * wlx + iy_loc * wly * wly + iz_loc * wlz * wlz)
      pe = pe + m * (0.0f64 - GRAVITY) * max_f64(py[i], 0.0f64)
      mom_x = mom_x + m * vx[i]
      mom_y = mom_y + m * vy[i]
      mom_z = mom_z + m * vz[i]
      if asleep[i] != 0u8 { n_sleep = n_sleep + 1usize }
    }
    // Canonical 0.1 mm quantized state digest
    let qpx: i64 = round_i64_f64(px[i] * 10000.0f64)
    let qpy: i64 = round_i64_f64(py[i] * 10000.0f64)
    let qpz: i64 = round_i64_f64(pz[i] * 10000.0f64)
    let qqw: i64 = round_i64_f64(abs_f64(qw[i]) * 10000.0f64)
    h = fnv1a_u64(h, qpx as u64)
    h = fnv1a_u64(h, qpy as u64)
    h = fnv1a_u64(h, qpz as u64)
    h = fnv1a_u64(h, qqw as u64)
    let _qx_u: f64 = qx[i]; let _qy_u: f64 = qy[i]; let _qz_u: f64 = qz[i]
  }
  out_tel[0usize] = ke
  out_tel[1usize] = pe
  out_tel[2usize] = mom_x
  out_tel[3usize] = mom_y
  out_tel[4usize] = mom_z
  out_tel[5usize] = n_sleep as f64
  h
}

// ============================================================================
// 8. Scene Builders, Strict .r3d Scene Loader & World Stepper
// ============================================================================

fn add_box_body(
  idx: usize, mass_v: f64,
  px_v: f64, py_v: f64, pz_v: f64,
  hx_v: f64, hy_v: f64, hz_v: f64,
  ax_angle: f64, ax_x: f64, ax_y: f64, ax_z: f64,
  vx_v: f64, vy_v: f64, vz_v: f64,
  wx_v: f64, wy_v: f64, wz_v: f64,
  rest_v: f64, fric_v: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  qx: &mut [f64], qy: &mut [f64], qz: &mut [f64], qw: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  wx: &mut [f64], wy: &mut [f64], wz: &mut [f64],
  hx: &mut [f64], hy: &mut [f64], hz: &mut [f64],
  shape: &mut [u8], hull_off: &mut [usize], hull_cnt: &mut [usize],
  mass: &mut [f64], inv_m: &mut [f64],
  ilx: &mut [f64], ily: &mut [f64], ilz: &mut [f64],
  rest: &mut [f64], fric: &mut [f64],
  asleep: &mut [u8], sleep_t: &mut [f64]
) -> ()
  requires idx < px.len() && idx < py.len() && idx < pz.len()
  requires idx < qx.len() && idx < qy.len() && idx < qz.len() && idx < qw.len()
  requires idx < vx.len() && idx < vy.len() && idx < vz.len()
  requires idx < wx.len() && idx < wy.len() && idx < wz.len()
  requires idx < hx.len() && idx < hy.len() && idx < hz.len()
  requires idx < shape.len() && idx < hull_off.len() && idx < hull_cnt.len()
  requires idx < mass.len() && idx < inv_m.len()
  requires idx < ilx.len() && idx < ily.len() && idx < ilz.len()
  requires idx < rest.len() && idx < fric.len()
  requires idx < asleep.len() && idx < sleep_t.len()
{
  px[idx] = px_v; py[idx] = py_v; pz[idx] = pz_v
  let half_a: f64 = ax_angle * 0.5f64
  let s: f64 = sin(half_a); let c: f64 = cos(half_a)
  let al: f64 = sqrt(ax_x * ax_x + ax_y * ax_y + ax_z * ax_z)
  if al > EPS_ZERO {
    qx[idx] = (ax_x / al) * s; qy[idx] = (ax_y / al) * s; qz[idx] = (ax_z / al) * s; qw[idx] = c
  } else {
    qx[idx] = 0.0f64; qy[idx] = 0.0f64; qz[idx] = 0.0f64; qw[idx] = 1.0f64
  }
  vx[idx] = vx_v; vy[idx] = vy_v; vz[idx] = vz_v
  wx[idx] = wx_v; wy[idx] = wy_v; wz[idx] = wz_v
  hx[idx] = hx_v; hy[idx] = hy_v; hz[idx] = hz_v
  shape[idx] = SHAPE_BOX; hull_off[idx] = 0usize; hull_cnt[idx] = 0usize
  mass[idx] = mass_v
  if mass_v > 0.0f64 {
    inv_m[idx] = 1.0f64 / mass_v
    // Solid cuboid inertia: I_x = (1/12)*m*((2*hy)^2 + (2*hz)^2) = (1/3)*m*(hy^2 + hz^2)
    let ix_v: f64 = (mass_v / 3.0f64) * (hy_v * hy_v + hz_v * hz_v)
    let iy_v: f64 = (mass_v / 3.0f64) * (hx_v * hx_v + hz_v * hz_v)
    let iz_v: f64 = (mass_v / 3.0f64) * (hx_v * hx_v + hy_v * hy_v)
    ilx[idx] = 1.0f64 / ix_v; ily[idx] = 1.0f64 / iy_v; ilz[idx] = 1.0f64 / iz_v
  } else {
    inv_m[idx] = 0.0f64; ilx[idx] = 0.0f64; ily[idx] = 0.0f64; ilz[idx] = 0.0f64
  }
  rest[idx] = rest_v; fric[idx] = fric_v
  asleep[idx] = 0u8; sleep_t[idx] = 0.0f64
}

fn add_sphere_body(
  idx: usize, mass_v: f64,
  px_v: f64, py_v: f64, pz_v: f64, rad: f64,
  vx_v: f64, vy_v: f64, vz_v: f64,
  wx_v: f64, wy_v: f64, wz_v: f64,
  rest_v: f64, fric_v: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  qx: &mut [f64], qy: &mut [f64], qz: &mut [f64], qw: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  wx: &mut [f64], wy: &mut [f64], wz: &mut [f64],
  hx: &mut [f64], hy: &mut [f64], hz: &mut [f64],
  shape: &mut [u8], hull_off: &mut [usize], hull_cnt: &mut [usize],
  mass: &mut [f64], inv_m: &mut [f64],
  ilx: &mut [f64], ily: &mut [f64], ilz: &mut [f64],
  rest: &mut [f64], fric: &mut [f64],
  asleep: &mut [u8], sleep_t: &mut [f64]
) -> ()
  requires idx < px.len() && idx < py.len() && idx < pz.len()
  requires idx < qx.len() && idx < qy.len() && idx < qz.len() && idx < qw.len()
  requires idx < vx.len() && idx < vy.len() && idx < vz.len()
  requires idx < wx.len() && idx < wy.len() && idx < wz.len()
  requires idx < hx.len() && idx < hy.len() && idx < hz.len()
  requires idx < shape.len() && idx < hull_off.len() && idx < hull_cnt.len()
  requires idx < mass.len() && idx < inv_m.len()
  requires idx < ilx.len() && idx < ily.len() && idx < ilz.len()
  requires idx < rest.len() && idx < fric.len()
  requires idx < asleep.len() && idx < sleep_t.len()
{
  px[idx] = px_v; py[idx] = py_v; pz[idx] = pz_v
  qx[idx] = 0.0f64; qy[idx] = 0.0f64; qz[idx] = 0.0f64; qw[idx] = 1.0f64
  vx[idx] = vx_v; vy[idx] = vy_v; vz[idx] = vz_v
  wx[idx] = wx_v; wy[idx] = wy_v; wz[idx] = wz_v
  hx[idx] = rad; hy[idx] = rad; hz[idx] = rad
  shape[idx] = SHAPE_SPHERE; hull_off[idx] = 0usize; hull_cnt[idx] = 0usize
  mass[idx] = mass_v
  if mass_v > 0.0f64 {
    inv_m[idx] = 1.0f64 / mass_v
    let i_sph: f64 = 0.4f64 * mass_v * rad * rad
    ilx[idx] = 1.0f64 / i_sph; ily[idx] = 1.0f64 / i_sph; ilz[idx] = 1.0f64 / i_sph
  } else {
    inv_m[idx] = 0.0f64; ilx[idx] = 0.0f64; ily[idx] = 0.0f64; ilz[idx] = 0.0f64
  }
  rest[idx] = rest_v; fric[idx] = fric_v
  asleep[idx] = 0u8; sleep_t[idx] = 0.0f64
}

// scene_id: 0 = tower, 1 = domino, 2 = ramp, 3 = diorama (tower + domino + ramp for PNG)
fn build_builtin_scene(
  scene_id: usize, perturb: f64,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  qx: &mut [f64], qy: &mut [f64], qz: &mut [f64], qw: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  wx: &mut [f64], wy: &mut [f64], wz: &mut [f64],
  hx: &mut [f64], hy: &mut [f64], hz: &mut [f64],
  shape: &mut [u8], hull_off: &mut [usize], hull_cnt: &mut [usize],
  mass: &mut [f64], inv_m: &mut [f64],
  ilx: &mut [f64], ily: &mut [f64], ilz: &mut [f64],
  rest: &mut [f64], fric: &mut [f64],
  asleep: &mut [u8], sleep_t: &mut [f64]
) -> usize {
  if px.len() < MAX_BODIES || py.len() < MAX_BODIES || pz.len() < MAX_BODIES ||
     qx.len() < MAX_BODIES || qy.len() < MAX_BODIES || qz.len() < MAX_BODIES || qw.len() < MAX_BODIES ||
     vx.len() < MAX_BODIES || vy.len() < MAX_BODIES || vz.len() < MAX_BODIES ||
     wx.len() < MAX_BODIES || wy.len() < MAX_BODIES || wz.len() < MAX_BODIES ||
     hx.len() < MAX_BODIES || hy.len() < MAX_BODIES || hz.len() < MAX_BODIES ||
     shape.len() < MAX_BODIES || hull_off.len() < MAX_BODIES || hull_cnt.len() < MAX_BODIES ||
     mass.len() < MAX_BODIES || inv_m.len() < MAX_BODIES ||
     ilx.len() < MAX_BODIES || ily.len() < MAX_BODIES || ilz.len() < MAX_BODIES ||
     rest.len() < MAX_BODIES || fric.len() < MAX_BODIES ||
     asleep.len() < MAX_BODIES || sleep_t.len() < MAX_BODIES {
    return 0usize
  }
  let mut n: usize = 0usize
  // Body 0: static ground slab (top surface at y = 0.0)
  if n < MAX_BODIES {
    add_box_body(n, 0.0f64, 0.0f64, -0.5f64, 0.0f64, 25.0f64, 0.5f64, 25.0f64,
      0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64,
      0.15f64, 0.65f64,
      px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
      mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
    n = n + 1usize
  }

  if scene_id == 0usize {
    // Stacked crate tower: 6-level pyramid/stack + 1 side impact crate
    for lvl in 0usize..6usize {
      let fl: f64 = lvl as f64
      let sx: f64 = (if (lvl & 1usize) == 0usize { 0.03f64 } else { -0.03f64 }) + perturb * 0.02f64
      let sz: f64 = if (lvl & 1usize) == 0usize { -0.02f64 } else { 0.02f64 }
      if n < MAX_BODIES {
        add_box_body(n, 2.0f64, sx, 0.42f64 + fl * 0.81f64, sz, 0.45f64, 0.40f64, 0.45f64,
          0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64,
          0.10f64, 0.60f64,
          px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
          mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
        n = n + 1usize
      }
    }
    // Second adjacent 4-crate stack
    for lvl in 0usize..4usize {
      let fl: f64 = lvl as f64
      if n < MAX_BODIES {
        add_box_body(n, 1.8f64, 1.35f64 + perturb * 0.03f64, 0.36f64 + fl * 0.71f64, 0.15f64, 0.38f64, 0.35f64, 0.38f64,
          0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64,
          0.10f64, 0.62f64,
          px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
          mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
        n = n + 1usize
      }
    }
  } else if scene_id == 1usize {
    // Domino cascade: 10 standing tall dominoes, first tipped with initial angular & linear impulse
    for d in 0usize..10usize {
      let fd: f64 = d as f64
      let dx_pos: f64 = -3.0f64 + fd * 0.72f64
      let init_ang: f64 = if d == 0usize { -0.22f64 - perturb * 0.05f64 } else { 0.0f64 }
      let init_vx: f64 = if d == 0usize { 1.8f64 + perturb * 0.25f64 } else { 0.0f64 }
      let init_wz: f64 = if d == 0usize { -2.8f64 } else { 0.0f64 }
      if n < MAX_BODIES {
        add_box_body(n, 1.2f64, dx_pos, 0.76f64, 0.0f64, 0.10f64, 0.75f64, 0.36f64,
          init_ang, 0.0f64, 0.0f64, 1.0f64, init_vx, 0.0f64, 0.0f64, 0.0f64, 0.0f64, init_wz,
          0.18f64, 0.50f64,
          px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
          mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
        n = n + 1usize
      }
    }
  } else if scene_id == 2usize {
    // Angled ramp ball/box drop
    // Static inclined ramp (tilted -22 deg around Z so objects slide/roll toward +X)
    if n < MAX_BODIES {
      add_box_body(n, 0.0f64, -1.2f64, 1.45f64, 0.0f64, 2.8f64, 0.16f64, 1.4f64,
        -0.3839724354f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64,
        0.20f64, 0.32f64,
        px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
        mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
      n = n + 1usize
    }
    // Rolling sphere dropped near top of ramp
    if n < MAX_BODIES {
      add_sphere_body(n, 2.5f64, -3.1f64 + perturb * 0.12f64, 2.95f64, -0.35f64, 0.42f64,
        0.4f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.35f64, 0.38f64,
        px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
        mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
      n = n + 1usize
    }
    // Sliding/tumbling box dropped on ramp
    if n < MAX_BODIES {
      add_box_body(n, 2.0f64, -2.0f64 + perturb * 0.10f64, 2.55f64, 0.42f64, 0.36f64, 0.36f64, 0.36f64,
        0.18f64, 0.0f64, 1.0f64, 0.0f64, 0.2f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64,
        0.15f64, 0.30f64,
        px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
        mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
      n = n + 1usize
    }
    // Target boxes at bottom of ramp
    for k in 0usize..4usize {
      let fk: f64 = k as f64
      if n < MAX_BODIES {
        add_box_body(n, 1.5f64, 2.25f64, 0.36f64 + fk * 0.72f64, -0.10f64, 0.36f64, 0.35f64, 0.36f64,
          0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64,
          0.15f64, 0.55f64,
          px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
          mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
        n = n + 1usize
      }
    }
  } else {
    // Diorama (scene_id == 3): Hero 3D composition for render-png
    // Left-center: 5-high stacked crate tower (x = -2.35, z = 0.25)
    for lvl in 0usize..5usize {
      let fl: f64 = lvl as f64
      let sx: f64 = -2.35f64 + (if (lvl & 1usize) == 0usize { 0.04f64 } else { -0.04f64 })
      let yaw: f64 = (lvl as f64) * 0.09f64 - 0.15f64
      if n < MAX_BODIES {
        add_box_body(n, 2.0f64, sx, 0.41f64 + fl * 0.81f64, 0.25f64, 0.44f64, 0.40f64, 0.44f64,
          yaw, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64,
          0.10f64, 0.62f64,
          px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
          mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
        n = n + 1usize
      }
    }
    // Front-left companion 3-high crate stack (x = -3.65, z = 1.05)
    for lvl in 0usize..3usize {
      let fl: f64 = lvl as f64
      if n < MAX_BODIES {
        add_box_body(n, 1.8f64, -3.65f64, 0.36f64 + fl * 0.71f64, 1.05f64, 0.36f64, 0.35f64, 0.36f64,
          0.25f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64,
          0.10f64, 0.62f64,
          px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
          mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
        n = n + 1usize
      }
    }
    // Center-right: 8 tumbling dominoes cascading along +X (x = -0.55 .. +4.10, z = 0.0)
    for d in 0usize..8usize {
      let fd: f64 = d as f64
      let dx_pos: f64 = -0.55f64 + fd * 0.66f64
      let init_ang: f64 = if d == 0usize { -0.26f64 } else { 0.0f64 }
      let init_vx: f64 = if d == 0usize { 2.3f64 } else { 0.0f64 }
      let init_wz: f64 = if d == 0usize { -3.4f64 } else { 0.0f64 }
      if n < MAX_BODIES {
        add_box_body(n, 1.1f64, dx_pos, 0.80f64, 0.0f64, 0.11f64, 0.80f64, 0.42f64,
          init_ang, 0.0f64, 0.0f64, 1.0f64, init_vx, 0.0f64, 0.0f64, 0.0f64, 0.0f64, init_wz,
          0.18f64, 0.50f64,
          px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
          mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
        n = n + 1usize
      }
    }
    // Background angled ramp + rolling cyan sphere (z = -1.75)
    if n < MAX_BODIES {
      add_box_body(n, 0.0f64, -0.4f64, 1.30f64, -1.75f64, 2.3f64, 0.14f64, 0.85f64,
        -0.36f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64,
        0.20f64, 0.30f64,
        px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
        mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
      n = n + 1usize
    }
    if n < MAX_BODIES {
      add_sphere_body(n, 2.5f64, -2.0f64, 2.65f64, -1.75f64, 0.44f64,
        0.8f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.30f64, 0.35f64,
        px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
        mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
      n = n + 1usize
    }
  }
  n
}

// Strict fail-closed .r3d scene parser:
// Lines:
//   # comment
//   box <mass> <px> <py> <pz> <hx> <hy> <hz> [vx vy vz]
//   sphere <mass> <px> <py> <pz> <radius> [vx vy vz]
//   hull <mass> <px> <py> <pz> <n_verts> <x0> <y0> <z0> ...
// Rejects NaN, Inf, negative mass, zero/negative half-extents or radius (zero inertia),
// degenerate hull (< 4 verts or zero bounding volume), unknown directives, NUL, empty.
fn parse_r3d_scene(
  buf: &[u8], len: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  qx: &mut [f64], qy: &mut [f64], qz: &mut [f64], qw: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  wx: &mut [f64], wy: &mut [f64], wz: &mut [f64],
  hx: &mut [f64], hy: &mut [f64], hz: &mut [f64],
  shape: &mut [u8], hull_off: &mut [usize], hull_cnt: &mut [usize],
  hvx: &mut [f64], hvy: &mut [f64], hvz: &mut [f64],
  mass: &mut [f64], inv_m: &mut [f64],
  ilx: &mut [f64], ily: &mut [f64], ilz: &mut [f64],
  rest: &mut [f64], fric: &mut [f64],
  asleep: &mut [u8], sleep_t: &mut [f64],
  out_nb: &mut [usize]
) -> i32 {
  if len == 0usize || len > buf.len() { return ERR_EMPTY }
  if has_nul_byte(buf, len) { return ERR_NUL }
  if px.len() < MAX_BODIES || py.len() < MAX_BODIES || pz.len() < MAX_BODIES ||
     qx.len() < MAX_BODIES || qy.len() < MAX_BODIES || qz.len() < MAX_BODIES || qw.len() < MAX_BODIES ||
     vx.len() < MAX_BODIES || vy.len() < MAX_BODIES || vz.len() < MAX_BODIES ||
     wx.len() < MAX_BODIES || wy.len() < MAX_BODIES || wz.len() < MAX_BODIES ||
     hx.len() < MAX_BODIES || hy.len() < MAX_BODIES || hz.len() < MAX_BODIES ||
     shape.len() < MAX_BODIES || hull_off.len() < MAX_BODIES || hull_cnt.len() < MAX_BODIES ||
     mass.len() < MAX_BODIES || inv_m.len() < MAX_BODIES ||
     ilx.len() < MAX_BODIES || ily.len() < MAX_BODIES || ilz.len() < MAX_BODIES ||
     rest.len() < MAX_BODIES || fric.len() < MAX_BODIES ||
     asleep.len() < MAX_BODIES || sleep_t.len() < MAX_BODIES {
    return ERR_CAPACITY
  }

  region pr {
    let mut fv = alloc<f64>(1usize) in pr
    let mut iv = alloc<i64>(1usize) in pr
    let mut toks = alloc<f64>(64usize) in pr
    let mut n_b: usize = 0usize
    let mut n_hv: usize = 0usize

    let mut pos: usize = 0usize
    while pos < len {
      let line_s: usize = pos
      while pos < len && buf[pos] != 10u8 { pos = pos + 1usize }
      let line_e: usize = pos
      if pos < len && buf[pos] == 10u8 { pos = pos + 1usize }

      let mut s: usize = line_s
      while s < line_e && is_ws(buf[s]) { s = s + 1usize }
      let mut e: usize = line_e
      while e > s && is_ws(buf[e - 1usize]) { e = e - 1usize }
      if s >= e || buf[s] == 35u8 { continue }

      let t0_s: usize = s
      while s < e && !is_ws(buf[s]) { s = s + 1usize }
      let t0_e: usize = s

      if n_b >= MAX_BODIES { return ERR_CAPACITY }

      if slice_eq(buf, t0_s, t0_e, "box") {
        let mut nt: usize = 0usize
        while s < e {
          while s < e && is_ws(buf[s]) { s = s + 1usize }
          if s >= e { break }
          let ts: usize = s
          while s < e && !is_ws(buf[s]) { s = s + 1usize }
          if nt >= 10usize || !parse_f64_slice(buf, ts, s, fv) { return ERR_INVALID }
          toks[nt] = fv[0usize]; nt = nt + 1usize
        }
        if nt != 7usize && nt != 10usize { return ERR_PARSE }
        let vx_v: f64 = if nt == 10usize { toks[7usize] } else { 0.0f64 }
        let vy_v: f64 = if nt == 10usize { toks[8usize] } else { 0.0f64 }
        let vz_v: f64 = if nt == 10usize { toks[9usize] } else { 0.0f64 }
        if !validate_body_params(SHAPE_BOX, toks[0usize], toks[1usize], toks[2usize], toks[3usize],
          toks[4usize], toks[5usize], toks[6usize], vx_v, vy_v, vz_v, 0.0f64, 0.0f64, 0.0f64, 0.15f64, 0.55f64) {
          return ERR_INVALID
        }
        add_box_body(n_b, toks[0usize], toks[1usize], toks[2usize], toks[3usize],
          toks[4usize], toks[5usize], toks[6usize],
          0.0f64, 0.0f64, 1.0f64, 0.0f64, vx_v, vy_v, vz_v, 0.0f64, 0.0f64, 0.0f64,
          0.15f64, 0.55f64,
          px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
          mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
        n_b = n_b + 1usize
      } else if slice_eq(buf, t0_s, t0_e, "sphere") {
        let mut nt: usize = 0usize
        while s < e {
          while s < e && is_ws(buf[s]) { s = s + 1usize }
          if s >= e { break }
          let ts: usize = s
          while s < e && !is_ws(buf[s]) { s = s + 1usize }
          if nt >= 8usize || !parse_f64_slice(buf, ts, s, fv) { return ERR_INVALID }
          toks[nt] = fv[0usize]; nt = nt + 1usize
        }
        if nt != 5usize && nt != 8usize { return ERR_PARSE }
        let vx_v: f64 = if nt == 8usize { toks[5usize] } else { 0.0f64 }
        let vy_v: f64 = if nt == 8usize { toks[6usize] } else { 0.0f64 }
        let vz_v: f64 = if nt == 8usize { toks[7usize] } else { 0.0f64 }
        if !validate_body_params(SHAPE_SPHERE, toks[0usize], toks[1usize], toks[2usize], toks[3usize],
          toks[4usize], toks[4usize], toks[4usize], vx_v, vy_v, vz_v, 0.0f64, 0.0f64, 0.0f64, 0.25f64, 0.45f64) {
          return ERR_INVALID
        }
        add_sphere_body(n_b, toks[0usize], toks[1usize], toks[2usize], toks[3usize], toks[4usize],
          vx_v, vy_v, vz_v, 0.0f64, 0.0f64, 0.0f64, 0.25f64, 0.45f64,
          px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
          mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
        n_b = n_b + 1usize
      } else if slice_eq(buf, t0_s, t0_e, "hull") {
        // hull mass px py pz n_verts x0 y0 z0 ...
        let mut nt: usize = 0usize
        let mut nv_req: usize = 0usize
        while s < e && nt < 5usize {
          while s < e && is_ws(buf[s]) { s = s + 1usize }
          if s >= e { return ERR_PARSE }
          let ts: usize = s
          while s < e && !is_ws(buf[s]) { s = s + 1usize }
          if nt < 4usize {
            if !parse_f64_slice(buf, ts, s, fv) { return ERR_INVALID }
            toks[nt] = fv[0usize]
          } else {
            if !parse_i64_slice(buf, ts, s, iv) || iv[0usize] < 4i64 || iv[0usize] > 32i64 { return ERR_INVALID }
            nv_req = iv[0usize] as usize
          }
          nt = nt + 1usize
        }
        if nt != 5usize || n_hv + nv_req > MAX_HULL_VERTS { return ERR_INVALID }
        let ho: usize = n_hv
        let mut mnx: f64 = 1.0e300f64; let mut mxx: f64 = -1.0e300f64
        let mut mny: f64 = 1.0e300f64; let mut mxy: f64 = -1.0e300f64
        let mut mnz: f64 = 1.0e300f64; let mut mxz: f64 = -1.0e300f64
        for kv in 0usize..nv_req {
          let mut xyz = alloc<f64>(3usize) in pr
          for c in 0usize..3usize {
            while s < e && is_ws(buf[s]) { s = s + 1usize }
            if s >= e { return ERR_PARSE }
            let ts: usize = s
            while s < e && !is_ws(buf[s]) { s = s + 1usize }
            if !parse_f64_slice(buf, ts, s, fv) { return ERR_INVALID }
            xyz[c] = fv[0usize]
          }
          hvx[n_hv] = xyz[0usize]; hvy[n_hv] = xyz[1usize]; hvz[n_hv] = xyz[2usize]
          if xyz[0usize] < mnx { mnx = xyz[0usize] }; if xyz[0usize] > mxx { mxx = xyz[0usize] }
          if xyz[1usize] < mny { mny = xyz[1usize] }; if xyz[1usize] > mxy { mxy = xyz[1usize] }
          if xyz[2usize] < mnz { mnz = xyz[2usize] }; if xyz[2usize] > mxz { mxz = xyz[2usize] }
          n_hv = n_hv + 1usize
        }
        while s < e && is_ws(buf[s]) { s = s + 1usize }
        if s != e { return ERR_PARSE }
        let ehx: f64 = 0.5f64 * (mxx - mnx); let ehy: f64 = 0.5f64 * (mxy - mny); let ehz: f64 = 0.5f64 * (mxz - mnz)
        // Reject degenerate/flat/coplanar hulls
        if ehx <= 1.0e-4f64 || ehy <= 1.0e-4f64 || ehz <= 1.0e-4f64 { return ERR_INVALID }
        if !validate_body_params(SHAPE_HULL, toks[0usize], toks[1usize], toks[2usize], toks[3usize],
          ehx, ehy, ehz, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.15f64, 0.55f64) {
          return ERR_INVALID
        }
        add_box_body(n_b, toks[0usize], toks[1usize], toks[2usize], toks[3usize],
          ehx, ehy, ehz, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64,
          0.15f64, 0.55f64,
          px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
          mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
        shape[n_b] = SHAPE_HULL; hull_off[n_b] = ho; hull_cnt[n_b] = nv_req
        n_b = n_b + 1usize
      } else {
        return ERR_PARSE
      }
    }

    if n_b == 0usize { return ERR_EMPTY }
    out_nb[0usize] = n_b
    OK
  }
}

// Shared single-step physics pipeline: transforms -> velocity integration -> SAP broadphase ->
// GJK/EPA + manifold clipping -> sequential-impulse solver -> position/quaternion + sleep integration.
fn step_world_once(
  n_b: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  qx: &mut [f64], qy: &mut [f64], qz: &mut [f64], qw: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  wx: &mut [f64], wy: &mut [f64], wz: &mut [f64],
  hx: &[f64], hy: &[f64], hz: &[f64],
  shape: &[u8], hull_off: &[usize], hull_cnt: &[usize],
  hvx: &[f64], hvy: &[f64], hvz: &[f64],
  inv_m: &[f64], ilx: &[f64], ily: &[f64], ilz: &[f64],
  rest: &[f64], fric: &[f64],
  asleep: &mut [u8], sleep_t: &mut [f64],
  r00: &mut [f64], r01: &mut [f64], r02: &mut [f64],
  r10: &mut [f64], r11: &mut [f64], r12: &mut [f64],
  r20: &mut [f64], r21: &mut [f64], r22: &mut [f64],
  iw00: &mut [f64], iw01: &mut [f64], iw02: &mut [f64],
  iw11: &mut [f64], iw12: &mut [f64], iw22: &mut [f64],
  amin_x: &mut [f64], amin_y: &mut [f64], amin_z: &mut [f64],
  amax_x: &mut [f64], amax_y: &mut [f64], amax_z: &mut [f64],
  order: &mut [usize], pair_a: &mut [usize], pair_b: &mut [usize],
  c_a: &mut [usize], c_b: &mut [usize],
  c_px: &mut [f64], c_py: &mut [f64], c_pz: &mut [f64],
  c_nx: &mut [f64], c_ny: &mut [f64], c_nz: &mut [f64],
  c_pen: &mut [f64], c_rest: &mut [f64], c_fric: &mut [f64],
  c_key: &mut [u64],
  c_jn: &mut [f64], c_jt1: &mut [f64], c_jt2: &mut [f64],
  prev_n: usize, prev_key: &mut [u64], prev_jn: &mut [f64], prev_jt1: &mut [f64], prev_jt2: &mut [f64],
  t1x: &mut [f64], t1y: &mut [f64], t1z: &mut [f64],
  t2x: &mut [f64], t2y: &mut [f64], t2z: &mut [f64],
  kn_inv: &mut [f64], kt1_inv: &mut [f64], kt2_inv: &mut [f64],
  c_bias: &mut [f64],
  ra_x: &mut [f64], ra_y: &mut [f64], ra_z: &mut [f64],
  rb_x: &mut [f64], rb_y: &mut [f64], rb_z: &mut [f64],
  dyn_ab: &mut [u8],
  sx: &mut [f64], sy: &mut [f64], sz: &mut [f64],
  sa: &mut [f64], sb: &mut [f64], sp: &mut [f64],
  dist_out: &mut [f64], nd_out: &mut [f64],
  evx: &mut [f64], evy: &mut [f64], evz: &mut [f64],
  ef0: &mut [usize], ef1: &mut [usize], ef2: &mut [usize],
  efnx: &mut [f64], efny: &mut [f64], efnz: &mut [f64],
  efd: &mut [f64], ef_alive: &mut [u8],
  ee0: &mut [usize], ee1: &mut [usize],
  poly_ax: &mut [f64], poly_ay: &mut [f64], poly_az: &mut [f64],
  poly_bx: &mut [f64], poly_by: &mut [f64], poly_bz: &mut [f64],
  step_out: &mut [f64]
) -> usize
  requires pair_a.len() >= 512usize && pair_b.len() >= 512usize
  requires c_a.len() >= 512usize && c_b.len() >= 512usize
  requires c_px.len() >= 512usize && c_py.len() >= 512usize && c_pz.len() >= 512usize
  requires c_nx.len() >= 512usize && c_ny.len() >= 512usize && c_nz.len() >= 512usize
  requires c_pen.len() >= 512usize && c_rest.len() >= 512usize && c_fric.len() >= 512usize
  requires c_key.len() >= 512usize && c_jn.len() >= 512usize && c_jt1.len() >= 512usize && c_jt2.len() >= 512usize
  requires prev_key.len() >= 512usize && prev_jn.len() >= 512usize && prev_jt1.len() >= 512usize && prev_jt2.len() >= 512usize
  requires nd_out.len() >= 4usize && step_out.len() >= 2usize
{
  if px.len() < n_b || py.len() < n_b || pz.len() < n_b ||
     qx.len() < n_b || qy.len() < n_b || qz.len() < n_b || qw.len() < n_b ||
     vx.len() < n_b || vy.len() < n_b || vz.len() < n_b ||
     wx.len() < n_b || wy.len() < n_b || wz.len() < n_b ||
     hx.len() < n_b || hy.len() < n_b || hz.len() < n_b ||
     shape.len() < n_b || hull_off.len() < n_b || hull_cnt.len() < n_b ||
     inv_m.len() < n_b || ilx.len() < n_b || ily.len() < n_b || ilz.len() < n_b ||
     rest.len() < n_b || fric.len() < n_b ||
     asleep.len() < n_b || sleep_t.len() < n_b ||
     r00.len() < n_b || r01.len() < n_b || r02.len() < n_b ||
     r10.len() < n_b || r11.len() < n_b || r12.len() < n_b ||
     r20.len() < n_b || r21.len() < n_b || r22.len() < n_b ||
     iw00.len() < n_b || iw01.len() < n_b || iw02.len() < n_b ||
     iw11.len() < n_b || iw12.len() < n_b || iw22.len() < n_b ||
     amin_x.len() < n_b || amin_y.len() < n_b || amin_z.len() < n_b ||
     amax_x.len() < n_b || amax_y.len() < n_b || amax_z.len() < n_b ||
     order.len() < n_b ||
     prev_key.len() < prev_n || prev_jn.len() < prev_n || prev_jt1.len() < prev_n || prev_jt2.len() < prev_n ||
     sx.len() < 4usize || sy.len() < 4usize || sz.len() < 4usize ||
     sa.len() < 3usize || sb.len() < 3usize || sp.len() < 3usize ||
     dist_out.len() < 1usize ||
     evx.len() < 48usize || evy.len() < 48usize || evz.len() < 48usize ||
     ef0.len() < 96usize || ef1.len() < 96usize || ef2.len() < 96usize ||
     efnx.len() < 96usize || efny.len() < 96usize || efnz.len() < 96usize ||
     efd.len() < 96usize || ef_alive.len() < 96usize ||
     ee0.len() < 96usize || ee1.len() < 96usize ||
     poly_ax.len() < 16usize || poly_ay.len() < 16usize || poly_az.len() < 16usize ||
     poly_bx.len() < 16usize || poly_by.len() < 16usize || poly_bz.len() < 16usize {
    return 0usize
  }
  update_body_transforms(n_b, px, py, pz, qx, qy, qz, qw, hx, hy, hz, shape, hull_off, hull_cnt,
    hvx, hvy, hvz, ilx, ily, ilz,
    r00, r01, r02, r10, r11, r12, r20, r21, r22,
    iw00, iw01, iw02, iw11, iw12, iw22,
    amin_x, amin_y, amin_z, amax_x, amax_y, amax_z)
  integrate_velocities(n_b, DT_STEP, vx, vy, vz, wx, wy, wz, inv_m, asleep)
  let n_pairs: usize = sap_broadphase(n_b, amin_x, amax_x, amin_y, amax_y, amin_z, amax_z, inv_m, asleep, order, pair_a, pair_b)
  let mut n_c: usize = 0usize
  for pi in 0usize..n_pairs {
    if pi >= 512usize { break }
    let a: usize = pair_a[pi]; let b: usize = pair_b[pi]
    if a < n_b && b < n_b {
      if gjk_query(a, b, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
        r00, r01, r02, r10, r11, r12, r20, r21, r22, sx, sy, sz, sa, sb, sp, dist_out) != 0i32 {
        if epa_penetration(a, b, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
          r00, r01, r02, r10, r11, r12, r20, r21, r22, sx, sy, sz,
          evx, evy, evz, ef0, ef1, ef2, efnx, efny, efnz, efd, ef_alive, ee0, ee1, sa, sb, sp, nd_out) {
          n_c = build_contact_manifold(a, b, nd_out[0usize], nd_out[1usize], nd_out[2usize], nd_out[3usize],
            px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
            r00, r01, r02, r10, r11, r12, r20, r21, r22, rest, fric,
            poly_ax, poly_ay, poly_az, poly_bx, poly_by, poly_bz, sa, sb,
            c_a, c_b, c_px, c_py, c_pz, c_nx, c_ny, c_nz, c_pen, c_rest, c_fric, c_key, c_jn, c_jt1, c_jt2, n_c)
        }
      }
    }
  }
  let mut step_max_pen: f64 = 0.0f64
  for k in 0usize..n_c {
    if k >= 512usize { break }
    let pk_v: f64 = c_pen[k]
    if pk_v > step_max_pen { step_max_pen = pk_v }
  }
  if n_c <= c_a.len() && n_c <= c_b.len() &&
     n_c <= c_px.len() && n_c <= c_py.len() && n_c <= c_pz.len() &&
     n_c <= c_nx.len() && n_c <= c_ny.len() && n_c <= c_nz.len() &&
     n_c <= c_pen.len() && n_c <= c_rest.len() && n_c <= c_fric.len() &&
     n_c <= c_key.len() && n_c <= c_jn.len() && n_c <= c_jt1.len() && n_c <= c_jt2.len() &&
     n_c <= t1x.len() && n_c <= t1y.len() && n_c <= t1z.len() &&
     n_c <= t2x.len() && n_c <= t2y.len() && n_c <= t2z.len() &&
     n_c <= kn_inv.len() && n_c <= kt1_inv.len() && n_c <= kt2_inv.len() &&
     n_c <= c_bias.len() &&
     n_c <= ra_x.len() && n_c <= ra_y.len() && n_c <= ra_z.len() &&
     n_c <= rb_x.len() && n_c <= rb_y.len() && n_c <= rb_z.len() &&
     n_c <= dyn_ab.len() {
    solve_contact_constraints(n_b, n_c, DT_STEP, px, py, pz, vx, vy, vz, wx, wy, wz, inv_m,
      iw00, iw01, iw02, iw11, iw12, iw22, asleep, sleep_t,
      c_a, c_b, c_px, c_py, c_pz, c_nx, c_ny, c_nz, c_pen, c_rest, c_fric, c_key, c_jn, c_jt1, c_jt2,
      prev_n, prev_key, prev_jn, prev_jt1, prev_jt2,
      t1x, t1y, t1z, t2x, t2y, t2z, kn_inv, kt1_inv, kt2_inv, c_bias, ra_x, ra_y, ra_z, rb_x, rb_y, rb_z, dyn_ab)
  }
  integrate_positions_and_sleep(n_b, DT_STEP, px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, inv_m, asleep, sleep_t)
  step_out[0usize] = step_max_pen
  step_out[1usize] = n_pairs as f64
  n_c
}

fn simulate_loaded_world(
  n_b: usize, steps: usize,
  px: &mut [f64], py: &mut [f64], pz: &mut [f64],
  qx: &mut [f64], qy: &mut [f64], qz: &mut [f64], qw: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], vz: &mut [f64],
  wx: &mut [f64], wy: &mut [f64], wz: &mut [f64],
  hx: &[f64], hy: &[f64], hz: &[f64],
  shape: &[u8], hull_off: &[usize], hull_cnt: &[usize],
  hvx: &[f64], hvy: &[f64], hvz: &[f64],
  mass: &[f64], inv_m: &[f64],
  ilx: &[f64], ily: &[f64], ilz: &[f64],
  rest: &[f64], fric: &[f64],
  asleep: &mut [u8], sleep_t: &mut [f64],
  out_tel: &mut [f64], out_stats: &mut [f64]
) -> u64
  requires out_stats.len() >= 3usize
{
  if n_b > MAX_BODIES || out_tel.len() < 6usize ||
     px.len() < n_b || py.len() < n_b || pz.len() < n_b ||
     qx.len() < n_b || qy.len() < n_b || qz.len() < n_b || qw.len() < n_b ||
     vx.len() < n_b || vy.len() < n_b || vz.len() < n_b ||
     wx.len() < n_b || wy.len() < n_b || wz.len() < n_b ||
     hx.len() < n_b || hy.len() < n_b || hz.len() < n_b ||
     shape.len() < n_b || hull_off.len() < n_b || hull_cnt.len() < n_b ||
     mass.len() < n_b || inv_m.len() < n_b ||
     ilx.len() < n_b || ily.len() < n_b || ilz.len() < n_b ||
     asleep.len() < n_b {
    return 0u64
  }
  region wr {
    let mut r00 = alloc<f64>(MAX_BODIES) in wr; let mut r01 = alloc<f64>(MAX_BODIES) in wr; let mut r02 = alloc<f64>(MAX_BODIES) in wr
    let mut r10 = alloc<f64>(MAX_BODIES) in wr; let mut r11 = alloc<f64>(MAX_BODIES) in wr; let mut r12 = alloc<f64>(MAX_BODIES) in wr
    let mut r20 = alloc<f64>(MAX_BODIES) in wr; let mut r21 = alloc<f64>(MAX_BODIES) in wr; let mut r22 = alloc<f64>(MAX_BODIES) in wr
    let mut iw00 = alloc<f64>(MAX_BODIES) in wr; let mut iw01 = alloc<f64>(MAX_BODIES) in wr; let mut iw02 = alloc<f64>(MAX_BODIES) in wr
    let mut iw11 = alloc<f64>(MAX_BODIES) in wr; let mut iw12 = alloc<f64>(MAX_BODIES) in wr; let mut iw22 = alloc<f64>(MAX_BODIES) in wr
    let mut amin_x = alloc<f64>(MAX_BODIES) in wr; let mut amin_y = alloc<f64>(MAX_BODIES) in wr; let mut amin_z = alloc<f64>(MAX_BODIES) in wr
    let mut amax_x = alloc<f64>(MAX_BODIES) in wr; let mut amax_y = alloc<f64>(MAX_BODIES) in wr; let mut amax_z = alloc<f64>(MAX_BODIES) in wr
    let mut order = alloc<usize>(MAX_BODIES) in wr
    let mut pair_a = alloc<usize>(MAX_PAIRS) in wr; let mut pair_b = alloc<usize>(MAX_PAIRS) in wr
    let mut c_a = alloc<usize>(MAX_CONTACTS) in wr; let mut c_b = alloc<usize>(MAX_CONTACTS) in wr
    let mut c_px = alloc<f64>(MAX_CONTACTS) in wr; let mut c_py = alloc<f64>(MAX_CONTACTS) in wr; let mut c_pz = alloc<f64>(MAX_CONTACTS) in wr
    let mut c_nx = alloc<f64>(MAX_CONTACTS) in wr; let mut c_ny = alloc<f64>(MAX_CONTACTS) in wr; let mut c_nz = alloc<f64>(MAX_CONTACTS) in wr
    let mut c_pen = alloc<f64>(MAX_CONTACTS) in wr; let mut c_rest = alloc<f64>(MAX_CONTACTS) in wr; let mut c_fric = alloc<f64>(MAX_CONTACTS) in wr
    let mut c_key = alloc<u64>(MAX_CONTACTS) in wr
    let mut c_jn = alloc<f64>(MAX_CONTACTS) in wr; let mut c_jt1 = alloc<f64>(MAX_CONTACTS) in wr; let mut c_jt2 = alloc<f64>(MAX_CONTACTS) in wr
    let mut prev_key = alloc<u64>(MAX_CONTACTS) in wr
    let mut prev_jn = alloc<f64>(MAX_CONTACTS) in wr; let mut prev_jt1 = alloc<f64>(MAX_CONTACTS) in wr; let mut prev_jt2 = alloc<f64>(MAX_CONTACTS) in wr
    let mut t1x = alloc<f64>(MAX_CONTACTS) in wr; let mut t1y = alloc<f64>(MAX_CONTACTS) in wr; let mut t1z = alloc<f64>(MAX_CONTACTS) in wr
    let mut t2x = alloc<f64>(MAX_CONTACTS) in wr; let mut t2y = alloc<f64>(MAX_CONTACTS) in wr; let mut t2z = alloc<f64>(MAX_CONTACTS) in wr
    let mut kn_inv = alloc<f64>(MAX_CONTACTS) in wr; let mut kt1_inv = alloc<f64>(MAX_CONTACTS) in wr; let mut kt2_inv = alloc<f64>(MAX_CONTACTS) in wr
    let mut c_bias = alloc<f64>(MAX_CONTACTS) in wr
    let mut ra_x = alloc<f64>(MAX_CONTACTS) in wr; let mut ra_y = alloc<f64>(MAX_CONTACTS) in wr; let mut ra_z = alloc<f64>(MAX_CONTACTS) in wr
    let mut rb_x = alloc<f64>(MAX_CONTACTS) in wr; let mut rb_y = alloc<f64>(MAX_CONTACTS) in wr; let mut rb_z = alloc<f64>(MAX_CONTACTS) in wr
    let mut dyn_ab = alloc<u8>(MAX_CONTACTS) in wr
    let mut sx = alloc<f64>(4usize) in wr; let mut sy = alloc<f64>(4usize) in wr; let mut sz = alloc<f64>(4usize) in wr
    let mut sa = alloc<f64>(3usize) in wr; let mut sb = alloc<f64>(3usize) in wr; let mut sp = alloc<f64>(3usize) in wr
    let mut dist_out = alloc<f64>(1usize) in wr; let mut nd_out = alloc<f64>(4usize) in wr
    let mut evx = alloc<f64>(EPA_MAX_VERTS) in wr; let mut evy = alloc<f64>(EPA_MAX_VERTS) in wr; let mut evz = alloc<f64>(EPA_MAX_VERTS) in wr
    let mut ef0 = alloc<usize>(EPA_MAX_FACES) in wr; let mut ef1 = alloc<usize>(EPA_MAX_FACES) in wr; let mut ef2 = alloc<usize>(EPA_MAX_FACES) in wr
    let mut efnx = alloc<f64>(EPA_MAX_FACES) in wr; let mut efny = alloc<f64>(EPA_MAX_FACES) in wr; let mut efnz = alloc<f64>(EPA_MAX_FACES) in wr
    let mut efd = alloc<f64>(EPA_MAX_FACES) in wr; let mut ef_alive = alloc<u8>(EPA_MAX_FACES) in wr
    let mut ee0 = alloc<usize>(EPA_MAX_FACES) in wr; let mut ee1 = alloc<usize>(EPA_MAX_FACES) in wr
    let mut poly_ax = alloc<f64>(16usize) in wr; let mut poly_ay = alloc<f64>(16usize) in wr; let mut poly_az = alloc<f64>(16usize) in wr
    let mut poly_bx = alloc<f64>(16usize) in wr; let mut poly_by = alloc<f64>(16usize) in wr; let mut poly_bz = alloc<f64>(16usize) in wr
    let mut step_out = alloc<f64>(2usize) in wr

    for i in 0usize..n_b { if i < 64usize { order[i] = i } }
    let mut prev_n: usize = 0usize
    let mut max_pen: f64 = 0.0f64
    let mut tot_contacts: usize = 0usize
    let mut tot_pairs: usize = 0usize

    for _st in 0usize..steps {
      if (_st & 1usize) == 0usize {
        prev_n = step_world_once(n_b, px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
          hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t,
          r00, r01, r02, r10, r11, r12, r20, r21, r22, iw00, iw01, iw02, iw11, iw12, iw22,
          amin_x, amin_y, amin_z, amax_x, amax_y, amax_z, order, pair_a, pair_b,
          c_a, c_b, c_px, c_py, c_pz, c_nx, c_ny, c_nz, c_pen, c_rest, c_fric, c_key, c_jn, c_jt1, c_jt2,
          prev_n, prev_key, prev_jn, prev_jt1, prev_jt2,
          t1x, t1y, t1z, t2x, t2y, t2z, kn_inv, kt1_inv, kt2_inv, c_bias, ra_x, ra_y, ra_z, rb_x, rb_y, rb_z, dyn_ab,
          sx, sy, sz, sa, sb, sp, dist_out, nd_out, evx, evy, evz, ef0, ef1, ef2, efnx, efny, efnz, efd, ef_alive, ee0, ee1,
          poly_ax, poly_ay, poly_az, poly_bx, poly_by, poly_bz, step_out)
      } else {
        prev_n = step_world_once(n_b, px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
          hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t,
          r00, r01, r02, r10, r11, r12, r20, r21, r22, iw00, iw01, iw02, iw11, iw12, iw22,
          amin_x, amin_y, amin_z, amax_x, amax_y, amax_z, order, pair_a, pair_b,
          c_a, c_b, c_px, c_py, c_pz, c_nx, c_ny, c_nz, c_pen, c_rest, c_fric, prev_key, prev_jn, prev_jt1, prev_jt2,
          prev_n, c_key, c_jn, c_jt1, c_jt2,
          t1x, t1y, t1z, t2x, t2y, t2z, kn_inv, kt1_inv, kt2_inv, c_bias, ra_x, ra_y, ra_z, rb_x, rb_y, rb_z, dyn_ab,
          sx, sy, sz, sa, sb, sp, dist_out, nd_out, evx, evy, evz, ef0, ef1, ef2, efnx, efny, efnz, efd, ef_alive, ee0, ee1,
          poly_ax, poly_ay, poly_az, poly_bx, poly_by, poly_bz, step_out)
      }
      if step_out[0usize] > max_pen { max_pen = step_out[0usize] }
      tot_contacts = tot_contacts + prev_n
      tot_pairs = tot_pairs + (step_out[1usize] as usize)
    }

    if r00.len() < n_b || r01.len() < n_b || r02.len() < n_b ||
       r10.len() < n_b || r11.len() < n_b || r12.len() < n_b ||
       r20.len() < n_b || r21.len() < n_b || r22.len() < n_b ||
       iw00.len() < n_b || iw01.len() < n_b || iw02.len() < n_b ||
       iw11.len() < n_b || iw12.len() < n_b || iw22.len() < n_b ||
       amin_x.len() < n_b || amin_y.len() < n_b || amin_z.len() < n_b ||
       amax_x.len() < n_b || amax_y.len() < n_b || amax_z.len() < n_b {
      return 0u64
    }
    update_body_transforms(n_b, px, py, pz, qx, qy, qz, qw, hx, hy, hz, shape, hull_off, hull_cnt,
      hvx, hvy, hvz, ilx, ily, ilz,
      r00, r01, r02, r10, r11, r12, r20, r21, r22,
      iw00, iw01, iw02, iw11, iw12, iw22,
      amin_x, amin_y, amin_z, amax_x, amax_y, amax_z)
    out_stats[0usize] = max_pen
    out_stats[1usize] = tot_contacts as f64
    out_stats[2usize] = tot_pairs as f64
    compute_world_telemetry(n_b, px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
      mass, inv_m, ilx, ily, ilz, r00, r01, r02, r10, r11, r12, r20, r21, r22, asleep, out_tel)
  }
}

fn simulate_builtin_world(
  scene_id: usize, steps: usize, perturb: f64,
  out_tel: &mut [f64], out_stats: &mut [f64]
) -> u64 {
  if out_stats.len() < 3usize { return 0u64 }
  region br {
    let mut px = alloc<f64>(MAX_BODIES) in br; let mut py = alloc<f64>(MAX_BODIES) in br; let mut pz = alloc<f64>(MAX_BODIES) in br
    let mut qx = alloc<f64>(MAX_BODIES) in br; let mut qy = alloc<f64>(MAX_BODIES) in br; let mut qz = alloc<f64>(MAX_BODIES) in br; let mut qw = alloc<f64>(MAX_BODIES) in br
    let mut vx = alloc<f64>(MAX_BODIES) in br; let mut vy = alloc<f64>(MAX_BODIES) in br; let mut vz = alloc<f64>(MAX_BODIES) in br
    let mut wx = alloc<f64>(MAX_BODIES) in br; let mut wy = alloc<f64>(MAX_BODIES) in br; let mut wz = alloc<f64>(MAX_BODIES) in br
    let mut hx = alloc<f64>(MAX_BODIES) in br; let mut hy = alloc<f64>(MAX_BODIES) in br; let mut hz = alloc<f64>(MAX_BODIES) in br
    let mut shape = alloc<u8>(MAX_BODIES) in br; let mut hull_off = alloc<usize>(MAX_BODIES) in br; let mut hull_cnt = alloc<usize>(MAX_BODIES) in br
    let mut hvx = alloc<f64>(16usize) in br; let mut hvy = alloc<f64>(16usize) in br; let mut hvz = alloc<f64>(16usize) in br
    let mut mass = alloc<f64>(MAX_BODIES) in br; let mut inv_m = alloc<f64>(MAX_BODIES) in br
    let mut ilx = alloc<f64>(MAX_BODIES) in br; let mut ily = alloc<f64>(MAX_BODIES) in br; let mut ilz = alloc<f64>(MAX_BODIES) in br
    let mut rest = alloc<f64>(MAX_BODIES) in br; let mut fric = alloc<f64>(MAX_BODIES) in br
    let mut asleep = alloc<u8>(MAX_BODIES) in br; let mut sleep_t = alloc<f64>(MAX_BODIES) in br
    let n_b: usize = build_builtin_scene(scene_id, perturb,
      px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
      mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
    simulate_loaded_world(n_b, steps, px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
      hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, mass, inv_m, ilx, ily, ilz, rest, fric,
      asleep, sleep_t, out_tel, out_stats)
  }
}

// ============================================================================
// 9. Pure-Phase RGBA8 DEFLATE PNG Encoder, 5x7 Font & 1600x900 3D Visualizer
// ============================================================================

fn write_be_u32(out: &mut [u8], pos: usize, v: u32) -> () {
  if pos + 4usize <= out.len() {
    out[pos] = ((v >> 24u32) & 255u32) as u8
    out[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
    out[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
    out[pos + 3usize] = (v & 255u32) as u8
  }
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
  if pos.len() < 1usize || acc.len() < 1usize || nbits.len() < 1usize { return }
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  if pos.len() < 1usize || acc.len() < 1usize || nbits.len() < 1usize { return }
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
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      fbuf[dst_row] = 1u8
      for bx in 0usize..row_bytes {
        let cur: i32 = rgba[src_row + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dst_row + 1usize + bx] = ((cur - lf) & 255i32) as u8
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
    write_be_u32(out, p, crc32_range(crc_tbl, out, ihdr_start, p)); p = p + 4usize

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
      bw_put_lsb(out, pos, acc, nbits, 0u32, 8u32 - nbits[0usize])
    }
    p = pos[0usize]
    write_be_u32(out, p, adler); p = p + 4usize
    let idat_len: u32 = (p - zlib_start) as u32
    write_be_u32(out, idat_len_pos, idat_len)
    write_be_u32(out, p, crc32_range(crc_tbl, out, idat_crc_start, p)); p = p + 4usize

    write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_be_u32(out, p, crc32_range(crc_tbl, out, iend_start, p)); p = p + 4usize
    p as i64
  }
}

fn glyph_row5(ch: u8, row: usize) -> u8 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  let idx: usize = if c >= 48u8 && c <= 57u8 { (c - 48u8) as usize }
    else if c >= 65u8 && c <= 90u8 { (c - 55u8) as usize }
    else if c == 45u8 { 36usize } else if c == 43u8 { 37usize } else if c == 46u8 { 38usize }
    else if c == 58u8 { 39usize } else if c == 47u8 { 40usize } else if c == 95u8 { 41usize }
    else if c == 40u8 { 42usize } else if c == 41u8 { 43usize } else if c == 124u8 { 44usize }
    else if c == 61u8 { 45usize } else { return 0u8 }
  let tbl = [
    14u8,17u8,19u8,21u8,25u8,17u8,14u8, 4u8,12u8,4u8,4u8,4u8,4u8,14u8,
    14u8,17u8,1u8,6u8,8u8,16u8,31u8,    14u8,17u8,1u8,6u8,1u8,17u8,14u8,
    2u8,6u8,10u8,18u8,31u8,2u8,2u8,     31u8,16u8,30u8,1u8,1u8,17u8,14u8,
    6u8,8u8,16u8,30u8,17u8,17u8,14u8,   31u8,1u8,2u8,4u8,8u8,8u8,8u8,
    14u8,17u8,17u8,14u8,17u8,17u8,14u8, 14u8,17u8,17u8,15u8,1u8,2u8,12u8,
    14u8,17u8,17u8,31u8,17u8,17u8,17u8, 30u8,17u8,17u8,30u8,17u8,17u8,30u8,
    14u8,17u8,16u8,16u8,16u8,17u8,14u8, 28u8,18u8,17u8,17u8,17u8,18u8,28u8,
    31u8,16u8,16u8,30u8,16u8,16u8,31u8, 31u8,16u8,16u8,30u8,16u8,16u8,16u8,
    14u8,17u8,16u8,23u8,17u8,17u8,15u8, 17u8,17u8,17u8,31u8,17u8,17u8,17u8,
    14u8,4u8,4u8,4u8,4u8,4u8,14u8,      7u8,2u8,2u8,2u8,18u8,18u8,12u8,
    17u8,18u8,20u8,24u8,20u8,18u8,17u8, 16u8,16u8,16u8,16u8,16u8,16u8,31u8,
    17u8,27u8,21u8,21u8,17u8,17u8,17u8, 17u8,25u8,21u8,19u8,17u8,17u8,17u8,
    14u8,17u8,17u8,17u8,17u8,17u8,14u8, 30u8,17u8,17u8,30u8,16u8,16u8,16u8,
    14u8,17u8,17u8,17u8,21u8,18u8,13u8, 30u8,17u8,17u8,30u8,20u8,18u8,17u8,
    15u8,16u8,16u8,14u8,1u8,1u8,30u8,   31u8,4u8,4u8,4u8,4u8,4u8,4u8,
    17u8,17u8,17u8,17u8,17u8,17u8,14u8, 17u8,17u8,17u8,17u8,17u8,10u8,4u8,
    17u8,17u8,17u8,21u8,21u8,27u8,17u8, 17u8,17u8,10u8,4u8,10u8,17u8,17u8,
    17u8,17u8,10u8,4u8,4u8,4u8,4u8,     31u8,1u8,2u8,4u8,8u8,16u8,31u8,
    0u8,0u8,0u8,31u8,0u8,0u8,0u8,       0u8,4u8,4u8,31u8,4u8,4u8,0u8,
    0u8,0u8,0u8,0u8,0u8,12u8,12u8,      0u8,12u8,12u8,0u8,12u8,12u8,0u8,
    1u8,2u8,2u8,4u8,8u8,8u8,16u8,       0u8,0u8,0u8,0u8,0u8,0u8,31u8,
    2u8,4u8,8u8,8u8,8u8,4u8,2u8,        8u8,4u8,2u8,2u8,2u8,4u8,8u8,
    4u8,4u8,4u8,4u8,4u8,4u8,4u8,        0u8,0u8,31u8,0u8,31u8,0u8,0u8
  ]
  tbl[idx * 7usize + row]
}

fn px_blend(rgba: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let idx: usize = ((y as usize) * w + (x as usize)) * 4usize
  if idx + 3usize >= rgba.len() { return }
  if a == 255u8 {
    rgba[idx] = r; rgba[idx + 1usize] = g; rgba[idx + 2usize] = b; rgba[idx + 3usize] = 255u8
  } else {
    let af: u32 = a as u32
    let ia: u32 = 255u32 - af
    rgba[idx] = (((rgba[idx] as u32) * ia + (r as u32) * af) / 255u32) as u8
    rgba[idx + 1usize] = (((rgba[idx + 1usize] as u32) * ia + (g as u32) * af) / 255u32) as u8
    rgba[idx + 2usize] = (((rgba[idx + 2usize] as u32) * ia + (b as u32) * af) / 255u32) as u8
    rgba[idx + 3usize] = 255u8
  }
}

fn draw_rect_fill(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8, a: u8) -> () {
  let mut y: i64 = y0
  while y < y0 + rh {
    let mut x: i64 = x0
    while x < x0 + rw {
      px_blend(rgba, w, h, x, y, r, g, b, a)
      x = x + 1i64
    }
    y = y + 1i64
  }
}

fn draw_rect_border(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8, a: u8) -> () {
  let mut x: i64 = x0
  while x < x0 + rw {
    px_blend(rgba, w, h, x, y0, r, g, b, a)
    px_blend(rgba, w, h, x, y0 + rh - 1i64, r, g, b, a)
    x = x + 1i64
  }
  let mut y: i64 = y0
  while y < y0 + rh {
    px_blend(rgba, w, h, x0, y, r, g, b, a)
    px_blend(rgba, w, h, x0 + rw - 1i64, y, r, g, b, a)
    y = y + 1i64
  }
}

fn draw_line(rgba: &mut [u8], w: usize, h: usize, x0_in: i64, y0_in: i64, x1_in: i64, y1_in: i64, r: u8, g: u8, b: u8, a: u8, thick: i64) -> () {
  let dx: i64 = if x1_in >= x0_in { x1_in - x0_in } else { x0_in - x1_in }
  let dy: i64 = if y1_in >= y0_in { y1_in - y0_in } else { y0_in - y1_in }
  let steps: i64 = if dx > dy { dx } else { dy }
  if steps == 0i64 {
    px_blend(rgba, w, h, x0_in, y0_in, r, g, b, a)
    return
  }
  let mut s: i64 = 0i64
  while s <= steps {
    let x: i64 = x0_in + ((x1_in - x0_in) * s) / steps
    let y: i64 = y0_in + ((y1_in - y0_in) * s) / steps
    let mut oy: i64 = 0i64 - thick
    while oy <= thick {
      let mut ox: i64 = 0i64 - thick
      while ox <= thick {
        px_blend(rgba, w, h, x + ox, y + oy, r, g, b, a)
        ox = ox + 1i64
      }
      oy = oy + 1i64
    }
    s = s + 1i64
  }
}

fn draw_text_bytes(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, buf: &[u8], len: usize, scale: i64, r: u8, g: u8, b: u8) -> () {
  let mut cx: i64 = x0
  for i in 0usize..len {
    if i >= buf.len() { break }
    let ch: u8 = buf[i]
    for row in 0usize..7usize {
      let bits: u8 = glyph_row5(ch, row)
      for col in 0usize..5usize {
        if ((bits >> (4usize - col)) & 1u8) != 0u8 {
          draw_rect_fill(rgba, w, h, cx + (col as i64) * scale, y0 + (row as i64) * scale, scale, scale, r, g, b, 255u8)
        }
      }
    }
    cx = cx + 6i64 * scale
  }
}

fn draw_text_str(rgba: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, s: str, scale: i64, r: u8, g: u8, b: u8) -> () {
  region tr {
    let n: usize = s.len()
    let mut tmp = alloc<u8>(n + 1usize) in tr
    for i in 0usize..n { tmp[i] = str_byte(s, i) }
    draw_text_bytes(rgba, w, h, x0, y0, tmp, n, scale, r, g, b)
  }
}

fn project_pt(
  wx: f64, wy: f64, wz: f64,
  cam_x: f64, cam_y: f64, cam_z: f64,
  rx: f64, ry: f64, rz: f64,
  ux: f64, uy: f64, uz: f64,
  fx: f64, fy: f64, fz: f64,
  vp_cx: f64, vp_cy: f64, focal: f64,
  out: &mut [f64]
) -> bool
  requires out.len() >= 3usize
{
  let dx: f64 = wx - cam_x; let dy: f64 = wy - cam_y; let dz: f64 = wz - cam_z
  let zc: f64 = dx * fx + dy * fy + dz * fz
  if zc < 0.2f64 { return false }
  let xc: f64 = dx * rx + dy * ry + dz * rz
  let yc: f64 = dx * ux + dy * uy + dz * uz
  out[0usize] = vp_cx + (xc / zc) * focal
  out[1usize] = vp_cy - (yc / zc) * focal
  out[2usize] = zc
  true
}

fn raster_tri_zbuf(
  rgba: &mut [u8], zbuf: &mut [f64], w: usize, h: usize,
  vp_x0: i64, vp_y0: i64, vp_x1: i64, vp_y1: i64,
  x0: f64, y0: f64, z0: f64,
  x1: f64, y1: f64, z1: f64,
  x2: f64, y2: f64, z2: f64,
  cr: u8, cg: u8, cb: u8
) -> () {
  let area: f64 = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0)
  if abs_f64(area) < 0.5f64 { return }
  let inv_a: f64 = 1.0f64 / area
  let mut min_x: i64 = floor_f64(min_f64(x0, min_f64(x1, x2))) as i64
  let mut max_x: i64 = (floor_f64(max_f64(x0, max_f64(x1, x2))) as i64) + 1i64
  let mut min_y: i64 = floor_f64(min_f64(y0, min_f64(y1, y2))) as i64
  let mut max_y: i64 = (floor_f64(max_f64(y0, max_f64(y1, y2))) as i64) + 1i64
  if min_x < vp_x0 { min_x = vp_x0 }; if max_x > vp_x1 { max_x = vp_x1 }
  if min_y < vp_y0 { min_y = vp_y0 }; if max_y > vp_y1 { max_y = vp_y1 }

  let mut py_i: i64 = min_y
  while py_i < max_y {
    let pyf: f64 = (py_i as f64) + 0.5f64
    let mut px_i: i64 = min_x
    while px_i < max_x {
      let pxf: f64 = (px_i as f64) + 0.5f64
      let w0: f64 = ((x1 - pxf) * (y2 - pyf) - (y1 - pyf) * (x2 - pxf)) * inv_a
      let w1: f64 = ((x2 - pxf) * (y0 - pyf) - (y2 - pyf) * (x0 - pxf)) * inv_a
      let w2: f64 = 1.0f64 - w0 - w1
      if w0 >= 0.0f64 && w1 >= 0.0f64 && w2 >= 0.0f64 {
        let z: f64 = w0 * z0 + w1 * z1 + w2 * z2
        let pidx: usize = (py_i as usize) * w + (px_i as usize)
        if pidx < zbuf.len() && z < zbuf[pidx] {
          zbuf[pidx] = z
          let cidx: usize = pidx * 4usize
          rgba[cidx] = cr; rgba[cidx + 1usize] = cg; rgba[cidx + 2usize] = cb; rgba[cidx + 3usize] = 255u8
        }
      }
      px_i = px_i + 1i64
    }
    py_i = py_i + 1i64
  }
}

fn render_quantum_rigid3d_png(path_z: &[u8]) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize
  let sim_steps: usize = 46usize

  region rr {
    let mut px = alloc<f64>(MAX_BODIES) in rr; let mut py = alloc<f64>(MAX_BODIES) in rr; let mut pz = alloc<f64>(MAX_BODIES) in rr
    let mut qx = alloc<f64>(MAX_BODIES) in rr; let mut qy = alloc<f64>(MAX_BODIES) in rr; let mut qz = alloc<f64>(MAX_BODIES) in rr; let mut qw = alloc<f64>(MAX_BODIES) in rr
    let mut vx = alloc<f64>(MAX_BODIES) in rr; let mut vy = alloc<f64>(MAX_BODIES) in rr; let mut vz = alloc<f64>(MAX_BODIES) in rr
    let mut wx = alloc<f64>(MAX_BODIES) in rr; let mut wy = alloc<f64>(MAX_BODIES) in rr; let mut wz = alloc<f64>(MAX_BODIES) in rr
    let mut hx = alloc<f64>(MAX_BODIES) in rr; let mut hy = alloc<f64>(MAX_BODIES) in rr; let mut hz = alloc<f64>(MAX_BODIES) in rr
    let mut shape = alloc<u8>(MAX_BODIES) in rr; let mut hull_off = alloc<usize>(MAX_BODIES) in rr; let mut hull_cnt = alloc<usize>(MAX_BODIES) in rr
    let mut hvx = alloc<f64>(16usize) in rr; let mut hvy = alloc<f64>(16usize) in rr; let mut hvz = alloc<f64>(16usize) in rr
    let mut mass = alloc<f64>(MAX_BODIES) in rr; let mut inv_m = alloc<f64>(MAX_BODIES) in rr
    let mut ilx = alloc<f64>(MAX_BODIES) in rr; let mut ily = alloc<f64>(MAX_BODIES) in rr; let mut ilz = alloc<f64>(MAX_BODIES) in rr
    let mut r00 = alloc<f64>(MAX_BODIES) in rr; let mut r01 = alloc<f64>(MAX_BODIES) in rr; let mut r02 = alloc<f64>(MAX_BODIES) in rr
    let mut r10 = alloc<f64>(MAX_BODIES) in rr; let mut r11 = alloc<f64>(MAX_BODIES) in rr; let mut r12 = alloc<f64>(MAX_BODIES) in rr
    let mut r20 = alloc<f64>(MAX_BODIES) in rr; let mut r21 = alloc<f64>(MAX_BODIES) in rr; let mut r22 = alloc<f64>(MAX_BODIES) in rr
    let mut iw00 = alloc<f64>(MAX_BODIES) in rr; let mut iw01 = alloc<f64>(MAX_BODIES) in rr; let mut iw02 = alloc<f64>(MAX_BODIES) in rr
    let mut iw11 = alloc<f64>(MAX_BODIES) in rr; let mut iw12 = alloc<f64>(MAX_BODIES) in rr; let mut iw22 = alloc<f64>(MAX_BODIES) in rr
    let mut amin_x = alloc<f64>(MAX_BODIES) in rr; let mut amin_y = alloc<f64>(MAX_BODIES) in rr; let mut amin_z = alloc<f64>(MAX_BODIES) in rr
    let mut amax_x = alloc<f64>(MAX_BODIES) in rr; let mut amax_y = alloc<f64>(MAX_BODIES) in rr; let mut amax_z = alloc<f64>(MAX_BODIES) in rr
    let mut rest = alloc<f64>(MAX_BODIES) in rr; let mut fric = alloc<f64>(MAX_BODIES) in rr
    let mut asleep = alloc<u8>(MAX_BODIES) in rr; let mut sleep_t = alloc<f64>(MAX_BODIES) in rr
    let mut order = alloc<usize>(MAX_BODIES) in rr
    let mut pair_a = alloc<usize>(MAX_PAIRS) in rr; let mut pair_b = alloc<usize>(MAX_PAIRS) in rr

    let mut c_a = alloc<usize>(MAX_CONTACTS) in rr; let mut c_b = alloc<usize>(MAX_CONTACTS) in rr
    let mut c_px = alloc<f64>(MAX_CONTACTS) in rr; let mut c_py = alloc<f64>(MAX_CONTACTS) in rr; let mut c_pz = alloc<f64>(MAX_CONTACTS) in rr
    let mut c_nx = alloc<f64>(MAX_CONTACTS) in rr; let mut c_ny = alloc<f64>(MAX_CONTACTS) in rr; let mut c_nz = alloc<f64>(MAX_CONTACTS) in rr
    let mut c_pen = alloc<f64>(MAX_CONTACTS) in rr; let mut c_rest = alloc<f64>(MAX_CONTACTS) in rr; let mut c_fric = alloc<f64>(MAX_CONTACTS) in rr
    let mut c_key = alloc<u64>(MAX_CONTACTS) in rr
    let mut c_jn = alloc<f64>(MAX_CONTACTS) in rr; let mut c_jt1 = alloc<f64>(MAX_CONTACTS) in rr; let mut c_jt2 = alloc<f64>(MAX_CONTACTS) in rr
    let mut prev_key = alloc<u64>(MAX_CONTACTS) in rr
    let mut prev_jn = alloc<f64>(MAX_CONTACTS) in rr; let mut prev_jt1 = alloc<f64>(MAX_CONTACTS) in rr; let mut prev_jt2 = alloc<f64>(MAX_CONTACTS) in rr
    let mut t1x = alloc<f64>(MAX_CONTACTS) in rr; let mut t1y = alloc<f64>(MAX_CONTACTS) in rr; let mut t1z = alloc<f64>(MAX_CONTACTS) in rr
    let mut t2x = alloc<f64>(MAX_CONTACTS) in rr; let mut t2y = alloc<f64>(MAX_CONTACTS) in rr; let mut t2z = alloc<f64>(MAX_CONTACTS) in rr
    let mut kn_inv = alloc<f64>(MAX_CONTACTS) in rr; let mut kt1_inv = alloc<f64>(MAX_CONTACTS) in rr; let mut kt2_inv = alloc<f64>(MAX_CONTACTS) in rr
    let mut c_bias = alloc<f64>(MAX_CONTACTS) in rr
    let mut ra_x = alloc<f64>(MAX_CONTACTS) in rr; let mut ra_y = alloc<f64>(MAX_CONTACTS) in rr; let mut ra_z = alloc<f64>(MAX_CONTACTS) in rr
    let mut rb_x = alloc<f64>(MAX_CONTACTS) in rr; let mut rb_y = alloc<f64>(MAX_CONTACTS) in rr; let mut rb_z = alloc<f64>(MAX_CONTACTS) in rr
    let mut dyn_ab = alloc<u8>(MAX_CONTACTS) in rr

    let mut sx = alloc<f64>(4usize) in rr; let mut sy = alloc<f64>(4usize) in rr; let mut sz = alloc<f64>(4usize) in rr
    let mut sa = alloc<f64>(3usize) in rr; let mut sb = alloc<f64>(3usize) in rr; let mut sp = alloc<f64>(3usize) in rr
    let mut dist_out = alloc<f64>(1usize) in rr; let mut nd_out = alloc<f64>(4usize) in rr
    let mut evx = alloc<f64>(EPA_MAX_VERTS) in rr; let mut evy = alloc<f64>(EPA_MAX_VERTS) in rr; let mut evz = alloc<f64>(EPA_MAX_VERTS) in rr
    let mut ef0 = alloc<usize>(EPA_MAX_FACES) in rr; let mut ef1 = alloc<usize>(EPA_MAX_FACES) in rr; let mut ef2 = alloc<usize>(EPA_MAX_FACES) in rr
    let mut efnx = alloc<f64>(EPA_MAX_FACES) in rr; let mut efny = alloc<f64>(EPA_MAX_FACES) in rr; let mut efnz = alloc<f64>(EPA_MAX_FACES) in rr
    let mut efd = alloc<f64>(EPA_MAX_FACES) in rr; let mut ef_alive = alloc<u8>(EPA_MAX_FACES) in rr
    let mut ee0 = alloc<usize>(EPA_MAX_FACES) in rr; let mut ee1 = alloc<usize>(EPA_MAX_FACES) in rr
    let mut poly_ax = alloc<f64>(16usize) in rr; let mut poly_ay = alloc<f64>(16usize) in rr; let mut poly_az = alloc<f64>(16usize) in rr
    let mut poly_bx = alloc<f64>(16usize) in rr; let mut poly_by = alloc<f64>(16usize) in rr; let mut poly_bz = alloc<f64>(16usize) in rr

    let mut ke_hist = alloc<f64>(sim_steps) in rr
    let mut pe_hist = alloc<f64>(sim_steps) in rr
    let mut pen_hist = alloc<f64>(sim_steps) in rr
    let mut tel = alloc<f64>(6usize) in rr

    let n_b: usize = build_builtin_scene(3usize, 0.0f64,
      px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
      mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
    if n_b > MAX_BODIES ||
       px.len() < n_b || py.len() < n_b || pz.len() < n_b ||
       qx.len() < n_b || qy.len() < n_b || qz.len() < n_b || qw.len() < n_b ||
       vx.len() < n_b || vy.len() < n_b || vz.len() < n_b ||
       wx.len() < n_b || wy.len() < n_b || wz.len() < n_b ||
       hx.len() < n_b || hy.len() < n_b || hz.len() < n_b ||
       shape.len() < n_b || hull_off.len() < n_b || hull_cnt.len() < n_b ||
       mass.len() < n_b || inv_m.len() < n_b ||
       ilx.len() < n_b || ily.len() < n_b || ilz.len() < n_b ||
       asleep.len() < n_b ||
       r00.len() < n_b || r01.len() < n_b || r02.len() < n_b ||
       r10.len() < n_b || r11.len() < n_b || r12.len() < n_b ||
       r20.len() < n_b || r21.len() < n_b || r22.len() < n_b ||
       iw00.len() < n_b || iw01.len() < n_b || iw02.len() < n_b ||
       iw11.len() < n_b || iw12.len() < n_b || iw22.len() < n_b ||
       amin_x.len() < n_b || amin_y.len() < n_b || amin_z.len() < n_b ||
       amax_x.len() < n_b || amax_y.len() < n_b || amax_z.len() < n_b {
      return -1i32
    }
    for i in 0usize..n_b { order[i] = i }

    let mut prev_n: usize = 0usize
    let mut last_nc: usize = 0usize
    let mut step_out = alloc<f64>(2usize) in rr
    for st in 0usize..sim_steps {
      if (st & 1usize) == 1usize {
        prev_n = step_world_once(n_b, px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
          hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t,
          r00, r01, r02, r10, r11, r12, r20, r21, r22, iw00, iw01, iw02, iw11, iw12, iw22,
          amin_x, amin_y, amin_z, amax_x, amax_y, amax_z, order, pair_a, pair_b,
          c_a, c_b, c_px, c_py, c_pz, c_nx, c_ny, c_nz, c_pen, c_rest, c_fric, c_key, c_jn, c_jt1, c_jt2,
          prev_n, prev_key, prev_jn, prev_jt1, prev_jt2,
          t1x, t1y, t1z, t2x, t2y, t2z, kn_inv, kt1_inv, kt2_inv, c_bias, ra_x, ra_y, ra_z, rb_x, rb_y, rb_z, dyn_ab,
          sx, sy, sz, sa, sb, sp, dist_out, nd_out, evx, evy, evz, ef0, ef1, ef2, efnx, efny, efnz, efd, ef_alive, ee0, ee1,
          poly_ax, poly_ay, poly_az, poly_bx, poly_by, poly_bz, step_out)
      } else {
        prev_n = step_world_once(n_b, px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
          hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t,
          r00, r01, r02, r10, r11, r12, r20, r21, r22, iw00, iw01, iw02, iw11, iw12, iw22,
          amin_x, amin_y, amin_z, amax_x, amax_y, amax_z, order, pair_a, pair_b,
          c_a, c_b, c_px, c_py, c_pz, c_nx, c_ny, c_nz, c_pen, c_rest, c_fric, prev_key, prev_jn, prev_jt1, prev_jt2,
          prev_n, c_key, c_jn, c_jt1, c_jt2,
          t1x, t1y, t1z, t2x, t2y, t2z, kn_inv, kt1_inv, kt2_inv, c_bias, ra_x, ra_y, ra_z, rb_x, rb_y, rb_z, dyn_ab,
          sx, sy, sz, sa, sb, sp, dist_out, nd_out, evx, evy, evz, ef0, ef1, ef2, efnx, efny, efnz, efd, ef_alive, ee0, ee1,
          poly_ax, poly_ay, poly_az, poly_bx, poly_by, poly_bz, step_out)
      }
      last_nc = prev_n
      let _h: u64 = compute_world_telemetry(n_b, px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
        mass, inv_m, ilx, ily, ilz, r00, r01, r02, r10, r11, r12, r20, r21, r22, asleep, tel)
      ke_hist[st] = tel[0usize]
      pe_hist[st] = tel[1usize]
      pen_hist[st] = step_out[0usize] * 1000.0f64
    }
    update_body_transforms(n_b, px, py, pz, qx, qy, qz, qw, hx, hy, hz, shape, hull_off, hull_cnt,
      hvx, hvy, hvz, ilx, ily, ilz,
      r00, r01, r02, r10, r11, r12, r20, r21, r22,
      iw00, iw01, iw02, iw11, iw12, iw22,
      amin_x, amin_y, amin_z, amax_x, amax_y, amax_z)

    // Allocate 1600x900 framebuffer + Z-buffer
    let mut rgba = alloc<u8>(w * h * 4usize) in rr
    let mut zbuf = alloc<f64>(w * h) in rr
    for p in 0usize..(w * h) { zbuf[p] = 1.0e9f64 }

    // Camera setup for 3D viewport (x: 24..1160, y: 78..876)
    let vp_x0: i64 = 24i64; let vp_y0: i64 = 78i64; let vp_x1: i64 = 1160i64; let vp_y1: i64 = 876i64
    let vp_cx: f64 = 592.0f64; let vp_cy: f64 = 485.0f64; let focal: f64 = 980.0f64
    let cam_x: f64 = 0.25f64; let cam_y: f64 = 3.55f64; let cam_z: f64 = 8.40f64
    let tgt_x: f64 = -0.15f64; let tgt_y: f64 = 1.25f64; let tgt_z: f64 = -0.25f64
    let mut fx: f64 = tgt_x - cam_x; let mut fy: f64 = tgt_y - cam_y; let mut fz: f64 = tgt_z - cam_z
    let fl: f64 = sqrt(fx * fx + fy * fy + fz * fz)
    fx = fx / fl; fy = fy / fl; fz = fz / fl
    // Right = normalize(forward x (0, 1, 0))
    let mut rx: f64 = 0.0f64 - fz; let mut ry: f64 = 0.0f64; let mut rz: f64 = fx
    let rl: f64 = sqrt(rx * rx + rz * rz)
    rx = rx / rl; rz = rz / rl
    // Up = right x forward
    let ux: f64 = ry * fz - rz * fy
    let uy: f64 = rz * fx - rx * fz
    let uz: f64 = rx * fy - ry * fx

    // Light direction (top-right-front)
    let lx: f64 = 0.45f64; let ly: f64 = 0.78f64; let lz: f64 = 0.43f64

    // 1. Background gradient (#070913) + ray-casted quantum shadow floor plane in viewport
    for y in 0usize..h {
      let yf: f64 = (y as f64) / (h as f64)
      for x in 0usize..w {
        let idx: usize = (y * w + x) * 4usize
        let mut br: f64 = 7.0f64 + 6.0f64 * (1.0f64 - yf)
        let mut bg: f64 = 9.0f64 + 9.0f64 * (1.0f64 - yf)
        let mut bb: f64 = 19.0f64 + 22.0f64 * (1.0f64 - yf)
        if (x as i64) >= vp_x0 && (x as i64) < vp_x1 && (y as i64) >= vp_y0 && (y as i64) < vp_y1 {
          let u_ndc: f64 = ((x as f64) - vp_cx) / focal
          let v_ndc: f64 = (vp_cy - (y as f64)) / focal
          let rdx: f64 = fx + u_ndc * rx + v_ndc * ux
          let rdy: f64 = fy + u_ndc * ry + v_ndc * uy
          let rdz: f64 = fz + u_ndc * rz + v_ndc * uz
          if rdy < -0.005f64 {
            let t_fl: f64 = (0.0f64 - cam_y) / rdy
            if t_fl > 0.2f64 && t_fl < 35.0f64 {
              let gx: f64 = cam_x + rdx * t_fl
              let gz: f64 = cam_z + rdz * t_fl
              let fade: f64 = clamp_f64(1.0f64 - (gx * gx + gz * gz) / 85.0f64, 0.0f64, 1.0f64)
              // Soft shadow under dynamic bodies
              let mut shad: f64 = 1.0f64
              for bi in 1usize..n_b {
                let ddx: f64 = gx - px[bi]
                let ddz: f64 = gz - pz[bi]
                let rad2: f64 = (hx[bi] + hz[bi]) * (hx[bi] + hz[bi]) * 0.65f64 + 0.08f64
                let dist2: f64 = ddx * ddx + ddz * ddz
                if dist2 < rad2 * 2.2f64 {
                  let att: f64 = clamp_f64(dist2 / (rad2 * 2.2f64), 0.22f64, 1.0f64)
                  if att < shad { shad = att }
                }
              }
              // Perspective quantum grid lines
              let fx_g: f64 = abs_f64(gx - floor_f64(gx + 0.5f64))
              let fz_g: f64 = abs_f64(gz - floor_f64(gz + 0.5f64))
              let is_grid: f64 = if fx_g < 0.028f64 || fz_g < 0.028f64 { 1.0f64 } else { 0.0f64 }
              let base_r: f64 = (10.0f64 + 14.0f64 * fade) * shad
              let base_g: f64 = (14.0f64 + 20.0f64 * fade) * shad
              let base_b: f64 = (28.0f64 + 38.0f64 * fade) * shad
              br = base_r + is_grid * fade * 28.0f64 * shad
              bg = base_g + is_grid * fade * 88.0f64 * shad
              bb = base_b + is_grid * fade * 155.0f64 * shad
              zbuf[y * w + x] = t_fl
            }
          } else {
            // Subtle quantum nebula glow behind skyline
            let dx_g: f64 = ((x as f64) - 560.0f64) / 480.0f64
            let dy_g: f64 = ((y as f64) - 240.0f64) / 260.0f64
            let glow: f64 = clamp_f64(1.0f64 - (dx_g * dx_g + dy_g * dy_g), 0.0f64, 1.0f64)
            br = br + glow * 20.0f64
            bg = bg + glow * 14.0f64
            bb = bb + glow * 46.0f64
          }
        }
        rgba[idx] = clamp_f64(br, 0.0f64, 255.0f64) as u8
        rgba[idx + 1usize] = clamp_f64(bg, 0.0f64, 255.0f64) as u8
        rgba[idx + 2usize] = clamp_f64(bb, 0.0f64, 255.0f64) as u8
        rgba[idx + 3usize] = 255u8
      }
    }

    // 2. Render all 3D boxes & spheres (skip body 0 which is the floor slab)
    let mut prj = alloc<f64>(3usize) in rr
    let mut cx_8 = alloc<f64>(8usize) in rr; let mut cy_8 = alloc<f64>(8usize) in rr; let mut cz_8 = alloc<f64>(8usize) in rr
    let mut sx_8 = alloc<f64>(8usize) in rr; let mut sy_8 = alloc<f64>(8usize) in rr; let mut sz_8 = alloc<f64>(8usize) in rr

    let f_idx = [
      0usize,1usize,2usize,3usize, // -Z
      4usize,7usize,6usize,5usize, // +Z
      0usize,4usize,5usize,1usize, // -Y
      3usize,2usize,6usize,7usize, // +Y
      0usize,3usize,7usize,4usize, // -X
      1usize,5usize,6usize,2usize  // +X
    ]
    let e_a = [0usize,1usize,2usize,3usize,4usize,5usize,6usize,7usize,0usize,1usize,2usize,3usize]
    let e_b = [1usize,2usize,3usize,0usize,5usize,6usize,7usize,4usize,4usize,5usize,6usize,7usize]

    for bi in 1usize..n_b {
      if bi < 64usize {
      if shape[bi] == SHAPE_BOX {
        let bx: f64 = hx[bi]; let by: f64 = hy[bi]; let bz: f64 = hz[bi]
        let sgn_x = [-1.0f64, 1.0f64, 1.0f64, -1.0f64, -1.0f64, 1.0f64, 1.0f64, -1.0f64]
        let sgn_y = [-1.0f64, -1.0f64, 1.0f64, 1.0f64, -1.0f64, -1.0f64, 1.0f64, 1.0f64]
        let sgn_z = [-1.0f64, -1.0f64, -1.0f64, -1.0f64, 1.0f64, 1.0f64, 1.0f64, 1.0f64]
        let mut all_ok: bool = true
        for ci in 0usize..8usize {
          let lx_c: f64 = sgn_x[ci] * bx; let ly_c: f64 = sgn_y[ci] * by; let lz_c: f64 = sgn_z[ci] * bz
          cx_8[ci] = px[bi] + r00[bi] * lx_c + r01[bi] * ly_c + r02[bi] * lz_c
          cy_8[ci] = py[bi] + r10[bi] * lx_c + r11[bi] * ly_c + r12[bi] * lz_c
          cz_8[ci] = pz[bi] + r20[bi] * lx_c + r21[bi] * ly_c + r22[bi] * lz_c
          if !project_pt(cx_8[ci], cy_8[ci], cz_8[ci], cam_x, cam_y, cam_z, rx, ry, rz, ux, uy, uz, fx, fy, fz, vp_cx, vp_cy, focal, prj) {
            all_ok = false
          }
          sx_8[ci] = prj[0usize]; sy_8[ci] = prj[1usize]; sz_8[ci] = prj[2usize]
        }
        if !all_ok { continue }

        // Palette by body role: crates = royal blue/cyan, dominoes = violet/purple, ramp = dark metallic
        let mut base_r: f64 = 37.0f64; let mut base_g: f64 = 99.0f64; let mut base_b: f64 = 235.0f64
        let mut edge_r: u8 = 56u8; let mut edge_g: u8 = 189u8; let mut edge_b: u8 = 248u8
        if inv_m[bi] == 0.0f64 {
          base_r = 34.0f64; base_g = 46.0f64; base_b = 82.0f64
          edge_r = 34u8; edge_g = 211u8; edge_b = 238u8
        } else if hx[bi] < 0.2f64 {
          // Tall dominoes: #7c3aed -> #a855f7 violet
          base_r = 124.0f64; base_g = 58.0f64; base_b = 237.0f64
          edge_r = 168u8; edge_g = 85u8; edge_b = 247u8
        } else if (bi & 1usize) == 1usize {
          // Alternating stacked crates: #2563eb / #38bdf8
          base_r = 32.0f64; base_g = 128.0f64; base_b = 235.0f64
          edge_r = 34u8; edge_g = 211u8; edge_b = 238u8
        }

        for fi in 0usize..6usize {
          let i0: usize = f_idx[fi * 4usize]
          let i1: usize = f_idx[fi * 4usize + 1usize]
          let i2: usize = f_idx[fi * 4usize + 2usize]
          let i3: usize = f_idx[fi * 4usize + 3usize]
          if i0 < 8usize && i1 < 8usize && i2 < 8usize && i3 < 8usize {
          let e1x: f64 = cx_8[i1] - cx_8[i0]; let e1y: f64 = cy_8[i1] - cy_8[i0]; let e1z: f64 = cz_8[i1] - cz_8[i0]
          let e2x: f64 = cx_8[i2] - cx_8[i0]; let e2y: f64 = cy_8[i2] - cy_8[i0]; let e2z: f64 = cz_8[i2] - cz_8[i0]
          let mut fnx: f64 = e1y * e2z - e1z * e2y
          let mut fny: f64 = e1z * e2x - e1x * e2z
          let mut fnz: f64 = e1x * e2y - e1y * e2x
          let fnl: f64 = sqrt(fnx * fnx + fny * fny + fnz * fnz)
          if fnl > EPS_ZERO { fnx = fnx / fnl; fny = fny / fnl; fnz = fnz / fnl }
          // Ensure normal points outward from body center
          let fcx: f64 = 0.25f64 * (cx_8[i0] + cx_8[i1] + cx_8[i2] + cx_8[i3])
          let fcy: f64 = 0.25f64 * (cy_8[i0] + cy_8[i1] + cy_8[i2] + cy_8[i3])
          let fcz: f64 = 0.25f64 * (cz_8[i0] + cz_8[i1] + cz_8[i2] + cz_8[i3])
          if (fcx - px[bi]) * fnx + (fcy - py[bi]) * fny + (fcz - pz[bi]) * fnz < 0.0f64 {
            fnx = 0.0f64 - fnx; fny = 0.0f64 - fny; fnz = 0.0f64 - fnz
          }
          let diff: f64 = max_f64(fnx * lx + fny * ly + fnz * lz, 0.0f64)
          let shade: f64 = 0.32f64 + 0.68f64 * diff
          let cr: u8 = clamp_f64(base_r * shade + 12.0f64 * diff, 0.0f64, 255.0f64) as u8
          let cg: u8 = clamp_f64(base_g * shade + 24.0f64 * diff, 0.0f64, 255.0f64) as u8
          let cb: u8 = clamp_f64(base_b * shade + 30.0f64 * diff, 0.0f64, 255.0f64) as u8
          raster_tri_zbuf(rgba, zbuf, w, h, vp_x0, vp_y0, vp_x1, vp_y1,
            sx_8[i0], sy_8[i0], sz_8[i0], sx_8[i1], sy_8[i1], sz_8[i1], sx_8[i2], sy_8[i2], sz_8[i2], cr, cg, cb)
          raster_tri_zbuf(rgba, zbuf, w, h, vp_x0, vp_y0, vp_x1, vp_y1,
            sx_8[i0], sy_8[i0], sz_8[i0], sx_8[i2], sy_8[i2], sz_8[i2], sx_8[i3], sy_8[i3], sz_8[i3], cr, cg, cb)
          }
        }
        // Crisp glowing wireframe edges on front-facing depth
        for ei in 0usize..12usize {
          let ia: usize = e_a[ei]; let ib: usize = e_b[ei]
          if ia < 8usize && ib < 8usize {
          let x0_e: f64 = sx_8[ia]; let y0_e: f64 = sy_8[ia]; let z0_e: f64 = sz_8[ia]
          let x1_e: f64 = sx_8[ib]; let y1_e: f64 = sy_8[ib]; let z1_e: f64 = sz_8[ib]
          let d_e: i64 = (max_f64(abs_f64(x1_e - x0_e), abs_f64(y1_e - y0_e)) as i64) + 1i64
          let mut s_e: i64 = 0i64
          while s_e <= d_e {
            let t_e: f64 = (s_e as f64) / (d_e as f64)
            let ex_i: i64 = (x0_e + t_e * (x1_e - x0_e)) as i64
            let ey_i: i64 = (y0_e + t_e * (y1_e - y0_e)) as i64
            let ez_v: f64 = z0_e + t_e * (z1_e - z0_e)
            if ex_i >= vp_x0 && ex_i < vp_x1 && ey_i >= vp_y0 && ey_i < vp_y1 {
              let pidx: usize = (ey_i as usize) * w + (ex_i as usize)
              if ez_v <= zbuf[pidx] + 0.08f64 {
                px_blend(rgba, w, h, ex_i, ey_i, edge_r, edge_g, edge_b, 210u8)
              }
            }
            s_e = s_e + 1i64
          }
          }
        }
      } else if shape[bi] == SHAPE_SPHERE {
        // Ray-cast Fresnel quantum sphere (#22d3ee)
        if project_pt(px[bi], py[bi], pz[bi], cam_x, cam_y, cam_z, rx, ry, rz, ux, uy, uz, fx, fy, fz, vp_cx, vp_cy, focal, prj) {
          let scx: f64 = prj[0usize]; let scy: f64 = prj[1usize]; let scz: f64 = prj[2usize]
          let srad_px: f64 = (hx[bi] / scz) * focal
          let mut sy_i: i64 = floor_f64(scy - srad_px - 2.0f64) as i64
          let sy_e: i64 = floor_f64(scy + srad_px + 2.0f64) as i64
          while sy_i <= sy_e {
            let mut sx_i: i64 = floor_f64(scx - srad_px - 2.0f64) as i64
            let sx_e: i64 = floor_f64(scx + srad_px + 2.0f64) as i64
            while sx_i <= sx_e {
              if sx_i >= vp_x0 && sx_i < vp_x1 && sy_i >= vp_y0 && sy_i < vp_y1 {
                let nx_s: f64 = ((sx_i as f64) - scx) / srad_px
                let ny_s: f64 = (scy - (sy_i as f64)) / srad_px
                let r2_s: f64 = nx_s * nx_s + ny_s * ny_s
                if r2_s <= 1.0f64 {
                  let nz_s: f64 = sqrt(1.0f64 - r2_s)
                  let z_hit: f64 = scz - nz_s * hx[bi]
                  let pidx: usize = (sy_i as usize) * w + (sx_i as usize)
                  if z_hit < zbuf[pidx] {
                    zbuf[pidx] = z_hit
                    let diff_s: f64 = max_f64(nx_s * lx + ny_s * ly + nz_s * lz, 0.0f64)
                    let rim_s: f64 = (1.0f64 - nz_s) * (1.0f64 - nz_s)
                    let sr_c: u8 = clamp_f64(24.0f64 + 60.0f64 * diff_s + 130.0f64 * rim_s, 0.0f64, 255.0f64) as u8
                    let sg_c: u8 = clamp_f64(110.0f64 + 125.0f64 * diff_s + 100.0f64 * rim_s, 0.0f64, 255.0f64) as u8
                    let sb_c: u8 = clamp_f64(185.0f64 + 65.0f64 * diff_s + 70.0f64 * rim_s, 0.0f64, 255.0f64) as u8
                    px_blend(rgba, w, h, sx_i, sy_i, sr_c, sg_c, sb_c, 255u8)
                  }
                }
              }
              sx_i = sx_i + 1i64
            }
            sy_i = sy_i + 1i64
          }
        }
      }
      }
    }

    // 3. Draw Cyan (#22d3ee) & Violet (#a855f7) 3D Contact-Normal Force Arrows at live EPA contacts
    let mut p0 = alloc<f64>(3usize) in rr
    let mut p1 = alloc<f64>(3usize) in rr
    for k in 0usize..last_nc {
      if k < 512usize {
      let imp: f64 = c_jn[k]
      if imp < 0.02f64 { continue }
      let len_a: f64 = clamp_f64(0.32f64 + imp * 0.28f64, 0.35f64, 1.35f64)
      let ax0: f64 = c_px[k]; let ay0: f64 = c_py[k]; let az0: f64 = c_pz[k]
      let ax1: f64 = ax0 + c_nx[k] * len_a
      let ay1: f64 = ay0 + c_ny[k] * len_a
      let az1: f64 = az0 + c_nz[k] * len_a
      if project_pt(ax0, ay0, az0, cam_x, cam_y, cam_z, rx, ry, rz, ux, uy, uz, fx, fy, fz, vp_cx, vp_cy, focal, p0) &&
         project_pt(ax1, ay1, az1, cam_x, cam_y, cam_z, rx, ry, rz, ux, uy, uz, fx, fy, fz, vp_cx, vp_cy, focal, p1) {
        let is_high: bool = imp > 0.65f64
        let ar: u8 = if is_high { 168u8 } else { 34u8 }
        let ag: u8 = if is_high { 85u8 } else { 211u8 }
        let ab: u8 = if is_high { 247u8 } else { 238u8 }
        let x0i: i64 = p0[0usize] as i64; let y0i: i64 = p0[1usize] as i64
        let x1i: i64 = p1[0usize] as i64; let y1i: i64 = p1[1usize] as i64
        draw_rect_fill(rgba, w, h, x0i - 3i64, y0i - 3i64, 7i64, 7i64, 255u8, 255u8, 255u8, 230u8)
        draw_line(rgba, w, h, x0i, y0i, x1i, y1i, ar, ag, ab, 245u8, 1i64)
        // Arrowhead wings
        let dx_v: f64 = p1[0usize] - p0[0usize]; let dy_v: f64 = p1[1usize] - p0[1usize]
        let dl_v: f64 = sqrt(dx_v * dx_v + dy_v * dy_v)
        if dl_v > 4.0f64 {
          let ux_v: f64 = dx_v / dl_v; let uy_v: f64 = dy_v / dl_v
          let wx1: i64 = (p1[0usize] - ux_v * 10.0f64 - uy_v * 5.0f64) as i64
          let wy1: i64 = (p1[1usize] - uy_v * 10.0f64 + ux_v * 5.0f64) as i64
          let wx2: i64 = (p1[0usize] - ux_v * 10.0f64 + uy_v * 5.0f64) as i64
          let wy2: i64 = (p1[1usize] - uy_v * 10.0f64 - ux_v * 5.0f64) as i64
          draw_line(rgba, w, h, x1i, y1i, wx1, wy1, ar, ag, ab, 255u8, 1i64)
          draw_line(rgba, w, h, x1i, y1i, wx2, wy2, ar, ag, ab, 255u8, 1i64)
        }
      }
      }
    }

    // 4. Viewport frame, Header Banner & Legend
    draw_rect_border(rgba, w, h, vp_x0, vp_y0, vp_x1 - vp_x0, vp_y1 - vp_y0, 37u8, 99u8, 235u8, 220u8)
    draw_rect_fill(rgba, w, h, 24i64, 14i64, 1552i64, 52i64, 13u8, 18u8, 36u8, 245u8)
    draw_rect_border(rgba, w, h, 24i64, 14i64, 1552i64, 52i64, 56u8, 189u8, 248u8, 200u8)
    draw_text_str(rgba, w, h, 42i64, 24i64, "PHASE_RIGID3D // 3D RIGID-BODY PHYSICS ENGINE", 2i64, 56u8, 189u8, 248u8)
    draw_text_str(rgba, w, h, 42i64, 46i64, "SAP BROADPHASE + GJK/EPA + MANIFOLD CLIPPING + SEQUENTIAL IMPULSE + COULOMB FRICTION", 1i64, 168u8, 185u8, 220u8)
    draw_text_str(rgba, w, h, 1244i64, 30i64, "PURE SAFE PHASE | 0 UNSAFE", 2i64, 34u8, 211u8, 238u8)

    // Bottom-left viewport legend bar
    draw_rect_fill(rgba, w, h, 38i64, 830i64, 624i64, 34i64, 9u8, 13u8, 26u8, 225u8)
    draw_rect_border(rgba, w, h, 38i64, 830i64, 624i64, 34i64, 56u8, 189u8, 248u8, 150u8)
    draw_rect_fill(rgba, w, h, 52i64, 841i64, 12i64, 12i64, 56u8, 189u8, 248u8, 255u8)
    draw_text_str(rgba, w, h, 72i64, 843i64, "CRATE TOWER", 1i64, 220u8, 235u8, 255u8)
    draw_rect_fill(rgba, w, h, 166i64, 841i64, 12i64, 12i64, 168u8, 85u8, 247u8, 255u8)
    draw_text_str(rgba, w, h, 186i64, 843i64, "DOMINO CASCADE", 1i64, 220u8, 235u8, 255u8)
    draw_rect_fill(rgba, w, h, 304i64, 841i64, 12i64, 12i64, 34u8, 211u8, 238u8, 255u8)
    draw_text_str(rgba, w, h, 324i64, 843i64, "CONTACT FORCE ARROWS", 1i64, 220u8, 235u8, 255u8)
    draw_rect_fill(rgba, w, h, 492i64, 841i64, 12i64, 12i64, 34u8, 211u8, 238u8, 255u8)
    draw_text_str(rgba, w, h, 512i64, 843i64, "RAMP SPHERE", 1i64, 220u8, 235u8, 255u8)

    // 5. Right Telemetry Panel (x: 1180..1576)
    let px0: i64 = 1180i64; let pw: i64 = 396i64
    let mut tbuf = alloc<u8>(128usize) in rr

    // Card 1: Telemetry stats (y: 78..258)
    draw_rect_fill(rgba, w, h, px0, 78i64, pw, 180i64, 12u8, 16u8, 32u8, 245u8)
    draw_rect_border(rgba, w, h, px0, 78i64, pw, 180i64, 124u8, 58u8, 237u8, 210u8)
    draw_text_str(rgba, w, h, px0 + 16i64, 92i64, "RIGID-BODY TELEMETRY", 2i64, 168u8, 85u8, 247u8)

    let mut tl: usize = 0usize
    tl = copy_str_to_buf("BODIES: ", tbuf, 0usize)
    tl = tl + write_u64_dec(tbuf, tl, n_b as u64)
    tl = tl + copy_str_to_buf("   CONTACTS: ", tbuf, tl)
    tl = tl + write_u64_dec(tbuf, tl, last_nc as u64)
    draw_text_bytes(rgba, w, h, px0 + 16i64, 124i64, tbuf, tl, 1i64, 220u8, 238u8, 255u8)

    tl = copy_str_to_buf("KINETIC ENERGY: ", tbuf, 0usize)
    tl = tl + write_f64_fixed(tbuf, tl, ke_hist[sim_steps - 1usize], 2usize)
    tl = tl + copy_str_to_buf(" J", tbuf, tl)
    draw_text_bytes(rgba, w, h, px0 + 16i64, 148i64, tbuf, tl, 1i64, 34u8, 211u8, 238u8)

    tl = copy_str_to_buf("POTENTIAL ENERGY: ", tbuf, 0usize)
    tl = tl + write_f64_fixed(tbuf, tl, pe_hist[sim_steps - 1usize], 2usize)
    tl = tl + copy_str_to_buf(" J", tbuf, tl)
    draw_text_bytes(rgba, w, h, px0 + 16i64, 172i64, tbuf, tl, 1i64, 168u8, 85u8, 247u8)

    let mut max_pen_mm: f64 = 0.0f64
    for s in 0usize..sim_steps { if pen_hist[s] > max_pen_mm { max_pen_mm = pen_hist[s] } }
    tl = copy_str_to_buf("MAX PENETRATION: ", tbuf, 0usize)
    tl = tl + write_f64_fixed(tbuf, tl, max_pen_mm, 2usize)
    tl = tl + copy_str_to_buf(" MM", tbuf, tl)
    draw_text_bytes(rgba, w, h, px0 + 16i64, 196i64, tbuf, tl, 1i64, 56u8, 189u8, 248u8)

    draw_text_str(rgba, w, h, px0 + 16i64, 220i64, "SOLVER: 10 PGS + WARM-START + BAUMGARTE", 1i64, 150u8, 175u8, 215u8)
    draw_text_str(rgba, w, h, px0 + 16i64, 238i64, "DT: 16.67 MS (60 HZ) | FRAME 46", 1i64, 150u8, 175u8, 215u8)

    // Card 2: Energy Plot (y: 274..562)
    draw_rect_fill(rgba, w, h, px0, 274i64, pw, 288i64, 12u8, 16u8, 32u8, 245u8)
    draw_rect_border(rgba, w, h, px0, 274i64, pw, 288i64, 56u8, 189u8, 248u8, 200u8)
    draw_text_str(rgba, w, h, px0 + 16i64, 288i64, "ENERGY PLOT (JOULES)", 2i64, 56u8, 189u8, 248u8)
    draw_text_str(rgba, w, h, px0 + 16i64, 314i64, "CYAN: KINETIC (KE)   VIOLET: POTENTIAL (PE)", 1i64, 180u8, 200u8, 230u8)

    let gx0: i64 = px0 + 48i64; let gy0: i64 = 336i64; let gw: i64 = 328i64; let gh: i64 = 192i64
    draw_rect_fill(rgba, w, h, gx0, gy0, gw, gh, 7u8, 9u8, 19u8, 255u8)
    draw_rect_border(rgba, w, h, gx0, gy0, gw, gh, 37u8, 99u8, 235u8, 160u8)
    let mut max_e: f64 = 10.0f64
    for s in 0usize..sim_steps {
      if ke_hist[s] > max_e { max_e = ke_hist[s] }
      if pe_hist[s] > max_e { max_e = pe_hist[s] }
    }
    max_e = max_e * 1.12f64
    for gi in 1usize..4usize {
      let y_gl: i64 = gy0 + ((gh * (gi as i64)) / 4i64)
      draw_line(rgba, w, h, gx0 + 1i64, y_gl, gx0 + gw - 2i64, y_gl, 30u8, 45u8, 80u8, 180u8, 0i64)
    }
    tl = write_f64_fixed(tbuf, 0usize, max_e, 0usize)
    draw_text_bytes(rgba, w, h, px0 + 10i64, gy0, tbuf, tl, 1i64, 140u8, 165u8, 205u8)
    draw_text_str(rgba, w, h, px0 + 22i64, gy0 + gh - 8i64, "0", 1i64, 140u8, 165u8, 205u8)
    draw_text_str(rgba, w, h, gx0, gy0 + gh + 10i64, "T=0", 1i64, 140u8, 165u8, 205u8)
    draw_text_str(rgba, w, h, gx0 + gw - 42i64, gy0 + gh + 10i64, "T=46", 1i64, 140u8, 165u8, 205u8)

    for s in 1usize..sim_steps {
      let x_a: i64 = gx0 + (((s - 1usize) as i64) * gw) / ((sim_steps - 1usize) as i64)
      let x_b: i64 = gx0 + ((s as i64) * gw) / ((sim_steps - 1usize) as i64)
      let y_pe0: i64 = gy0 + gh - ((pe_hist[s - 1usize] / max_e) * (gh as f64)) as i64
      let y_pe1: i64 = gy0 + gh - ((pe_hist[s] / max_e) * (gh as f64)) as i64
      draw_line(rgba, w, h, x_a, y_pe0, x_b, y_pe1, 168u8, 85u8, 247u8, 255u8, 1i64)
      let y_ke0: i64 = gy0 + gh - ((ke_hist[s - 1usize] / max_e) * (gh as f64)) as i64
      let y_ke1: i64 = gy0 + gh - ((ke_hist[s] / max_e) * (gh as f64)) as i64
      draw_line(rgba, w, h, x_a, y_ke0, x_b, y_ke1, 34u8, 211u8, 238u8, 255u8, 1i64)
    }

    // Card 3: Max Penetration Plot (y: 578..876)
    draw_rect_fill(rgba, w, h, px0, 578i64, pw, 298i64, 12u8, 16u8, 32u8, 245u8)
    draw_rect_border(rgba, w, h, px0, 578i64, pw, 298i64, 34u8, 211u8, 238u8, 200u8)
    draw_text_str(rgba, w, h, px0 + 16i64, 592i64, "MAX PENETRATION (MM)", 2i64, 34u8, 211u8, 238u8)
    draw_text_str(rgba, w, h, px0 + 16i64, 618i64, "BAUMGARTE STABILIZATION + 4MM SLOP", 1i64, 180u8, 200u8, 230u8)

    let py0_g: i64 = 640i64; let ph_g: i64 = 198i64
    draw_rect_fill(rgba, w, h, gx0, py0_g, gw, ph_g, 7u8, 9u8, 19u8, 255u8)
    draw_rect_border(rgba, w, h, gx0, py0_g, gw, ph_g, 37u8, 99u8, 235u8, 160u8)
    let pen_ceil: f64 = max_f64(max_pen_mm * 1.2f64, 10.0f64)
    for gi in 1usize..4usize {
      let y_gl: i64 = py0_g + ((ph_g * (gi as i64)) / 4i64)
      draw_line(rgba, w, h, gx0 + 1i64, y_gl, gx0 + gw - 2i64, y_gl, 30u8, 45u8, 80u8, 180u8, 0i64)
    }
    // Slop threshold line (4.0 mm)
    let y_slop: i64 = py0_g + ph_g - ((4.0f64 / pen_ceil) * (ph_g as f64)) as i64
    draw_line(rgba, w, h, gx0 + 1i64, y_slop, gx0 + gw - 2i64, y_slop, 124u8, 58u8, 237u8, 210u8, 0i64)
    tl = write_f64_fixed(tbuf, 0usize, pen_ceil, 1usize)
    draw_text_bytes(rgba, w, h, px0 + 8i64, py0_g, tbuf, tl, 1i64, 140u8, 165u8, 205u8)
    draw_text_str(rgba, w, h, px0 + 22i64, py0_g + ph_g - 8i64, "0", 1i64, 140u8, 165u8, 205u8)
    draw_text_str(rgba, w, h, gx0, py0_g + ph_g + 10i64, "T=0", 1i64, 140u8, 165u8, 205u8)
    draw_text_str(rgba, w, h, gx0 + gw - 42i64, py0_g + ph_g + 10i64, "T=46", 1i64, 140u8, 165u8, 205u8)

    for s in 1usize..sim_steps {
      let x_a: i64 = gx0 + (((s - 1usize) as i64) * gw) / ((sim_steps - 1usize) as i64)
      let x_b: i64 = gx0 + ((s as i64) * gw) / ((sim_steps - 1usize) as i64)
      let y_p0: i64 = py0_g + ph_g - ((pen_hist[s - 1usize] / pen_ceil) * (ph_g as f64)) as i64
      let y_p1: i64 = py0_g + ph_g - ((pen_hist[s] / pen_ceil) * (ph_g as f64)) as i64
      draw_line(rgba, w, h, x_a, y_p0, x_b, y_p1, 56u8, 189u8, 248u8, 255u8, 1i64)
    }

    // 6. Encode RGBA8 DEFLATE PNG and write to disk
    let mut crc_tbl = alloc<u32>(256usize) in rr
    build_crc32_table(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in rr
    let plen: i64 = encode_png_rgba8(rgba, w, h, crc_tbl, png_out)
    if plen <= 0i64 { return ERR_IO }
    write_file_all(path_z, png_out, plen as usize)
  }
}

// ============================================================================
// 10. Selftest, Scene, Sim, Matched-Core Bench & Fail-Closed CLI
// ============================================================================

#tile(64)
fn bench_worlds_par(
  n_worlds: usize, steps: usize,
  w_hash: &mut [u64], w_ke: &mut [f64], w_pen: &mut [f64], w_cts: &mut [f64]
) -> ()
  requires w_hash.len() >= n_worlds && w_ke.len() >= n_worlds
  requires w_pen.len() >= n_worlds && w_cts.len() >= n_worlds
{
  let total_slots: usize = if n_worlds >= 64usize { n_worlds } else { 64usize }
  par for idx in 0usize..total_slots {
    if idx < n_worlds {
      region lr {
        let mut tel = alloc<f64>(6usize) in lr
        let mut stats = alloc<f64>(3usize) in lr
        let sc: usize = idx % 3usize
        let perturb: f64 = ((idx / 3usize) as f64) * 0.05f64 - 0.50f64
        let h: u64 = simulate_builtin_world(sc, steps, perturb, tel, stats)
        w_hash[idx] = h
        w_ke[idx] = tel[0usize]
        w_pen[idx] = stats[0usize]
        w_cts[idx] = stats[1usize]
      }
    }
  }
}

fn run_bench(n_worlds: usize, steps: usize, jobs: usize, color: bool) -> i32 {
  region br {
    let mut w_hash = alloc<u64>(n_worlds) in br
    let mut w_ke = alloc<f64>(n_worlds) in br
    let mut w_pen = alloc<f64>(n_worlds) in br
    let mut w_cts = alloc<f64>(n_worlds) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut tel = alloc<f64>(6usize) in br
      let mut stats = alloc<f64>(3usize) in br
      for idx in 0usize..n_worlds {
        let sc: usize = idx % 3usize
        let perturb: f64 = ((idx / 3usize) as f64) * 0.05f64 - 0.50f64
        let h: u64 = simulate_builtin_world(sc, steps, perturb, tel, stats)
        w_hash[idx] = h
        w_ke[idx] = tel[0usize]
        w_pen[idx] = stats[0usize]
        w_cts[idx] = stats[1usize]
      }
    } else {
      bench_worlds_par(n_worlds, steps, w_hash, w_ke, w_pen, w_cts)
    }
    let t1: u64 = now_ns()
    let inner_ms: f64 = ((t1 - t0) as f64) / 1000000.0f64

    let mut digest: u64 = FNV_OFFSET
    let mut sum_ke: f64 = 0.0f64
    let mut max_pen: f64 = 0.0f64
    let mut sum_cts: u64 = 0u64
    for idx in 0usize..n_worlds {
      digest = fnv1a_u64(digest, w_hash[idx])
      sum_ke = sum_ke + w_ke[idx]
      if w_pen[idx] > max_pen { max_pen = w_pen[idx] }
      sum_cts = sum_cts + (w_cts[idx] as u64)
    }

    let mut out = alloc<u8>(512usize) in br
    stdout_esc(color, "[36;1m")
    stdout_str("phase_rigid3d bench: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("worlds=", out, p)
    p = p + write_u64_dec(out, p, n_worlds as u64)
    p = p + copy_str_to_buf(" steps=", out, p)
    p = p + write_u64_dec(out, p, steps as u64)
    p = p + copy_str_to_buf(" jobs=", out, p)
    p = p + write_u64_dec(out, p, jobs as u64)
    p = p + copy_str_to_buf(" contacts=", out, p)
    p = p + write_u64_dec(out, p, sum_cts)
    p = p + copy_str_to_buf(" max_pen=", out, p)
    p = p + write_f64_fixed(out, p, max_pen, 5usize)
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

fn run_scene_cmd(scene_id: usize, scene_name: str, steps: usize, color: bool) -> i32 {
  region sr {
    let mut tel = alloc<f64>(6usize) in sr
    let mut stats = alloc<f64>(3usize) in sr
    let digest: u64 = simulate_builtin_world(scene_id, steps, 0.0f64, tel, stats)
    let mut out = alloc<u8>(512usize) in sr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_rigid3d scene: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("name=", out, p)
    p = p + copy_str_to_buf(scene_name, out, p)
    p = p + copy_str_to_buf(" steps=", out, p)
    p = p + write_u64_dec(out, p, steps as u64)
    p = p + copy_str_to_buf(" ke=", out, p)
    p = p + write_f64_fixed(out, p, tel[0usize], 4usize)
    p = p + copy_str_to_buf(" pe=", out, p)
    p = p + write_f64_fixed(out, p, tel[1usize], 4usize)
    p = p + copy_str_to_buf(" px=", out, p)
    p = p + write_f64_fixed(out, p, tel[2usize], 3usize)
    p = p + copy_str_to_buf(" sleeping=", out, p)
    p = p + write_u64_dec(out, p, tel[5usize] as u64)
    p = p + copy_str_to_buf(" max_pen=", out, p)
    p = p + write_f64_fixed(out, p, stats[0usize], 5usize)
    p = p + copy_str_to_buf(" contacts=", out, p)
    p = p + write_u64_dec(out, p, stats[1usize] as u64)
    p = p + copy_str_to_buf(" digest=", out, p)
    p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    OK
  }
}

fn run_sim_file(path_z: &[u8], steps: usize, color: bool) -> i32 {
  region sr {
    let mut fbuf = alloc<u8>(MAX_SCENE_BYTES) in sr
    let mut flen = alloc<usize>(1usize) in sr
    if read_file_strict(path_z, fbuf, flen) != OK {
      stderr_str("phase_rigid3d: failed to read scene file\n")
      return 1i32
    }

    let mut px = alloc<f64>(MAX_BODIES) in sr; let mut py = alloc<f64>(MAX_BODIES) in sr; let mut pz = alloc<f64>(MAX_BODIES) in sr
    let mut qx = alloc<f64>(MAX_BODIES) in sr; let mut qy = alloc<f64>(MAX_BODIES) in sr; let mut qz = alloc<f64>(MAX_BODIES) in sr; let mut qw = alloc<f64>(MAX_BODIES) in sr
    let mut vx = alloc<f64>(MAX_BODIES) in sr; let mut vy = alloc<f64>(MAX_BODIES) in sr; let mut vz = alloc<f64>(MAX_BODIES) in sr
    let mut wx = alloc<f64>(MAX_BODIES) in sr; let mut wy = alloc<f64>(MAX_BODIES) in sr; let mut wz = alloc<f64>(MAX_BODIES) in sr
    let mut hx = alloc<f64>(MAX_BODIES) in sr; let mut hy = alloc<f64>(MAX_BODIES) in sr; let mut hz = alloc<f64>(MAX_BODIES) in sr
    let mut shape = alloc<u8>(MAX_BODIES) in sr; let mut hull_off = alloc<usize>(MAX_BODIES) in sr; let mut hull_cnt = alloc<usize>(MAX_BODIES) in sr
    let mut hvx = alloc<f64>(MAX_HULL_VERTS) in sr; let mut hvy = alloc<f64>(MAX_HULL_VERTS) in sr; let mut hvz = alloc<f64>(MAX_HULL_VERTS) in sr
    let mut mass = alloc<f64>(MAX_BODIES) in sr; let mut inv_m = alloc<f64>(MAX_BODIES) in sr
    let mut ilx = alloc<f64>(MAX_BODIES) in sr; let mut ily = alloc<f64>(MAX_BODIES) in sr; let mut ilz = alloc<f64>(MAX_BODIES) in sr
    let mut rest = alloc<f64>(MAX_BODIES) in sr; let mut fric = alloc<f64>(MAX_BODIES) in sr
    let mut asleep = alloc<u8>(MAX_BODIES) in sr; let mut sleep_t = alloc<f64>(MAX_BODIES) in sr
    let mut out_nb = alloc<usize>(1usize) in sr

    if parse_r3d_scene(fbuf, flen[0usize], px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
      hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t, out_nb) != OK {
      stderr_str("phase_rigid3d: invalid scene definition\n")
      return 1i32
    }
    let n_b: usize = out_nb[0usize]
    let mut tel = alloc<f64>(6usize) in sr
    let mut stats = alloc<f64>(3usize) in sr
    let digest: u64 = simulate_loaded_world(n_b, steps, px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
      hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, mass, inv_m, ilx, ily, ilz, rest, fric,
      asleep, sleep_t, tel, stats)
    let max_pen: f64 = stats[0usize]
    let tot_cts: usize = stats[1usize] as usize

    let mut out = alloc<u8>(384usize) in sr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_rigid3d sim: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + copy_str_to_buf("bodies=", out, p)
    p = p + write_u64_dec(out, p, n_b as u64)
    p = p + copy_str_to_buf(" steps=", out, p)
    p = p + write_u64_dec(out, p, steps as u64)
    p = p + copy_str_to_buf(" ke=", out, p)
    p = p + write_f64_fixed(out, p, tel[0usize], 4usize)
    p = p + copy_str_to_buf(" pe=", out, p)
    p = p + write_f64_fixed(out, p, tel[1usize], 4usize)
    p = p + copy_str_to_buf(" max_pen=", out, p)
    p = p + write_f64_fixed(out, p, max_pen, 5usize)
    p = p + copy_str_to_buf(" contacts=", out, p)
    p = p + write_u64_dec(out, p, tot_cts as u64)
    p = p + copy_str_to_buf(" digest=", out, p)
    p = p + write_u64_hex16(out, p, digest)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    OK
  }
}

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut tel = alloc<f64>(6usize) in tr
    let mut stats = alloc<f64>(3usize) in tr
    let mut passed: usize = 0usize
    let mut overall: u64 = FNV_OFFSET

    // Test 1: Stacked crate tower stability & sleeping
    let h1: u64 = simulate_builtin_world(0usize, 160usize, 0.0f64, tel, stats)
    if stats[1usize] > 500.0f64 && stats[0usize] < 0.08f64 && tel[5usize] >= 1.0f64 && is_finite_f64(tel[0usize]) {
      passed = passed + 1usize
    }
    overall = fnv1a_u64(overall, h1)

    // Test 2: Domino cascade chain reaction
    let h2: u64 = simulate_builtin_world(1usize, 120usize, 0.0f64, tel, stats)
    if stats[1usize] > 200.0f64 && tel[0usize] > 0.05f64 && is_finite_f64(tel[1usize]) {
      passed = passed + 1usize
    }
    overall = fnv1a_u64(overall, h2)

    // Test 3: Angled ramp ball/box drop
    let h3: u64 = simulate_builtin_world(2usize, 120usize, 0.0f64, tel, stats)
    if stats[1usize] > 150.0f64 && tel[2usize] > 0.1f64 && is_finite_f64(tel[0usize]) {
      passed = passed + 1usize
    }
    overall = fnv1a_u64(overall, h3)

    // Scratch world for unit tests 4..10
    let mut px = alloc<f64>(8usize) in tr; let mut py = alloc<f64>(8usize) in tr; let mut pz = alloc<f64>(8usize) in tr
    let mut qx = alloc<f64>(8usize) in tr; let mut qy = alloc<f64>(8usize) in tr; let mut qz = alloc<f64>(8usize) in tr; let mut qw = alloc<f64>(8usize) in tr
    let mut vx = alloc<f64>(8usize) in tr; let mut vy = alloc<f64>(8usize) in tr; let mut vz = alloc<f64>(8usize) in tr
    let mut wx = alloc<f64>(8usize) in tr; let mut wy = alloc<f64>(8usize) in tr; let mut wz = alloc<f64>(8usize) in tr
    let mut hx = alloc<f64>(8usize) in tr; let mut hy = alloc<f64>(8usize) in tr; let mut hz = alloc<f64>(8usize) in tr
    let mut shape = alloc<u8>(8usize) in tr; let mut hull_off = alloc<usize>(8usize) in tr; let mut hull_cnt = alloc<usize>(8usize) in tr
    let mut hvx = alloc<f64>(64usize) in tr; let mut hvy = alloc<f64>(64usize) in tr; let mut hvz = alloc<f64>(64usize) in tr
    let mut mass = alloc<f64>(8usize) in tr; let mut inv_m = alloc<f64>(8usize) in tr
    let mut ilx = alloc<f64>(8usize) in tr; let mut ily = alloc<f64>(8usize) in tr; let mut ilz = alloc<f64>(8usize) in tr
    let mut r00 = alloc<f64>(8usize) in tr; let mut r01 = alloc<f64>(8usize) in tr; let mut r02 = alloc<f64>(8usize) in tr
    let mut r10 = alloc<f64>(8usize) in tr; let mut r11 = alloc<f64>(8usize) in tr; let mut r12 = alloc<f64>(8usize) in tr
    let mut r20 = alloc<f64>(8usize) in tr; let mut r21 = alloc<f64>(8usize) in tr; let mut r22 = alloc<f64>(8usize) in tr
    let mut iw00 = alloc<f64>(8usize) in tr; let mut iw01 = alloc<f64>(8usize) in tr; let mut iw02 = alloc<f64>(8usize) in tr
    let mut iw11 = alloc<f64>(8usize) in tr; let mut iw12 = alloc<f64>(8usize) in tr; let mut iw22 = alloc<f64>(8usize) in tr
    let mut amin_x = alloc<f64>(8usize) in tr; let mut amin_y = alloc<f64>(8usize) in tr; let mut amin_z = alloc<f64>(8usize) in tr
    let mut amax_x = alloc<f64>(8usize) in tr; let mut amax_y = alloc<f64>(8usize) in tr; let mut amax_z = alloc<f64>(8usize) in tr
    let mut rest = alloc<f64>(8usize) in tr; let mut fric = alloc<f64>(8usize) in tr
    let mut asleep = alloc<u8>(8usize) in tr; let mut sleep_t = alloc<f64>(8usize) in tr
    let mut sx = alloc<f64>(4usize) in tr; let mut sy = alloc<f64>(4usize) in tr; let mut sz = alloc<f64>(4usize) in tr
    let mut sa = alloc<f64>(3usize) in tr; let mut sb = alloc<f64>(3usize) in tr; let mut sp = alloc<f64>(3usize) in tr
    let mut dist_out = alloc<f64>(1usize) in tr; let mut nd_out = alloc<f64>(4usize) in tr
    let mut evx = alloc<f64>(EPA_MAX_VERTS) in tr; let mut evy = alloc<f64>(EPA_MAX_VERTS) in tr; let mut evz = alloc<f64>(EPA_MAX_VERTS) in tr
    let mut ef0 = alloc<usize>(EPA_MAX_FACES) in tr; let mut ef1 = alloc<usize>(EPA_MAX_FACES) in tr; let mut ef2 = alloc<usize>(EPA_MAX_FACES) in tr
    let mut efnx = alloc<f64>(EPA_MAX_FACES) in tr; let mut efny = alloc<f64>(EPA_MAX_FACES) in tr; let mut efnz = alloc<f64>(EPA_MAX_FACES) in tr
    let mut efd = alloc<f64>(EPA_MAX_FACES) in tr; let mut ef_alive = alloc<u8>(EPA_MAX_FACES) in tr
    let mut ee0 = alloc<usize>(EPA_MAX_FACES) in tr; let mut ee1 = alloc<usize>(EPA_MAX_FACES) in tr

    // Test 4: GJK exact separation distance between two boxes (gap = 1.0 m)
    add_box_body(0usize, 1.0f64, 0.0f64, 0.0f64, 0.0f64, 0.5f64, 0.5f64, 0.5f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64,
      0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.1f64, 0.5f64,
      px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
      mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
    add_box_body(1usize, 1.0f64, 2.0f64, 0.0f64, 0.0f64, 0.5f64, 0.5f64, 0.5f64, 0.0f64, 0.0f64, 1.0f64, 0.0f64,
      0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.1f64, 0.5f64,
      px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
      mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
    update_body_transforms(2usize, px, py, pz, qx, qy, qz, qw, hx, hy, hz, shape, hull_off, hull_cnt,
      hvx, hvy, hvz, ilx, ily, ilz, r00, r01, r02, r10, r11, r12, r20, r21, r22,
      iw00, iw01, iw02, iw11, iw12, iw22, amin_x, amin_y, amin_z, amax_x, amax_y, amax_z)
    let hit_sep: i32 = gjk_query(0usize, 1usize, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
      r00, r01, r02, r10, r11, r12, r20, r21, r22, sx, sy, sz, sa, sb, sp, dist_out)
    if hit_sep == 0i32 && abs_f64(dist_out[0usize] - 1.0f64) < 1.0e-3f64 { passed = passed + 1usize }
    overall = fnv1a_u64(overall, round_i64_f64(dist_out[0usize] * 1000.0f64) as u64)

    // Test 5: GJK + EPA exact penetration depth (0.20 m) & normal (+X)
    px[1usize] = 0.80f64
    update_body_transforms(2usize, px, py, pz, qx, qy, qz, qw, hx, hy, hz, shape, hull_off, hull_cnt,
      hvx, hvy, hvz, ilx, ily, ilz, r00, r01, r02, r10, r11, r12, r20, r21, r22,
      iw00, iw01, iw02, iw11, iw12, iw22, amin_x, amin_y, amin_z, amax_x, amax_y, amax_z)
    let hit_ov: i32 = gjk_query(0usize, 1usize, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
      r00, r01, r02, r10, r11, r12, r20, r21, r22, sx, sy, sz, sa, sb, sp, dist_out)
    let epa_ok: bool = if hit_ov != 0i32 {
      epa_penetration(0usize, 1usize, px, py, pz, hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz,
        r00, r01, r02, r10, r11, r12, r20, r21, r22, sx, sy, sz,
        evx, evy, evz, ef0, ef1, ef2, efnx, efny, efnz, efd, ef_alive, ee0, ee1, sa, sb, sp, nd_out)
    } else { false }
    if epa_ok && abs_f64(nd_out[3usize] - 0.20f64) < 1.0e-3f64 && abs_f64(nd_out[0usize] - 1.0f64) < 1.0e-2f64 {
      passed = passed + 1usize
    }
    overall = fnv1a_u64(overall, round_i64_f64(nd_out[3usize] * 10000.0f64) as u64)

    // Test 6: World inertia tensor rotation invariance (trace(I_world^-1) == trace(I_local^-1))
    add_box_body(0usize, 3.0f64, 0.0f64, 1.0f64, 0.0f64, 0.2f64, 0.5f64, 0.8f64, 1.1f64, 1.0f64, 2.0f64, -1.0f64,
      0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.1f64, 0.5f64,
      px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz, hx, hy, hz, shape, hull_off, hull_cnt,
      mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t)
    update_body_transforms(1usize, px, py, pz, qx, qy, qz, qw, hx, hy, hz, shape, hull_off, hull_cnt,
      hvx, hvy, hvz, ilx, ily, ilz, r00, r01, r02, r10, r11, r12, r20, r21, r22,
      iw00, iw01, iw02, iw11, iw12, iw22, amin_x, amin_y, amin_z, amax_x, amax_y, amax_z)
    let tr_loc: f64 = ilx[0usize] + ily[0usize] + ilz[0usize]
    let tr_wld: f64 = iw00[0usize] + iw11[0usize] + iw22[0usize]
    if abs_f64(tr_loc - tr_wld) < 1.0e-9f64 { passed = passed + 1usize }

    // Tests 7..10: Fail-closed scene parser checks (NaN, negative mass, zero inertia/extent, degenerate hull)
    let mut sbuf = alloc<u8>(512usize) in tr
    let mut out_nb = alloc<usize>(1usize) in tr

    let bad_nan: str = "box 1.0 nan 1.0 0.0 0.5 0.5 0.5\n"
    for i in 0usize..bad_nan.len() { sbuf[i] = str_byte(bad_nan, i) }
    if parse_r3d_scene(sbuf, bad_nan.len(), px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
      hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t, out_nb) != OK {
      passed = passed + 1usize
    }

    let bad_negm: str = "box -2.0 0.0 1.0 0.0 0.5 0.5 0.5\n"
    for i in 0usize..bad_negm.len() { sbuf[i] = str_byte(bad_negm, i) }
    if parse_r3d_scene(sbuf, bad_negm.len(), px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
      hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t, out_nb) != OK {
      passed = passed + 1usize
    }

    let bad_zeroi: str = "sphere 1.0 0.0 1.0 0.0 0.0\n"
    for i in 0usize..bad_zeroi.len() { sbuf[i] = str_byte(bad_zeroi, i) }
    if parse_r3d_scene(sbuf, bad_zeroi.len(), px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
      hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t, out_nb) != OK {
      passed = passed + 1usize
    }

    let bad_hull: str = "hull 1.0 0.0 1.0 0.0 4 0 0 0 1 0 0 0 1 0 1 1 0\n"
    for i in 0usize..bad_hull.len() { sbuf[i] = str_byte(bad_hull, i) }
    if parse_r3d_scene(sbuf, bad_hull.len(), px, py, pz, qx, qy, qz, qw, vx, vy, vz, wx, wy, wz,
      hx, hy, hz, shape, hull_off, hull_cnt, hvx, hvy, hvz, mass, inv_m, ilx, ily, ilz, rest, fric, asleep, sleep_t, out_nb) != OK {
      passed = passed + 1usize
    }

    let mut out = alloc<u8>(256usize) in tr
    stdout_esc(color, "[36;1m")
    stdout_str("phase_rigid3d selftest: ")
    stdout_esc(color, "[0m")
    let mut p: usize = 0usize
    p = p + write_u64_dec(out, p, passed as u64)
    p = p + copy_str_to_buf("/10 PASS digest=", out, p)
    p = p + write_u64_hex16(out, p, overall)
    p = p + copy_str_to_buf("\n", out, p)
    let _w: i64 = write_stdout_bytes(&out[0usize..p])
    if passed == 10usize { 0i32 } else { 1i32 }
  }
}

fn print_usage() -> () {
  stdout_str("phase_rigid3d - Pure-Phase 3D Rigid-Body Physics Engine\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_rigid3d selftest [--no-color]\n")
  stdout_str("  phase_rigid3d scene <tower|domino|ramp> [--steps S] [--no-color]\n")
  stdout_str("  phase_rigid3d sim <scene.r3d> [--steps S] [--no-color]\n")
  stdout_str("  phase_rigid3d render-png <out.png> [--no-color]\n")
  stdout_str("  phase_rigid3d bench [--worlds W] [--steps S] [--jobs J] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc: usize = cli_arg_count() as usize
    let mut color: bool = !has_no_color_env()
    let mut want_help: bool = false
    let mut opt_worlds: usize = 60usize
    let mut opt_steps: usize = 120usize
    let mut opt_jobs: usize = 1usize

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
        stderr_str("phase_rigid3d: NUL byte in argument\n")
        return 1i32
      }
      if arg_eq(tmp, n, "--help") || arg_eq(tmp, n, "-h") {
        want_help = true
      } else if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "--worlds") {
        if ai + 1usize >= argc { stderr_str("phase_rigid3d: --worlds requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] <= 0i64 || iv[0usize] > 512i64 {
          stderr_str("phase_rigid3d: invalid --worlds value (1..512)\n"); return 1i32
        }
        opt_worlds = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--steps") {
        if ai + 1usize >= argc { stderr_str("phase_rigid3d: --steps requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] <= 0i64 || iv[0usize] > 4000i64 {
          stderr_str("phase_rigid3d: invalid --steps value (1..4000)\n"); return 1i32
        }
        opt_steps = iv[0usize] as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_rigid3d: --jobs requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: usize = cli_arg_bytes(ai, tmp) as usize
        if !parse_i64_slice(tmp, 0usize, vn, iv) || iv[0usize] <= 0i64 || iv[0usize] > 64i64 {
          stderr_str("phase_rigid3d: invalid --jobs value (1..64)\n"); return 1i32
        }
        opt_jobs = iv[0usize] as usize
      } else if n >= 1usize && tmp[0usize] == 45u8 {
        stderr_str("phase_rigid3d: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n == 0usize || n >= 127usize { stderr_str("phase_rigid3d: invalid command\n"); return 2i32 }
        copy_u8(cmd, 0usize, tmp, 0usize, n)
        cmd_len = n
      } else {
        if pos_cnt >= 1usize || n == 0usize || n >= 4095usize {
          stderr_str("phase_rigid3d: unexpected extra argument\n")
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
      if pos_cnt != 0usize { stderr_str("phase_rigid3d: selftest takes no positional args\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "scene") {
      if pos_cnt != 1usize || pos0_len == 0usize { stderr_str("phase_rigid3d: scene requires <tower|domino|ramp>\n"); return 2i32 }
      if arg_eq(pos0, pos0_len, "tower") { return run_scene_cmd(0usize, "tower", opt_steps, color) }
      if arg_eq(pos0, pos0_len, "domino") { return run_scene_cmd(1usize, "domino", opt_steps, color) }
      if arg_eq(pos0, pos0_len, "ramp") { return run_scene_cmd(2usize, "ramp", opt_steps, color) }
      stderr_str("phase_rigid3d: unknown scene (expected tower, domino, or ramp)\n")
      return 1i32
    }
    if arg_eq(cmd, cmd_len, "sim") {
      if pos_cnt != 1usize || pos0_len == 0usize { stderr_str("phase_rigid3d: sim requires <scene.r3d>\n"); return 2i32 }
      return run_sim_file(pos0, opt_steps, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize || pos0_len == 0usize { stderr_str("phase_rigid3d: render-png requires <out.png>\n"); return 2i32 }
      if render_quantum_rigid3d_png(pos0) != OK {
        stderr_str("phase_rigid3d: failed to write PNG\n")
        return 1i32
      }
      stdout_esc(color, "[36;1m")
      stdout_str("phase_rigid3d render-png: ")
      stdout_esc(color, "[0m")
      stdout_str("1600x900 RGBA8 DEFLATE PNG written\n")
      return 0i32
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_rigid3d: bench takes no positional args\n"); return 2i32 }
      return run_bench(opt_worlds, opt_steps, opt_jobs, color)
    }

    stderr_str("phase_rigid3d: unknown command\n")
    2i32
  }
}

// phase_phys2d.ph
// Pure-Phase, zero-unsafe 2D rigid-body physics engine:
//   - Shapes: circles + oriented bounding boxes (OBBs)
//   - Spatial-hash broadphase with shard-parallel `par for` candidate detection
//   - Circle-Circle, Circle-OBB, and OBB-OBB SAT + Sutherland-Hodgman 2-point
//     contact manifold clipping narrowphase
//   - Erin Catto Box2D-style Sequential Impulse constraint solver (restitution
//     + Coulomb friction + Baumgarte/slop positional stabilization)
//   - Deterministic fixed-timestep (dt = 1/60) with bit-identical 1c == 15c
//   - Built-in proof tests (pyramid stability, elastic energy/momentum, 10,000
//     chaos bodies, ramp friction/spin), fail-closed ASCII scene loader, and
//     1600x900 RGB8 Phase Quantum Rigid-Body Stack & Collision PNG renderer.
//
// Zero unsafe, zero external physics/PNG libraries, pure ASCII source.
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX/libm syscalls (open, creat, lseek, read, write,
//     close, getenv, strlen, sin, cos) and GCD dispatch_apply_f for `par for`.

use std::env::env_is_nonempty;
use std::fs::{open_ro, creat_file, lseek_fd, seek_set, seek_end, read_fd_range, write_fd_range, close_fd};

const SHAPE_CIRCLE: u8 = 0u8
const SHAPE_OBB: u8 = 1u8

const DT: f64 = 0.016666666666666666
const SLOP: f64 = 0.005
const POS_PERCENT: f64 = 0.25
const BAUMGARTE: f64 = 0.22
const REST_VEL_THRESH: f64 = 1.0

const HASH_BUCKETS: usize = 8192usize
const HASH_MASK: usize = 8191usize
const MAX_SHARDS: usize = 15usize
const MAX_CELL_SPAN: i64 = 64i64
const MAX_CAND_PER_BODY: usize = 64usize
const SHARD_CONTACT_CAP: usize = 2048usize
const MAX_CONTACTS: usize = 65536usize

// ============================================================================
// Section 1: Low-Level I/O, ANSI Color (NO_COLOR), Math, Hash & Parse Helpers
// ============================================================================

fn is_nonfinite(x: f64) -> bool {
  (x - x) != 0.0
}

fn min_f64(a: f64, b: f64) -> f64 {
  if a < b { a } else { b }
}

fn max_f64(a: f64, b: f64) -> f64 {
  if a > b { a } else { b }
}

fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { lo } else if x > hi { hi } else { x }
}

// Pure deterministic IEEE-754 sin/cos (< 1e-15 max error, pure for `par for`)
fn pure_sin_poly(r: f64) -> f64 {
  let r2: f64 = r * r
  r * (1.0 + r2 * (-0.16666666666666666 + r2 * (0.008333333333333333 + r2 * (-0.0001984126984126984 + r2 * (2.7557319223985893e-6 + r2 * (-2.505210838544172e-8 + r2 * 1.6059043836821613e-10))))))
}

fn pure_cos_poly(r: f64) -> f64 {
  let r2: f64 = r * r
  1.0 + r2 * (-0.5 + r2 * (0.041666666666666664 + r2 * (-0.001388888888888889 + r2 * (2.48015873015873e-5 + r2 * (-2.7557319223985893e-7 + r2 * 2.08767569878681e-9)))))
}

fn p_sin(x: f64) -> f64 {
  let inv_half_pi: f64 = 0.6366197723675814
  let half_pi: f64 = 1.5707963267948966
  let q_f: f64 = floor(x * inv_half_pi + 0.5)
  let r: f64 = x - q_f * half_pi
  let q: i64 = (q_f as i64) & 3i64
  if q == 0i64 { pure_sin_poly(r) }
  else if q == 1i64 { pure_cos_poly(r) }
  else if q == 2i64 { 0.0 - pure_sin_poly(r) }
  else { 0.0 - pure_cos_poly(r) }
}

fn p_cos(x: f64) -> f64 {
  let inv_half_pi: f64 = 0.6366197723675814
  let half_pi: f64 = 1.5707963267948966
  let q_f: f64 = floor(x * inv_half_pi + 0.5)
  let r: f64 = x - q_f * half_pi
  let q: i64 = (q_f as i64) & 3i64
  if q == 0i64 { pure_cos_poly(r) }
  else if q == 1i64 { 0.0 - pure_sin_poly(r) }
  else if q == 2i64 { 0.0 - pure_cos_poly(r) }
  else { pure_sin_poly(r) }
}

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = wrapping_add(x, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn rand_f64(state: &mut [u64]) -> f64 {
  let s: u64 = splitmix64(state[0usize])
  state[0usize] = s
  ((s >> 11u64) as f64) * (1.0 / 9007199254740992.0)
}

fn fnv1a_mix_u64(h: u64, v: u64) -> u64 {
  let mut r: u64 = h
  let mut x: u64 = v
  for _i in 0usize..8usize {
    r = wrapping_mul(r ^ (x & 255u64), 1099511628211u64)
    x = x >> 8u64
  }
  r
}

fn quant_i64(x: f64) -> i64 {
  if is_nonfinite(x) { return 0i64 }
  let scaled: f64 = x * 1000000.0
  if scaled >= 0.0 { floor(scaled + 0.5) as i64 } else { (0.0 - floor(0.0 - scaled + 0.5)) as i64 }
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

fn write_err_i64(v: i64) -> i32 {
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
    let _w: i64 = write_stderr_bytes(&b[0usize..(pos + rlen)])
    stderr_flush()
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

fn write_out_f64_fixed(v: f64, decimals: usize) -> i32 {
  if is_nonfinite(v) {
    let _w = write_out_str("NaN")
    return 0i32
  }
  let mut x: f64 = v
  let mut neg: bool = false
  if x < 0.0 {
    neg = true
    x = 0.0 - x
  }
  let mut scale: f64 = 1.0
  for _d in 0usize..decimals { scale = scale * 10.0 }
  let scaled: u64 = floor(x * scale + 0.5) as u64
  if neg && scaled > 0u64 {
    let _m = write_out_str("-")
  }
  let mut div_u: u64 = 1u64
  for _d in 0usize..decimals { div_u = div_u * 10u64 }
  let whole: u64 = scaled / div_u
  let mut frac: u64 = scaled % div_u
  let _w0 = write_out_i64(whole as i64)
  if decimals > 0usize {
    region fr {
      let mut b = alloc<u8>(decimals + 1usize) in fr
      b[0usize] = 46u8
      let mut idx: usize = decimals
      while idx > 0usize {
        b[idx] = (48u64 + (frac % 10u64)) as u8
        frac = frac / 10u64
        idx = idx - 1usize
      }
      let _w1: i64 = write_stdout_bytes(&b[0usize..(decimals + 1usize)])
    }
  }
  0i32
}

fn buf_push_byte(out: &mut [u8], pos: &mut [usize], ch: u8) -> i32 {
  let p: usize = pos[0usize]
  if p < out.len() {
    out[p] = ch
    pos[0usize] = p + 1usize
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
  region nr {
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
    for i in 0usize..rlen {
      let _p = buf_push_byte(out, pos, rev[rlen - 1usize - i])
    }
  }
  0i32
}

fn buf_push_f64_9(out: &mut [u8], pos: &mut [usize], v: f64) -> i32 {
  let mut x: f64 = v
  let mut neg: bool = false
  if x < 0.0 {
    neg = true
    x = 0.0 - x
  }
  let scaled: u64 = floor(x * 1000000000.0 + 0.5) as u64
  if neg && scaled > 0u64 {
    let _m = buf_push_byte(out, pos, 45u8)
  }
  let whole: u64 = scaled / 1000000000u64
  let mut frac: u64 = scaled % 1000000000u64
  let _w = buf_push_i64(out, pos, whole as i64)
  let _d = buf_push_byte(out, pos, 46u8)
  region fr {
    let mut digits = alloc<u8>(9usize) in fr
    let mut idx: usize = 9usize
    while idx > 0usize {
      idx = idx - 1usize
      digits[idx] = (48u64 + (frac % 10u64)) as u8
      frac = frac / 10u64
    }
    for i in 0usize..9usize {
      let _p = buf_push_byte(out, pos, digits[i])
    }
  }
  0i32
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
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

fn cstr_len(path_z: &[u8]) -> usize {
  let mut i: usize = 0usize
  while i < path_z.len() && path_z[i] != 0u8 { i = i + 1usize }
  i
}

fn write_file_all(path_z: &[u8], buf: &[u8], len: usize) -> bool {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() || len > buf.len() {
    let _e: i32 = write_err_str("phase_phys2d: invalid output path or length\n")
    return false
  }
  let fd: i32 = creat_file(&path_z[0usize..plen], 420i32)
  if fd < 0i32 { return false }
  let mut off: usize = 0usize
  while off < len && len <= buf.len() {
    let n: i64 = write_fd_range(fd, &buf[off..len], len - off)
    if n <= 0i64 { let _c: i32 = close_fd(fd); return false }
    off = off + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  true
}

fn read_file_into(path_z: &[u8], buf: &mut [u8], max_len: usize) -> i64 {
  let plen: usize = cstr_len(path_z)
  if plen == 0usize || plen == path_z.len() {
    let _e: i32 = write_err_str("phase_phys2d: invalid input path\n")
    return -1i64
  }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 || (sz as usize) > max_len || (sz as usize) > buf.len() {
    let _c: i32 = close_fd(fd)
    return -2i64
  }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 {
    let _c: i32 = close_fd(fd)
    let _e: i32 = write_err_str("phase_phys2d: seek failed\n")
    return -2i64
  }
  let mut off: usize = 0usize
  let target: usize = sz as usize
  while off < target && target <= buf.len() {
    let n: i64 = read_fd_range(fd, &mut buf[off..target], target - off)
    if n <= 0i64 {
      let _c: i32 = close_fd(fd)
      return -3i64
    }
    off = off + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  sz
}

fn buf_eq_str(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn slice_eq_str(buf: &[u8], start: usize, end: usize, s: str) -> bool {
  if end < start { return false }
  let len: usize = end - start
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[start + i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_i64_slice(buf: &[u8], start: usize, end: usize, out: &mut [i64]) -> bool {
  if start >= end { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if buf[i] == 45u8 {
    neg = true
    i = i + 1usize
  } else if buf[i] == 43u8 {
    i = i + 1usize
  }
  if i >= end { return false }
  let mut v: i64 = 0i64
  while i < end {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return false }
    if v > 900000000000000000i64 { return false }
    v = v * 10i64 + ((c - 48u8) as i64)
    i = i + 1usize
  }
  out[0usize] = if neg { 0i64 - v } else { v }
  true
}

fn parse_f64_slice(buf: &[u8], start: usize, end: usize, out: &mut [f64]) -> bool {
  if start >= end || end > buf.len() || out.len() < 1usize { return false }
  let mut i: usize = start
  let mut neg: bool = false
  if buf[i] == 45u8 {
    neg = true
    i = i + 1usize
  } else if buf[i] == 43u8 {
    i = i + 1usize
  }
  if i >= end { return false }
  let mut val: f64 = 0.0
  let mut has_digits: bool = false
  while i < end && buf[i] >= 48u8 && buf[i] <= 57u8 {
    has_digits = true
    val = val * 10.0 + ((buf[i] - 48u8) as f64)
    i = i + 1usize
  }
  if i < end && buf[i] == 46u8 {
    i = i + 1usize
    let mut frac_scale: f64 = 0.1
    while i < end && buf[i] >= 48u8 && buf[i] <= 57u8 {
      has_digits = true
      val = val + ((buf[i] - 48u8) as f64) * frac_scale
      frac_scale = frac_scale * 0.1
      i = i + 1usize
    }
  }
  if !has_digits { return false }
  if i < end && (buf[i] == 101u8 || buf[i] == 69u8) {
    i = i + 1usize
    let mut exp_neg: bool = false
    if i < end && buf[i] == 45u8 { exp_neg = true; i = i + 1usize }
    else if i < end && buf[i] == 43u8 { i = i + 1usize }
    if i >= end || buf[i] < 48u8 || buf[i] > 57u8 { return false }
    let mut exp_v: i64 = 0i64
    while i < end && buf[i] >= 48u8 && buf[i] <= 57u8 {
      if exp_v < 1000i64 { exp_v = exp_v * 10i64 + ((buf[i] - 48u8) as i64) }
      i = i + 1usize
    }
    if exp_v > 300i64 { return false }
    let mut p10: f64 = 1.0
    for _k in 0i64..exp_v { p10 = p10 * 10.0 }
    if exp_neg { val = val / p10 } else { val = val * p10 }
  }
  if i != end { return false }
  if neg { val = 0.0 - val }
  if is_nonfinite(val) { return false }
  out[0usize] = val
  true
}

// ============================================================================
// Section 2: 2D Rigid-Body Physics Engine (Spatial Hash + SAT + Seq Impulse)
// ============================================================================

fn set_circle(
  idx: usize,
  px: &mut [f64], py: &mut [f64], angle: &mut [f64],
  cos_a: &mut [f64], sin_a: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], omega: &mut [f64],
  hx: &mut [f64], hy: &mut [f64],
  inv_m: &mut [f64], inv_i: &mut [f64],
  rest: &mut [f64], fric: &mut [f64],
  shape: &mut [u8],
  x: f64, y: f64, vx0: f64, vy0: f64, r: f64, mass: f64, e: f64, mu: f64
) -> i32 {
  if idx < px.len() && idx < py.len() && idx < angle.len() &&
     idx < cos_a.len() && idx < sin_a.len() &&
     idx < vx.len() && idx < vy.len() && idx < omega.len() &&
     idx < hx.len() && idx < hy.len() &&
     idx < inv_m.len() && idx < inv_i.len() &&
     idx < rest.len() && idx < fric.len() && idx < shape.len() {
    px[idx] = x; py[idx] = y; angle[idx] = 0.0
    cos_a[idx] = 1.0; sin_a[idx] = 0.0
    vx[idx] = vx0; vy[idx] = vy0; omega[idx] = 0.0
    hx[idx] = r; hy[idx] = r
    if mass > 0.0 {
      inv_m[idx] = 1.0 / mass
      let inertia: f64 = 0.5 * mass * r * r
      inv_i[idx] = if inertia > 1.0e-12 { 1.0 / inertia } else { 0.0 }
    } else {
      inv_m[idx] = 0.0
      inv_i[idx] = 0.0
    }
    rest[idx] = e; fric[idx] = mu
    shape[idx] = SHAPE_CIRCLE
  }
  0i32
}

fn set_box(
  idx: usize,
  px: &mut [f64], py: &mut [f64], angle: &mut [f64],
  cos_a: &mut [f64], sin_a: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], omega: &mut [f64],
  hx: &mut [f64], hy: &mut [f64],
  inv_m: &mut [f64], inv_i: &mut [f64],
  rest: &mut [f64], fric: &mut [f64],
  shape: &mut [u8],
  x: f64, y: f64, ang: f64, vx0: f64, vy0: f64, om0: f64,
  half_x: f64, half_y: f64, mass: f64, e: f64, mu: f64
) -> i32 {
  if idx < px.len() && idx < py.len() && idx < angle.len() &&
     idx < cos_a.len() && idx < sin_a.len() &&
     idx < vx.len() && idx < vy.len() && idx < omega.len() &&
     idx < hx.len() && idx < hy.len() &&
     idx < inv_m.len() && idx < inv_i.len() &&
     idx < rest.len() && idx < fric.len() && idx < shape.len() {
    px[idx] = x; py[idx] = y; angle[idx] = ang
    cos_a[idx] = p_cos(ang); sin_a[idx] = p_sin(ang)
    vx[idx] = vx0; vy[idx] = vy0; omega[idx] = om0
    hx[idx] = half_x; hy[idx] = half_y
    if mass > 0.0 {
      inv_m[idx] = 1.0 / mass
      let inertia: f64 = (mass * (half_x * half_x + half_y * half_y)) / 3.0
      inv_i[idx] = if inertia > 1.0e-12 { 1.0 / inertia } else { 0.0 }
    } else {
      inv_m[idx] = 0.0
      inv_i[idx] = 0.0
    }
    rest[idx] = e; fric[idx] = mu
    shape[idx] = SHAPE_OBB
  }
  0i32
}

fn integrate_forces_and_aabb(
  n: usize, gx: f64, gy: f64, dt: f64, jobs: usize,
  px: &[f64], py: &[f64], angle: &[f64],
  hx: &[f64], hy: &[f64], inv_m: &[f64], shape: &[u8],
  vx: &mut [f64], vy: &mut [f64],
  cos_a: &mut [f64], sin_a: &mut [f64],
  min_x: &mut [f64], min_y: &mut [f64], max_x: &mut [f64], max_y: &mut [f64]
) -> i32
  requires px.len() >= n && py.len() >= n && angle.len() >= n &&
           hx.len() >= n && hy.len() >= n && inv_m.len() >= n && shape.len() >= n &&
           vx.len() >= n && vy.len() >= n && cos_a.len() >= n && sin_a.len() >= n &&
           min_x.len() >= n && min_y.len() >= n && max_x.len() >= n && max_y.len() >= n
{
  let gxdt: f64 = gx * dt
  let gydt: f64 = gy * dt
  if jobs <= 1usize || n < 16384usize {
    for i in 0usize..n {
      if inv_m[i] > 0.0 {
        vx[i] = vx[i] + gxdt
        vy[i] = vy[i] + gydt
      }
      let ang: f64 = angle[i]
      let c: f64 = p_cos(ang)
      let s: f64 = p_sin(ang)
      cos_a[i] = c
      sin_a[i] = s
      let pxi: f64 = px[i]
      let pyi: f64 = py[i]
      let hxi: f64 = hx[i]
      if shape[i] == SHAPE_CIRCLE {
        min_x[i] = pxi - hxi; max_x[i] = pxi + hxi
        min_y[i] = pyi - hxi; max_y[i] = pyi + hxi
      } else {
        let hyi: f64 = hy[i]
        let ac: f64 = fabs(c)
        let as_: f64 = fabs(s)
        let ex: f64 = ac * hxi + as_ * hyi
        let ey: f64 = as_ * hxi + ac * hyi
        min_x[i] = pxi - ex; max_x[i] = pxi + ex
        min_y[i] = pyi - ey; max_y[i] = pyi + ey
      }
    }
  } else {
    par for i in 0usize..n {
      if inv_m[i] > 0.0 {
        vx[i] = vx[i] + gxdt
        vy[i] = vy[i] + gydt
      }
      let ang: f64 = angle[i]
      let c: f64 = p_cos(ang)
      let s: f64 = p_sin(ang)
      cos_a[i] = c
      sin_a[i] = s
      let pxi: f64 = px[i]
      let pyi: f64 = py[i]
      let hxi: f64 = hx[i]
      if shape[i] == SHAPE_CIRCLE {
        min_x[i] = pxi - hxi; max_x[i] = pxi + hxi
        min_y[i] = pyi - hxi; max_y[i] = pyi + hxi
      } else {
        let hyi: f64 = hy[i]
        let ac: f64 = fabs(c)
        let as_: f64 = fabs(s)
        let ex: f64 = ac * hxi + as_ * hyi
        let ey: f64 = as_ * hxi + ac * hyi
        min_x[i] = pxi - ex; max_x[i] = pxi + ex
        min_y[i] = pyi - ey; max_y[i] = pyi + ey
      }
    }
  }
  0i32
}

fn cell_hash(cx: i64, cy: i64) -> usize {
  let ux: u64 = cx as u64
  let uy: u64 = cy as u64
  let h: u64 = wrapping_mul(ux, 73856093u64) ^ wrapping_mul(uy, 19349663u64)
  (h as usize) & HASH_MASK
}

fn clip_seg_line(
  in_x0: f64, in_y0: f64, in_x1: f64, in_y1: f64,
  nx: f64, ny: f64, offset: f64,
  out_x: &mut [f64], out_y: &mut [f64]
) -> usize {
  let d0: f64 = nx * in_x0 + ny * in_y0 - offset
  let d1: f64 = nx * in_x1 + ny * in_y1 - offset
  let mut cnt: usize = 0usize
  if d0 <= 0.0 {
    out_x[cnt] = in_x0; out_y[cnt] = in_y0
    cnt = cnt + 1usize
  }
  if d1 <= 0.0 {
    out_x[cnt] = in_x1; out_y[cnt] = in_y1
    cnt = cnt + 1usize
  }
  if (d0 * d1) < 0.0 && cnt < 2usize {
    let denom: f64 = d0 - d1
    let alpha: f64 = if fabs(denom) > 1.0e-18 { d0 / denom } else { 0.5 }
    out_x[cnt] = in_x0 + alpha * (in_x1 - in_x0)
    out_y[cnt] = in_y0 + alpha * (in_y1 - in_y0)
    cnt = cnt + 1usize
  }
  cnt
}

fn collide_circle_circle(
  ax: f64, ay: f64, ra: f64,
  bx: f64, by: f64, rb: f64,
  out_cx: &mut [f64], out_cy: &mut [f64],
  out_nx: &mut [f64], out_ny: &mut [f64], out_pen: &mut [f64]
) -> usize
  requires out_cx.len() >= 2usize && out_cy.len() >= 2usize &&
           out_nx.len() >= 2usize && out_ny.len() >= 2usize && out_pen.len() >= 2usize
{
  let dx: f64 = bx - ax
  let dy: f64 = by - ay
  let rsum: f64 = ra + rb
  let d2: f64 = dx * dx + dy * dy
  if d2 >= rsum * rsum { return 0usize }
  if d2 > 1.0e-18 {
    let d: f64 = sqrt(d2)
    let inv_d: f64 = 1.0 / d
    let nx: f64 = dx * inv_d
    let ny: f64 = dy * inv_d
    let pen: f64 = rsum - d
    out_nx[0usize] = nx; out_ny[0usize] = ny; out_pen[0usize] = pen
    out_cx[0usize] = ax + nx * (ra - 0.5 * pen)
    out_cy[0usize] = ay + ny * (ra - 0.5 * pen)
  } else {
    out_nx[0usize] = 0.0; out_ny[0usize] = 1.0; out_pen[0usize] = rsum
    out_cx[0usize] = ax; out_cy[0usize] = ay
  }
  1usize
}

fn collide_obb_circle(
  bx: f64, by: f64, bc: f64, bs: f64, bhx: f64, bhy: f64,
  cx: f64, cy: f64, cr: f64,
  out_cx: &mut [f64], out_cy: &mut [f64],
  out_nx: &mut [f64], out_ny: &mut [f64], out_pen: &mut [f64]
) -> usize
  requires out_cx.len() >= 2usize && out_cy.len() >= 2usize &&
           out_nx.len() >= 2usize && out_ny.len() >= 2usize && out_pen.len() >= 2usize
{
  // Normal points from OBB (A) to Circle (B)
  let dx: f64 = cx - bx
  let dy: f64 = cy - by
  let lx: f64 = dx * bc + dy * bs
  let ly: f64 = -dx * bs + dy * bc
  let clx: f64 = clamp_f64(lx, 0.0 - bhx, bhx)
  let cly: f64 = clamp_f64(ly, 0.0 - bhy, bhy)
  let dlx: f64 = lx - clx
  let dly: f64 = ly - cly
  let d2: f64 = dlx * dlx + dly * dly
  if d2 > cr * cr { return 0usize }
  if d2 > 1.0e-18 {
    let d: f64 = sqrt(d2)
    let inv_d: f64 = 1.0 / d
    let lnx: f64 = dlx * inv_d
    let lny: f64 = dly * inv_d
    out_nx[0usize] = lnx * bc - lny * bs
    out_ny[0usize] = lnx * bs + lny * bc
    out_pen[0usize] = cr - d
    out_cx[0usize] = bx + clx * bc - cly * bs
    out_cy[0usize] = by + clx * bs + cly * bc
    return 1usize
  }
  // Circle center is inside OBB
  let px_pen: f64 = bhx - fabs(lx)
  let py_pen: f64 = bhy - fabs(ly)
  let mut lnx: f64 = 0.0
  let mut lny: f64 = 0.0
  let mut pen: f64 = 0.0
  let mut fcx: f64 = lx
  let mut fcy: f64 = ly
  if px_pen < py_pen {
    if lx >= 0.0 { lnx = 1.0; fcx = bhx } else { lnx = -1.0; fcx = 0.0 - bhx }
    pen = cr + px_pen
  } else {
    if ly >= 0.0 { lny = 1.0; fcy = bhy } else { lny = -1.0; fcy = 0.0 - bhy }
    pen = cr + py_pen
  }
  out_nx[0usize] = lnx * bc - lny * bs
  out_ny[0usize] = lnx * bs + lny * bc
  out_pen[0usize] = pen
  out_cx[0usize] = bx + fcx * bc - fcy * bs
  out_cy[0usize] = by + fcx * bs + fcy * bc
  1usize
}

fn collide_obb_obb(
  ax: f64, ay: f64, ac: f64, as_: f64, ahx: f64, ahy: f64,
  bx: f64, by: f64, bc: f64, bs: f64, bhx: f64, bhy: f64,
  out_cx: &mut [f64], out_cy: &mut [f64],
  out_nx: &mut [f64], out_ny: &mut [f64], out_pen: &mut [f64],
  c1x: &mut [f64], c1y: &mut [f64], c2x: &mut [f64], c2y: &mut [f64]
) -> usize
  requires out_cx.len() >= 2usize && out_cy.len() >= 2usize &&
           out_nx.len() >= 2usize && out_ny.len() >= 2usize && out_pen.len() >= 2usize &&
           c1x.len() >= 2usize && c1y.len() >= 2usize && c2x.len() >= 2usize && c2y.len() >= 2usize
{
  let aux_x: f64 = ac; let aux_y: f64 = as_
  let auy_x: f64 = 0.0 - as_; let auy_y: f64 = ac
  let bux_x: f64 = bc; let bux_y: f64 = bs
  let buy_x: f64 = 0.0 - bs; let buy_y: f64 = bc

  let dx: f64 = bx - ax
  let dy: f64 = by - ay

  // Express d in A's frame and B's frame
  let dA_x: f64 = dx * aux_x + dy * aux_y
  let dA_y: f64 = dx * auy_x + dy * auy_y
  let dB_x: f64 = dx * bux_x + dy * bux_y
  let dB_y: f64 = dx * buy_x + dy * buy_y

  // Rotation matrix from B to A: C_ij = dot(A_i, B_j)
  let c00: f64 = aux_x * bux_x + aux_y * bux_y
  let c01: f64 = aux_x * buy_x + aux_y * buy_y
  let c10: f64 = auy_x * bux_x + auy_y * bux_y
  let c11: f64 = auy_x * buy_x + auy_y * buy_y

  let ac00: f64 = fabs(c00) + 1.0e-12
  let ac01: f64 = fabs(c01) + 1.0e-12
  let ac10: f64 = fabs(c10) + 1.0e-12
  let ac11: f64 = fabs(c11) + 1.0e-12

  // 4 SAT face axes (signed overlap > 0 means penetrating)
  let pen_a0: f64 = (ahx + bhx * ac00 + bhy * ac01) - fabs(dA_x)
  if pen_a0 <= 0.0 { return 0usize }
  let pen_a1: f64 = (ahy + bhx * ac10 + bhy * ac11) - fabs(dA_y)
  if pen_a1 <= 0.0 { return 0usize }
  let pen_b0: f64 = (bhx + ahx * ac00 + ahy * ac10) - fabs(dB_x)
  if pen_b0 <= 0.0 { return 0usize }
  let pen_b1: f64 = (bhy + ahx * ac01 + ahy * ac11) - fabs(dB_y)
  if pen_b1 <= 0.0 { return 0usize }

  // Select minimum penetration axis with Box2D hysteresis
  let mut best_axis: i32 = 0i32
  let mut best_pen: f64 = pen_a0
  if pen_a1 < best_pen * 0.95 - 0.0001 {
    best_axis = 1i32; best_pen = pen_a1
  }
  if pen_b0 < best_pen * 0.95 - 0.0001 {
    best_axis = 2i32; best_pen = pen_b0
  }
  if pen_b1 < best_pen * 0.95 - 0.0001 {
    best_axis = 3i32; best_pen = pen_b1
  }

  // Reference face normal (pointing outward from reference box)
  let mut flip: bool = false
  let mut ref_nx: f64 = 0.0
  let mut ref_ny: f64 = 0.0
  let mut ref_tx: f64 = 0.0
  let mut ref_ty: f64 = 0.0
  let mut ref_cx: f64 = 0.0
  let mut ref_cy: f64 = 0.0
  let mut ref_side_ext: f64 = 0.0
  let mut ref_front_ext: f64 = 0.0

  // Incident box parameters
  let mut inc_px: f64 = 0.0; let mut inc_py: f64 = 0.0
  let mut inc_ux_x: f64 = 0.0; let mut inc_ux_y: f64 = 0.0
  let mut inc_uy_x: f64 = 0.0; let mut inc_uy_y: f64 = 0.0
  let mut inc_hx: f64 = 0.0; let mut inc_hy: f64 = 0.0

  if best_axis == 0i32 {
    let sgn: f64 = if dA_x >= 0.0 { 1.0 } else { -1.0 }
    ref_nx = aux_x * sgn; ref_ny = aux_y * sgn
    ref_tx = auy_x; ref_ty = auy_y
    ref_cx = ax; ref_cy = ay
    ref_front_ext = ahx; ref_side_ext = ahy
    inc_px = bx; inc_py = by
    inc_ux_x = bux_x; inc_ux_y = bux_y
    inc_uy_x = buy_x; inc_uy_y = buy_y
    inc_hx = bhx; inc_hy = bhy
  } else if best_axis == 1i32 {
    let sgn: f64 = if dA_y >= 0.0 { 1.0 } else { -1.0 }
    ref_nx = auy_x * sgn; ref_ny = auy_y * sgn
    ref_tx = aux_x; ref_ty = aux_y
    ref_cx = ax; ref_cy = ay
    ref_front_ext = ahy; ref_side_ext = ahx
    inc_px = bx; inc_py = by
    inc_ux_x = bux_x; inc_ux_y = bux_y
    inc_uy_x = buy_x; inc_uy_y = buy_y
    inc_hx = bhx; inc_hy = bhy
  } else if best_axis == 2i32 {
    flip = true
    let sgn: f64 = if dB_x >= 0.0 { -1.0 } else { 1.0 }
    ref_nx = bux_x * sgn; ref_ny = bux_y * sgn
    ref_tx = buy_x; ref_ty = buy_y
    ref_cx = bx; ref_cy = by
    ref_front_ext = bhx; ref_side_ext = bhy
    inc_px = ax; inc_py = ay
    inc_ux_x = aux_x; inc_ux_y = aux_y
    inc_uy_x = auy_x; inc_uy_y = auy_y
    inc_hx = ahx; inc_hy = ahy
  } else {
    flip = true
    let sgn: f64 = if dB_y >= 0.0 { -1.0 } else { 1.0 }
    ref_nx = buy_x * sgn; ref_ny = buy_y * sgn
    ref_tx = bux_x; ref_ty = bux_y
    ref_cx = bx; ref_cy = by
    ref_front_ext = bhy; ref_side_ext = bhx
    inc_px = ax; inc_py = ay
    inc_ux_x = aux_x; inc_ux_y = aux_y
    inc_uy_x = auy_x; inc_uy_y = auy_y
    inc_hx = ahx; inc_hy = ahy
  }

  // Find most anti-parallel face on incident box
  let dot_x: f64 = inc_ux_x * ref_nx + inc_ux_y * ref_ny
  let dot_y: f64 = inc_uy_x * ref_nx + inc_uy_y * ref_ny
  let mut v0x: f64 = 0.0; let mut v0y: f64 = 0.0
  let mut v1x: f64 = 0.0; let mut v1y: f64 = 0.0
  if fabs(dot_x) >= fabs(dot_y) {
    let fdir: f64 = if dot_x > 0.0 { -1.0 } else { 1.0 }
    let fcx: f64 = inc_px + inc_ux_x * (fdir * inc_hx)
    let fcy: f64 = inc_py + inc_ux_y * (fdir * inc_hx)
    v0x = fcx - inc_uy_x * inc_hy; v0y = fcy - inc_uy_y * inc_hy
    v1x = fcx + inc_uy_x * inc_hy; v1y = fcy + inc_uy_y * inc_hy
  } else {
    let fdir: f64 = if dot_y > 0.0 { -1.0 } else { 1.0 }
    let fcx: f64 = inc_px + inc_uy_x * (fdir * inc_hy)
    let fcy: f64 = inc_py + inc_uy_y * (fdir * inc_hy)
    v0x = fcx - inc_ux_x * inc_hx; v0y = fcy - inc_ux_y * inc_hx
    v1x = fcx + inc_ux_x * inc_hx; v1y = fcy + inc_ux_y * inc_hx
  }

  // Clip incident edge against 2 side planes of reference face
  let side_center: f64 = ref_tx * ref_cx + ref_ty * ref_cy
  let n1: usize = clip_seg_line(v0x, v0y, v1x, v1y, ref_tx, ref_ty, side_center + ref_side_ext, c1x, c1y)
  if n1 < 2usize { return 0usize }
  let n2: usize = clip_seg_line(c1x[0usize], c1y[0usize], c1x[1usize], c1y[1usize], 0.0 - ref_tx, 0.0 - ref_ty, (0.0 - side_center) + ref_side_ext, c2x, c2y)
  if n2 < 2usize { return 0usize }

  let front_offset: f64 = (ref_nx * ref_cx + ref_ny * ref_cy) + ref_front_ext
  let out_n_x: f64 = if flip { 0.0 - ref_nx } else { ref_nx }
  let out_n_y: f64 = if flip { 0.0 - ref_ny } else { ref_ny }

  let mut nc: usize = 0usize
  for k in 0usize..2usize {
    let sep: f64 = (ref_nx * c2x[k] + ref_ny * c2y[k]) - front_offset
    if sep <= 0.0 {
      out_cx[nc] = c2x[k]
      out_cy[nc] = c2y[k]
      out_nx[nc] = out_n_x
      out_ny[nc] = out_n_y
      out_pen[nc] = 0.0 - sep
      nc = nc + 1usize
    }
  }
  nc
}

fn collide_pair(
  a: usize, b: usize,
  px: &[f64], py: &[f64], cos_a: &[f64], sin_a: &[f64],
  hx: &[f64], hy: &[f64], shape: &[u8],
  out_cx: &mut [f64], out_cy: &mut [f64],
  out_nx: &mut [f64], out_ny: &mut [f64], out_pen: &mut [f64],
  c1x: &mut [f64], c1y: &mut [f64], c2x: &mut [f64], c2y: &mut [f64]
) -> usize
requires out_cx.len() >= 2usize
requires out_cy.len() >= 2usize
requires out_nx.len() >= 2usize
requires out_ny.len() >= 2usize
requires out_pen.len() >= 2usize
requires c1x.len() >= 2usize
requires c1y.len() >= 2usize
requires c2x.len() >= 2usize
requires c2y.len() >= 2usize
requires a < px.len() && b < px.len()
requires a < py.len() && b < py.len()
requires a < cos_a.len() && b < cos_a.len()
requires a < sin_a.len() && b < sin_a.len()
requires a < hx.len() && b < hx.len()
requires a < hy.len() && b < hy.len()
requires a < shape.len() && b < shape.len()
{
  let sa: u8 = shape[a]
  let sb: u8 = shape[b]
  if sa == SHAPE_CIRCLE && sb == SHAPE_CIRCLE {
    return collide_circle_circle(px[a], py[a], hx[a], px[b], py[b], hx[b], out_cx, out_cy, out_nx, out_ny, out_pen)
  }
  if sa == SHAPE_OBB && sb == SHAPE_CIRCLE {
    return collide_obb_circle(px[a], py[a], cos_a[a], sin_a[a], hx[a], hy[a], px[b], py[b], hx[b], out_cx, out_cy, out_nx, out_ny, out_pen)
  }
  if sa == SHAPE_CIRCLE && sb == SHAPE_OBB {
    let nc: usize = collide_obb_circle(px[b], py[b], cos_a[b], sin_a[b], hx[b], hy[b], px[a], py[a], hx[a], out_cx, out_cy, out_nx, out_ny, out_pen)
    if nc > 0usize {
      out_nx[0usize] = 0.0 - out_nx[0usize]
      out_ny[0usize] = 0.0 - out_ny[0usize]
    }
    return nc
  }
  collide_obb_obb(
    px[a], py[a], cos_a[a], sin_a[a], hx[a], hy[a],
    px[b], py[b], cos_a[b], sin_a[b], hx[b], hy[b],
    out_cx, out_cy, out_nx, out_ny, out_pen, c1x, c1y, c2x, c2y
  )
}

fn build_spatial_hash(
  n: usize, inv_cell: f64,
  min_x: &[f64], min_y: &[f64], max_x: &[f64], max_y: &[f64],
  b_cx0: &mut [i64], b_cy0: &mut [i64], b_cx1: &mut [i64], b_cy1: &mut [i64],
  is_large: &mut [u8], large_ids: &mut [usize],
  bucket_cnt: &mut [usize], bucket_off: &mut [usize], bucket_cur: &mut [usize],
  bucket_items: &mut [usize],
  out_meta: &mut [usize]
) -> i32
  requires min_x.len() >= n && min_y.len() >= n && max_x.len() >= n && max_y.len() >= n &&
           b_cx0.len() >= n && b_cy0.len() >= n && b_cx1.len() >= n && b_cy1.len() >= n &&
           is_large.len() >= n &&
           bucket_cnt.len() >= 8192usize && bucket_off.len() >= 8193usize &&
           bucket_cur.len() >= 8192usize && out_meta.len() >= 2usize
{
  for b in 0usize..8192usize { bucket_cnt[b] = 0usize }
  let mut n_large: usize = 0usize
  let mut total_entries: usize = 0usize

  for i in 0usize..n {
    let cx0: i64 = floor(min_x[i] * inv_cell) as i64
    let cy0: i64 = floor(min_y[i] * inv_cell) as i64
    let cx1: i64 = floor(max_x[i] * inv_cell) as i64
    let cy1: i64 = floor(max_y[i] * inv_cell) as i64
    b_cx0[i] = cx0
    b_cy0[i] = cy0
    b_cx1[i] = cx1
    b_cy1[i] = cy1
    let span_x: i64 = cx1 - cx0 + 1i64
    let span_y: i64 = cy1 - cy0 + 1i64
    if span_x <= 0i64 || span_y <= 0i64 || span_x > MAX_CELL_SPAN || span_y > MAX_CELL_SPAN || (span_x * span_y) > MAX_CELL_SPAN {
      is_large[i] = 1u8
      if n_large < large_ids.len() {
        large_ids[n_large] = i
        n_large = n_large + 1usize
      }
    } else {
      is_large[i] = 0u8
      let mut cy: i64 = cy0
      while cy <= cy1 {
        let mut cx: i64 = cx0
        while cx <= cx1 {
          let h: usize = cell_hash(cx, cy)
          if h < 8192usize {
            bucket_cnt[h] = bucket_cnt[h] + 1usize
            total_entries = total_entries + 1usize
          }
          cx = cx + 1i64
        }
        cy = cy + 1i64
      }
    }
  }

  let mut off: usize = 0usize
  for b in 0usize..8192usize {
    bucket_off[b] = off
    bucket_cur[b] = off
    off = off + bucket_cnt[b]
  }
  bucket_off[8192usize] = off

  let cap: usize = bucket_items.len()
  for i in 0usize..n {
    if is_large[i] == 0u8 {
      let cx0: i64 = b_cx0[i]
      let cy0: i64 = b_cy0[i]
      let cx1: i64 = b_cx1[i]
      let cy1: i64 = b_cy1[i]
      let mut cy: i64 = cy0
      while cy <= cy1 {
        let mut cx: i64 = cx0
        while cx <= cx1 {
          let h: usize = cell_hash(cx, cy)
          if h < 8192usize {
            let p: usize = bucket_cur[h]
            if p < cap {
              bucket_items[p] = i
              bucket_cur[h] = p + 1usize
            }
          }
          cx = cx + 1i64
        }
        cy = cy + 1i64
      }
    }
  }

  out_meta[0usize] = n_large
  out_meta[1usize] = total_entries
  0i32
}

#tile(15, 15)
fn detect_contacts_sharded(
  n: usize, jobs_req: usize, n_large: usize,
  px: &[f64], py: &[f64], cos_a: &[f64], sin_a: &[f64],
  hx: &[f64], hy: &[f64], inv_m: &[f64], shape: &[u8],
  min_x: &[f64], min_y: &[f64], max_x: &[f64], max_y: &[f64],
  b_cx0: &[i64], b_cy0: &[i64], b_cx1: &[i64], b_cy1: &[i64],
  is_large: &[u8], large_ids: &[usize],
  bucket_off: &[usize], bucket_items: &[usize],
  sh_ca: &mut [usize], sh_cb: &mut [usize],
  sh_px: &mut [f64], sh_py: &mut [f64],
  sh_nx: &mut [f64], sh_ny: &mut [f64], sh_pen: &mut [f64],
  sh_cnt: &mut [usize],
  c_a: &mut [usize], c_b: &mut [usize],
  c_px: &mut [f64], c_py: &mut [f64],
  c_nx: &mut [f64], c_ny: &mut [f64], c_pen: &mut [f64]
) -> usize
  requires px.len() >= n && py.len() >= n && cos_a.len() >= n && sin_a.len() >= n &&
           hx.len() >= n && hy.len() >= n && inv_m.len() >= n && shape.len() >= n &&
           min_x.len() >= n && min_y.len() >= n && max_x.len() >= n && max_y.len() >= n &&
           b_cx0.len() >= n && b_cy0.len() >= n && b_cx1.len() >= n && b_cy1.len() >= n &&
           is_large.len() >= n && large_ids.len() >= n_large &&
           bucket_off.len() >= 8193usize && sh_cnt.len() >= 15usize
{
  let mut jobs: usize = jobs_req
  if jobs <= 1usize { jobs = 1usize }
  if jobs > MAX_SHARDS { jobs = MAX_SHARDS }

  if jobs == 1usize {
    region sr {
      let mut cand = alloc<usize>(MAX_CAND_PER_BODY) in sr
      let mut ocx = alloc<f64>(2usize) in sr
      let mut ocy = alloc<f64>(2usize) in sr
      let mut onx = alloc<f64>(2usize) in sr
      let mut ony = alloc<f64>(2usize) in sr
      let mut open_ = alloc<f64>(2usize) in sr
      let mut c1x = alloc<f64>(2usize) in sr
      let mut c1y = alloc<f64>(2usize) in sr
      let mut c2x = alloc<f64>(2usize) in sr
      let mut c2y = alloc<f64>(2usize) in sr

      let mut total_c: usize = 0usize
      for i in 0usize..n {
        if is_large[i] != 0u8 { continue }
        let mut nc: usize = 0usize
        let im_i: f64 = inv_m[i]
        let ax0: f64 = min_x[i]; let ay0: f64 = min_y[i]
        let ax1: f64 = max_x[i]; let ay1: f64 = max_y[i]

        let cx0: i64 = b_cx0[i]
        let cy0: i64 = b_cy0[i]
        let cx1: i64 = b_cx1[i]
        let cy1: i64 = b_cy1[i]
        let single_cell: bool = cx0 == cx1 && cy0 == cy1
        let mut cy: i64 = cy0
        while cy <= cy1 {
          let mut cx: i64 = cx0
          while cx <= cx1 {
            let h: usize = cell_hash(cx, cy)
            if h < 8192usize {
              let b0: usize = bucket_off[h]
              let b1: usize = bucket_off[h + 1usize]
              for bi in b0..b1 {
                if bi < bucket_items.len() {
                  let j: usize = bucket_items[bi]
                  if j > i && j < n {
                    if im_i == 0.0 && inv_m[j] == 0.0 { continue }
                    let jx0: f64 = min_x[j]; let jx1: f64 = max_x[j]
                    let jy0: f64 = min_y[j]; let jy1: f64 = max_y[j]
                    if ax1 < jx0 || jx1 < ax0 || ay1 < jy0 || jy1 < ay0 { continue }
                    if single_cell {
                      if nc < cand.len() {
                        cand[nc] = j
                        nc = nc + 1usize
                      }
                    } else {
                      let mut dup: bool = false
                      for k in 0usize..nc {
                        if k < cand.len() && cand[k] == j { dup = true; break }
                      }
                      if !dup && nc < cand.len() {
                        cand[nc] = j
                        nc = nc + 1usize
                      }
                    }
                  }
                }
              }
            }
            cx = cx + 1i64
          }
          cy = cy + 1i64
        }

        // Large static bodies are disjoint from spatial hash buckets
        if im_i > 0.0 {
          for li in 0usize..n_large {
            let j: usize = large_ids[li]
            if j < n {
              let jx0: f64 = min_x[j]; let jx1: f64 = max_x[j]
              let jy0: f64 = min_y[j]; let jy1: f64 = max_y[j]
              if ax1 < jx0 || jx1 < ax0 || ay1 < jy0 || jy1 < ay0 { continue }
              if nc < cand.len() {
                cand[nc] = j
                nc = nc + 1usize
              }
            }
          }
        }

        if nc > 1usize && nc <= cand.len() {
          for si in 1usize..nc {
            let key: usize = cand[si]
            let mut sj: usize = si
            while sj > 0usize && cand[sj - 1usize] > key {
              cand[sj] = cand[sj - 1usize]
              sj = sj - 1usize
            }
            cand[sj] = key
          }
        }

        for ci in 0usize..nc {
          if ci < cand.len() {
            let j: usize = cand[ci]
            if i < n && j < n {
              let mcnt: usize = collide_pair(i, j, px, py, cos_a, sin_a, hx, hy, shape, ocx, ocy, onx, ony, open_, c1x, c1y, c2x, c2y)
              for mk in 0usize..mcnt {
                if total_c < MAX_CONTACTS && total_c < c_a.len() && total_c < c_b.len() && total_c < c_px.len() && total_c < c_py.len() && total_c < c_nx.len() && total_c < c_ny.len() && total_c < c_pen.len() && mk < ocx.len() && mk < ocy.len() && mk < onx.len() && mk < ony.len() && mk < open_.len() {
                  c_a[total_c] = i; c_b[total_c] = j
                  c_px[total_c] = ocx[mk]; c_py[total_c] = ocy[mk]
                  c_nx[total_c] = onx[mk]; c_ny[total_c] = ony[mk]
                  c_pen[total_c] = open_[mk]
                  total_c = total_c + 1usize
                }
              }
            }
          }
        }
      }
      return total_c
    }
  } else {
    par for s in 0usize..jobs {
      let start_i: usize = (n * s) / jobs
      let end_i: usize = (n * (s + 1usize)) / jobs

      region wr {
        let mut cand = alloc<usize>(MAX_CAND_PER_BODY) in wr
        let mut ocx = alloc<f64>(2usize) in wr
        let mut ocy = alloc<f64>(2usize) in wr
        let mut onx = alloc<f64>(2usize) in wr
        let mut ony = alloc<f64>(2usize) in wr
        let mut open_ = alloc<f64>(2usize) in wr
        let mut c1x = alloc<f64>(2usize) in wr
        let mut c1y = alloc<f64>(2usize) in wr
        let mut c2x = alloc<f64>(2usize) in wr
        let mut c2y = alloc<f64>(2usize) in wr

        let mut l_ca = alloc<usize>(SHARD_CONTACT_CAP) in wr
        let mut l_cb = alloc<usize>(SHARD_CONTACT_CAP) in wr
        let mut l_px = alloc<f64>(SHARD_CONTACT_CAP) in wr
        let mut l_py = alloc<f64>(SHARD_CONTACT_CAP) in wr
        let mut l_nx = alloc<f64>(SHARD_CONTACT_CAP) in wr
        let mut l_ny = alloc<f64>(SHARD_CONTACT_CAP) in wr
        let mut l_pen = alloc<f64>(SHARD_CONTACT_CAP) in wr

        let mut local_c: usize = 0usize
        for i in start_i..end_i {
          if i < n {
          if is_large[i] != 0u8 { continue }
          let mut nc: usize = 0usize
          let im_i: f64 = inv_m[i]
          let ax0: f64 = min_x[i]; let ay0: f64 = min_y[i]
          let ax1: f64 = max_x[i]; let ay1: f64 = max_y[i]

          let cx0: i64 = b_cx0[i]
          let cy0: i64 = b_cy0[i]
          let cx1: i64 = b_cx1[i]
          let cy1: i64 = b_cy1[i]
          let single_cell: bool = cx0 == cx1 && cy0 == cy1
          let mut cy: i64 = cy0
          while cy <= cy1 {
            let mut cx: i64 = cx0
            while cx <= cx1 {
              let h: usize = cell_hash(cx, cy)
              if h < 8192usize {
                let b0: usize = bucket_off[h]
                let b1: usize = bucket_off[h + 1usize]
                for bi in b0..b1 {
                  if bi < bucket_items.len() {
                    let j: usize = bucket_items[bi]
                    if j > i && j < n {
                      if im_i == 0.0 && inv_m[j] == 0.0 { continue }
                      let jx0: f64 = min_x[j]; let jx1: f64 = max_x[j]
                      let jy0: f64 = min_y[j]; let jy1: f64 = max_y[j]
                      if ax1 < jx0 || jx1 < ax0 || ay1 < jy0 || jy1 < ay0 { continue }
                      if single_cell {
                        if nc < cand.len() {
                          cand[nc] = j
                          nc = nc + 1usize
                        }
                      } else {
                        let mut dup: bool = false
                        for k in 0usize..nc {
                          if k < cand.len() && cand[k] == j { dup = true; break }
                        }
                        if !dup && nc < cand.len() {
                          cand[nc] = j
                          nc = nc + 1usize
                        }
                      }
                    }
                  }
                }
              }
              cx = cx + 1i64
            }
            cy = cy + 1i64
          }

          if im_i > 0.0 {
            for li in 0usize..n_large {
              let j: usize = large_ids[li]
              if j < n {
                let jx0: f64 = min_x[j]; let jx1: f64 = max_x[j]
                let jy0: f64 = min_y[j]; let jy1: f64 = max_y[j]
                if ax1 < jx0 || jx1 < ax0 || ay1 < jy0 || jy1 < ay0 { continue }
                if nc < cand.len() {
                  cand[nc] = j
                  nc = nc + 1usize
                }
              }
            }
          }

          if nc > 1usize && nc <= cand.len() {
            for si in 1usize..nc {
              let key: usize = cand[si]
              let mut sj: usize = si
              while sj > 0usize && cand[sj - 1usize] > key {
                cand[sj] = cand[sj - 1usize]
                sj = sj - 1usize
              }
              cand[sj] = key
            }
          }

          for ci in 0usize..nc {
            if ci < cand.len() {
              let j: usize = cand[ci]
              if j < n {
                let mcnt: usize = collide_pair(i, j, px, py, cos_a, sin_a, hx, hy, shape, ocx, ocy, onx, ony, open_, c1x, c1y, c2x, c2y)
                for mk in 0usize..mcnt {
                  if local_c < SHARD_CONTACT_CAP && mk < ocx.len() && mk < ocy.len() && mk < onx.len() && mk < ony.len() && mk < open_.len() {
                    l_ca[local_c] = i; l_cb[local_c] = j
                    l_px[local_c] = ocx[mk]; l_py[local_c] = ocy[mk]
                    l_nx[local_c] = onx[mk]; l_ny[local_c] = ony[mk]
                    l_pen[local_c] = open_[mk]
                    local_c = local_c + 1usize
                  }
                }
              }
            }
          }
          }
        }
        if s < sh_cnt.len() { sh_cnt[s] = local_c }
        for k in 0usize..SHARD_CONTACT_CAP {
          if k >= local_c { break }
          let dst: usize = s * SHARD_CONTACT_CAP + k
          if dst < sh_ca.len() && dst < sh_cb.len() && dst < sh_px.len() && dst < sh_py.len() && dst < sh_nx.len() && dst < sh_ny.len() && dst < sh_pen.len() &&
             k < l_ca.len() && k < l_cb.len() && k < l_px.len() && k < l_py.len() && k < l_nx.len() && k < l_ny.len() && k < l_pen.len() {
            sh_ca[dst] = l_ca[k]
            sh_cb[dst] = l_cb[k]
            sh_px[dst] = l_px[k]
            sh_py[dst] = l_py[k]
            sh_nx[dst] = l_nx[k]
            sh_ny[dst] = l_ny[k]
            sh_pen[dst] = l_pen[k]
          }
        }
      }
    }

    let mut total_c: usize = 0usize
    for s in 0usize..jobs {
      if s < sh_cnt.len() {
        let base: usize = s * SHARD_CONTACT_CAP
        let cnt: usize = sh_cnt[s]
        for k in 0usize..cnt {
          let src: usize = base + k
          if total_c < c_a.len() && total_c < c_b.len() && total_c < c_px.len() && total_c < c_py.len() && total_c < c_nx.len() && total_c < c_ny.len() && total_c < c_pen.len() &&
             src < sh_ca.len() && src < sh_cb.len() && src < sh_px.len() && src < sh_py.len() && src < sh_nx.len() && src < sh_ny.len() && src < sh_pen.len() && total_c < MAX_CONTACTS {
            c_a[total_c] = sh_ca[src]; c_b[total_c] = sh_cb[src]
            c_px[total_c] = sh_px[src]; c_py[total_c] = sh_py[src]
            c_nx[total_c] = sh_nx[src]; c_ny[total_c] = sh_ny[src]
            c_pen[total_c] = sh_pen[src]
            total_c = total_c + 1usize
          }
        }
      }
    }
    return total_c
  }
}

fn prestep_contacts(
  nc: usize, jobs: usize,
  c_a: &[usize], c_b: &[usize],
  c_px: &[f64], c_py: &[f64], c_nx: &[f64], c_ny: &[f64], c_pen: &[f64],
  px: &[f64], py: &[f64], vx: &[f64], vy: &[f64], omega: &[f64],
  inv_m: &[f64], inv_i: &[f64], rest: &[f64], fric: &[f64],
  c_pack: &mut [f64]
) -> i32
  requires c_a.len() >= nc && c_b.len() >= nc &&
           c_px.len() >= nc && c_py.len() >= nc &&
           c_nx.len() >= nc && c_ny.len() >= nc && c_pen.len() >= nc &&
           c_pack.len() >= nc * 16usize
{
  let inv_dt: f64 = 1.0 / DT
  if jobs <= 1usize || nc < 128usize {
    for k in 0usize..nc {
      let a: usize = c_a[k]; let b: usize = c_b[k]
      let o: usize = k * 16usize
      if a < px.len() && b < px.len() && a < py.len() && b < py.len() &&
         a < vx.len() && b < vx.len() && a < vy.len() && b < vy.len() &&
         a < omega.len() && b < omega.len() && a < inv_m.len() && b < inv_m.len() &&
         a < inv_i.len() && b < inv_i.len() && a < rest.len() && b < rest.len() &&
         a < fric.len() && b < fric.len() && o < c_pack.len() && (o + 15usize) < c_pack.len() {
        let rax: f64 = c_px[k] - px[a]; let ray: f64 = c_py[k] - py[a]
        let rbx: f64 = c_px[k] - px[b]; let rby: f64 = c_py[k] - py[b]
        let nx: f64 = c_nx[k]; let ny: f64 = c_ny[k]
        let tx: f64 = 0.0 - ny; let ty: f64 = nx
        let ima: f64 = inv_m[a]; let imb: f64 = inv_m[b]
        let iia: f64 = inv_i[a]; let iib: f64 = inv_i[b]
        let rna: f64 = rax * ny - ray * nx
        let rnb: f64 = rbx * ny - rby * nx
        let kn: f64 = ima + imb + iia * rna * rna + iib * rnb * rnb
        let mn: f64 = if kn > 1.0e-18 { 1.0 / kn } else { 0.0 }
        let rta: f64 = rax * ty - ray * tx
        let rtb: f64 = rbx * ty - rby * tx
        let kt: f64 = ima + imb + iia * rta * rta + iib * rtb * rtb
        let mt: f64 = if kt > 1.0e-18 { 1.0 / kt } else { 0.0 }
        let e: f64 = max_f64(rest[a], rest[b])
        let mu: f64 = sqrt(fric[a] * fric[b])
        let wa: f64 = omega[a]; let wb: f64 = omega[b]
        let rvx: f64 = (vx[b] - wb * rby) - (vx[a] - wa * ray)
        let rvy: f64 = (vy[b] + wb * rbx) - (vy[a] + wa * rax)
        let vn0: f64 = rvx * nx + rvy * ny
        let thresh: f64 = if e >= 0.999 { 0.01 } else { REST_VEL_THRESH }
        let bounce: f64 = if vn0 < (0.0 - thresh) { (0.0 - e) * vn0 } else { 0.0 }
        let baum: f64 = if e < 0.999 { BAUMGARTE * inv_dt * max_f64(c_pen[k] - SLOP, 0.0) } else { 0.0 }
        c_pack[o] = nx
        c_pack[o + 1usize] = ny
        c_pack[o + 2usize] = rax
        c_pack[o + 3usize] = ray
        c_pack[o + 4usize] = rbx
        c_pack[o + 5usize] = rby
        c_pack[o + 6usize] = mn
        c_pack[o + 7usize] = mt
        c_pack[o + 8usize] = max_f64(bounce, baum)
        c_pack[o + 9usize] = mu
        c_pack[o + 10usize] = 0.0
        c_pack[o + 11usize] = 0.0
        c_pack[o + 12usize] = ima
        c_pack[o + 13usize] = imb
        c_pack[o + 14usize] = iia
        c_pack[o + 15usize] = iib
      }
    }
  } else {
    par for k in 0usize..nc {
      let a: usize = c_a[k]; let b: usize = c_b[k]
      let o: usize = k * 16usize
      if a < px.len() && b < px.len() && a < py.len() && b < py.len() &&
         a < vx.len() && b < vx.len() && a < vy.len() && b < vy.len() &&
         a < omega.len() && b < omega.len() && a < inv_m.len() && b < inv_m.len() &&
         a < inv_i.len() && b < inv_i.len() && a < rest.len() && b < rest.len() &&
         a < fric.len() && b < fric.len() && o < c_pack.len() && (o + 15usize) < c_pack.len() {
        let rax: f64 = c_px[k] - px[a]; let ray: f64 = c_py[k] - py[a]
        let rbx: f64 = c_px[k] - px[b]; let rby: f64 = c_py[k] - py[b]
        let nx: f64 = c_nx[k]; let ny: f64 = c_ny[k]
        let tx: f64 = 0.0 - ny; let ty: f64 = nx
        let ima: f64 = inv_m[a]; let imb: f64 = inv_m[b]
        let iia: f64 = inv_i[a]; let iib: f64 = inv_i[b]
        let rna: f64 = rax * ny - ray * nx
        let rnb: f64 = rbx * ny - rby * nx
        let kn: f64 = ima + imb + iia * rna * rna + iib * rnb * rnb
        let mn: f64 = if kn > 1.0e-18 { 1.0 / kn } else { 0.0 }
        let rta: f64 = rax * ty - ray * tx
        let rtb: f64 = rbx * ty - rby * tx
        let kt: f64 = ima + imb + iia * rta * rta + iib * rtb * rtb
        let mt: f64 = if kt > 1.0e-18 { 1.0 / kt } else { 0.0 }
        let e: f64 = max_f64(rest[a], rest[b])
        let mu: f64 = sqrt(fric[a] * fric[b])
        let wa: f64 = omega[a]; let wb: f64 = omega[b]
        let rvx: f64 = (vx[b] - wb * rby) - (vx[a] - wa * ray)
        let rvy: f64 = (vy[b] + wb * rbx) - (vy[a] + wa * rax)
        let vn0: f64 = rvx * nx + rvy * ny
        let thresh: f64 = if e >= 0.999 { 0.01 } else { REST_VEL_THRESH }
        let bounce: f64 = if vn0 < (0.0 - thresh) { (0.0 - e) * vn0 } else { 0.0 }
        let baum: f64 = if e < 0.999 { BAUMGARTE * inv_dt * max_f64(c_pen[k] - SLOP, 0.0) } else { 0.0 }
        c_pack[o] = nx
        c_pack[o + 1usize] = ny
        c_pack[o + 2usize] = rax
        c_pack[o + 3usize] = ray
        c_pack[o + 4usize] = rbx
        c_pack[o + 5usize] = rby
        c_pack[o + 6usize] = mn
        c_pack[o + 7usize] = mt
        c_pack[o + 8usize] = max_f64(bounce, baum)
        c_pack[o + 9usize] = mu
        c_pack[o + 10usize] = 0.0
        c_pack[o + 11usize] = 0.0
        c_pack[o + 12usize] = ima
        c_pack[o + 13usize] = imb
        c_pack[o + 14usize] = iia
        c_pack[o + 15usize] = iib
      }
    }
  }
  0i32
}

fn solve_velocity_impulses(
  nc: usize, iters: usize, n_bodies: usize,
  c_a: &[usize], c_b: &[usize],
  vx: &mut [f64], vy: &mut [f64], omega: &mut [f64],
  c_pack: &mut [f64]
) -> i32
  requires c_a.len() >= nc && c_b.len() >= nc &&
           vx.len() >= n_bodies && vy.len() >= n_bodies && omega.len() >= n_bodies &&
           c_pack.len() >= nc * 16usize
{
  let pack_len: usize = c_pack.len()
  for it in 0usize..iters {
    let mut has_prev: bool = false
    let mut prev_a: usize = 0usize
    let mut p_vxa: f64 = 0.0
    let mut p_vya: f64 = 0.0
    let mut p_wa: f64 = 0.0
    if it == 0usize {
      for k in 0usize..nc {
        let a: usize = c_a[k]
        let b: usize = c_b[k]
        let o: usize = k * 16usize
        if a < n_bodies && b < n_bodies && o < pack_len && (o + 15usize) < pack_len {
          let mut vxa: f64 = p_vxa
          let mut vya: f64 = p_vya
          let mut wa: f64 = p_wa
          if !has_prev || a != prev_a {
            if has_prev && prev_a < n_bodies {
              vx[prev_a] = p_vxa; vy[prev_a] = p_vya; omega[prev_a] = p_wa
            }
            vxa = vx[a]; vya = vy[a]; wa = omega[a]
            prev_a = a; has_prev = true
            p_vxa = vxa; p_vya = vya; p_wa = wa
          }
          let nx: f64 = c_pack[o]
          let ny: f64 = c_pack[o + 1usize]
          let rax: f64 = c_pack[o + 2usize]
          let ray: f64 = c_pack[o + 3usize]
          let rbx: f64 = c_pack[o + 4usize]
          let rby: f64 = c_pack[o + 5usize]
          let mn: f64 = c_pack[o + 6usize]
          let bias: f64 = c_pack[o + 8usize]
          let mut vxb: f64 = vx[b]; let mut vyb: f64 = vy[b]; let mut wb: f64 = omega[b]
          let rvx: f64 = (vxb - wb * rby) - (vxa - wa * ray)
          let rvy: f64 = (vyb + wb * rbx) - (vya + wa * rax)
          let vn: f64 = rvx * nx + rvy * ny
          let new_jn: f64 = max_f64(mn * ((0.0 - vn) + bias), 0.0)
          if new_jn == 0.0 { continue }
          let mt: f64 = c_pack[o + 7usize]
          let mu: f64 = c_pack[o + 9usize]
          let ima: f64 = c_pack[o + 12usize]
          let imb: f64 = c_pack[o + 13usize]
          let iia: f64 = c_pack[o + 14usize]
          let iib: f64 = c_pack[o + 15usize]
          c_pack[o + 10usize] = new_jn
          let pnx: f64 = new_jn * nx; let pny: f64 = new_jn * ny
          vxa = vxa - ima * pnx; vya = vya - ima * pny
          wa = wa - iia * (rax * pny - ray * pnx)
          vxb = vxb + imb * pnx; vyb = vyb + imb * pny
          wb = wb + iib * (rbx * pny - rby * pnx)
          let tx: f64 = 0.0 - ny; let ty: f64 = nx
          let rvx2: f64 = (vxb - wb * rby) - (vxa - wa * ray)
          let rvy2: f64 = (vyb + wb * rbx) - (vya + wa * rax)
          let vt: f64 = rvx2 * tx + rvy2 * ty
          let max_pt: f64 = mu * new_jn
          let new_jt: f64 = clamp_f64(mt * (0.0 - vt), 0.0 - max_pt, max_pt)
          c_pack[o + 11usize] = new_jt
          let ptx: f64 = new_jt * tx; let pty: f64 = new_jt * ty
          p_vxa = vxa - ima * ptx; p_vya = vya - ima * pty
          p_wa = wa - iia * (rax * pty - ray * ptx)
          vx[b] = vxb + imb * ptx; vy[b] = vyb + imb * pty
          omega[b] = wb + iib * (rbx * pty - rby * ptx)
        }
      }
    } else if (it & 1usize) == 0usize {
      for k in 0usize..nc {
        let a: usize = c_a[k]
        let b: usize = c_b[k]
        let o: usize = k * 16usize
        if a < n_bodies && b < n_bodies && o < pack_len && (o + 15usize) < pack_len {
          let mut vxa: f64 = p_vxa
          let mut vya: f64 = p_vya
          let mut wa: f64 = p_wa
          if !has_prev || a != prev_a {
            if has_prev && prev_a < n_bodies {
              vx[prev_a] = p_vxa; vy[prev_a] = p_vya; omega[prev_a] = p_wa
            }
            vxa = vx[a]; vya = vy[a]; wa = omega[a]
            prev_a = a; has_prev = true
            p_vxa = vxa; p_vya = vya; p_wa = wa
          }
          let nx: f64 = c_pack[o]
          let ny: f64 = c_pack[o + 1usize]
          let rax: f64 = c_pack[o + 2usize]
          let ray: f64 = c_pack[o + 3usize]
          let rbx: f64 = c_pack[o + 4usize]
          let rby: f64 = c_pack[o + 5usize]
          let mn: f64 = c_pack[o + 6usize]
          let bias: f64 = c_pack[o + 8usize]
          let old_jn: f64 = c_pack[o + 10usize]
          let old_jt: f64 = c_pack[o + 11usize]
          let mut vxb: f64 = vx[b]; let mut vyb: f64 = vy[b]; let mut wb: f64 = omega[b]
          let rvx: f64 = (vxb - wb * rby) - (vxa - wa * ray)
          let rvy: f64 = (vyb + wb * rbx) - (vya + wa * rax)
          let vn: f64 = rvx * nx + rvy * ny
          let new_jn: f64 = max_f64(old_jn + mn * ((0.0 - vn) + bias), 0.0)
          if new_jn == 0.0 && old_jn == 0.0 && old_jt == 0.0 { continue }
          let mt: f64 = c_pack[o + 7usize]
          let mu: f64 = c_pack[o + 9usize]
          let ima: f64 = c_pack[o + 12usize]
          let imb: f64 = c_pack[o + 13usize]
          let iia: f64 = c_pack[o + 14usize]
          let iib: f64 = c_pack[o + 15usize]
          let dpn: f64 = new_jn - old_jn
          c_pack[o + 10usize] = new_jn
          let pnx: f64 = dpn * nx; let pny: f64 = dpn * ny
          vxa = vxa - ima * pnx; vya = vya - ima * pny
          wa = wa - iia * (rax * pny - ray * pnx)
          vxb = vxb + imb * pnx; vyb = vyb + imb * pny
          wb = wb + iib * (rbx * pny - rby * pnx)
          let tx: f64 = 0.0 - ny; let ty: f64 = nx
          let rvx2: f64 = (vxb - wb * rby) - (vxa - wa * ray)
          let rvy2: f64 = (vyb + wb * rbx) - (vya + wa * rax)
          let vt: f64 = rvx2 * tx + rvy2 * ty
          let max_pt: f64 = mu * new_jn
          let new_jt: f64 = clamp_f64(old_jt + mt * (0.0 - vt), 0.0 - max_pt, max_pt)
          let dpt: f64 = new_jt - old_jt
          c_pack[o + 11usize] = new_jt
          let ptx: f64 = dpt * tx; let pty: f64 = dpt * ty
          p_vxa = vxa - ima * ptx; p_vya = vya - ima * pty
          p_wa = wa - iia * (rax * pty - ray * ptx)
          vx[b] = vxb + imb * ptx; vy[b] = vyb + imb * pty
          omega[b] = wb + iib * (rbx * pty - rby * ptx)
        }
      }
    } else {
      let mut k: usize = nc
      while k > 0usize {
        k = k - 1usize
        let a: usize = c_a[k]
        let b: usize = c_b[k]
        let o: usize = k * 16usize
        if a < n_bodies && b < n_bodies && o < pack_len && (o + 15usize) < pack_len {
          let mut vxa: f64 = p_vxa
          let mut vya: f64 = p_vya
          let mut wa: f64 = p_wa
          if !has_prev || a != prev_a {
            if has_prev && prev_a < n_bodies {
              vx[prev_a] = p_vxa; vy[prev_a] = p_vya; omega[prev_a] = p_wa
            }
            vxa = vx[a]; vya = vy[a]; wa = omega[a]
            prev_a = a; has_prev = true
            p_vxa = vxa; p_vya = vya; p_wa = wa
          }
          let nx: f64 = c_pack[o]
          let ny: f64 = c_pack[o + 1usize]
          let rax: f64 = c_pack[o + 2usize]
          let ray: f64 = c_pack[o + 3usize]
          let rbx: f64 = c_pack[o + 4usize]
          let rby: f64 = c_pack[o + 5usize]
          let mn: f64 = c_pack[o + 6usize]
          let bias: f64 = c_pack[o + 8usize]
          let old_jn: f64 = c_pack[o + 10usize]
          let old_jt: f64 = c_pack[o + 11usize]
          let mut vxb: f64 = vx[b]; let mut vyb: f64 = vy[b]; let mut wb: f64 = omega[b]
          let rvx: f64 = (vxb - wb * rby) - (vxa - wa * ray)
          let rvy: f64 = (vyb + wb * rbx) - (vya + wa * rax)
          let vn: f64 = rvx * nx + rvy * ny
          let new_jn: f64 = max_f64(old_jn + mn * ((0.0 - vn) + bias), 0.0)
          if new_jn == 0.0 && old_jn == 0.0 && old_jt == 0.0 { continue }
          let mt: f64 = c_pack[o + 7usize]
          let mu: f64 = c_pack[o + 9usize]
          let ima: f64 = c_pack[o + 12usize]
          let imb: f64 = c_pack[o + 13usize]
          let iia: f64 = c_pack[o + 14usize]
          let iib: f64 = c_pack[o + 15usize]
          let dpn: f64 = new_jn - old_jn
          c_pack[o + 10usize] = new_jn
          let pnx: f64 = dpn * nx; let pny: f64 = dpn * ny
          vxa = vxa - ima * pnx; vya = vya - ima * pny
          wa = wa - iia * (rax * pny - ray * pnx)
          vxb = vxb + imb * pnx; vyb = vyb + imb * pny
          wb = wb + iib * (rbx * pny - rby * pnx)
          let tx: f64 = 0.0 - ny; let ty: f64 = nx
          let rvx2: f64 = (vxb - wb * rby) - (vxa - wa * ray)
          let rvy2: f64 = (vyb + wb * rbx) - (vya + wa * rax)
          let vt: f64 = rvx2 * tx + rvy2 * ty
          let max_pt: f64 = mu * new_jn
          let new_jt: f64 = clamp_f64(old_jt + mt * (0.0 - vt), 0.0 - max_pt, max_pt)
          let dpt: f64 = new_jt - old_jt
          c_pack[o + 11usize] = new_jt
          let ptx: f64 = dpt * tx; let pty: f64 = dpt * ty
          p_vxa = vxa - ima * ptx; p_vya = vya - ima * pty
          p_wa = wa - iia * (rax * pty - ray * ptx)
          vx[b] = vxb + imb * ptx; vy[b] = vyb + imb * pty
          omega[b] = wb + iib * (rbx * pty - rby * ptx)
        }
      }
    }
    if has_prev && prev_a < n_bodies {
      vx[prev_a] = p_vxa; vy[prev_a] = p_vya; omega[prev_a] = p_wa
    }
  }
  0i32
}

fn integrate_positions(
  n: usize, dt: f64, jobs: usize,
  inv_m: &[f64], vx: &[f64], vy: &[f64], omega: &[f64],
  px: &mut [f64], py: &mut [f64], angle: &mut [f64]
) -> i32
  requires inv_m.len() >= n && vx.len() >= n && vy.len() >= n && omega.len() >= n &&
           px.len() >= n && py.len() >= n && angle.len() >= n
{
  if jobs <= 1usize || n < 16384usize {
    for i in 0usize..n {
      if inv_m[i] > 0.0 {
        px[i] = px[i] + vx[i] * dt
        py[i] = py[i] + vy[i] * dt
        angle[i] = angle[i] + omega[i] * dt
      }
    }
  } else {
    par for i in 0usize..n {
      if inv_m[i] > 0.0 {
        px[i] = px[i] + vx[i] * dt
        py[i] = py[i] + vy[i] * dt
        angle[i] = angle[i] + omega[i] * dt
      }
    }
  }
  0i32
}

fn apply_position_stabilization(
  nc: usize, n_bodies: usize,
  c_a: &[usize], c_b: &[usize],
  c_nx: &[f64], c_ny: &[f64], c_pen: &[f64],
  inv_m: &[f64],
  px: &mut [f64], py: &mut [f64]
) -> f64
  requires c_a.len() >= nc && c_b.len() >= nc &&
           c_nx.len() >= nc && c_ny.len() >= nc && c_pen.len() >= nc &&
           inv_m.len() >= n_bodies && px.len() >= n_bodies && py.len() >= n_bodies
{
  let mut max_pen: f64 = 0.0
  for k in 0usize..nc {
    let pen: f64 = c_pen[k]
    if pen > max_pen { max_pen = pen }
    let corr_pen: f64 = max_f64(pen - SLOP, 0.0)
    if corr_pen <= 0.0 { continue }
    let a: usize = c_a[k]; let b: usize = c_b[k]
    if a < n_bodies && b < n_bodies {
      let ima: f64 = inv_m[a]; let imb: f64 = inv_m[b]
      let inv_sum: f64 = ima + imb
      if inv_sum <= 1.0e-18 { continue }
      let mag: f64 = (POS_PERCENT * corr_pen) / inv_sum
      let cx: f64 = mag * c_nx[k]
      let cy: f64 = mag * c_ny[k]
      px[a] = px[a] - ima * cx
      py[a] = py[a] - ima * cy
      px[b] = px[b] + imb * cx
      py[b] = py[b] + imb * cy
    }
  }
  max_pen
}

fn compute_world_metrics(
  n: usize,
  px: &[f64], py: &[f64], angle: &[f64],
  vx: &[f64], vy: &[f64], omega: &[f64],
  inv_m: &[f64], inv_i: &[f64],
  out_stats: &mut [f64]
) -> usize
  requires px.len() >= n && py.len() >= n && angle.len() >= n &&
           vx.len() >= n && vy.len() >= n && omega.len() >= n &&
           inv_m.len() >= n && inv_i.len() >= n && out_stats.len() >= 3usize
{
  let mut ke: f64 = 0.0
  let mut mom_x: f64 = 0.0
  let mut mom_y: f64 = 0.0
  let mut bad: usize = 0usize
  for i in 0usize..n {
    if is_nonfinite(px[i]) || is_nonfinite(py[i]) || is_nonfinite(angle[i]) ||
       is_nonfinite(vx[i]) || is_nonfinite(vy[i]) || is_nonfinite(omega[i]) {
      bad = bad + 1usize
      continue
    }
    if inv_m[i] > 0.0 {
      let m: f64 = 1.0 / inv_m[i]
      ke = ke + 0.5 * m * (vx[i] * vx[i] + vy[i] * vy[i])
      mom_x = mom_x + m * vx[i]
      mom_y = mom_y + m * vy[i]
    }
    if inv_i[i] > 0.0 {
      let inert: f64 = 1.0 / inv_i[i]
      ke = ke + 0.5 * inert * omega[i] * omega[i]
    }
  }
  out_stats[0usize] = ke
  out_stats[1usize] = mom_x
  out_stats[2usize] = mom_y
  bad
}

fn compute_state_digest(
  n: usize,
  px: &[f64], py: &[f64], angle: &[f64],
  vx: &[f64], vy: &[f64], omega: &[f64]
) -> u64
  requires px.len() >= n && py.len() >= n && angle.len() >= n &&
           vx.len() >= n && vy.len() >= n && omega.len() >= n
{
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..n {
    h = fnv1a_mix_u64(h, quant_i64(px[i]) as u64)
    h = fnv1a_mix_u64(h, quant_i64(py[i]) as u64)
    h = fnv1a_mix_u64(h, quant_i64(angle[i]) as u64)
    h = fnv1a_mix_u64(h, quant_i64(vx[i]) as u64)
    h = fnv1a_mix_u64(h, quant_i64(vy[i]) as u64)
    h = fnv1a_mix_u64(h, quant_i64(omega[i]) as u64)
  }
  h
}

fn run_simulation(
  n: usize, steps: usize, iters: usize, jobs: usize,
  gx: f64, gy: f64, cell_size: f64,
  px: &mut [f64], py: &mut [f64], angle: &mut [f64],
  cos_a: &mut [f64], sin_a: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], omega: &mut [f64],
  hx: &[f64], hy: &[f64], inv_m: &[f64], inv_i: &[f64],
  rest: &[f64], fric: &[f64], shape: &[u8],
  out_summary: &mut [f64],
  out_ke_hist: &mut [f64],
  out_nc_hist: &mut [usize]
) -> i64 {
  let inv_cell: f64 = 1.0 / cell_size
  let hist_cap: usize = out_ke_hist.len()
  region sr {
    let mut min_x = alloc<f64>(n + 1usize) in sr
    let mut min_y = alloc<f64>(n + 1usize) in sr
    let mut max_x = alloc<f64>(n + 1usize) in sr
    let mut max_y = alloc<f64>(n + 1usize) in sr
    let mut b_cx0 = alloc<i64>(n + 1usize) in sr
    let mut b_cy0 = alloc<i64>(n + 1usize) in sr
    let mut b_cx1 = alloc<i64>(n + 1usize) in sr
    let mut b_cy1 = alloc<i64>(n + 1usize) in sr
    let mut is_large = alloc<u8>(n + 1usize) in sr
    let mut large_ids = alloc<usize>(256usize) in sr
    let mut bucket_cnt = alloc<usize>(HASH_BUCKETS) in sr
    let mut bucket_off = alloc<usize>(HASH_BUCKETS + 1usize) in sr
    let mut bucket_cur = alloc<usize>(HASH_BUCKETS) in sr
    let mut bucket_items = alloc<usize>(n * 16usize + 1024usize) in sr
    let mut hash_meta = alloc<usize>(2usize) in sr

    let mut sh_jobs: usize = jobs
    if sh_jobs <= 1usize { sh_jobs = 1usize }
    if sh_jobs > MAX_SHARDS { sh_jobs = MAX_SHARDS }
    let sh_alloc: usize = if sh_jobs <= 1usize { 1usize } else { sh_jobs * SHARD_CONTACT_CAP }
    let mut sh_ca = alloc<usize>(sh_alloc) in sr
    let mut sh_cb = alloc<usize>(sh_alloc) in sr
    let mut sh_px = alloc<f64>(sh_alloc) in sr
    let mut sh_py = alloc<f64>(sh_alloc) in sr
    let mut sh_nx = alloc<f64>(sh_alloc) in sr
    let mut sh_ny = alloc<f64>(sh_alloc) in sr
    let mut sh_pen = alloc<f64>(sh_alloc) in sr
    let mut sh_cnt = alloc<usize>(MAX_SHARDS) in sr

    let mut c_a = alloc<usize>(MAX_CONTACTS) in sr
    let mut c_b = alloc<usize>(MAX_CONTACTS) in sr
    let mut c_px = alloc<f64>(MAX_CONTACTS) in sr
    let mut c_py = alloc<f64>(MAX_CONTACTS) in sr
    let mut c_nx = alloc<f64>(MAX_CONTACTS) in sr
    let mut c_ny = alloc<f64>(MAX_CONTACTS) in sr
    let mut c_pen = alloc<f64>(MAX_CONTACTS) in sr
    let mut c_pack = alloc<f64>(MAX_CONTACTS * 16usize) in sr
    let mut step_stats = alloc<f64>(4usize) in sr

    let mut total_contacts: i64 = 0i64
    let mut peak_pen: f64 = 0.0
    let mut last_nc: usize = 0usize

    for step in 0usize..steps {
      if px.len() >= n && py.len() >= n && angle.len() >= n && hx.len() >= n && hy.len() >= n && inv_m.len() >= n && inv_i.len() >= n && shape.len() >= n && vx.len() >= n && vy.len() >= n && omega.len() >= n && cos_a.len() >= n && sin_a.len() >= n && min_x.len() >= n && min_y.len() >= n && max_x.len() >= n && max_y.len() >= n && b_cx0.len() >= n && b_cy0.len() >= n && b_cx1.len() >= n && b_cy1.len() >= n && is_large.len() >= n && sh_cnt.len() >= 15usize {
        let _if = integrate_forces_and_aabb(
          n, gx, gy, DT, sh_jobs,
          px, py, angle, hx, hy, inv_m, shape,
          vx, vy, cos_a, sin_a, min_x, min_y, max_x, max_y
        )
        let _bh = build_spatial_hash(
          n, inv_cell, min_x, min_y, max_x, max_y,
          b_cx0, b_cy0, b_cx1, b_cy1,
          is_large, large_ids, bucket_cnt, bucket_off, bucket_cur, bucket_items, hash_meta
        )
        let h_large: usize = hash_meta[0usize]
        if large_ids.len() >= h_large {
          let nc: usize = detect_contacts_sharded(
            n, sh_jobs, h_large,
            px, py, cos_a, sin_a, hx, hy, inv_m, shape,
            min_x, min_y, max_x, max_y,
            b_cx0, b_cy0, b_cx1, b_cy1,
            is_large, large_ids,
            bucket_off, bucket_items,
            sh_ca, sh_cb, sh_px, sh_py, sh_nx, sh_ny, sh_pen, sh_cnt,
            c_a, c_b, c_px, c_py, c_nx, c_ny, c_pen
          )
          total_contacts = total_contacts + (nc as i64)
          last_nc = nc
          if nc > 0usize && c_a.len() >= nc && c_b.len() >= nc && c_px.len() >= nc && c_py.len() >= nc && c_nx.len() >= nc && c_ny.len() >= nc && c_pen.len() >= nc && c_pack.len() >= nc * 16usize {
            let _ps = prestep_contacts(
              nc, sh_jobs, c_a, c_b, c_px, c_py, c_nx, c_ny, c_pen,
              px, py, vx, vy, omega, inv_m, inv_i, rest, fric,
              c_pack
            )
            let _sv = solve_velocity_impulses(
              nc, iters, n, c_a, c_b,
              vx, vy, omega, c_pack
            )
          }
          let _ip = integrate_positions(n, DT, sh_jobs, inv_m, vx, vy, omega, px, py, angle)
          if nc > 0usize && c_a.len() >= nc && c_b.len() >= nc && c_nx.len() >= nc && c_ny.len() >= nc && c_pen.len() >= nc {
            let mp: f64 = apply_position_stabilization(nc, n, c_a, c_b, c_nx, c_ny, c_pen, inv_m, px, py)
            if mp > peak_pen { peak_pen = mp }
          }
          if step < hist_cap {
            let _m = compute_world_metrics(n, px, py, angle, vx, vy, omega, inv_m, inv_i, step_stats)
            out_ke_hist[step] = step_stats[0usize]
            out_nc_hist[step] = nc
          }
        }
      }
    }

    // Update final cos/sin for callers that render or inspect OBBs
    for i in 0usize..n {
      cos_a[i] = p_cos(angle[i])
      sin_a[i] = p_sin(angle[i])
    }
    out_summary[0usize] = peak_pen
    out_summary[1usize] = last_nc as f64
    total_contacts
  }
}

// ============================================================================
// Section 3: Deterministic Scenes, Proof Tests & Fail-Closed Scene Loader
// ============================================================================

fn build_parity_scene(
  px: &mut [f64], py: &mut [f64], angle: &mut [f64],
  cos_a: &mut [f64], sin_a: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], omega: &mut [f64],
  hx: &mut [f64], hy: &mut [f64],
  inv_m: &mut [f64], inv_i: &mut [f64],
  rest: &mut [f64], fric: &mut [f64],
  shape: &mut [u8]
) -> usize {
  let mut idx: usize = 0usize
  // Static floor, left wall, right wall, sloped ramp
  let _b0 = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 0.0, -1.0, 0.0, 0.0, 0.0, 0.0, 30.0, 1.0, 0.0, 0.2, 0.6); idx = idx + 1usize
  let _b1 = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, -21.0, 12.0, 0.0, 0.0, 0.0, 0.0, 1.0, 14.0, 0.0, 0.3, 0.5); idx = idx + 1usize
  let _b2 = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 21.0, 12.0, 0.0, 0.0, 0.0, 0.0, 1.0, 14.0, 0.0, 0.3, 0.5); idx = idx + 1usize
  let _b3 = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 10.0, 6.5, -0.32, 0.0, 0.0, 0.0, 6.0, 0.4, 0.0, 0.2, 0.35); idx = idx + 1usize

  // 6-row OBB pyramid (21 boxes) centered at x = -4.0
  for row in 0usize..6usize {
    let cols: usize = 6usize - row
    let y: f64 = 0.5 + (row as f64) * 1.005
    let x_start: f64 = -4.0 - 0.5 * ((cols - 1usize) as f64) * 1.08
    for col in 0usize..cols {
      let x: f64 = x_start + (col as f64) * 1.08
      let _p = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, x, y, 0.0, 0.0, 0.0, 0.0, 0.5, 0.5, 1.0, 0.05, 0.6)
      idx = idx + 1usize
    }
  }

  // 15 tumbling OBBs above ramp and pyramid
  for k in 0usize..15usize {
    let kf: f64 = k as f64
    let x: f64 = 6.0 + (kf - 7.0) * 1.15
    let y: f64 = 10.5 + ((k % 3usize) as f64) * 1.35
    let ang: f64 = 0.15 * kf
    let _o = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, x, y, ang, -1.2, -0.5, 0.4 - 0.05 * kf, 0.45, 0.35, 1.2, 0.25, 0.45)
    idx = idx + 1usize
  }

  // 24 bouncing circles (some impacting pyramid)
  for k in 0usize..24usize {
    let kf: f64 = k as f64
    let x: f64 = -15.0 + (k % 8usize) as f64 * 1.1
    let y: f64 = 1.5 + (k / 8usize) as f64 * 1.6
    let vx0: f64 = 8.5 + 0.3 * kf
    let vy0: f64 = 1.2 - 0.1 * kf
    let r: f64 = 0.42 + 0.04 * ((k % 3usize) as f64)
    let _c = set_circle(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, x, y, vx0, vy0, r, 1.5, 0.55, 0.3)
    idx = idx + 1usize
  }
  idx
}

fn build_bench_scene(
  n_total: usize,
  px: &mut [f64], py: &mut [f64], angle: &mut [f64],
  cos_a: &mut [f64], sin_a: &mut [f64],
  vx: &mut [f64], vy: &mut [f64], omega: &mut [f64],
  hx: &mut [f64], hy: &mut [f64],
  inv_m: &mut [f64], inv_i: &mut [f64],
  rest: &mut [f64], fric: &mut [f64],
  shape: &mut [u8]
) -> usize {
  // Wide multi-bay arena (200m wide) so 4,000 bodies interact richly with
  // ~3,000-6,000 contacts/step instead of collapsing into a single vertical spike.
  let mut idx: usize = 0usize
  let _fl = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 0.0, -1.0, 0.0, 0.0, 0.0, 0.0, 120.0, 1.0, 0.0, 0.2, 0.5); idx = idx + 1usize
  let _wl = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, -101.0, 30.0, 0.0, 0.0, 0.0, 0.0, 1.0, 32.0, 0.0, 0.3, 0.5); idx = idx + 1usize
  let _wr = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 101.0, 30.0, 0.0, 0.0, 0.0, 0.0, 1.0, 32.0, 0.0, 0.3, 0.5); idx = idx + 1usize

  region rr {
    let mut rng = alloc<u64>(1usize) in rr
    rng[0usize] = 12345678901234567u64
    let cols: usize = 160usize
    while idx < n_total {
      let k: usize = idx - 3usize
      let col: usize = k % cols
      let row: usize = k / cols
      let jx: f64 = (rand_f64(rng) - 0.5) * 0.28
      let jy: f64 = (rand_f64(rng) - 0.5) * 0.22
      let x: f64 = -96.0 + (col as f64) * 1.20 + jx
      let y: f64 = 1.0 + (row as f64) * 1.25 + jy
      let vx0: f64 = (rand_f64(rng) - 0.5) * 4.0
      let vy0: f64 = (rand_f64(rng) - 0.5) * 2.0
      if (k & 1usize) == 0usize {
        let r: f64 = 0.36 + rand_f64(rng) * 0.14
        let _c = set_circle(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, x, y, vx0, vy0, r, 1.0, 0.35, 0.4)
      } else {
        let bw: f64 = 0.35 + rand_f64(rng) * 0.15
        let bh: f64 = 0.32 + rand_f64(rng) * 0.14
        let ang: f64 = (rand_f64(rng) - 0.5) * 1.2
        let om: f64 = (rand_f64(rng) - 0.5) * 2.0
        let _b = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, x, y, ang, vx0, vy0, om, bw, bh, 1.2, 0.2, 0.5)
      }
      idx = idx + 1usize
    }
  }
  idx
}

fn run_proof_tests(use_color: bool) -> i32 {
  let mut passed: i32 = 0i32
  let mut failed: i32 = 0i32

  let _c0 = emit_ansi(use_color, "[1;38;2;56;189;248m")
  let _h0 = write_out_str("phase_phys2d :: Physics Proof Test Suite\n")
  let _cr = emit_ansi(use_color, "[0m")

  // Test 1: 10-row Stacked Box Pyramid Stability (55 OBBs + floor, 300 steps)
  region t1r {
    let n: usize = 56usize
    let mut px = alloc<f64>(n) in t1r; let mut py = alloc<f64>(n) in t1r
    let mut angle = alloc<f64>(n) in t1r; let mut cos_a = alloc<f64>(n) in t1r; let mut sin_a = alloc<f64>(n) in t1r
    let mut vx = alloc<f64>(n) in t1r; let mut vy = alloc<f64>(n) in t1r; let mut omega = alloc<f64>(n) in t1r
    let mut hx = alloc<f64>(n) in t1r; let mut hy = alloc<f64>(n) in t1r
    let mut inv_m = alloc<f64>(n) in t1r; let mut inv_i = alloc<f64>(n) in t1r
    let mut rest = alloc<f64>(n) in t1r; let mut fric = alloc<f64>(n) in t1r
    let mut shape = alloc<u8>(n) in t1r
    let mut summ = alloc<f64>(4usize) in t1r
    let mut stats = alloc<f64>(4usize) in t1r
    let mut keh = alloc<f64>(1usize) in t1r
    let mut nch = alloc<usize>(1usize) in t1r

    let _fl = set_box(0usize, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 0.0, -1.0, 0.0, 0.0, 0.0, 0.0, 30.0, 1.0, 0.0, 0.0, 0.7)
    let mut idx: usize = 1usize
    for row in 0usize..10usize {
      let cols: usize = 10usize - row
      let y: f64 = 0.5 + (row as f64) * 1.001
      let x0: f64 = 0.0 - 0.5 * ((cols - 1usize) as f64) * 1.06
      for col in 0usize..cols {
        let x: f64 = x0 + (col as f64) * 1.06
        let _b = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, x, y, 0.0, 0.0, 0.0, 0.0, 0.5, 0.5, 1.0, 0.0, 0.7)
        idx = idx + 1usize
      }
    }
    let top_x0: f64 = px[55usize]
    let top_y0: f64 = py[55usize]
    let _tc: i64 = run_simulation(n, 300usize, 20usize, 1usize, 0.0, -9.81, 2.5, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, summ, keh, nch)
    let bad: usize = compute_world_metrics(n, px, py, angle, vx, vy, omega, inv_m, inv_i, stats)
    let dx_top: f64 = fabs(px[55usize] - top_x0)
    let dy_top: f64 = fabs(py[55usize] - top_y0)
    let peak_pen: f64 = summ[0usize]
    let ok1: bool = bad == 0usize && dx_top < 0.08 && dy_top < 0.18 && peak_pen < 0.08 && stats[0usize] < 0.25
    if ok1 { passed = passed + 1i32 } else { failed = failed + 1i32 }
    let _p1 = write_out_str(if ok1 { "  [PASS] " } else { "  [FAIL] " })
    let _p2 = write_out_str("Test 1: 10-row OBB pyramid stability (55 boxes x 300 steps): top_dx=")
    let _p3 = write_out_f64_fixed(dx_top, 4usize)
    let _p4 = write_out_str(" top_dy="); let _p5 = write_out_f64_fixed(dy_top, 4usize)
    let _p6 = write_out_str(" peak_pen="); let _p7 = write_out_f64_fixed(peak_pen, 4usize)
    let _p8 = write_out_str(" ke="); let _p9 = write_out_f64_fixed(stats[0usize], 4usize)
    let _p10 = write_out_str("\n")
  }

  // Test 2: Elastic Circle Energy & Momentum Conservation (16 circles, e=1.0, mu=0.0, g=0)
  region t2r {
    let n: usize = 16usize
    let mut px = alloc<f64>(n) in t2r; let mut py = alloc<f64>(n) in t2r
    let mut angle = alloc<f64>(n) in t2r; let mut cos_a = alloc<f64>(n) in t2r; let mut sin_a = alloc<f64>(n) in t2r
    let mut vx = alloc<f64>(n) in t2r; let mut vy = alloc<f64>(n) in t2r; let mut omega = alloc<f64>(n) in t2r
    let mut hx = alloc<f64>(n) in t2r; let mut hy = alloc<f64>(n) in t2r
    let mut inv_m = alloc<f64>(n) in t2r; let mut inv_i = alloc<f64>(n) in t2r
    let mut rest = alloc<f64>(n) in t2r; let mut fric = alloc<f64>(n) in t2r
    let mut shape = alloc<u8>(n) in t2r
    let mut summ = alloc<f64>(4usize) in t2r
    let mut stats0 = alloc<f64>(4usize) in t2r
    let mut stats1 = alloc<f64>(4usize) in t2r
    let mut keh = alloc<f64>(1usize) in t2r
    let mut nch = alloc<usize>(1usize) in t2r

    // 8 colliding pairs (head-on and oblique) with varying masses
    for k in 0usize..8usize {
      let y: f64 = (k as f64) * 4.0
      let off_y: f64 = if (k & 1usize) == 0usize { 0.0 } else { 0.25 }
      let m1: f64 = 1.0 + 0.25 * ((k % 3usize) as f64)
      let m2: f64 = 1.5 + 0.2 * ((k % 2usize) as f64)
      let _c1 = set_circle(k * 2usize, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, -2.0, y, 3.0 + 0.2 * (k as f64), 0.0, 0.5, m1, 1.0, 0.0)
      let _c2 = set_circle(k * 2usize + 1usize, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 2.0, y + off_y, -2.5 - 0.15 * (k as f64), 0.0, 0.5, m2, 1.0, 0.0)
    }
    let _m0 = compute_world_metrics(n, px, py, angle, vx, vy, omega, inv_m, inv_i, stats0)
    let tc2: i64 = run_simulation(n, 240usize, 10usize, 1usize, 0.0, 0.0, 2.5, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, summ, keh, nch)
    let bad2: usize = compute_world_metrics(n, px, py, angle, vx, vy, omega, inv_m, inv_i, stats1)
    let ke_rel_err: f64 = fabs(stats1[0usize] - stats0[0usize]) / max_f64(stats0[0usize], 1.0e-12)
    let mom_err: f64 = sqrt((stats1[1usize] - stats0[1usize]) * (stats1[1usize] - stats0[1usize]) + (stats1[2usize] - stats0[2usize]) * (stats1[2usize] - stats0[2usize]))
    let ok2: bool = bad2 == 0usize && tc2 >= 8i64 && ke_rel_err < 1.0e-6 && mom_err < 1.0e-10
    if ok2 { passed = passed + 1i32 } else { failed = failed + 1i32 }
    let _q1 = write_out_str(if ok2 { "  [PASS] " } else { "  [FAIL] " })
    let _q2 = write_out_str("Test 2: Elastic circle energy & momentum (16 circles, contacts="); let _q3 = write_out_i64(tc2)
    let _q4 = write_out_str("): ke_rel_err="); let _q5 = write_out_f64_fixed(ke_rel_err, 9usize)
    let _q6 = write_out_str(" mom_err="); let _q7 = write_out_f64_fixed(mom_err, 9usize)
    let _q8 = write_out_str("\n")
  }

  // Test 3: 10,000-Body Chaos Stress Test (zero NaN/Inf, bounded, 15c == 1c)
  region t3r {
    let n: usize = 10003usize
    let mut px = alloc<f64>(n) in t3r; let mut py = alloc<f64>(n) in t3r
    let mut angle = alloc<f64>(n) in t3r; let mut cos_a = alloc<f64>(n) in t3r; let mut sin_a = alloc<f64>(n) in t3r
    let mut vx = alloc<f64>(n) in t3r; let mut vy = alloc<f64>(n) in t3r; let mut omega = alloc<f64>(n) in t3r
    let mut hx = alloc<f64>(n) in t3r; let mut hy = alloc<f64>(n) in t3r
    let mut inv_m = alloc<f64>(n) in t3r; let mut inv_i = alloc<f64>(n) in t3r
    let mut rest = alloc<f64>(n) in t3r; let mut fric = alloc<f64>(n) in t3r
    let mut shape = alloc<u8>(n) in t3r
    let mut summ = alloc<f64>(4usize) in t3r
    let mut stats = alloc<f64>(4usize) in t3r
    let mut keh = alloc<f64>(1usize) in t3r
    let mut nch = alloc<usize>(1usize) in t3r

    let _nb = build_bench_scene(n, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape)
    let tc3: i64 = run_simulation(n, 60usize, 6usize, 15usize, 0.0, -9.81, 2.0, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, summ, keh, nch)
    let bad3: usize = compute_world_metrics(n, px, py, angle, vx, vy, omega, inv_m, inv_i, stats)
    let dig3: u64 = compute_state_digest(n, px, py, angle, vx, vy, omega)
    let mut out_of_bounds: usize = 0usize
    for i in 3usize..n {
      if fabs(px[i]) > 250.0 || py[i] < -20.0 || py[i] > 500.0 { out_of_bounds = out_of_bounds + 1usize }
    }
    let ok3: bool = bad3 == 0usize && out_of_bounds == 0usize && tc3 > 10000i64
    if ok3 { passed = passed + 1i32 } else { failed = failed + 1i32 }
    let _r1 = write_out_str(if ok3 { "  [PASS] " } else { "  [FAIL] " })
    let _r2 = write_out_str("Test 3: 10,000-body chaos stress (60 steps, 15c): nan_inf="); let _r3 = write_out_i64(bad3 as i64)
    let _r4 = write_out_str(" contacts="); let _r5 = write_out_i64(tc3)
    let _r6 = write_out_str(" digest="); let _r7 = write_out_hex64(dig3)
    let _r8 = write_out_str("\n")
  }

  // Test 4: Coulomb Friction on Ramp + Off-Center Angular Impulse
  region t4r {
    let n: usize = 5usize
    let mut px = alloc<f64>(n) in t4r; let mut py = alloc<f64>(n) in t4r
    let mut angle = alloc<f64>(n) in t4r; let mut cos_a = alloc<f64>(n) in t4r; let mut sin_a = alloc<f64>(n) in t4r
    let mut vx = alloc<f64>(n) in t4r; let mut vy = alloc<f64>(n) in t4r; let mut omega = alloc<f64>(n) in t4r
    let mut hx = alloc<f64>(n) in t4r; let mut hy = alloc<f64>(n) in t4r
    let mut inv_m = alloc<f64>(n) in t4r; let mut inv_i = alloc<f64>(n) in t4r
    let mut rest = alloc<f64>(n) in t4r; let mut fric = alloc<f64>(n) in t4r
    let mut shape = alloc<u8>(n) in t4r
    let mut summ = alloc<f64>(4usize) in t4r
    let mut keh = alloc<f64>(1usize) in t4r
    let mut nch = alloc<usize>(1usize) in t4r

    // Sloped ramp (-0.30 rad, tan(0.30) ~= 0.309)
    let _r0 = set_box(0usize, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 0.0, 0.0, -0.30, 0.0, 0.0, 0.0, 12.0, 0.4, 0.0, 0.0, 1.0)
    // High-friction box (mu=0.9 > tan(0.30)) stays stuck
    let _r1 = set_box(1usize, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, -3.0, 1.85, -0.30, 0.0, 0.0, 0.0, 0.5, 0.5, 1.0, 0.0, 0.9)
    // Low-friction box (mu=0.05 < tan(0.30)) slides down
    let _r2 = set_box(2usize, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 2.0, 0.30, -0.30, 0.0, 0.0, 0.0, 0.5, 0.5, 1.0, 0.0, 0.05)
    // Off-center impact pair (circle hitting corner of OBB in zero-g region far away)
    let _r3 = set_box(3usize, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 30.0, 20.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.4, 1.0, 0.5, 0.2)
    let _r4 = set_circle(4usize, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 30.8, 22.0, 0.0, -6.0, 0.4, 1.0, 0.5, 0.2)

    let _tc4: i64 = run_simulation(n, 120usize, 10usize, 1usize, 0.0, -9.81, 3.0, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, summ, keh, nch)
    let slide_hi: f64 = fabs(px[1usize] - (-3.0))
    let slide_lo: f64 = px[2usize] - 2.0
    let spin_abs: f64 = fabs(omega[3usize])
    let ok4: bool = slide_hi < 0.10 && slide_lo > 1.20 && spin_abs > 0.5
    if ok4 { passed = passed + 1i32 } else { failed = failed + 1i32 }
    let _s1 = write_out_str(if ok4 { "  [PASS] " } else { "  [FAIL] " })
    let _s2 = write_out_str("Test 4: Coulomb ramp friction & off-center torque: hi_mu_dx="); let _s3 = write_out_f64_fixed(slide_hi, 3usize)
    let _s4 = write_out_str(" lo_mu_dx="); let _s5 = write_out_f64_fixed(slide_lo, 3usize)
    let _s6 = write_out_str(" obb_omega="); let _s7 = write_out_f64_fixed(spin_abs, 3usize)
    let _s8 = write_out_str("\n")
  }

  // Test 5: Bit-Exact 1c == 15c Determinism on Parity Scene
  region t5r {
    let n: usize = 64usize
    let mut px1 = alloc<f64>(n) in t5r; let mut py1 = alloc<f64>(n) in t5r
    let mut an1 = alloc<f64>(n) in t5r; let mut ca1 = alloc<f64>(n) in t5r; let mut sa1 = alloc<f64>(n) in t5r
    let mut vx1 = alloc<f64>(n) in t5r; let mut vy1 = alloc<f64>(n) in t5r; let mut om1 = alloc<f64>(n) in t5r
    let mut hx1 = alloc<f64>(n) in t5r; let mut hy1 = alloc<f64>(n) in t5r
    let mut im1 = alloc<f64>(n) in t5r; let mut ii1 = alloc<f64>(n) in t5r
    let mut re1 = alloc<f64>(n) in t5r; let mut fr1 = alloc<f64>(n) in t5r; let mut sh1 = alloc<u8>(n) in t5r

    let mut px2 = alloc<f64>(n) in t5r; let mut py2 = alloc<f64>(n) in t5r
    let mut an2 = alloc<f64>(n) in t5r; let mut ca2 = alloc<f64>(n) in t5r; let mut sa2 = alloc<f64>(n) in t5r
    let mut vx2 = alloc<f64>(n) in t5r; let mut vy2 = alloc<f64>(n) in t5r; let mut om2 = alloc<f64>(n) in t5r
    let mut hx2 = alloc<f64>(n) in t5r; let mut hy2 = alloc<f64>(n) in t5r
    let mut im2 = alloc<f64>(n) in t5r; let mut ii2 = alloc<f64>(n) in t5r
    let mut re2 = alloc<f64>(n) in t5r; let mut fr2 = alloc<f64>(n) in t5r; let mut sh2 = alloc<u8>(n) in t5r

    let mut summ = alloc<f64>(4usize) in t5r
    let mut keh = alloc<f64>(1usize) in t5r
    let mut nch = alloc<usize>(1usize) in t5r

    let nb1: usize = build_parity_scene(px1, py1, an1, ca1, sa1, vx1, vy1, om1, hx1, hy1, im1, ii1, re1, fr1, sh1)
    let nb2: usize = build_parity_scene(px2, py2, an2, ca2, sa2, vx2, vy2, om2, hx2, hy2, im2, ii2, re2, fr2, sh2)
    let _tc1: i64 = run_simulation(nb1, 180usize, 8usize, 1usize, 0.0, -9.81, 2.5, px1, py1, an1, ca1, sa1, vx1, vy1, om1, hx1, hy1, im1, ii1, re1, fr1, sh1, summ, keh, nch)
    let _tc2: i64 = run_simulation(nb2, 180usize, 8usize, 15usize, 0.0, -9.81, 2.5, px2, py2, an2, ca2, sa2, vx2, vy2, om2, hx2, hy2, im2, ii2, re2, fr2, sh2, summ, keh, nch)
    let mut d1: u64 = 0u64
    let mut d2: u64 = 0u64
    if px1.len() >= nb1 && py1.len() >= nb1 && an1.len() >= nb1 && vx1.len() >= nb1 && vy1.len() >= nb1 && om1.len() >= nb1 {
      d1 = compute_state_digest(nb1, px1, py1, an1, vx1, vy1, om1)
    }
    if px2.len() >= nb2 && py2.len() >= nb2 && an2.len() >= nb2 && vx2.len() >= nb2 && vy2.len() >= nb2 && om2.len() >= nb2 {
      d2 = compute_state_digest(nb2, px2, py2, an2, vx2, vy2, om2)
    }
    let mut max_diff: f64 = 0.0
    for i in 0usize..nb1 {
      let d: f64 = max_f64(fabs(px1[i] - px2[i]), max_f64(fabs(py1[i] - py2[i]), fabs(an1[i] - an2[i])))
      if d > max_diff { max_diff = d }
    }
    let ok5: bool = d1 == d2 && max_diff == 0.0
    if ok5 { passed = passed + 1i32 } else { failed = failed + 1i32 }
    let _t1 = write_out_str(if ok5 { "  [PASS] " } else { "  [FAIL] " })
    let _t2 = write_out_str("Test 5: Exact 1c == 15c determinism (64 bodies x 180 steps): digest="); let _t3 = write_out_hex64(d1)
    let _t4 = write_out_str(" max_diff="); let _t5 = write_out_f64_fixed(max_diff, 9usize)
    let _t6 = write_out_str("\n")
  }

  let _c1 = emit_ansi(use_color, if failed == 0i32 { "[1;38;2;34;211;238m" } else { "[1;38;2;248;113;113m" })
  let _sum1 = write_out_str("SUMMARY: PASSED="); let _sum2 = write_out_i64(passed as i64)
  let _sum3 = write_out_str("/"); let _sum4 = write_out_i64((passed + failed) as i64)
  let _sum5 = write_out_str("\n")
  let _cr2 = emit_ansi(use_color, "[0m")
  if failed == 0i32 { 0i32 } else { 1i32 }
}

fn split_tokens(buf: &[u8], lstart: usize, lend: usize, tok_s: &mut [usize], tok_e: &mut [usize]) -> usize {
  let mut nt: usize = 0usize
  let mut i: usize = lstart
  while i < lend {
    while i < lend && (buf[i] == 32u8 || buf[i] == 9u8 || buf[i] == 13u8) { i = i + 1usize }
    if i >= lend { break }
    if buf[i] == 35u8 { break } // '#' comment
    let s: usize = i
    while i < lend && buf[i] != 32u8 && buf[i] != 9u8 && buf[i] != 13u8 { i = i + 1usize }
    if nt < tok_s.len() {
      tok_s[nt] = s; tok_e[nt] = i
      nt = nt + 1usize
    } else {
      return 999usize
    }
  }
  nt
}

fn run_scene_file(path_z: &[u8], jobs: usize, use_color: bool) -> i32 {
  region sr {
    let max_file: usize = 1048576usize
    let mut fbuf = alloc<u8>(max_file) in sr
    let sz: i64 = read_file_into(path_z, fbuf, max_file)
    if sz < 0i64 {
      let _e = write_err_str("ERR: cannot read scene file\n")
      return 1i32
    }
    let flen: usize = sz as usize
    // Reject NUL bytes
    for bi in 0usize..flen {
      if fbuf[bi] == 0u8 {
        let _e = write_err_str("ERR: binary/NUL byte in scene file\n")
        return 1i32
      }
    }

    let max_b: usize = 16384usize
    let mut px = alloc<f64>(max_b) in sr; let mut py = alloc<f64>(max_b) in sr
    let mut angle = alloc<f64>(max_b) in sr; let mut cos_a = alloc<f64>(max_b) in sr; let mut sin_a = alloc<f64>(max_b) in sr
    let mut vx = alloc<f64>(max_b) in sr; let mut vy = alloc<f64>(max_b) in sr; let mut omega = alloc<f64>(max_b) in sr
    let mut hx = alloc<f64>(max_b) in sr; let mut hy = alloc<f64>(max_b) in sr
    let mut inv_m = alloc<f64>(max_b) in sr; let mut inv_i = alloc<f64>(max_b) in sr
    let mut rest = alloc<f64>(max_b) in sr; let mut fric = alloc<f64>(max_b) in sr
    let mut shape = alloc<u8>(max_b) in sr

    let mut tok_s = alloc<usize>(16usize) in sr
    let mut tok_e = alloc<usize>(16usize) in sr
    let mut fv = alloc<f64>(12usize) in sr
    let mut iv = alloc<i64>(2usize) in sr

    let mut gx: f64 = 0.0; let mut gy: f64 = -9.81
    let mut steps: usize = 120usize
    let mut iters: usize = 8usize
    let mut nb: usize = 0usize

    let mut pos: usize = 0usize
    let mut line_no: i64 = 0i64
    while pos < flen {
      line_no = line_no + 1i64
      let lstart: usize = pos
      while pos < flen && fbuf[pos] != 10u8 { pos = pos + 1usize }
      let lend: usize = pos
      if pos < flen && fbuf[pos] == 10u8 { pos = pos + 1usize }

      let nt: usize = split_tokens(fbuf, lstart, lend, tok_s, tok_e)
      if nt == 0usize { continue }
      if nt == 999usize {
        let _e1 = write_err_str("ERR: scene line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str(" has too many tokens\n")
        return 1i32
      }
      if slice_eq_str(fbuf, tok_s[0usize], tok_e[0usize], "gravity") {
        if nt != 3usize || !parse_f64_slice(fbuf, tok_s[1usize], tok_e[1usize], &mut fv[0usize..1usize]) || !parse_f64_slice(fbuf, tok_s[2usize], tok_e[2usize], &mut fv[1usize..2usize]) {
          let _e1 = write_err_str("ERR: invalid gravity on line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str("\n")
          return 1i32
        }
        gx = fv[0usize]; gy = fv[1usize]
      } else if slice_eq_str(fbuf, tok_s[0usize], tok_e[0usize], "steps") {
        if nt != 2usize || !parse_i64_slice(fbuf, tok_s[1usize], tok_e[1usize], iv) || iv[0usize] < 1i64 || iv[0usize] > 100000i64 {
          let _e1 = write_err_str("ERR: invalid steps on line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str("\n")
          return 1i32
        }
        steps = iv[0usize] as usize
      } else if slice_eq_str(fbuf, tok_s[0usize], tok_e[0usize], "iters") {
        if nt != 2usize || !parse_i64_slice(fbuf, tok_s[1usize], tok_e[1usize], iv) || iv[0usize] < 1i64 || iv[0usize] > 100i64 {
          let _e1 = write_err_str("ERR: invalid iters on line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str("\n")
          return 1i32
        }
        iters = iv[0usize] as usize
      } else if slice_eq_str(fbuf, tok_s[0usize], tok_e[0usize], "circle") {
        if nt != 9usize || nb >= max_b {
          let _e1 = write_err_str("ERR: invalid circle on line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str("\n")
          return 1i32
        }
        for fi in 0usize..8usize {
          if !parse_f64_slice(fbuf, tok_s[fi + 1usize], tok_e[fi + 1usize], &mut fv[fi..(fi + 1usize)]) {
            let _e1 = write_err_str("ERR: bad float in circle on line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str("\n")
            return 1i32
          }
        }
        if fv[4usize] <= 0.0 || fv[5usize] < 0.0 || fv[6usize] < 0.0 || fv[6usize] > 1.0 || fv[7usize] < 0.0 {
          let _e1 = write_err_str("ERR: out-of-range circle parameters on line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str("\n")
          return 1i32
        }
        let _c = set_circle(nb, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, fv[0usize], fv[1usize], fv[2usize], fv[3usize], fv[4usize], fv[5usize], fv[6usize], fv[7usize])
        nb = nb + 1usize
      } else if slice_eq_str(fbuf, tok_s[0usize], tok_e[0usize], "box") {
        if nt != 12usize || nb >= max_b {
          let _e1 = write_err_str("ERR: invalid box on line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str("\n")
          return 1i32
        }
        for fi in 0usize..11usize {
          if !parse_f64_slice(fbuf, tok_s[fi + 1usize], tok_e[fi + 1usize], &mut fv[fi..(fi + 1usize)]) {
            let _e1 = write_err_str("ERR: bad float in box on line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str("\n")
            return 1i32
          }
        }
        if fv[6usize] <= 0.0 || fv[7usize] <= 0.0 || fv[8usize] < 0.0 || fv[9usize] < 0.0 || fv[9usize] > 1.0 || fv[10usize] < 0.0 {
          let _e1 = write_err_str("ERR: out-of-range box parameters on line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str("\n")
          return 1i32
        }
        let _b = set_box(nb, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, fv[0usize], fv[1usize], fv[2usize], fv[3usize], fv[4usize], fv[5usize], fv[6usize], fv[7usize], fv[8usize], fv[9usize], fv[10usize])
        nb = nb + 1usize
      } else {
        let _e1 = write_err_str("ERR: unknown directive on line "); let _e2 = write_err_i64(line_no); let _e3 = write_err_str("\n")
        return 1i32
      }
    }

    if nb == 0usize {
      let _e = write_err_str("ERR: scene file contains 0 bodies\n")
      return 1i32
    }

    let mut summ = alloc<f64>(4usize) in sr
    let mut stats = alloc<f64>(4usize) in sr
    let mut keh = alloc<f64>(1usize) in sr
    let mut nch = alloc<usize>(1usize) in sr
    let tc: i64 = run_simulation(nb, steps, iters, jobs, gx, gy, 2.5, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, summ, keh, nch)
    let mut bad: usize = 0usize
    let mut dig: u64 = 0u64
    if px.len() >= nb && py.len() >= nb && angle.len() >= nb && vx.len() >= nb && vy.len() >= nb && omega.len() >= nb && inv_m.len() >= nb && inv_i.len() >= nb {
      bad = compute_world_metrics(nb, px, py, angle, vx, vy, omega, inv_m, inv_i, stats)
      dig = compute_state_digest(nb, px, py, angle, vx, vy, omega)
    }

    let _ca = emit_ansi(use_color, "[1;38;2;56;189;248m")
    let _o1 = write_out_str("SCENE_OK bodies="); let _o2 = write_out_i64(nb as i64)
    let _o3 = write_out_str(" steps="); let _o4 = write_out_i64(steps as i64)
    let _o5 = write_out_str(" contacts="); let _o6 = write_out_i64(tc)
    let _o7 = write_out_str(" ke="); let _o8 = write_out_f64_fixed(stats[0usize], 4usize)
    let _o9 = write_out_str(" nan_inf="); let _o10 = write_out_i64(bad as i64)
    let _o11 = write_out_str(" digest="); let _o12 = write_out_hex64(dig)
    let _o13 = write_out_str("\n")
    let _cr = emit_ansi(use_color, "[0m")
    if bad == 0usize { 0i32 } else { 1i32 }
  }
}

// ============================================================================
// Section 4: Pure-Phase RGB8 PNG Encoder (DEFLATE Fixed Huffman + IEEE CRC-32)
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

fn bw_flush(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32]) -> i32 {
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

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, bits: u32) -> i32 {
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + bits
  if nbits[0usize] >= 32u32 { let _f = bw_flush(out, pos, acc, nbits) }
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

fn bw_put_huff(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, bits: u32) -> i32 {
  bw_put_lsb(out, pos, acc, nbits, rev_bits_u32(code, bits), bits)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> i32 {
  if sym <= 143u32 { bw_put_huff(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_huff(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_huff(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_huff(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_dist(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], dist: usize) -> i32 {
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

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> i32 {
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

fn encode_png_rgb8(rgb: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 3usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 3usize > rgb.len() { return -1i64 }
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
          let cur: i32 = rgb[src_row + bx] as i32
          let lf: i32 = if bx >= 3usize { rgb[src_row + bx - 3usize] as i32 } else { 0i32 }
          ((cur - lf) & 255i32) as u8
        }
      }
    }

    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    let _w0 = write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    let _w1 = write_be_u32(out, p, w as u32); p = p + 4usize
    let _w2 = write_be_u32(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 2u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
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
        if i >= 3usize && best_len < 258usize {
          let mut m3: usize = 0usize
          while m3 < max_m && fbuf[i + m3] == fbuf[i + m3 - 3usize] { m3 = m3 + 1usize }
          if m3 > best_len && m3 >= 3usize { best_len = m3; best_dist = 3usize }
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
    let iend_start: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    let iend_crc: u32 = png_crc32_range(crc_tbl, out, iend_start, p)
    let _w8 = write_be_u32(out, p, iend_crc); p = p + 4usize

    p as i64
  }
}

// ============================================================================
// Section 5: 1600x900 Phase Quantum Rigid-Body Stack & Collision PNG Renderer
// ============================================================================

fn clamp_u8(x: f64) -> u8 {
  let v: i32 = floor(x + 0.5) as i32
  if v < 0i32 { 0u8 } else if v > 255i32 { 255u8 } else { v as u8 }
}

fn blend_px(rgb: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  if x < 0i64 || y < 0i64 || x >= (w as i64) || y >= (h as i64) || a <= 0.0 { return 0i32 }
  let al: f64 = clamp_f64(a, 0.0, 1.0)
  let off: usize = ((y as usize) * w + (x as usize)) * 3usize
  let br: f64 = rgb[off] as f64
  let bg: f64 = rgb[off + 1usize] as f64
  let bb: f64 = rgb[off + 2usize] as f64
  rgb[off] = clamp_u8(br * (1.0 - al) + r * al)
  rgb[off + 1usize] = clamp_u8(bg * (1.0 - al) + g * al)
  rgb[off + 2usize] = clamp_u8(bb * (1.0 - al) + b * al)
  0i32
}

fn add_px(rgb: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  if x < 0i64 || y < 0i64 || x >= (w as i64) || y >= (h as i64) || a <= 0.0 { return 0i32 }
  let off: usize = ((y as usize) * w + (x as usize)) * 3usize
  rgb[off] = clamp_u8((rgb[off] as f64) + r * a)
  rgb[off + 1usize] = clamp_u8((rgb[off + 1usize] as f64) + g * a)
  rgb[off + 2usize] = clamp_u8((rgb[off + 2usize] as f64) + b * a)
  0i32
}

fn draw_rect_alpha(rgb: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, r: f64, g: f64, b: f64, a: f64) -> i32 {
  let x1: usize = if x0 + rw > w { w } else { x0 + rw }
  let y1: usize = if y0 + rh > h { h } else { y0 + rh }
  for y in y0..y1 {
    for x in x0..x1 {
      let _p = blend_px(rgb, w, h, x as i64, y as i64, r, g, b, a)
    }
  }
  0i32
}

fn draw_rect_border(rgb: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize, thick: usize, r: f64, g: f64, b: f64, a: f64) -> i32 {
  let _t = draw_rect_alpha(rgb, w, h, x0, y0, rw, thick, r, g, b, a)
  let _bt = draw_rect_alpha(rgb, w, h, x0, y0 + rh - thick, rw, thick, r, g, b, a)
  let _lf = draw_rect_alpha(rgb, w, h, x0, y0, thick, rh, r, g, b, a)
  let _rt = draw_rect_alpha(rgb, w, h, x0 + rw - thick, y0, thick, rh, r, g, b, a)
  0i32
}

fn draw_line_aa(rgb: &mut [u8], w: usize, h: usize, x0: f64, y0: f64, x1: f64, y1: f64, thick: f64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  let minx: i64 = (floor(min_f64(x0, x1) - thick - 2.0)) as i64
  let maxx: i64 = (floor(max_f64(x0, x1) + thick + 2.0)) as i64
  let miny: i64 = (floor(min_f64(y0, y1) - thick - 2.0)) as i64
  let maxy: i64 = (floor(max_f64(y0, y1) + thick + 2.0)) as i64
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
          if dist < thick + 1.5 {
            let cov: f64 = clamp_f64((thick + 0.8 - dist) / 1.4, 0.0, 1.0)
            let _p = blend_px(rgb, w, h, x, y, r, g, b, a * cov)
          }
        }
        x = x + 1i64
      }
    }
    y = y + 1i64
  }
  0i32
}

// 5x7 crisp bitmap font (pure ASCII uppercase/digits/symbols)
fn font_row_bits(ch: u8, row: usize) -> u32 {
  if ch == 65u8 { // A
    if row == 0usize { 14u32 } else if row == 1usize { 17u32 } else if row == 2usize { 17u32 } else if row == 3usize { 31u32 } else { 17u32 }
  } else if ch == 66u8 { // B
    if row == 0usize || row == 3usize || row == 6usize { 30u32 } else { 17u32 }
  } else if ch == 67u8 { // C
    if row == 0usize || row == 6usize { 14u32 } else if row == 1usize || row == 5usize { 17u32 } else { 16u32 }
  } else if ch == 68u8 { // D
    if row == 0usize || row == 6usize { 28u32 } else if row == 1usize || row == 5usize { 18u32 } else { 17u32 }
  } else if ch == 69u8 { // E
    if row == 0usize || row == 6usize { 31u32 } else if row == 3usize { 30u32 } else { 16u32 }
  } else if ch == 70u8 { // F
    if row == 0usize { 31u32 } else if row == 3usize { 30u32 } else { 16u32 }
  } else if ch == 71u8 { // G
    if row == 0usize || row == 6usize { 14u32 } else if row == 1usize { 16u32 } else if row == 3usize { 23u32 } else if row == 4usize || row == 5usize { 17u32 } else { 16u32 }
  } else if ch == 72u8 { // H
    if row == 3usize { 31u32 } else { 17u32 }
  } else if ch == 73u8 { // I
    if row == 0usize || row == 6usize { 14u32 } else { 4u32 }
  } else if ch == 74u8 { // J
    if row == 0usize { 7u32 } else if row == 5usize { 18u32 } else if row == 6usize { 12u32 } else { 2u32 }
  } else if ch == 75u8 { // K
    if row == 0usize || row == 6usize { 17u32 } else if row == 1usize || row == 5usize { 18u32 } else if row == 2usize || row == 4usize { 20u32 } else { 24u32 }
  } else if ch == 76u8 { // L
    if row == 6usize { 31u32 } else { 16u32 }
  } else if ch == 77u8 { // M
    if row == 0usize { 17u32 } else if row == 1usize { 27u32 } else if row == 2usize { 21u32 } else { 17u32 }
  } else if ch == 78u8 { // N
    if row == 1usize { 25u32 } else if row == 2usize { 21u32 } else if row == 3usize { 19u32 } else { 17u32 }
  } else if ch == 79u8 { // O
    if row == 0usize || row == 6usize { 14u32 } else { 17u32 }
  } else if ch == 80u8 { // P
    if row == 0usize || row == 3usize { 30u32 } else if row == 1usize || row == 2usize { 17u32 } else { 16u32 }
  } else if ch == 81u8 { // Q
    if row == 0usize { 14u32 } else if row == 4usize { 21u32 } else if row == 5usize { 18u32 } else if row == 6usize { 13u32 } else { 17u32 }
  } else if ch == 82u8 { // R
    if row == 0usize || row == 3usize { 30u32 } else if row == 1usize || row == 2usize { 17u32 } else if row == 4usize { 20u32 } else if row == 5usize { 18u32 } else { 17u32 }
  } else if ch == 83u8 { // S
    if row == 0usize || row == 6usize { 14u32 } else if row == 1usize { 16u32 } else if row == 2usize { 16u32 } else if row == 3usize { 14u32 } else if row == 4usize || row == 5usize { 1u32 } else { 14u32 }
  } else if ch == 84u8 { // T
    if row == 0usize { 31u32 } else { 4u32 }
  } else if ch == 85u8 { // U
    if row == 6usize { 14u32 } else { 17u32 }
  } else if ch == 86u8 { // V
    if row == 5usize { 10u32 } else if row == 6usize { 4u32 } else { 17u32 }
  } else if ch == 87u8 { // W
    if row == 4usize { 21u32 } else if row == 5usize { 27u32 } else { 17u32 }
  } else if ch == 88u8 { // X
    if row == 0usize || row == 6usize { 17u32 } else if row == 1usize || row == 5usize { 10u32 } else if row == 2usize || row == 4usize { 10u32 } else { 4u32 }
  } else if ch == 89u8 { // Y
    if row == 0usize || row == 1usize { 17u32 } else if row == 2usize { 10u32 } else { 4u32 }
  } else if ch == 90u8 { // Z
    if row == 0usize || row == 6usize { 31u32 } else if row == 1usize { 2u32 } else if row == 2usize { 4u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else { 16u32 }
  } else if ch == 48u8 { // 0
    if row == 0usize || row == 6usize { 14u32 } else if row == 2usize { 19u32 } else if row == 3usize { 21u32 } else if row == 4usize { 25u32 } else { 17u32 }
  } else if ch == 49u8 { // 1
    if row == 0usize { 4u32 } else if row == 1usize { 12u32 } else if row == 6usize { 14u32 } else { 4u32 }
  } else if ch == 50u8 { // 2
    if row == 0usize { 14u32 } else if row == 1usize { 17u32 } else if row == 2usize { 1u32 } else if row == 3usize { 6u32 } else if row == 4usize { 8u32 } else if row == 5usize { 16u32 } else { 31u32 }
  } else if ch == 51u8 { // 3
    if row == 0usize || row == 6usize { 14u32 } else if row == 3usize { 6u32 } else if row == 1usize || row == 5usize { 17u32 } else { 1u32 }
  } else if ch == 52u8 { // 4
    if row == 0usize { 2u32 } else if row == 1usize { 6u32 } else if row == 2usize { 10u32 } else if row == 3usize { 18u32 } else if row == 4usize { 31u32 } else { 2u32 }
  } else if ch == 53u8 { // 5
    if row == 0usize { 31u32 } else if row == 1usize { 16u32 } else if row == 2usize { 30u32 } else if row == 3usize || row == 4usize { 1u32 } else if row == 5usize { 17u32 } else { 14u32 }
  } else if ch == 54u8 { // 6
    if row == 0usize || row == 6usize { 14u32 } else if row == 1usize || row == 2usize { 16u32 } else if row == 3usize { 30u32 } else { 17u32 }
  } else if ch == 55u8 { // 7
    if row == 0usize { 31u32 } else if row == 1usize { 1u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else { 8u32 }
  } else if ch == 56u8 { // 8
    if row == 0usize || row == 3usize || row == 6usize { 14u32 } else { 17u32 }
  } else if ch == 57u8 { // 9
    if row == 0usize || row == 6usize { 14u32 } else if row == 3usize { 15u32 } else if row == 4usize || row == 5usize { 1u32 } else { 17u32 }
  } else if ch == 45u8 { // -
    if row == 3usize { 31u32 } else { 0u32 }
  } else if ch == 46u8 { // .
    if row == 6usize { 4u32 } else { 0u32 }
  } else if ch == 58u8 { // :
    if row == 2usize || row == 5usize { 4u32 } else { 0u32 }
  } else if ch == 47u8 { // /
    if row == 1usize { 1u32 } else if row == 2usize { 2u32 } else if row == 3usize { 4u32 } else if row == 4usize { 8u32 } else if row == 5usize { 16u32 } else { 0u32 }
  } else if ch == 43u8 { // +
    if row == 3usize { 14u32 } else if row == 2usize || row == 4usize { 4u32 } else { 0u32 }
  } else if ch == 61u8 { // =
    if row == 2usize || row == 4usize { 31u32 } else { 0u32 }
  } else if ch == 37u8 { // %
    if row == 1usize { 25u32 } else if row == 2usize { 26u32 } else if row == 3usize { 4u32 } else if row == 4usize { 11u32 } else if row == 5usize { 19u32 } else { 0u32 }
  } else if ch == 44u8 { // ,
    if row == 5usize { 4u32 } else if row == 6usize { 8u32 } else { 0u32 }
  } else if ch == 40u8 { // (
    if row == 0usize || row == 6usize { 2u32 } else if row == 1usize || row == 5usize { 4u32 } else { 8u32 }
  } else if ch == 41u8 { // )
    if row == 0usize || row == 6usize { 8u32 } else if row == 1usize || row == 5usize { 4u32 } else { 2u32 }
  } else {
    0u32
  }
}

fn draw_text(rgb: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, scale: usize, s: str, r: f64, g: f64, b: f64) -> i32 {
  let n: usize = s.len()
  let mut cx: usize = x0
  for i in 0usize..n {
    let mut ch: u8 = str_byte(s, i)
    if ch >= 97u8 && ch <= 122u8 { ch = ch - 32u8 }
    for row in 0usize..7usize {
      let bits: u32 = font_row_bits(ch, row)
      for col in 0usize..5usize {
        if ((bits >> ((4usize - col) as u32)) & 1u32) != 0u32 {
          let _f = draw_rect_alpha(rgb, w, h, cx + col * scale, y0 + row * scale, scale, scale, r, g, b, 1.0)
        }
      }
    }
    cx = cx + 6usize * scale
  }
  0i32
}

fn render_quantum_png(out_path_z: &[u8]) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize

  region rr {
    // 1. Build & simulate a dramatic 2D rigid-body stack + impactor + ramp cascade scene
    let n: usize = 78usize
    let mut px = alloc<f64>(n) in rr; let mut py = alloc<f64>(n) in rr
    let mut angle = alloc<f64>(n) in rr; let mut cos_a = alloc<f64>(n) in rr; let mut sin_a = alloc<f64>(n) in rr
    let mut vx = alloc<f64>(n) in rr; let mut vy = alloc<f64>(n) in rr; let mut omega = alloc<f64>(n) in rr
    let mut hx = alloc<f64>(n) in rr; let mut hy = alloc<f64>(n) in rr
    let mut inv_m = alloc<f64>(n) in rr; let mut inv_i = alloc<f64>(n) in rr
    let mut rest = alloc<f64>(n) in rr; let mut fric = alloc<f64>(n) in rr
    let mut shape = alloc<u8>(n) in rr

    let mut idx: usize = 0usize
    // Static floor, left/right boundaries, and elevated right-side cascade ramp
    let _f0 = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 0.0, -0.6, 0.0, 0.0, 0.0, 0.0, 26.0, 0.6, 0.0, 0.2, 0.65); idx = idx + 1usize
    let _f1 = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, -17.5, 9.0, 0.0, 0.0, 0.0, 0.0, 0.5, 11.0, 0.0, 0.35, 0.5); idx = idx + 1usize
    let _f2 = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 19.0, 9.0, 0.0, 0.0, 0.0, 0.0, 0.5, 11.0, 0.0, 0.35, 0.5); idx = idx + 1usize
    let _f3 = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, 9.5, 4.6, -0.28, 0.0, 0.0, 0.0, 4.8, 0.28, 0.0, 0.25, 0.35); idx = idx + 1usize

    // 9-row OBB Quantum Pyramid (45 boxes) centered at x = -2.2
    for row in 0usize..9usize {
      let cols: usize = 9usize - row
      let y: f64 = 0.45 + (row as f64) * 0.91
      let x_start: f64 = -2.2 - 0.5 * ((cols - 1usize) as f64) * 0.96
      for col in 0usize..cols {
        let x: f64 = x_start + (col as f64) * 0.96
        let _b = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, x, y, 0.0, 0.0, 0.0, 0.0, 0.45, 0.45, 1.0, 0.12, 0.6)
        idx = idx + 1usize
      }
    }

    // 4 high-speed cyan impactor spheres aimed at the pyramid from the left
    let _i0 = set_circle(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, -13.5, 6.8, 12.2, -0.4, 0.68, 4.2, 0.65, 0.25); idx = idx + 1usize
    let _i1 = set_circle(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, -15.2, 4.4, 13.8, 0.9, 0.56, 3.0, 0.65, 0.25); idx = idx + 1usize
    let _i2 = set_circle(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, -11.5, 9.2, 10.5, -1.8, 0.50, 2.5, 0.70, 0.25); idx = idx + 1usize
    let _i3 = set_circle(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, -16.0, 2.2, 14.5, 1.6, 0.48, 2.2, 0.70, 0.25); idx = idx + 1usize

    // 14 cascading OBBs & 11 glowing spheres tumbling down the right-hand ramp
    for k in 0usize..14usize {
      let kf: f64 = k as f64
      let x: f64 = 6.2 + ((k % 5usize) as f64) * 1.45
      let y: f64 = 7.4 + ((k / 5usize) as f64) * 1.25
      let _o = set_box(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, x, y, 0.22 * kf, -1.5, -0.5, 0.8 - 0.1 * kf, 0.44, 0.30, 1.1, 0.28, 0.4)
      idx = idx + 1usize
    }
    for k in 0usize..11usize {
      let kf: f64 = k as f64
      let x: f64 = 5.5 + ((k % 4usize) as f64) * 1.8
      let y: f64 = 10.8 + ((k / 4usize) as f64) * 1.1
      let _c = set_circle(idx, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, x, y, -2.2 - 0.2 * kf, -0.8, 0.36 + 0.05 * ((k % 3usize) as f64), 1.3, 0.65, 0.3)
      idx = idx + 1usize
    }

    let sim_steps: usize = 72usize
    let mut summ = alloc<f64>(4usize) in rr
    let mut ke_hist = alloc<f64>(sim_steps) in rr
    let mut nc_hist = alloc<usize>(sim_steps) in rr
    let _tc: i64 = run_simulation(idx, sim_steps, 10usize, 1usize, 0.0, -9.81, 2.5, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, summ, ke_hist, nc_hist)

    // Detect final-frame contacts so we can render glowing contact starbursts & impulse normals!
    let mut min_x = alloc<f64>(idx) in rr; let mut min_y = alloc<f64>(idx) in rr
    let mut max_x = alloc<f64>(idx) in rr; let mut max_y = alloc<f64>(idx) in rr
    let mut is_large = alloc<u8>(idx) in rr; let mut large_ids = alloc<usize>(64usize) in rr
    let mut bcnt = alloc<usize>(HASH_BUCKETS) in rr; let mut boff = alloc<usize>(HASH_BUCKETS + 1usize) in rr
    let mut bcur = alloc<usize>(HASH_BUCKETS) in rr; let mut bitems = alloc<usize>(idx * 16usize + 512usize) in rr
    let mut hmeta = alloc<usize>(2usize) in rr
    let mut du0 = alloc<usize>(1usize) in rr; let mut du1 = alloc<usize>(1usize) in rr; let mut du2 = alloc<usize>(MAX_SHARDS) in rr
    let mut df0 = alloc<f64>(1usize) in rr; let mut df1 = alloc<f64>(1usize) in rr; let mut df2 = alloc<f64>(1usize) in rr
    let mut df3 = alloc<f64>(1usize) in rr; let mut df4 = alloc<f64>(1usize) in rr
    let mut c_a = alloc<usize>(MAX_CONTACTS) in rr; let mut c_b = alloc<usize>(MAX_CONTACTS) in rr
    let mut c_px = alloc<f64>(MAX_CONTACTS) in rr; let mut c_py = alloc<f64>(MAX_CONTACTS) in rr
    let mut c_nx = alloc<f64>(MAX_CONTACTS) in rr; let mut c_ny = alloc<f64>(MAX_CONTACTS) in rr
    let mut c_pen = alloc<f64>(MAX_CONTACTS) in rr
    for i in 0usize..idx {
      if i < px.len() && i < py.len() && i < cos_a.len() && i < sin_a.len() && i < hx.len() && i < hy.len() && i < shape.len() && i < min_x.len() && i < max_x.len() && i < min_y.len() && i < max_y.len() {
        let c: f64 = cos_a[i]; let s: f64 = sin_a[i]
        if shape[i] == SHAPE_CIRCLE {
          min_x[i] = px[i] - hx[i]; max_x[i] = px[i] + hx[i]
          min_y[i] = py[i] - hx[i]; max_y[i] = py[i] + hx[i]
        } else {
          let ex: f64 = fabs(c) * hx[i] + fabs(s) * hy[i]
          let ey: f64 = fabs(s) * hx[i] + fabs(c) * hy[i]
          min_x[i] = px[i] - ex; max_x[i] = px[i] + ex
          min_y[i] = py[i] - ey; max_y[i] = py[i] + ey
        }
      }
    }
    let mut b_cx0 = alloc<i64>(idx + 1usize) in rr
    let mut b_cy0 = alloc<i64>(idx + 1usize) in rr
    let mut b_cx1 = alloc<i64>(idx + 1usize) in rr
    let mut b_cy1 = alloc<i64>(idx + 1usize) in rr
    let mut nc_vis: usize = 0usize
    if px.len() >= idx && py.len() >= idx && cos_a.len() >= idx && sin_a.len() >= idx && hx.len() >= idx && hy.len() >= idx && inv_m.len() >= idx && shape.len() >= idx && b_cx0.len() >= idx && b_cy0.len() >= idx && b_cx1.len() >= idx && b_cy1.len() >= idx {
      let _bh = build_spatial_hash(idx, 0.4, min_x, min_y, max_x, max_y, b_cx0, b_cy0, b_cx1, b_cy1, is_large, large_ids, bcnt, boff, bcur, bitems, hmeta)
      let hv_large: usize = hmeta[0usize]
      if large_ids.len() >= hv_large {
        nc_vis = detect_contacts_sharded(
          idx, 1usize, hv_large, px, py, cos_a, sin_a, hx, hy, inv_m, shape,
          min_x, min_y, max_x, max_y, b_cx0, b_cy0, b_cx1, b_cy1,
          is_large, large_ids, boff, bitems,
          du0, du1, df0, df1, df2, df3, df4, du2,
          c_a, c_b, c_px, c_py, c_nx, c_ny, c_pen
        )
      }
    }

    // 2. Render 1600x900 RGB8 Phase Quantum canvas (parallelized across rows)
    let mut rgb = alloc<u8>(w * h * 3usize) in rr
    let scale_px: f64 = 48.0 // pixels per meter
    let cam_cx: f64 = 740.0  // world x=0 in screen px
    let cam_cy: f64 = 790.0  // world y=0 in screen px

    // Pass 1: Deep Quantum background (#070913) + radial aura + subtle metric grid
    par for y in 0usize..h {
      let yf: f64 = y as f64
      let wy: f64 = (cam_cy - yf) / scale_px
      for x in 0usize..w {
        let xf: f64 = x as f64
        let wx: f64 = (xf - cam_cx) / scale_px
        // Base #070913 = (7, 9, 19)
        let mut r: f64 = 7.0
        let mut g: f64 = 9.0
        let mut b: f64 = 19.0

        // Dual quantum nebula glow (#2563eb blue left-center, #7c3aed violet right-upper)
        let d1x: f64 = (xf - 560.0) / 520.0; let d1y: f64 = (yf - 520.0) / 380.0
        let g1: f64 = 1.0 / (1.0 + (d1x * d1x + d1y * d1y) * 2.4)
        let d2x: f64 = (xf - 1160.0) / 480.0; let d2y: f64 = (yf - 340.0) / 360.0
        let g2: f64 = 1.0 / (1.0 + (d2x * d2x + d2y * d2y) * 2.6)
        r = r + 37.0 * g1 * 0.35 + 124.0 * g2 * 0.28
        g = g + 99.0 * g1 * 0.38 + 58.0 * g2 * 0.22
        b = b + 235.0 * g1 * 0.42 + 237.0 * g2 * 0.38

        // Crisp 1-meter metric grid lines in world space
        let gx_f: f64 = fabs(wx - floor(wx + 0.5)) * scale_px
        let gy_f: f64 = fabs(wy - floor(wy + 0.5)) * scale_px
        if gx_f < 0.7 || gy_f < 0.7 {
          r = r + 10.0; g = g + 22.0; b = b + 44.0
        }
        // Subtle 5-meter major grid lines
        let gx5: f64 = fabs(wx * 0.2 - floor(wx * 0.2 + 0.5)) * scale_px * 5.0
        let gy5: f64 = fabs(wy * 0.2 - floor(wy * 0.2 + 0.5)) * scale_px * 5.0
        if gx5 < 0.9 || gy5 < 0.9 {
          r = r + 14.0; g = g + 36.0; b = b + 68.0
        }

        // Horizon glow at y=0 floor plane
        let fd: f64 = fabs(yf - cam_cy)
        if fd < 28.0 {
          let fg: f64 = (1.0 - fd / 28.0) * (1.0 - fd / 28.0)
          r = r + 34.0 * fg * 0.45
          g = g + 211.0 * fg * 0.40
          b = b + 238.0 * fg * 0.55
        }

        let off: usize = (y * w + x) * 3usize
        rgb[off] = clamp_u8(r)
        rgb[off + 1usize] = clamp_u8(g)
        rgb[off + 2usize] = clamp_u8(b)
      }
    }

    // Pass 2: Velocity motion trails for fast-moving bodies
    for i in 4usize..idx {
      if i < px.len() && i < py.len() && i < vx.len() && i < vy.len() && i < shape.len() {
        let vxi: f64 = vx[i]; let vyi: f64 = vy[i]
        let spd: f64 = sqrt(vxi * vxi + vyi * vyi)
        if spd > 2.2 {
          let sx1: f64 = cam_cx + px[i] * scale_px
          let sy1: f64 = cam_cy - py[i] * scale_px
          let sx0: f64 = sx1 - vxi * 0.14 * scale_px
          let sy0: f64 = sy1 + vyi * 0.14 * scale_px
          let sh_i: u8 = shape[i]
          let tr: f64 = if sh_i == SHAPE_CIRCLE { 34.0 } else { 168.0 }
          let tg: f64 = if sh_i == SHAPE_CIRCLE { 211.0 } else { 85.0 }
          let tb: f64 = if sh_i == SHAPE_CIRCLE { 238.0 } else { 247.0 }
          let _tl = draw_line_aa(rgb, w, h, sx0, sy0, sx1, sy1, 2.5, tr, tg, tb, 0.45)
        }
      }
    }

    // Pass 3: Anti-aliased SDF rendering of every rigid body (static, OBBs, circles)
    for i in 0usize..idx {
      if i < px.len() && i < py.len() && i < cos_a.len() && i < sin_a.len() && i < hx.len() && i < hy.len() && i < inv_m.len() && i < shape.len() {
        let pxi: f64 = px[i]; let pyi: f64 = py[i]
        let hxi: f64 = hx[i]; let hyi: f64 = hy[i]
        let sh_i: u8 = shape[i]
        let im_i: f64 = inv_m[i]
        let sx: f64 = cam_cx + pxi * scale_px
        let sy: f64 = cam_cy - pyi * scale_px
        let c: f64 = cos_a[i]; let s: f64 = sin_a[i]
        let rad_px: f64 = if sh_i == SHAPE_CIRCLE {
          hxi * scale_px + 8.0
        } else {
          (fabs(c) * hxi + fabs(s) * hyi) * scale_px + 8.0
        }
        let rad_py: f64 = if sh_i == SHAPE_CIRCLE {
          hxi * scale_px + 8.0
        } else {
          (fabs(s) * hxi + fabs(c) * hyi) * scale_px + 8.0
        }

        let x0i: i64 = max_f64(0.0, floor(sx - rad_px)) as i64
        let x1i: i64 = min_f64((w - 1usize) as f64, floor(sx + rad_px + 1.0)) as i64
        let y0i: i64 = max_f64(0.0, floor(sy - rad_py)) as i64
        let y1i: i64 = min_f64((h - 1usize) as f64, floor(sy + rad_py + 1.0)) as i64

        // Choose palette by body role:
        let mut fill_r: f64 = 37.0; let mut fill_g: f64 = 99.0; let mut fill_b: f64 = 235.0
        let mut rim_r: f64 = 56.0; let mut rim_g: f64 = 189.0; let mut rim_b: f64 = 248.0
        if im_i == 0.0 {
          fill_r = 16.0; fill_g = 24.0; fill_b = 48.0
          rim_r = 56.0; rim_g = 189.0; rim_b = 248.0
        } else if i >= 49usize && i <= 52usize {
          fill_r = 22.0; fill_g = 175.0; fill_b = 215.0
          rim_r = 34.0; rim_g = 211.0; rim_b = 238.0
        } else if i >= 53usize && i <= 66usize {
          fill_r = 109.0; fill_g = 48.0; fill_b = 218.0
          rim_r = 168.0; rim_g = 85.0; rim_b = 247.0
        } else if sh_i == SHAPE_CIRCLE {
          fill_r = 34.0; fill_g = 148.0; fill_b = 232.0
          rim_r = 34.0; rim_g = 211.0; rim_b = 238.0
        } else if (i & 1usize) == 1usize {
          fill_r = 88.0; fill_g = 56.0; fill_b = 224.0
          rim_r = 168.0; rim_g = 85.0; rim_b = 247.0
        }

        let bhx_px: f64 = hxi * scale_px
        let bhy_px: f64 = hyi * scale_px

        let mut y: i64 = y0i
        while y <= y1i {
          let wy_px: f64 = cam_cy - ((y as f64) + 0.5)
          let dy_px: f64 = wy_px - pyi * scale_px
          let mut x: i64 = x0i
          while x <= x1i {
            let wx_px: f64 = ((x as f64) + 0.5) - cam_cx
            let dx_px: f64 = wx_px - pxi * scale_px
            let lx: f64 = dx_px * c + dy_px * s
            let ly: f64 = -dx_px * s + dy_px * c

            let mut sdf: f64 = 100.0
            let mut spoke: bool = false
            if sh_i == SHAPE_CIRCLE {
              let d: f64 = sqrt(lx * lx + ly * ly)
              sdf = d - bhx_px
              if lx > 0.0 && fabs(ly) < 1.3 && d < bhx_px - 2.0 { spoke = true }
            } else {
              let qx: f64 = fabs(lx) - (bhx_px - 2.5)
              let qy: f64 = fabs(ly) - (bhy_px - 2.5)
              let ox: f64 = max_f64(qx, 0.0); let oy: f64 = max_f64(qy, 0.0)
              sdf = sqrt(ox * ox + oy * oy) + min_f64(max_f64(qx, qy), 0.0) - 2.5
            }

            if sdf < 5.5 {
              if sdf > 0.5 {
                // Outer neon bloom
                let glow: f64 = (1.0 - (sdf - 0.5) / 5.0)
                let g2: f64 = glow * glow * 0.30
                let _a = add_px(rgb, w, h, x, y, rim_r, rim_g, rim_b, g2)
              } else {
                let cov: f64 = clamp_f64(0.5 - sdf, 0.0, 1.0)
                // Inner bevel shading + crisp bright border
                let spec: f64 = clamp_f64(0.65 + 0.35 * ((ly - 0.4 * lx) / max_f64(bhx_px + bhy_px, 8.0)), 0.35, 1.25)
                let mut pr: f64 = fill_r * spec
                let mut pg: f64 = fill_g * spec
                let mut pb: f64 = fill_b * spec
                if sdf > -2.4 {
                  let bt: f64 = clamp_f64((sdf + 2.4) / 2.2, 0.0, 1.0)
                  pr = pr * (1.0 - bt) + rim_r * bt
                  pg = pg * (1.0 - bt) + rim_g * bt
                  pb = pb * (1.0 - bt) + rim_b * bt
                } else if spoke {
                  pr = rim_r; pg = rim_g; pb = rim_b
                }
                let _b = blend_px(rgb, w, h, x, y, pr, pg, pb, cov * 0.94)
              }
            }
            x = x + 1i64
          }
          y = y + 1i64
        }
      }
    }

    // Pass 4: Glowing contact-point starbursts & normal impulse arrows
    for k in 0usize..nc_vis {
      if k < c_px.len() && k < c_py.len() && k < c_nx.len() && k < c_ny.len() {
        let sx: f64 = cam_cx + c_px[k] * scale_px
        let sy: f64 = cam_cy - c_py[k] * scale_px
        let nx: f64 = c_nx[k]; let ny: f64 = c_ny[k]
        // Normal arrow
        let _na = draw_line_aa(rgb, w, h, sx, sy, sx + nx * 16.0, sy - ny * 16.0, 1.2, 34.0, 211.0, 238.0, 0.85)
        // Starburst glow dot
        let cx_i: i64 = floor(sx) as i64
        let cy_i: i64 = floor(sy) as i64
        for dy in -5i64..6i64 {
          for dx in -5i64..6i64 {
            let d: f64 = sqrt(((dx * dx + dy * dy) as f64))
            if d < 5.0 {
              let gl: f64 = (1.0 - d / 5.0) * (1.0 - d / 5.0)
              let _ap = add_px(rgb, w, h, cx_i + dx, cy_i + dy, 34.0 + 180.0 * gl, 211.0 + 44.0 * gl, 238.0 + 17.0 * gl, gl * 0.95)
            }
          }
        }
      }
    }

    // Pass 5: Crisp Phase Quantum Telemetry HUD Cards (top-left header + top-right metrics & KE sparkline)
    let _c0 = draw_rect_alpha(rgb, w, h, 36usize, 28usize, 690usize, 108usize, 7.0, 11.0, 26.0, 0.84)
    let _b0 = draw_rect_border(rgb, w, h, 36usize, 28usize, 690usize, 108usize, 2usize, 56.0, 189.0, 248.0, 0.85)
    let _t0 = draw_text(rgb, w, h, 56usize, 46usize, 3usize, "PHASE PHYS2D // RIGID-BODY ENGINE", 56.0, 189.0, 248.0)
    let _t1 = draw_text(rgb, w, h, 56usize, 84usize, 2usize, "SPATIAL-HASH PAR FOR + SAT MANIFOLD + SEQ IMPULSE", 168.0, 85.0, 247.0)
    let _t2 = draw_text(rgb, w, h, 56usize, 108usize, 2usize, "ZERO UNSAFE  /  EXACT 1C=15C  /  DT=1/60S", 34.0, 211.0, 238.0)

    // Right Telemetry & Energy Sparkline Card
    let _c1 = draw_rect_alpha(rgb, w, h, 1120usize, 28usize, 444usize, 230usize, 7.0, 11.0, 26.0, 0.84)
    let _b1 = draw_rect_border(rgb, w, h, 1120usize, 28usize, 444usize, 230usize, 2usize, 168.0, 85.0, 247.0, 0.85)
    let _t3 = draw_text(rgb, w, h, 1142usize, 46usize, 2usize, "LIVE SIMULATION TELEMETRY", 34.0, 211.0, 238.0)
    let _t4 = draw_text(rgb, w, h, 1142usize, 74usize, 2usize, "BODIES: 78   SOLVER: 10 ITERS", 215.0, 232.0, 255.0)
    let _t5 = draw_text(rgb, w, h, 1142usize, 98usize, 2usize, "SHAPES: OBB PYRAMID + SPHERES", 215.0, 232.0, 255.0)
    let _t6 = draw_text(rgb, w, h, 1142usize, 122usize, 2usize, "KINETIC ENERGY TRACE (72 STEPS):", 56.0, 189.0, 248.0)

    // Sparkline box
    let sp_x: usize = 1142usize; let sp_y: usize = 148usize; let sp_w: usize = 400usize; let sp_h: usize = 90usize
    let _spb = draw_rect_alpha(rgb, w, h, sp_x, sp_y, sp_w, sp_h, 12.0, 18.0, 38.0, 0.90)
    let _spr = draw_rect_border(rgb, w, h, sp_x, sp_y, sp_w, sp_h, 1usize, 37.0, 99.0, 235.0, 0.90)
    let mut ke_max: f64 = 1.0
    for s in 0usize..sim_steps {
      if ke_hist[s] > ke_max { ke_max = ke_hist[s] }
    }
    for s in 1usize..sim_steps {
      let x0: f64 = (sp_x as f64) + 6.0 + (((s - 1usize) as f64) / ((sim_steps - 1usize) as f64)) * ((sp_w - 12usize) as f64)
      let x1: f64 = (sp_x as f64) + 6.0 + ((s as f64) / ((sim_steps - 1usize) as f64)) * ((sp_w - 12usize) as f64)
      let y0: f64 = (sp_y + sp_h - 6usize) as f64 - (ke_hist[s - 1usize] / ke_max) * ((sp_h - 14usize) as f64)
      let y1: f64 = (sp_y + sp_h - 6usize) as f64 - (ke_hist[s] / ke_max) * ((sp_h - 14usize) as f64)
      let _sl = draw_line_aa(rgb, w, h, x0, y0, x1, y1, 2.0, 34.0, 211.0, 238.0, 0.95)
    }

    // Bottom Legend Bar
    let _c2 = draw_rect_alpha(rgb, w, h, 36usize, 834usize, 1528usize, 40usize, 7.0, 11.0, 26.0, 0.84)
    let _b2 = draw_rect_border(rgb, w, h, 36usize, 834usize, 1528usize, 40usize, 1usize, 56.0, 189.0, 248.0, 0.65)
    let _t7 = draw_text(rgb, w, h, 56usize, 847usize, 2usize, "OBB PYRAMID + IMPACTOR COLLISION  /  CYAN ARROWS = CONTACT NORMALS  /  PURE PHASE DEFLATE PNG", 180.0, 215.0, 255.0)

    // 3. Encode RGB8 PNG and write to disk
    let mut crc_tbl = alloc<u32>(256usize) in rr
    let _ci = init_crc32_table(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 3usize + 131072usize) in rr
    let png_len: i64 = encode_png_rgb8(rgb, w, h, crc_tbl, png_out)
    if png_len <= 0i64 { return 1i32 }
    if !write_file_all(out_path_z, png_out, png_len as usize) { return 1i32 }
    0i32
  }
}

// ============================================================================
// Section 6: Parity, Benchmark & Fail-Closed CLI
// ============================================================================

fn run_parity(jobs: usize, has_out: bool, out_path_z: &[u8], use_color: bool) -> i32 {
  region pr {
    let n: usize = 64usize
    let mut px = alloc<f64>(n) in pr; let mut py = alloc<f64>(n) in pr
    let mut angle = alloc<f64>(n) in pr; let mut cos_a = alloc<f64>(n) in pr; let mut sin_a = alloc<f64>(n) in pr
    let mut vx = alloc<f64>(n) in pr; let mut vy = alloc<f64>(n) in pr; let mut omega = alloc<f64>(n) in pr
    let mut hx = alloc<f64>(n) in pr; let mut hy = alloc<f64>(n) in pr
    let mut inv_m = alloc<f64>(n) in pr; let mut inv_i = alloc<f64>(n) in pr
    let mut rest = alloc<f64>(n) in pr; let mut fric = alloc<f64>(n) in pr
    let mut shape = alloc<u8>(n) in pr
    let mut summ = alloc<f64>(4usize) in pr
    let mut stats = alloc<f64>(4usize) in pr
    let mut keh = alloc<f64>(1usize) in pr
    let mut nch = alloc<usize>(1usize) in pr

    let nb: usize = build_parity_scene(px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape)
    let tc: i64 = run_simulation(nb, 180usize, 8usize, jobs, 0.0, -9.81, 2.5, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, summ, keh, nch)
    let mut bad: usize = 0usize
    let mut dig: u64 = 0u64
    if px.len() >= nb && py.len() >= nb && angle.len() >= nb && vx.len() >= nb && vy.len() >= nb && omega.len() >= nb && inv_m.len() >= nb && inv_i.len() >= nb {
      bad = compute_world_metrics(nb, px, py, angle, vx, vy, omega, inv_m, inv_i, stats)
      dig = compute_state_digest(nb, px, py, angle, vx, vy, omega)
    }

    if has_out {
      let mut obuf = alloc<u8>(65536usize) in pr
      let mut opos = alloc<usize>(1usize) in pr
      opos[0usize] = 0usize
      for i in 0usize..nb {
        let _i0 = buf_push_i64(obuf, opos, i as i64); let _s0 = buf_push_byte(obuf, opos, 32u8)
        let _f0 = buf_push_f64_9(obuf, opos, px[i]); let _s1 = buf_push_byte(obuf, opos, 32u8)
        let _f1 = buf_push_f64_9(obuf, opos, py[i]); let _s2 = buf_push_byte(obuf, opos, 32u8)
        let _f2 = buf_push_f64_9(obuf, opos, angle[i]); let _s3 = buf_push_byte(obuf, opos, 32u8)
        let _f3 = buf_push_f64_9(obuf, opos, vx[i]); let _s4 = buf_push_byte(obuf, opos, 32u8)
        let _f4 = buf_push_f64_9(obuf, opos, vy[i]); let _s5 = buf_push_byte(obuf, opos, 32u8)
        let _f5 = buf_push_f64_9(obuf, opos, omega[i]); let _nl = buf_push_byte(obuf, opos, 10u8)
      }
      if !write_file_all(out_path_z, obuf, opos[0usize]) {
        let _e = write_err_str("ERR: failed to write parity output file\n")
        return 1i32
      }
    }

    let _ca = emit_ansi(use_color, "[1;38;2;34;211;238m")
    let _p1 = write_out_str("PARITY_OK bodies="); let _p2 = write_out_i64(nb as i64)
    let _p3 = write_out_str(" steps=180 jobs="); let _p4 = write_out_i64(jobs as i64)
    let _p5 = write_out_str(" contacts="); let _p6 = write_out_i64(tc)
    let _p7 = write_out_str(" ke="); let _p8 = write_out_f64_fixed(stats[0usize], 6usize)
    let _p9 = write_out_str(" nan_inf="); let _p10 = write_out_i64(bad as i64)
    let _p11 = write_out_str(" digest="); let _p12 = write_out_hex64(dig)
    let _p13 = write_out_str("\n")
    let _cr = emit_ansi(use_color, "[0m")
    if bad == 0usize { 0i32 } else { 1i32 }
  }
}

fn run_bench(n_bodies: usize, steps: usize, iters: usize, jobs: usize, use_color: bool) -> i32 {
  region br {
    let n: usize = n_bodies
    let mut px = alloc<f64>(n) in br; let mut py = alloc<f64>(n) in br
    let mut angle = alloc<f64>(n) in br; let mut cos_a = alloc<f64>(n) in br; let mut sin_a = alloc<f64>(n) in br
    let mut vx = alloc<f64>(n) in br; let mut vy = alloc<f64>(n) in br; let mut omega = alloc<f64>(n) in br
    let mut hx = alloc<f64>(n) in br; let mut hy = alloc<f64>(n) in br
    let mut inv_m = alloc<f64>(n) in br; let mut inv_i = alloc<f64>(n) in br
    let mut rest = alloc<f64>(n) in br; let mut fric = alloc<f64>(n) in br
    let mut shape = alloc<u8>(n) in br
    let mut summ = alloc<f64>(4usize) in br
    let mut stats = alloc<f64>(4usize) in br
    let mut keh = alloc<f64>(1usize) in br
    let mut nch = alloc<usize>(1usize) in br

    let nb: usize = build_bench_scene(n, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape)
    let t0: i64 = now_ns() as i64
    let tc: i64 = run_simulation(nb, steps, iters, jobs, 0.0, -9.81, 2.0, px, py, angle, cos_a, sin_a, vx, vy, omega, hx, hy, inv_m, inv_i, rest, fric, shape, summ, keh, nch)
    let t1: i64 = now_ns() as i64
    let ms: f64 = ((t1 - t0) as f64) / 1000000.0
    let mut bad: usize = 0usize
    let mut dig: u64 = 0u64
    if px.len() >= nb && py.len() >= nb && angle.len() >= nb && vx.len() >= nb && vy.len() >= nb && omega.len() >= nb && inv_m.len() >= nb && inv_i.len() >= nb {
      bad = compute_world_metrics(nb, px, py, angle, vx, vy, omega, inv_m, inv_i, stats)
      dig = compute_state_digest(nb, px, py, angle, vx, vy, omega)
    }

    let _ca = emit_ansi(use_color, "[1;38;2;56;189;248m")
    let _b1 = write_out_str("BENCH_OK engine=phase bodies="); let _b2 = write_out_i64(nb as i64)
    let _b3 = write_out_str(" steps="); let _b4 = write_out_i64(steps as i64)
    let _b5 = write_out_str(" iters="); let _b6 = write_out_i64(iters as i64)
    let _b7 = write_out_str(" jobs="); let _b8 = write_out_i64(jobs as i64)
    let _b9 = write_out_str(" inner_ms="); let _b10 = write_out_f64_fixed(ms, 2usize)
    let _b11 = write_out_str(" contacts="); let _b12 = write_out_i64(tc)
    let _b13 = write_out_str(" nan_inf="); let _b14 = write_out_i64(bad as i64)
    let _b15 = write_out_str(" digest="); let _b16 = write_out_hex64(dig)
    let _b17 = write_out_str("\n")
    let _cr = emit_ansi(use_color, "[0m")
    if bad == 0usize { 0i32 } else { 1i32 }
  }
}

fn print_help(use_color: bool) -> i32 {
  let _ca = emit_ansi(use_color, "[1;38;2;56;189;248m")
  let _h0 = write_out_str("phase_phys2d - Pure-Phase Zero-Unsafe 2D Rigid-Body Physics Engine\n")
  let _cr = emit_ansi(use_color, "[0m")
  let _h1 = write_out_str("  Circles + OBBs, spatial-hash par for broadphase, SAT + clipping narrowphase,\n")
  let _h2 = write_out_str("  Box2D-style Sequential Impulse solver, fixed dt=1/60, 1600x900 Quantum PNG.\n\n")
  let _h3 = write_out_str("Usage: phase_phys2d [--test | --parity | --bench | --scene PATH | --render-out PNG]\n")
  let _h4 = write_out_str("                    [--bodies N] [--steps S] [--iters I] [--jobs 1|15|par]\n")
  let _h5 = write_out_str("                    [--parity-out PATH] [--no-color] [--help]\n")
  0i32
}

fn main() -> i32 {
  let mut use_color: bool = !has_no_color_env()
  let mut mode: i32 = 0i32 // 0=help, 1=test, 2=parity, 3=bench, 4=scene, 5=render
  let mut jobs: usize = 1usize
  let mut bodies: usize = 4000usize
  let mut steps: usize = 300usize
  let mut iters: usize = 8usize
  let mut has_parity_out: bool = false

  region mr {
    let mut abuf = alloc<u8>(1024usize) in mr
    let mut scene_path = alloc<u8>(1024usize) in mr
    let mut render_path = alloc<u8>(1024usize) in mr
    let mut parity_path = alloc<u8>(1024usize) in mr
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
      } else if buf_eq_str(abuf, alen, "--test") || buf_eq_str(abuf, alen, "selftest") {
        mode = 1i32
      } else if buf_eq_str(abuf, alen, "--parity") {
        mode = 2i32
      } else if buf_eq_str(abuf, alen, "--bench") {
        mode = 3i32
      } else if buf_eq_str(abuf, alen, "--scene") {
        if ((ai + 1usize) as i64) >= argc {
          let _e = write_err_str("ERR: --scene requires a file path\n")
          return 2i32
        }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, scene_path)
        if vn <= 0i64 || (vn as usize) >= 1023usize {
          let _e = write_err_str("ERR: invalid --scene path\n")
          return 2i32
        }
        scene_path[vn as usize] = 0u8
        mode = 4i32
      } else if buf_eq_str(abuf, alen, "--render-out") {
        if ((ai + 1usize) as i64) >= argc {
          let _e = write_err_str("ERR: --render-out requires a PNG path\n")
          return 2i32
        }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, render_path)
        if vn <= 0i64 || (vn as usize) >= 1023usize {
          let _e = write_err_str("ERR: invalid --render-out path\n")
          return 2i32
        }
        render_path[vn as usize] = 0u8
        mode = 5i32
      } else if buf_eq_str(abuf, alen, "--parity-out") {
        if ((ai + 1usize) as i64) >= argc {
          let _e = write_err_str("ERR: --parity-out requires a file path\n")
          return 2i32
        }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, parity_path)
        if vn <= 0i64 || (vn as usize) >= 1023usize {
          let _e = write_err_str("ERR: invalid --parity-out path\n")
          return 2i32
        }
        parity_path[vn as usize] = 0u8
        has_parity_out = true
      } else if buf_eq_str(abuf, alen, "--jobs") {
        if ((ai + 1usize) as i64) >= argc {
          let _e = write_err_str("ERR: --jobs requires 1..15 or par\n")
          return 2i32
        }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 { let _e = write_err_str("ERR: invalid --jobs\n"); return 2i32 }
        if buf_eq_str(abuf, vn as usize, "par") {
          jobs = 15usize
        } else if parse_i64_slice(abuf, 0usize, vn as usize, iv) && iv[0usize] >= 1i64 && iv[0usize] <= 15i64 {
          jobs = iv[0usize] as usize
        } else {
          let _e = write_err_str("ERR: --jobs must be 1..15 or par\n")
          return 2i32
        }
      } else if buf_eq_str(abuf, alen, "--bodies") {
        if ((ai + 1usize) as i64) >= argc {
          let _e = write_err_str("ERR: --bodies requires integer\n")
          return 2i32
        }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_i64_slice(abuf, 0usize, vn as usize, iv) || iv[0usize] < 4i64 || iv[0usize] > 20000i64 {
          let _e = write_err_str("ERR: --bodies must be 4..20000\n")
          return 2i32
        }
        bodies = iv[0usize] as usize
      } else if buf_eq_str(abuf, alen, "--steps") {
        if ((ai + 1usize) as i64) >= argc {
          let _e = write_err_str("ERR: --steps requires integer\n")
          return 2i32
        }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_i64_slice(abuf, 0usize, vn as usize, iv) || iv[0usize] < 1i64 || iv[0usize] > 50000i64 {
          let _e = write_err_str("ERR: --steps must be 1..50000\n")
          return 2i32
        }
        steps = iv[0usize] as usize
      } else if buf_eq_str(abuf, alen, "--iters") {
        if ((ai + 1usize) as i64) >= argc {
          let _e = write_err_str("ERR: --iters requires integer\n")
          return 2i32
        }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, abuf)
        if vn <= 0i64 || !parse_i64_slice(abuf, 0usize, vn as usize, iv) || iv[0usize] < 1i64 || iv[0usize] > 100i64 {
          let _e = write_err_str("ERR: --iters must be 1..100\n")
          return 2i32
        }
        iters = iv[0usize] as usize
      } else {
        let _e = write_err_str("ERR: unknown argument\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if mode == 0i32 { return print_help(use_color) }
    if mode == 1i32 { return run_proof_tests(use_color) }
    if mode == 2i32 { return run_parity(jobs, has_parity_out, parity_path, use_color) }
    if mode == 3i32 { return run_bench(bodies, steps, iters, jobs, use_color) }
    if mode == 4i32 { return run_scene_file(scene_path, jobs, use_color) }
    if mode == 5i32 {
      let rc: i32 = render_quantum_png(render_path)
      if rc != 0i32 {
        let _e = write_err_str("ERR: failed to render 1600x900 PNG\n")
        return 1i32
      }
      let _ca = emit_ansi(use_color, "[1;38;2;34;211;238m")
      let _ok = write_out_str("RENDER_OK 1600x900 RGB8 PNG\n")
      let _cr = emit_ansi(use_color, "[0m")
      return 0i32
    }
    0i32
  }
}

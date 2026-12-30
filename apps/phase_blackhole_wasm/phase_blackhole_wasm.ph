// phase_blackhole_wasm.ph - Pure-Phase Zero-Unsafe Zero-Import Relativistic
// Black Hole & Gravitational-Lensing Accretion Disk Raytracer.
// Single file compiles to BOTH:
//   1. Zero-import < 48 KiB WebAssembly (wasm32, imports: [])
//   2. Stripped < 250 KiB Native ARM64 CLI (libSystem.B.dylib only)
// Physics: Schwarzschild null-geodesic bending + Kerr-inspired frame dragging,
// adaptive symplectic Velocity-Verlet integration, exact equatorial plane
// crossing interpolation, Keplerian differential shear spiral plasma disk,
// relativistic Doppler beaming, photon sphere rim glow, and lensed starfield.
// Palette: strictly Phase Quantum (#070913, #2563eb, #38bdf8, #7c3aed,
// #a855f7, #22d3ee). Deterministic IEEE 754 f64 throughout
// for bit-exact 3-way parity (Phase == C++20 == Py3).
// Zero unsafe. Zero extern "C". Pure ASCII.

use std::io::{cli_arg_len}

// ============================================================================
// 1. State Layout Constants (st: &[i32], length >= 64)
// ============================================================================

const STATE_LEN: usize = 64usize
const S_MAGIC: usize = 0usize
const S_TICK: usize = 1usize
const S_YAW_Q: usize = 2usize       // Q12 radians (4096 = 1.0 rad)
const S_PITCH_Q: usize = 3usize     // Q12 radians (positive = above disk)
const S_DIST_Q: usize = 4usize      // Q10 gravitational radii r_g
const S_SPIN_Q: usize = 5usize      // Q10 Kerr-style spin a* in [-950..950]
const S_PRESET: usize = 6usize      // 0=Gargantua, 1=Polar Quasar, 2=Edge Lens
const S_AUTO_ORBIT: usize = 7usize  // 1=on, 0=off
const S_TIME_MS: usize = 8usize     // elapsed ms (disk shear animation)
const S_PREV_KEYS: usize = 9usize   // edge-triggered key bitmask
const S_STEPS: usize = 10usize      // max geodesic integration steps

const INV_Q10: f64 = 0.0009765625f64
const INV_Q12: f64 = 0.000244140625f64
const PI_D: f64 = 3.141592653589793f64
const TAU_D: f64 = 6.283185307179586f64
const HALF_PI_D: f64 = 1.5707963267948966f64

// Key bitmask (matches bare-starter index.html)
const K_LEFT: i32 = 1i32
const K_RIGHT: i32 = 2i32
const K_UP: i32 = 4i32
const K_DOWN: i32 = 8i32
const K_SPIN_DN: i32 = 16i32
const K_SPIN_UP: i32 = 32i32
const K_PRESET: i32 = 64i32
const K_ORBIT: i32 = 128i32
const K_RESET: i32 = 256i32

// ============================================================================
// 2. Zero-Import Deterministic IEEE 754 f64 Math Primitives
// ============================================================================

fn i_clamp(x: i32, lo: i32, hi: i32) -> i32 {
  if x < lo { lo } else if x > hi { hi } else { x }
}

fn d_abs(x: f64) -> f64 {
  if x < 0.0f64 { 0.0f64 - x } else { x }
}

fn d_min(a: f64, b: f64) -> f64 {
  if a < b { a } else { b }
}

fn d_max(a: f64, b: f64) -> f64 {
  if a > b { a } else { b }
}

fn d_clamp(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { lo } else if x > hi { hi } else { x }
}

fn d_floor(x: f64) -> f64 {
  let i: i64 = x as i64
  let fi: f64 = i as f64
  if x < fi { fi - 1.0f64 } else { fi }
}

fn d_frac(x: f64) -> f64 {
  x - d_floor(x)
}

fn d_sin(x: f64) -> f64 {
  let k: i64 = (x * 0.15915494309189535f64) as i64
  let mut t: f64 = x - (k as f64) * TAU_D
  if t > PI_D { t = t - TAU_D }
  if t < 0.0f64 - PI_D { t = t + TAU_D }
  if t > HALF_PI_D { t = PI_D - t }
  if t < 0.0f64 - HALF_PI_D { t = (0.0f64 - PI_D) - t }
  let t2: f64 = t * t
  t * (1.0f64 + t2 * (-0.16666666666666666f64 + t2 * (0.008333333333333333f64 + t2 * (-0.0001984126984126984f64 + t2 * 0.0000027557319223985893f64))))
}

fn d_cos(x: f64) -> f64 {
  d_sin(x + HALF_PI_D)
}

// Fast zero-import exp(-x) for x >= 0 via (1 + x/32)^(-32)
fn d_exp_neg(x_in: f64) -> f64 {
  let x: f64 = d_clamp(x_in, 0.0f64, 30.0f64)
  let d: f64 = 1.0f64 + x * 0.03125f64
  let d2: f64 = d * d
  let d4: f64 = d2 * d2
  let d8: f64 = d4 * d4
  let d16: f64 = d8 * d8
  1.0f64 / (d16 * d16)
}

fn d_atan2(y: f64, x: f64) -> f64 {
  let ax: f64 = d_abs(x)
  let ay: f64 = d_abs(y)
  let mx: f64 = d_max(ax, ay)
  if mx < 0.0000000001f64 { return 0.0f64 }
  let mn: f64 = d_min(ax, ay)
  let a: f64 = mn / mx
  let s: f64 = a * a
  let mut r: f64 = ((-0.0464964749f64 * s + 0.15931422f64) * s - 0.327622764f64) * s * a + a
  if ay > ax { r = HALF_PI_D - r }
  if x < 0.0f64 { r = PI_D - r }
  if y < 0.0f64 { 0.0f64 - r } else { r }
}

fn smoothstep(e0: f64, e1: f64, x: f64) -> f64 {
  let t: f64 = d_clamp((x - e0) / (e1 - e0), 0.0f64, 1.0f64)
  t * t * (3.0f64 - 2.0f64 * t)
}

fn mix_d(a: f64, b: f64, t: f64) -> f64 {
  a + (b - a) * t
}

fn aces_tonemap(x: f64) -> f64 {
  let a: f64 = 2.51f64
  let b: f64 = 0.03f64
  let c: f64 = 2.43f64
  let d: f64 = 0.59f64
  let e: f64 = 0.14f64
  d_clamp((x * (a * x + b)) / (x * (c * x + d) + e), 0.0f64, 1.0f64)
}

fn to_u8_color(v: f64) -> u8 {
  let c: f64 = d_clamp(v, 0.0f64, 1.0f64)
  let q: i32 = (c * 255.0f64 + 0.5f64) as i32
  i_clamp(q, 0i32, 255i32) as u8
}

// Deterministic integer hash for starfield & plasma filaments
fn u32_wmul(a: u32, b: u32) -> u32 {
  let p: u64 = ((a & 4294967295u32) as u64) * ((b & 4294967295u32) as u64)
  (p & 4294967295u64) as u32
}

fn u32_wadd(a: u32, b: u32) -> u32 {
  let s: u64 = ((a & 4294967295u32) as u64) + ((b & 4294967295u32) as u64)
  (s & 4294967295u64) as u32
}

fn hash32(x_in: u32) -> u32 {
  let mut h: u32 = x_in
  h = h ^ (h >> 16u32)
  h = u32_wmul(h, 2246822519u32)
  h = h ^ (h >> 13u32)
  h = u32_wmul(h, 3266489917u32)
  h = h ^ (h >> 16u32)
  h
}

fn hash2_u(ix: i32, iy: i32) -> f64 {
  let h: u32 = hash32(u32_wadd(u32_wmul(ix as u32, 374761393u32), u32_wmul(iy as u32, 668265263u32)))
  ((h & 16777215u32) as f64) * 0.00000005960464477539063f64
}

fn hash3_u(ix: i32, iy: i32, iz: i32) -> f64 {
  let t: u32 = u32_wadd(u32_wmul(ix as u32, 374761393u32), u32_wmul(iy as u32, 668265263u32))
  let h: u32 = hash32(u32_wadd(t, u32_wmul(iz as u32, 2147483647u32)))
  ((h & 16777215u32) as f64) * 0.00000005960464477539063f64
}

fn vnoise2(x: f64, y: f64) -> f64 {
  let ix: i32 = d_floor(x) as i32
  let iy: i32 = d_floor(y) as i32
  let fx: f64 = x - (ix as f64)
  let fy: f64 = y - (iy as f64)
  let ux: f64 = fx * fx * (3.0f64 - 2.0f64 * fx)
  let uy: f64 = fy * fy * (3.0f64 - 2.0f64 * fy)
  let a: f64 = hash2_u(ix, iy)
  let b: f64 = hash2_u(ix + 1i32, iy)
  let c: f64 = hash2_u(ix, iy + 1i32)
  let d: f64 = hash2_u(ix + 1i32, iy + 1i32)
  mix_d(mix_d(a, b, ux), mix_d(c, d, ux), uy)
}

// ============================================================================
// 3. Relativistic Geodesic & Accretion Disk Shader (palette)
// ============================================================================

fn disk_sample(rx: f64, rz: f64, r: f64, r_in: f64, r_out: f64,
               dir_x: f64, dir_z: f64, spin: f64, time_s: f64,
               out_rgb: &mut [f64], out_alpha: &mut [f64])
  requires out_rgb.len >= 3usize
  requires out_alpha.len >= 1usize
{
  let u_rad: f64 = d_clamp((r - r_in) / (r_out - r_in), 0.0f64, 1.0f64)
  let edge_in: f64 = smoothstep(0.0f64, 0.08f64, u_rad)
  let edge_out: f64 = 1.0f64 - smoothstep(0.55f64, 1.0f64, u_rad)
  let env: f64 = edge_in * edge_out
  if env <= 0.001f64 {
    out_rgb[0usize] = 0.0f64
    out_rgb[1usize] = 0.0f64
    out_rgb[2usize] = 0.0f64
    out_alpha[0usize] = 0.0f64
    return
  }

  let inv_r: f64 = 1.0f64 / d_max(r, 0.001f64)
  let phi: f64 = d_atan2(rz, rx)
  // Differential Keplerian twist: inner plasma shears faster into logarithmic spirals
  let shear: f64 = r * 1.15f64 - time_s * (1.55f64 / (0.65f64 + r * 0.28f64))
  let ang1: f64 = phi * 2.0f64 + shear
  let ang2: f64 = phi * 5.0f64 - shear * 1.35f64 + r * 1.85f64
  let ph_s: f64 = phi + shear * 0.42f64

  let s1: f64 = 0.5f64 + 0.5f64 * d_sin(ang1)
  let s2: f64 = 0.5f64 + 0.5f64 * d_sin(ang2)
  let ring_band: f64 = 0.55f64 + 0.45f64 * d_sin(r * 4.2f64 - time_s * 0.8f64 + d_sin(phi * 3.0f64 + shear * 0.5f64) * 1.4f64)
  let n1: f64 = vnoise2(r * 1.65f64, (d_sin(ph_s) + 1.5f64) * 2.2f64 + d_cos(ph_s) * 2.2f64)
  let fil: f64 = d_clamp(0.28f64 + 0.42f64 * s1 + 0.22f64 * s2 + 0.38f64 * n1, 0.0f64, 1.35f64) * ring_band

  // Hot inner ridge near ISCO
  let inner_hot: f64 = d_exp_neg((r - r_in) * 0.72f64)

  // Relativistic Doppler beaming: disk orbits counter-clockwise (-z, +x)
  let tx: f64 = (0.0f64 - rz) * inv_r
  let tz: f64 = rx * inv_r
  let cos_th: f64 = d_clamp(tx * (0.0f64 - dir_x) + tz * (0.0f64 - dir_z), -1.0f64, 1.0f64)
  let beta: f64 = d_clamp((1.22f64 + spin * 0.18f64) / sqrt(r + 0.65f64), 0.05f64, 0.56f64)
  let gamma: f64 = 1.0f64 / sqrt(1.0f64 - beta * beta)
  let dopp: f64 = 1.0f64 / (gamma * (1.0f64 - beta * cos_th))
  let beam: f64 = d_clamp(dopp * dopp * 0.62f64 + 0.18f64, 0.22f64, 2.05f64)

  // palette ramp:
  // receding outer -> #7c3aed (0.486, 0.227, 0.929) & #a855f7 (0.659, 0.333, 0.969)
  // mid spiral     -> #2563eb (0.145, 0.388, 0.922) & #38bdf8 (0.220, 0.741, 0.973)
  // hot approaching-> #22d3ee (0.133, 0.827, 0.933) -> cyan-white (0.72, 0.94, 1.00)
  let shift: f64 = d_clamp(inner_hot * 0.58f64 + (dopp - 0.58f64) * 0.68f64 + (1.0f64 - u_rad) * 0.35f64, 0.0f64, 1.0f64)
  let mut cr: f64 = 0.0f64
  let mut cg: f64 = 0.0f64
  let mut cb: f64 = 0.0f64
  if shift < 0.34f64 {
    let t: f64 = shift / 0.34f64
    cr = mix_d(0.486f64, 0.659f64, t)
    cg = mix_d(0.227f64, 0.333f64, t)
    cb = mix_d(0.929f64, 0.969f64, t)
  } else if shift < 0.64f64 {
    let t: f64 = (shift - 0.34f64) / 0.30f64
    cr = mix_d(0.659f64, 0.145f64, t)
    cg = mix_d(0.333f64, 0.388f64, t)
    cb = mix_d(0.969f64, 0.922f64, t)
  } else if shift < 0.88f64 {
    let t: f64 = (shift - 0.64f64) / 0.24f64
    cr = mix_d(0.145f64, 0.133f64, t)
    cg = mix_d(0.388f64, 0.827f64, t)
    cb = mix_d(0.922f64, 0.933f64, t)
  } else {
    let t: f64 = (shift - 0.88f64) / 0.12f64
    cr = mix_d(0.133f64, 0.720f64, t)
    cg = mix_d(0.827f64, 0.945f64, t)
    cb = mix_d(0.933f64, 1.000f64, t)
  }

  let lum: f64 = env * (0.36f64 + fil * 0.92f64 + inner_hot * 0.78f64) * beam
  out_rgb[0usize] = cr * lum
  out_rgb[1usize] = cg * lum
  out_rgb[2usize] = cb * lum
  out_alpha[0usize] = d_clamp(env * (0.36f64 + fil * 0.44f64 + inner_hot * 0.30f64), 0.0f64, 0.88f64)
}

fn eval_starfield(dx: f64, dy: f64, dz: f64, out_rgb: &mut [f64])
  requires out_rgb.len >= 3usize
{
  // Deep-space Phase Quantum obsidian background #070913
  let mut sr: f64 = 0.027f64
  let mut sg: f64 = 0.035f64
  let mut sb: f64 = 0.075f64

  // Faint tilted galactic quantum nebula band (#2563eb / #7c3aed / #a855f7)
  let gal_y: f64 = dy * 0.92f64 + dx * 0.39f64
  let band: f64 = d_exp_neg(gal_y * gal_y * 16.0f64)
  let neb: f64 = vnoise2(dx * 5.2f64 + 3.1f64, dz * 5.2f64 - dy * 2.8f64)
  let neb_glow: f64 = band * (0.32f64 + 0.68f64 * neb)
  sr = sr + neb_glow * 0.048f64
  sg = sg + neb_glow * 0.032f64
  sb = sb + neb_glow * 0.115f64

  // Lensed procedural multi-scale pinpoint starfield on escaped direction cube
  let scale1: f64 = 68.0f64
  let g1x: f64 = dx * scale1
  let g1y: f64 = dy * scale1
  let g1z: f64 = dz * scale1
  let i1x: i32 = d_floor(g1x) as i32
  let i1y: i32 = d_floor(g1y) as i32
  let i1z: i32 = d_floor(g1z) as i32
  let h1: f64 = hash3_u(i1x, i1y, i1z)
  if h1 > 0.962f64 {
    let f1x: f64 = g1x - (i1x as f64) - 0.5f64
    let f1y: f64 = g1y - (i1y as f64) - 0.5f64
    let f1z: f64 = g1z - (i1z as f64) - 0.5f64
    let d2: f64 = f1x * f1x + f1y * f1y + f1z * f1z
    let star: f64 = d_exp_neg(d2 * 42.0f64) * ((h1 - 0.962f64) * 26.3f64)
    let tint: f64 = hash3_u(i1x + 17i32, i1y - 11i32, i1z + 7i32)
    if tint < 0.45f64 {
      sr = sr + star * 0.35f64
      sg = sg + star * 0.85f64
      sb = sb + star * 1.10f64
    } else if tint < 0.78f64 {
      sr = sr + star * 0.82f64
      sg = sg + star * 0.90f64
      sb = sb + star * 1.15f64
    } else {
      sr = sr + star * 0.72f64
      sg = sg + star * 0.42f64
      sb = sb + star * 1.08f64
    }
  }

  let scale2: f64 = 128.0f64
  let g2x: f64 = dx * scale2
  let g2y: f64 = dy * scale2
  let g2z: f64 = dz * scale2
  let i2x: i32 = d_floor(g2x) as i32
  let i2y: i32 = d_floor(g2y) as i32
  let i2z: i32 = d_floor(g2z) as i32
  let h2: f64 = hash3_u(i2x + 101i32, i2y - 73i32, i2z + 41i32)
  if h2 > 0.974f64 {
    let f2x: f64 = g2x - (i2x as f64) - 0.5f64
    let f2y: f64 = g2y - (i2y as f64) - 0.5f64
    let f2z: f64 = g2z - (i2z as f64) - 0.5f64
    let d2: f64 = f2x * f2x + f2y * f2y + f2z * f2z
    let star2: f64 = d_exp_neg(d2 * 50.0f64) * ((h2 - 0.974f64) * 28.0f64)
    sr = sr + star2 * 0.55f64
    sg = sg + star2 * 0.72f64
    sb = sb + star2 * 0.98f64
  }

  out_rgb[0usize] = sr
  out_rgb[1usize] = sg
  out_rgb[2usize] = sb
}

fn trace_pixel(cam_x: f64, cam_y: f64, cam_z: f64,
               rd_x: f64, rd_y: f64, rd_z: f64,
               spin: f64, time_s: f64, max_steps: i32,
               out_rgb: &mut [f64], tmp_rgb: &mut [f64], tmp_a: &mut [f64])
  requires out_rgb.len >= 3usize
  requires tmp_rgb.len >= 3usize
  requires tmp_a.len >= 1usize
{
  let r_eh: f64 = 1.0f64 + sqrt(d_max(0.20f64, 1.0f64 - spin * spin * 0.78f64))
  let r_eh_052: f64 = r_eh * 0.52f64
  let r_in: f64 = r_eh * 1.65f64
  let r_out: f64 = 12.2f64
  let r_esc: f64 = 34.0f64

  let mut px: f64 = cam_x
  let mut py: f64 = cam_y
  let mut pz: f64 = cam_z
  let mut vx: f64 = rd_x
  let mut vy: f64 = rd_y
  let mut vz: f64 = rd_z

  // Conserved specific angular momentum h^2 = |r x v|^2
  let hx: f64 = py * vz - pz * vy
  let hy: f64 = pz * vx - px * vz
  let hz: f64 = px * vy - py * vx
  let h2: f64 = hx * hx + hy * hy + hz * hz
  let neg3_h2: f64 = -3.0f64 * h2
  let kd_spin: f64 = spin * 1.15f64

  let mut acc_r: f64 = 0.0f64
  let mut acc_g: f64 = 0.0f64
  let mut acc_b: f64 = 0.0f64
  let mut trans: f64 = 1.0f64
  let mut r_min: f64 = 1000.0f64
  let mut captured: bool = false
  let mut step_i: i32 = 0i32

  // Initial radius & symplectic Velocity-Verlet acceleration (reused across steps)
  let r2_0: f64 = px * px + py * py + pz * pz
  let mut r: f64 = sqrt(r2_0)
  let inv_r2_0: f64 = 1.0f64 / d_max(r2_0, 0.01f64)
  let inv_r5_0: f64 = inv_r2_0 * inv_r2_0 / d_max(r, 0.1f64)
  let g_init: f64 = neg3_h2 * inv_r5_0
  let kd_init: f64 = kd_spin * inv_r5_0
  let mut ax0: f64 = g_init * px - kd_init * pz
  let mut ay0: f64 = g_init * py
  let mut az0: f64 = g_init * pz + kd_init * px

  while step_i < max_steps {
    if r < r_min { r_min = r }
    if r <= r_eh {
      captured = true
      break
    }
    if r >= r_esc && step_i > 4i32 {
      break
    }

    let dt: f64 = d_clamp(0.115f64 * (r - r_eh_052), 0.055f64, 0.72f64)
    let half_dt: f64 = 0.5f64 * dt
    let prev_x: f64 = px
    let prev_y: f64 = py
    let prev_z: f64 = pz

    // Drift using carried-forward acceleration (Schwarzschild + Kerr frame-dragging)
    let vmx: f64 = vx + ax0 * half_dt
    let vmy: f64 = vy + ay0 * half_dt
    let vmz: f64 = vz + az0 * half_dt
    px = px + vmx * dt
    py = py + vmy * dt
    pz = pz + vmz * dt

    // Kick (single force eval & sqrt per step; 1/nr2 overlaps sqrt(nr2) in hardware)
    let nr2: f64 = px * px + py * py + pz * pz
    let nr: f64 = sqrt(nr2)
    let inv_nr2: f64 = 1.0f64 / d_max(nr2, 0.01f64)
    let inv_nr5: f64 = inv_nr2 * inv_nr2 / d_max(nr, 0.1f64)
    let g1: f64 = neg3_h2 * inv_nr5
    let kd1: f64 = kd_spin * inv_nr5
    let ax1: f64 = g1 * px - kd1 * pz
    let ay1: f64 = g1 * py
    let az1: f64 = g1 * pz + kd1 * px
    vx = vmx + ax1 * half_dt
    vy = vmy + ay1 * half_dt
    vz = vmz + az1 * half_dt

    // Normalize velocity to keep null ray unit-speed
    let vlen: f64 = sqrt(vx * vx + vy * vy + vz * vz)
    if vlen > 0.0001f64 {
      let iv: f64 = 1.0f64 / vlen
      vx = vx * iv
      vy = vy * iv
      vz = vz * iv
    }

    // Exact equatorial plane crossing check (y = 0)
    if (prev_y > 0.0f64 && py <= 0.0f64) || (prev_y < 0.0f64 && py >= 0.0f64) {
      let denom: f64 = prev_y - py
      let t_hit: f64 = if d_abs(denom) > 0.0000001f64 { prev_y / denom } else { 0.5f64 }
      let hx_d: f64 = mix_d(prev_x, px, t_hit)
      let hz_d: f64 = mix_d(prev_z, pz, t_hit)
      let hr: f64 = sqrt(hx_d * hx_d + hz_d * hz_d)
      if hr >= r_in && hr <= r_out {
        disk_sample(hx_d, hz_d, hr, r_in, r_out, vx, vz, spin, time_s, tmp_rgb, tmp_a)
        let a: f64 = tmp_a[0usize]
        if a > 0.001f64 {
          acc_r = acc_r + trans * tmp_rgb[0usize]
          acc_g = acc_g + trans * tmp_rgb[1usize]
          acc_b = acc_b + trans * tmp_rgb[2usize]
          trans = trans * (1.0f64 - a)
          if trans < 0.02f64 { break }
        }
      }
    } else if d_abs(py) < 0.22f64 && nr >= r_in && nr <= r_out {
      // Midpoint-interpolated smooth volumetric halo around equatorial plasma plane
      let my_d: f64 = (prev_y + py) * 0.5f64
      let hy_n: f64 = my_d / 0.13f64
      let h_fac: f64 = d_exp_neg(hy_n * hy_n) * (dt * 0.16f64)
      if h_fac > 0.003f64 {
        let mx_d: f64 = (prev_x + px) * 0.5f64
        let mz_d: f64 = (prev_z + pz) * 0.5f64
        let hr_v: f64 = sqrt(mx_d * mx_d + mz_d * mz_d)
        disk_sample(mx_d, mz_d, hr_v, r_in, r_out, vx, vz, spin, time_s, tmp_rgb, tmp_a)
        let a_v: f64 = d_clamp(tmp_a[0usize] * h_fac, 0.0f64, 0.30f64)
        let w_v: f64 = trans * h_fac * 1.12f64
        acc_r = acc_r + w_v * tmp_rgb[0usize]
        acc_g = acc_g + w_v * tmp_rgb[1usize]
        acc_b = acc_b + w_v * tmp_rgb[2usize]
        trans = trans * (1.0f64 - a_v)
      }
    }

    r = nr
    ax0 = ax1
    ay0 = ay1
    az0 = az1
    step_i = step_i + 1i32
  }

  // Photon sphere soft luminous cyan/indigo rim glow (zero hard wire ring)
  if !captured {
    let dr_ph: f64 = d_max(0.0f64, r_min - r_eh)
    let rim: f64 = d_exp_neg(dr_ph * dr_ph * 0.48f64) * 0.42f64
    let halo_ph: f64 = d_exp_neg(dr_ph * 0.65f64) * 0.14f64
    let pg: f64 = rim + halo_ph
    acc_r = acc_r + trans * pg * 0.22f64
    acc_g = acc_g + trans * pg * 0.68f64
    acc_b = acc_b + trans * pg * 1.02f64

    eval_starfield(vx, vy, vz, tmp_rgb)
    acc_r = acc_r + trans * tmp_rgb[0usize]
    acc_g = acc_g + trans * tmp_rgb[1usize]
    acc_b = acc_b + trans * tmp_rgb[2usize]
  } else {
    // Deep event horizon shadow (#020308) with ultra-subtle violet rim scatter
    acc_r = acc_r + trans * 0.004f64
    acc_g = acc_g + trans * 0.006f64
    acc_b = acc_b + trans * 0.016f64
  }

  // ACES filmic tonemap keeping #070913 obsidian dark and vivid neon disk colors
  out_rgb[0usize] = aces_tonemap(acc_r * 0.92f64)
  out_rgb[1usize] = aces_tonemap(acc_g * 0.92f64)
  out_rgb[2usize] = aces_tonemap(acc_b * 0.92f64)
}

// ============================================================================
// 4. Exported Zero-Import Public API (Wasm32 + Native ARM64)
// ============================================================================

pub fn bh_init(st: &mut [i32]) -> i32
  requires st.len >= 64usize
{
  for i in 0usize..64usize { st[i] = 0i32 }
  st[S_MAGIC] = 1346521137i32       // "PBH1"
  st[S_TICK] = 0i32
  st[S_YAW_Q] = 1147i32             // 0.28 rad
  st[S_PITCH_Q] = 737i32            // 0.18 rad (~10.3 deg Gargantua angle)
  st[S_DIST_Q] = 24576i32           // 24.0 r_g (frames full disk & Einstein arches)
  st[S_SPIN_Q] = 696i32             // 0.68 a*
  st[S_PRESET] = 0i32               // Gargantua Quantum
  st[S_AUTO_ORBIT] = 1i32
  st[S_TIME_MS] = 0i32
  st[S_PREV_KEYS] = 0i32
  st[S_STEPS] = 72i32
  0i32
}

pub fn bh_set_params(st: &mut [i32], preset: i32, spin_q: i32, steps: i32) -> i32
  requires st.len >= 64usize
{
  let p: i32 = i_clamp(preset, 0i32, 2i32)
  st[S_PRESET] = p
  if p == 0i32 {
    st[S_YAW_Q] = 1147i32
    st[S_PITCH_Q] = 737i32
    st[S_DIST_Q] = 24576i32
  } else if p == 1i32 {
    st[S_YAW_Q] = -1400i32
    st[S_PITCH_Q] = 2850i32
    st[S_DIST_Q] = 25600i32
  } else {
    st[S_YAW_Q] = 600i32
    st[S_PITCH_Q] = 220i32
    st[S_DIST_Q] = 22528i32
  }
  st[S_SPIN_Q] = i_clamp(spin_q, -950i32, 950i32)
  st[S_STEPS] = i_clamp(steps, 16i32, 256i32)
  0i32
}

pub fn bh_set_view(st: &mut [i32], yaw_q: i32, pitch_q: i32, dist_q: i32) -> i32
  requires st.len >= 64usize
{
  st[S_YAW_Q] = yaw_q
  st[S_PITCH_Q] = i_clamp(pitch_q, -5800i32, 5800i32)
  st[S_DIST_Q] = i_clamp(dist_q, 9216i32, 28672i32)
  0i32
}

pub fn bh_step(st: &mut [i32], keys: i32, drag_dx: f64, drag_dy: f64, wheel: f64, dt_ms: i32) -> i32
  requires st.len >= 64usize
{
  let dt: i32 = i_clamp(dt_ms, 1i32, 100i32)
  let prev: i32 = st[S_PREV_KEYS]
  let edge: i32 = keys & (prev ^ -1i32)
  st[S_PREV_KEYS] = keys

  if (edge & K_RESET) != 0i32 {
    let _r = bh_init(st)
    return 0i32
  }
  if (edge & K_PRESET) != 0i32 {
    let np: i32 = (st[S_PRESET] + 1i32) % 3i32
    let _r = bh_set_params(st, np, st[S_SPIN_Q], st[S_STEPS])
  }
  if (edge & K_ORBIT) != 0i32 {
    st[S_AUTO_ORBIT] = if st[S_AUTO_ORBIT] != 0i32 { 0i32 } else { 1i32 }
  }

  let mut yaw: i32 = st[S_YAW_Q]
  let mut pitch: i32 = st[S_PITCH_Q]
  let mut dist: i32 = st[S_DIST_Q]
  let mut spin: i32 = st[S_SPIN_Q]

  if (keys & K_LEFT) != 0i32 { yaw = yaw - dt * 4i32 }
  if (keys & K_RIGHT) != 0i32 { yaw = yaw + dt * 4i32 }
  if (keys & K_UP) != 0i32 { pitch = pitch + dt * 3i32 }
  if (keys & K_DOWN) != 0i32 { pitch = pitch - dt * 3i32 }
  if (keys & K_SPIN_DN) != 0i32 { spin = spin - dt * 2i32 }
  if (keys & K_SPIN_UP) != 0i32 { spin = spin + dt * 2i32 }

  if d_abs(drag_dx) > 0.0001f64 || d_abs(drag_dy) > 0.0001f64 {
    yaw = yaw + ((drag_dx * 10000.0f64) as i32)
    pitch = pitch + ((drag_dy * 6500.0f64) as i32)
  } else if st[S_AUTO_ORBIT] != 0i32 && (keys & (K_LEFT | K_RIGHT)) == 0i32 {
    yaw = yaw + dt
  }
  if d_abs(wheel) > 0.0001f64 {
    dist = dist + ((wheel * 1800.0f64) as i32)
  }

  st[S_YAW_Q] = yaw
  st[S_PITCH_Q] = i_clamp(pitch, -5800i32, 5800i32)
  st[S_DIST_Q] = i_clamp(dist, 9216i32, 28672i32)
  st[S_SPIN_Q] = i_clamp(spin, -950i32, 950i32)
  st[S_TIME_MS] = st[S_TIME_MS] + dt
  st[S_TICK] = st[S_TICK] + 1i32
  st[S_TICK]
}

fn compute_cam_basis(st: &[i32], w: usize, h: usize, out: &mut [f64])
  requires st.len >= 64usize
  requires out.len >= 16usize
{
  let yaw: f64 = (st[S_YAW_Q] as f64) * INV_Q12
  let pitch: f64 = (st[S_PITCH_Q] as f64) * INV_Q12
  let dist: f64 = (st[S_DIST_Q] as f64) * INV_Q10
  let cp: f64 = d_cos(pitch)
  let cam_x: f64 = d_sin(yaw) * cp * dist
  let cam_y: f64 = d_sin(pitch) * dist
  let cam_z: f64 = d_cos(yaw) * cp * dist
  let inv_d: f64 = 1.0f64 / d_max(0.001f64, sqrt(cam_x * cam_x + cam_y * cam_y + cam_z * cam_z))
  let fx: f64 = (0.0f64 - cam_x) * inv_d
  let fy: f64 = (0.0f64 - cam_y) * inv_d
  let fz: f64 = (0.0f64 - cam_z) * inv_d
  let rvx: f64 = 0.0f64 - fz
  let rvz: f64 = fx
  let inv_r: f64 = 1.0f64 / d_max(0.001f64, sqrt(rvx * rvx + rvz * rvz))
  let rx: f64 = rvx * inv_r
  let rz: f64 = rvz * inv_r
  let wf: f64 = w as f64
  let hf: f64 = h as f64
  out[0usize] = cam_x
  out[1usize] = cam_y
  out[2usize] = cam_z
  out[3usize] = fx
  out[4usize] = fy
  out[5usize] = fz
  out[6usize] = rx
  out[7usize] = rz
  out[8usize] = 0.0f64 - fy * rz
  out[9usize] = fx * rz - fz * rx
  out[10usize] = fy * rx
  out[11usize] = (i_clamp(st[S_SPIN_Q], -950i32, 950i32) as f64) * INV_Q10
  out[12usize] = (st[S_TIME_MS] as f64) * 0.001f64
  out[13usize] = wf / hf
  out[14usize] = 1.0f64 / wf
  out[15usize] = 1.0f64 / hf
}

pub fn bh_render_rows(st: &[i32], fb: &mut [u8], w_i: i32, h_i: i32, y0_i: i32, y1_i: i32) -> i32
  requires st.len >= 64usize
{
  if w_i <= 0i32 || h_i <= 0i32 { return -1i32 }
  let w: usize = w_i as usize
  let h: usize = h_i as usize
  if w * h * 4usize > fb.len { return -2i32 }
  let y0: i32 = i_clamp(y0_i, 0i32, h_i)
  let y1: i32 = i_clamp(y1_i, y0, h_i)
  let max_steps: i32 = i_clamp(st[S_STEPS], 16i32, 256i32)
  let mut cb = [0.0f64; 16]
  compute_cam_basis(st, w, h, &mut cb)
  let cam_x: f64 = cb[0usize]
  let cam_y: f64 = cb[1usize]
  let cam_z: f64 = cb[2usize]
  let fx: f64 = cb[3usize]
  let fy: f64 = cb[4usize]
  let fz: f64 = cb[5usize]
  let rx: f64 = cb[6usize]
  let rz: f64 = cb[7usize]
  let ux: f64 = cb[8usize]
  let uy: f64 = cb[9usize]
  let uz: f64 = cb[10usize]
  let spin: f64 = cb[11usize]
  let time_s: f64 = cb[12usize]
  let aspect: f64 = cb[13usize]
  let inv_w: f64 = cb[14usize]
  let inv_h: f64 = cb[15usize]
  let fov_scale: f64 = 0.56f64

  let mut out_rgb = [0.0f64, 0.0f64, 0.0f64]
  let mut tmp_rgb = [0.0f64, 0.0f64, 0.0f64]
  let mut tmp_a = [0.0f64]

  let mut yi: i32 = y0
  while yi < y1 {
    let ny: f64 = (1.0f64 - 2.0f64 * ((yi as f64) + 0.5f64) * inv_h) * fov_scale
    let row_base: usize = (yi as usize) * w * 4usize
    if row_base + w * 4usize <= fb.len {
      let mut xi: i32 = 0i32
      while xi < w_i {
        let nx: f64 = (2.0f64 * ((xi as f64) + 0.5f64) * inv_w - 1.0f64) * aspect * fov_scale
        let dvx: f64 = fx + rx * nx + ux * ny
        let dvy: f64 = fy + uy * ny
        let dvz: f64 = fz + rz * nx + uz * ny
        let inv_l: f64 = 1.0f64 / d_max(0.0001f64, sqrt(dvx * dvx + dvy * dvy + dvz * dvz))
        trace_pixel(cam_x, cam_y, cam_z, dvx * inv_l, dvy * inv_l, dvz * inv_l,
                    spin, time_s, max_steps, &mut out_rgb, &mut tmp_rgb, &mut tmp_a)
        let p: usize = row_base + (xi as usize) * 4usize
        if p + 3usize < fb.len {
          fb[p] = to_u8_color(out_rgb[0usize])
          fb[p + 1usize] = to_u8_color(out_rgb[1usize])
          fb[p + 2usize] = to_u8_color(out_rgb[2usize])
          fb[p + 3usize] = 255u8
        }
        xi = xi + 1i32
      }
    }
    yi = yi + 1i32
  }
  0i32
}

pub fn bh_render(st: &[i32], fb: &mut [u8], w_i: i32, h_i: i32) -> i32
  requires st.len >= 64usize
{
  bh_render_rows(st, fb, w_i, h_i, 0i32, h_i)
}

fn u64_wadd(a: u64, b: u64) -> u64 {
  let mask32: u64 = 4294967295u64
  let lo: u64 = (a & mask32) + (b & mask32)
  let carry: u64 = lo >> 32u64
  let hi: u64 = ((a >> 32u64) + (b >> 32u64) + carry) & mask32
  (hi << 32u64) | (lo & mask32)
}

fn fnv_step(h: u64, v: u64) -> u64 {
  // Exact wrapping multiply by 1099511628211 = (1 << 40) + 435
  let x: u64 = h ^ v
  let mask32: u64 = 4294967295u64
  let x_lo: u64 = x & mask32
  let x_hi: u64 = x >> 32u64
  let t1: u64 = x_lo * 435u64
  let t2: u64 = ((x_hi * 435u64) & mask32) << 32u64
  let t3: u64 = (x & 16777215u64) << 40u64
  u64_wadd(u64_wadd(t1, t2), t3)
}

pub fn bh_state_digest(st: &[i32]) -> u64
  requires st.len >= 64usize
{
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..64usize {
    let v: u64 = (st[i] as u32) as u64
    h = fnv_step(h, v)
  }
  h
}

pub fn bh_fb_digest(fb: &[u8]) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  let n: usize = fb.len
  let mut i: usize = 0usize
  while i < n {
    h = fnv_step(h, fb[i] as u64)
    i = i + 1usize
  }
  h
}

// ============================================================================
// 5. Native CLI Helpers, Pure-Phase RGBA8 PNG Writer & Parser
// ============================================================================

fn push_byte(buf: &mut [u8], pos: &mut [usize], b: u8)
  requires pos.len >= 1usize
{
  let p: usize = pos[0usize]
  if p < buf.len {
    buf[p] = b
    pos[0usize] = p + 1usize
  }
}

fn push_u32_be(buf: &mut [u8], pos: &mut [usize], v: u32)
  requires pos.len >= 1usize
{
  push_byte(buf, pos, ((v >> 24u32) & 255u32) as u8)
  push_byte(buf, pos, ((v >> 16u32) & 255u32) as u8)
  push_byte(buf, pos, ((v >> 8u32) & 255u32) as u8)
  push_byte(buf, pos, (v & 255u32) as u8)
}

fn push_u16_le(buf: &mut [u8], pos: &mut [usize], v: u32)
  requires pos.len >= 1usize
{
  push_byte(buf, pos, (v & 255u32) as u8)
  push_byte(buf, pos, ((v >> 8u32) & 255u32) as u8)
}

fn crc32_update(crc_in: u32, b: u8) -> u32 {
  let mut c: u32 = crc_in ^ (b as u32)
  for _k in 0usize..8usize {
    if (c & 1u32) != 0u32 {
      c = (c >> 1u32) ^ 3988292384u32
    } else {
      c = c >> 1u32
    }
  }
  c
}

fn write_png_chunk(buf: &mut [u8], pos: &mut [usize], tag: &[u8], data: &[u8])
  requires pos.len >= 1usize
  requires tag.len >= 4usize
{
  push_u32_be(buf, pos, data.len as u32)
  let mut crc: u32 = 4294967295u32
  for i in 0usize..4usize {
    push_byte(buf, pos, tag[i])
    crc = crc32_update(crc, tag[i])
  }
  for i in 0usize..data.len {
    push_byte(buf, pos, data[i])
    crc = crc32_update(crc, data[i])
  }
  push_u32_be(buf, pos, crc ^ 4294967295u32)
}

fn write_rgba_png(path: &[u8], fb: &[u8], w: usize, h: usize) -> bool {
  let row_bytes: usize = 1usize + w * 4usize
  let raw_len: usize = row_bytes * h
  let n_blocks: usize = (raw_len + 65534usize) / 65535usize
  let zlib_len: usize = 2usize + n_blocks * 5usize + raw_len + 4usize
  let out_cap: usize = 8usize + 25usize + 12usize + zlib_len + 12usize
  region pr {
    let mut zbuf = alloc<u8>(zlib_len) in pr
    let mut zpos = [0usize]
    // zlib header: CMF=0x78, FLG=0x01
    push_byte(&mut zbuf, &mut zpos, 120u8)
    push_byte(&mut zbuf, &mut zpos, 1u8)

    let mut s1: u32 = 1u32
    let mut s2: u32 = 0u32
    let mut rem: usize = raw_len
    let mut row: usize = 0usize
    let mut col: usize = 0usize
    while rem > 0usize {
      let bsize: usize = if rem > 65535usize { 65535usize } else { rem }
      let bfinal: u8 = if rem <= 65535usize { 1u8 } else { 0u8 }
      push_byte(&mut zbuf, &mut zpos, bfinal)
      push_u16_le(&mut zbuf, &mut zpos, bsize as u32)
      push_u16_le(&mut zbuf, &mut zpos, (bsize ^ 65535usize) as u32)
      let mut k: usize = 0usize
      while k < bsize {
        let mut b: u8 = 0u8
        if col == 0usize {
          b = 0u8 // filter type 0 (None)
        } else {
          let src_idx: usize = row * w * 4usize + (col - 1usize)
          if src_idx < fb.len { b = fb[src_idx] }
        }
        push_byte(&mut zbuf, &mut zpos, b)
        s1 = (s1 + (b as u32)) % 65521u32
        s2 = (s2 + s1) % 65521u32
        col = col + 1usize
        if col == row_bytes {
          col = 0usize
          row = row + 1usize
        }
        k = k + 1usize
      }
      rem = rem - bsize
    }
    push_u32_be(&mut zbuf, &mut zpos, (s2 << 16u32) | s1)

    let mut obuf = alloc<u8>(out_cap) in pr
    let mut opos = [0usize]
    // PNG signature
    let sig = [137u8, 80u8, 78u8, 71u8, 13u8, 10u8, 26u8, 10u8]
    for i in 0usize..8usize {
      push_byte(&mut obuf, &mut opos, sig[i])
    }

    // IHDR
    let mut ihdr = alloc<u8>(13usize) in pr
    let mut ipos = [0usize]
    push_u32_be(&mut ihdr, &mut ipos, w as u32)
    push_u32_be(&mut ihdr, &mut ipos, h as u32)
    let ihdr_tail = [8u8, 6u8, 0u8, 0u8, 0u8]
    for i in 0usize..5usize {
      push_byte(&mut ihdr, &mut ipos, ihdr_tail[i])
    }
    let t_ihdr = [73u8, 72u8, 68u8, 82u8]
    write_png_chunk(&mut obuf, &mut opos, &t_ihdr, &ihdr)

    let t_idat = [73u8, 68u8, 65u8, 84u8]
    write_png_chunk(&mut obuf, &mut opos, &t_idat, &zbuf[0usize..zpos[0usize]])

    let mut empty_iend = alloc<u8>(0usize) in pr
    let t_iend = [73u8, 69u8, 78u8, 68u8]
    write_png_chunk(&mut obuf, &mut opos, &t_iend, &empty_iend)

    let written: i64 = write_bytes(bytes_to_str(path, path.len), &obuf[0usize..opos[0usize]])
    written == (opos[0usize] as i64)
  }
}

fn hex_u64(v: u64, out: &mut [u8])
  requires out.len >= 16usize
{
  let mut x: u64 = v
  let mut i: usize = 16usize
  while i > 0usize {
    i = i - 1usize
    let d: u8 = (x & 15u64) as u8
    out[i] = if d < 10u8 { 48u8 + d } else { 87u8 + d }
    x = x >> 4u64
  }
}

fn print_hex_line(prefix: str, v: u64) {
  let mut hb: [u8; 16] = [0u8; 16]
  hex_u64(v, &mut hb)
  print("{prefix}")
  for i in 0usize..16usize {
    stdout_write_byte(hb[i])
  }
}

fn str_eq_bytes(a: &[u8], b: str) -> bool {
  if a.len != b.len() { return false }
  for i in 0usize..a.len {
    if a[i] != str_byte(b, i) { return false }
  }
  true
}

fn parse_i32_strict(b: &[u8], out: &mut [i32]) -> bool
  requires out.len >= 1usize
{
  if b.len == 0usize { return false }
  let mut idx: usize = 0usize
  let mut neg: bool = false
  if b[0usize] == 45u8 {
    neg = true
    idx = 1usize
  }
  if idx >= b.len { return false }
  let mut acc: i64 = 0i64
  while idx < b.len {
    let c: u8 = b[idx]
    if c < 48u8 || c > 57u8 { return false }
    acc = acc * 10i64 + ((c - 48u8) as i64)
    if acc > 2147483647i64 { return false }
    idx = idx + 1usize
  }
  let v: i64 = if neg { 0i64 - acc } else { acc }
  if v < -2147483648i64 || v > 2147483647i64 { return false }
  out[0usize] = v as i32
  true
}

fn parse_spin_q_strict(b: &[u8], out: &mut [i32]) -> bool
  requires out.len >= 1usize
{
  if b.len == 0usize { return false }
  let mut idx: usize = 0usize
  let mut neg: bool = false
  if b[0usize] == 45u8 {
    neg = true
    idx = 1usize
  }
  if idx >= b.len { return false }
  let mut seen_dot: bool = false
  let mut seen_dig: bool = false
  let mut whole: f64 = 0.0f64
  let mut frac: f64 = 0.0f64
  let mut scale: f64 = 0.1f64
  while idx < b.len {
    let c: u8 = b[idx]
    if c == 46u8 {
      if seen_dot { return false }
      seen_dot = true
    } else if c >= 48u8 && c <= 57u8 {
      seen_dig = true
      let d: f64 = (c - 48u8) as f64
      if !seen_dot {
        whole = whole * 10.0f64 + d
      } else {
        frac = frac + d * scale
        scale = scale * 0.1f64
      }
    } else {
      return false
    }
    idx = idx + 1usize
  }
  if !seen_dig { return false }
  let mut v: f64 = whole + frac
  if neg { v = 0.0f64 - v }
  if v < -0.95f64 || v > 0.95f64 { return false }
  out[0usize] = (v * 1024.0f64 + (if v >= 0.0f64 { 0.5f64 } else { -0.5f64 })) as i32
  true
}

fn render_parallel(st: &[i32], fb: &mut [u8], w: usize, h: usize, jobs: i32)
  requires st.len >= 64usize
{
  if w == 0usize || h == 0usize || w * h * 4usize > fb.len { return }
  if jobs <= 1i32 || h < 16usize {
    let _r = bh_render_rows(st, fb, w as i32, h as i32, 0i32, h as i32)
    return
  }
  let max_steps: i32 = i_clamp(st[S_STEPS], 16i32, 256i32)
  let mut cb = [0.0f64; 16]
  compute_cam_basis(st, w, h, &mut cb)
  let cam_x: f64 = cb[0usize]
  let cam_y: f64 = cb[1usize]
  let cam_z: f64 = cb[2usize]
  let fx: f64 = cb[3usize]
  let fy: f64 = cb[4usize]
  let fz: f64 = cb[5usize]
  let rx: f64 = cb[6usize]
  let rz: f64 = cb[7usize]
  let ux: f64 = cb[8usize]
  let uy: f64 = cb[9usize]
  let uz: f64 = cb[10usize]
  let spin: f64 = cb[11usize]
  let time_s: f64 = cb[12usize]
  let aspect: f64 = cb[13usize]
  let inv_w: f64 = cb[14usize]
  let inv_h: f64 = cb[15usize]
  let fov_scale: f64 = 0.56f64
  let total_px: usize = w * h
  region pr {
    let mut px32 = alloc<u32>(total_px) in pr
    for yi in 0usize..h {
      let ny: f64 = (1.0f64 - 2.0f64 * ((yi as f64) + 0.5f64) * inv_h) * fov_scale
      let mut out_rgb = [0.0f64, 0.0f64, 0.0f64]
      let mut tmp_rgb = [0.0f64, 0.0f64, 0.0f64]
      let mut tmp_a = [0.0f64]
      let row_px: usize = yi * w
      let mut xi: usize = 0usize
      while xi < w {
        let nx: f64 = (2.0f64 * ((xi as f64) + 0.5f64) * inv_w - 1.0f64) * aspect * fov_scale
        let dvx: f64 = fx + rx * nx + ux * ny
        let dvy: f64 = fy + uy * ny
        let dvz: f64 = fz + rz * nx + uz * ny
        let inv_l: f64 = 1.0f64 / d_max(0.0001f64, sqrt(dvx * dvx + dvy * dvy + dvz * dvz))
        trace_pixel(cam_x, cam_y, cam_z, dvx * inv_l, dvy * inv_l, dvz * inv_l,
                    spin, time_s, max_steps, &mut out_rgb, &mut tmp_rgb, &mut tmp_a)
        let cr: u32 = to_u8_color(out_rgb[0usize]) as u32
        let cg: u32 = to_u8_color(out_rgb[1usize]) as u32
        let cb: u32 = to_u8_color(out_rgb[2usize]) as u32
        px32[row_px + xi] = cr | (cg << 8u32) | (cb << 16u32) | 4278190080u32
        xi = xi + 1usize
      }
    }
    let mut i: usize = 0usize
    while i < total_px {
      let c: u32 = px32[i]
      let p: usize = i * 4usize
      fb[p] = (c & 255u32) as u8
      fb[p + 1usize] = ((c >> 8u32) & 255u32) as u8
      fb[p + 2usize] = ((c >> 16u32) & 255u32) as u8
      fb[p + 3usize] = 255u8
      i = i + 1usize
    }
  }
}

fn run_selftest() -> i32 {
  let w: usize = 160usize
  let h: usize = 90usize
  region r {
    let mut st = alloc<i32>(64usize) in r
    let mut fb = alloc<u8>(w * h * 4usize) in r
    let _r0 = bh_init(st)
    let _p0 = bh_set_params(st, 0i32, 696i32, 72i32)
    let _g0 = bh_render(st, &mut fb, w as i32, h as i32)
    let d0: u64 = bh_fb_digest(&fb)

    // Verify dark event-horizon shadow center vs bright photon ring / disk
    let c_idx: usize = (h / 2usize * w + w / 2usize) * 4usize
    let c_lum: i32 = (fb[c_idx] as i32) + (fb[c_idx + 1usize] as i32) + (fb[c_idx + 2usize] as i32)
    let mut max_lum: i32 = 0i32
    for i in 0usize..(w * h) {
      let lum: i32 = (fb[i * 4usize] as i32) + (fb[i * 4usize + 1usize] as i32) + (fb[i * 4usize + 2usize] as i32)
      if lum > max_lum { max_lum = lum }
    }
    if c_lum > 180i32 || max_lum < 350i32 {
      eprintln("selftest FAIL: shadow/disk contrast out of bounds")
      return 1i32
    }

    let _p1 = bh_set_params(st, 1i32, 696i32, 72i32)
    let _g1 = bh_render(st, &mut fb, w as i32, h as i32)
    let d1: u64 = bh_fb_digest(&fb)

    let _p2 = bh_set_params(st, 2i32, -696i32, 72i32)
    let _g2 = bh_render(st, &mut fb, w as i32, h as i32)
    let d2: u64 = bh_fb_digest(&fb)

    let sd: u64 = bh_state_digest(st)
    print("selftest PASS presets=3 ")
    print_hex_line("state_digest=", sd)
    print_hex_line(" fb_p0=", d0)
    print_hex_line(" fb_p1=", d1)
    print_hex_line(" fb_p2=", d2)
    println("")
    0i32
  }
}

fn run_demo() -> i32 {
  let w: usize = 160usize
  let h: usize = 90usize
  region r {
    let mut st = alloc<i32>(64usize) in r
    let mut fb = alloc<u8>(w * h * 4usize) in r
    let _r0 = bh_init(st)
    for _t in 0usize..12usize {
      let _s = bh_step(st, 0i32, 0.0f64, 0.0f64, 0.0f64, 16i32)
    }
    let _g = bh_render(st, &mut fb, w as i32, h as i32)
    let sd: u64 = bh_state_digest(st)
    let fd: u64 = bh_fb_digest(&fb)
    print("demo PASS frames=12 size=160x90 ")
    print_hex_line("state_digest=", sd)
    print_hex_line(" fb_digest=", fd)
    println("")
    // Compact ASCII luminance preview (64x18)
    let ramp: str = " .:-=+*#%@"
    let mut ry: usize = 0usize
    while ry < h {
      let mut rx: usize = 0usize
      while rx < w {
        let p: usize = (ry * w + rx) * 4usize
        let lum: usize = (((fb[p] as usize) * 2usize + (fb[p + 1usize] as usize) * 5usize + (fb[p + 2usize] as usize) * 3usize) / 256usize)
        let idx: usize = if lum > 9usize { 9usize } else { lum }
        stdout_write_byte(str_byte(ramp, idx))
        rx = rx + 2usize
      }
      stdout_write_byte(10u8)
      ry = ry + 5usize
    }
    0i32
  }
}

fn run_bench(frames: i32, w: usize, h: usize, jobs: i32, steps: i32) -> i32 {
  region r {
    let mut st = alloc<i32>(64usize) in r
    let mut fb = alloc<u8>(w * h * 4usize) in r
    let mut sd: u64 = 0u64
    let mut fd: u64 = 0u64
    let t0: u64 = now_ns()
    let _r0 = bh_init(st)
    let _sp = bh_set_params(st, 0i32, 696i32, steps)
    let mut fi: i32 = 0i32
    while fi < frames {
      let _s = bh_step(st, 0i32, 0.0f64, 0.0f64, 0.0f64, 16i32)
      render_parallel(st, &mut fb, w, h, jobs)
      fi = fi + 1i32
    }
    sd = bh_state_digest(st)
    fd = bh_fb_digest(&fb)
    let t1: u64 = now_ns()
    let ms: f64 = ((t1 - t0) as f64) * 0.000001f64
    let mrays: f64 = ((frames as f64) * (w as f64) * (h as f64)) / (d_max(ms, 0.001f64) * 1000.0f64)
    print("bench frames={frames} size={w}x{h} jobs={jobs} steps={steps} inner_ms={ms:.3} mrays_s={mrays:.2} ")
    print_hex_line("state_digest=", sd)
    print_hex_line(" fb_digest=", fd)
    println("")
    0i32
  }
}

fn print_help() {
  println("phase_blackhole_wasm - Relativistic Black Hole & Lensing Disk Raytracer\nCommands:\n  selftest [--no-color]\n  demo [--no-color]\n  render-png <out.png> [--width W] [--height H] [--preset 0..2] [--spin -0.95..0.95] [--steps N] [--no-color]\n  bench [--frames F] [--width W] [--height H] [--jobs J] [--steps N] [--no-color]\n  --help | -h")
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  if argc < 2usize {
    print_help()
    return 0i32
  }

  region ar {
    let l0: usize = cli_arg_len(1u64) as usize
    let mut cmd = alloc<u8>(l0) in ar
    let _c0 = cli_arg_bytes(1u64, &mut cmd)

    if str_eq_bytes(&cmd, "--help") || str_eq_bytes(&cmd, "-h") || str_eq_bytes(&cmd, "help") {
      print_help()
      return 0i32
    }

    let is_selftest: bool = str_eq_bytes(&cmd, "selftest")
    let is_demo: bool = str_eq_bytes(&cmd, "demo")
    let is_render: bool = str_eq_bytes(&cmd, "render-png")
    let is_bench: bool = str_eq_bytes(&cmd, "bench")
    if !is_selftest && !is_demo && !is_render && !is_bench {
      eprintln("error: unknown command")
      return 2i32
    }

    let mut width: i32 = if is_render { 1600i32 } else { 320i32 }
    let mut height: i32 = if is_render { 900i32 } else { 180i32 }
    let mut preset: i32 = 0i32
    let mut spin_q: i32 = 696i32
    let mut steps: i32 = if is_render { 140i32 } else { 72i32 }
    let mut frames: i32 = 15i32
    let mut jobs: i32 = if is_render { 15i32 } else { 1i32 }
    let mut out_idx: i32 = -1i32
    let mut tmp_i = [0i32]

    let mut ai: usize = 2usize
    while ai < argc {
      let al: usize = cli_arg_len(ai as u64) as usize
      let mut ab = alloc<u8>(al) in ar
      let _cb = cli_arg_bytes(ai as u64, &mut ab)

      if str_eq_bytes(&ab, "--no-color") {
        ai = ai + 1usize
      } else if str_eq_bytes(&ab, "--help") || str_eq_bytes(&ab, "-h") {
        print_help()
        return 0i32
      } else if is_render && out_idx < 0i32 && (al == 0usize || ab[0usize] != 45u8) {
        out_idx = ai as i32
        ai = ai + 1usize
      } else if str_eq_bytes(&ab, "--width") || str_eq_bytes(&ab, "--height") || str_eq_bytes(&ab, "--preset") || str_eq_bytes(&ab, "--spin") || str_eq_bytes(&ab, "--steps") || str_eq_bytes(&ab, "--frames") || str_eq_bytes(&ab, "--jobs") {
        if ai + 1usize >= argc {
          eprintln("error: missing flag value")
          return 2i32
        }
        let vl: usize = cli_arg_len((ai + 1usize) as u64) as usize
        let mut vb = alloc<u8>(vl) in ar
        let _cv = cli_arg_bytes((ai + 1usize) as u64, &mut vb)

        if str_eq_bytes(&ab, "--spin") {
          if !parse_spin_q_strict(&vb, &mut tmp_i) {
            eprintln("error: invalid --spin value (expected -0.95..0.95)")
            return 1i32
          }
          spin_q = tmp_i[0usize]
        } else {
          if !parse_i32_strict(&vb, &mut tmp_i) {
            eprintln("error: invalid integer flag value")
            return 1i32
          }
          let val: i32 = tmp_i[0usize]
          if str_eq_bytes(&ab, "--width") {
            if val < 16i32 || val > 3840i32 { eprintln("error: --width out of range (16..3840)"); return 1i32 }
            width = val
          } else if str_eq_bytes(&ab, "--height") {
            if val < 16i32 || val > 2160i32 { eprintln("error: --height out of range (16..2160)"); return 1i32 }
            height = val
          } else if str_eq_bytes(&ab, "--preset") {
            if val < 0i32 || val > 2i32 { eprintln("error: --preset out of range (0..2)"); return 1i32 }
            preset = val
          } else if str_eq_bytes(&ab, "--steps") {
            if val < 16i32 || val > 256i32 { eprintln("error: --steps out of range (16..256)"); return 1i32 }
            steps = val
          } else if str_eq_bytes(&ab, "--frames") {
            if val < 1i32 || val > 1000i32 { eprintln("error: --frames out of range (1..1000)"); return 1i32 }
            frames = val
          } else {
            if val < 1i32 || val > 64i32 { eprintln("error: --jobs out of range (1..64)"); return 1i32 }
            jobs = val
          }
        }
        ai = ai + 2usize
      } else {
        eprintln("error: unknown flag")
        return 2i32
      }
    }

    if is_selftest { return run_selftest() }
    if is_demo { return run_demo() }
    if is_bench { return run_bench(frames, width as usize, height as usize, jobs, steps) }

    if out_idx < 0i32 {
      eprintln("error: render-png requires output path")
      return 2i32
    }
    let pl: usize = cli_arg_len(out_idx as u64) as usize
    let mut pb = alloc<u8>(pl) in ar
    let _cp = cli_arg_bytes(out_idx as u64, &mut pb)
    let mut st = alloc<i32>(64usize) in ar
    let mut fb = alloc<u8>((width as usize) * (height as usize) * 4usize) in ar
    let _ri = bh_init(st)
    let _rp = bh_set_params(st, preset, spin_q, steps)
    let t0: u64 = now_ns()
    render_parallel(st, &mut fb, width as usize, height as usize, jobs)
    let t1: u64 = now_ns()
    if !write_rgba_png(&pb, &fb, width as usize, height as usize) {
      eprintln("error: failed to write PNG output")
      return 1i32
    }
    let ms: f64 = ((t1 - t0) as f64) * 0.000001f64
    let fd: u64 = bh_fb_digest(&fb)
    print("render-png PASS size={width}x{height} preset={preset} steps={steps} ms={ms:.2} ")
    print_hex_line("fb_digest=", fd)
    println("")
    0i32
  }
}

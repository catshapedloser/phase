// std/core/sci_dsp.ph
// Pure safe Phase replacements for runtime/phase_sci_dsp_simd.{c,h} + test (-1,704L C).
// Kernels: 64-tap causal FIR batch, 3D LiDAR SE(3) rigid transform + range filter, N-body Plummer accel.
// 0 unsafe, 0 extern "C".

fn sci_clamp_f32(x: f32) -> f32 {
  if x != x { return 0.0f32 }
  if x < -1e12f32 { return -1e12f32 }
  if x > 1e12f32 { return 1e12f32 }
  x
}

fn sci_sqrt_f32(x: f32) -> f32 {
  if x <= 0.0f32 { return 0.0f32 }
  let mut g: f32 = x
  if g < 1.0f32 { g = 1.0f32 }
  let mut it: usize = 0usize
  while it < 12usize {
    g = 0.5f32 * (g + x / g)
    it = it + 1usize
  }
  g
}

// Kernel A: Multi-channel causal 64-tap FIR filter over SoA medical EEG/ECG signals.
// Layout: signals[c * stride + s], out[c * stride + s], coeffs[0..64].
fn sci_fir_batch(
  signals: &[f32],
  coeffs: &[f32],
  out: &mut [f32],
  n_channels: usize,
  n_samples: usize,
  stride: usize
) {
  let taps: usize = if coeffs.len < 64usize { coeffs.len } else { 64usize }
  let mut c: usize = 0usize
  while c < n_channels {
    let base: usize = c * stride
    let mut s: usize = 0usize
    while s < n_samples {
      let mut acc: f32 = 0.0f32
      let max_k: usize = if s + 1usize < taps { s + 1usize } else { taps }
      let mut k: usize = 0usize
      while k < max_k {
        let si: usize = base + s - k
        if si < signals.len && k < coeffs.len {
          acc = acc + signals[si] * coeffs[k]
        }
        k = k + 1usize
      }
      let oi: usize = base + s
      if oi < out.len {
        out[oi] = sci_clamp_f32(acc)
      }
      s = s + 1usize
    }
    c = c + 1usize
  }
}

// Kernel B: 3D LiDAR SE(3) rigid transform (R * p + t) + squared-range min/max filter.
// Returns count of in-range (valid) points.
fn sci_lidar_transform_filter(
  px: &[f32], py: &[f32], pz: &[f32],
  ox: &mut [f32], oy: &mut [f32], oz: &mut [f32],
  valid_mask: &mut [u8],
  n_points: usize,
  r: &[f32],
  t: &[f32],
  min_range_sq: f32,
  max_range_sq: f32
) -> u64 {
  if r.len < 9usize || t.len < 3usize { return 0u64 }
  let r00: f32 = r[0usize]; let r01: f32 = r[1usize]; let r02: f32 = r[2usize]
  let r10: f32 = r[3usize]; let r11: f32 = r[4usize]; let r12: f32 = r[5usize]
  let r20: f32 = r[6usize]; let r21: f32 = r[7usize]; let r22: f32 = r[8usize]
  let tx: f32 = t[0usize]; let ty: f32 = t[1usize]; let tz: f32 = t[2usize]
  let mut count: u64 = 0u64
  let mut i: usize = 0usize
  while i < n_points && i < px.len && i < py.len && i < pz.len && i < ox.len && i < oy.len && i < oz.len && i < valid_mask.len {
    let x: f32 = px[i]; let y: f32 = py[i]; let z: f32 = pz[i]
    let nx: f32 = r00 * x + r01 * y + r02 * z + tx
    let ny: f32 = r10 * x + r11 * y + r12 * z + ty
    let nz: f32 = r20 * x + r21 * y + r22 * z + tz
    ox[i] = nx
    oy[i] = ny
    oz[i] = nz
    let d2: f32 = nx * nx + ny * ny + nz * nz
    if d2 >= min_range_sq && d2 <= max_range_sq {
      valid_mask[i] = 1u8
      count = count + 1u64
    } else {
      valid_mask[i] = 0u8
    }
    i = i + 1usize
  }
  count
}

// Kernel C: Pairwise gravitational acceleration with Plummer softening (eps2).
fn sci_nbody_accel(
  px: &[f32], py: &[f32], pz: &[f32], mass: &[f32],
  ax: &mut [f32], ay: &mut [f32], az: &mut [f32],
  n_bodies: usize,
  eps2: f32
) {
  let eps_safe: f32 = if eps2 < 1e-12f32 { 1e-12f32 } else { eps2 }
  let mut i: usize = 0usize
  while i < n_bodies && i < px.len && i < py.len && i < pz.len && i < ax.len && i < ay.len && i < az.len {
    let xi: f32 = px[i]; let yi: f32 = py[i]; let zi: f32 = pz[i]
    let mut sum_x: f32 = 0.0f32
    let mut sum_y: f32 = 0.0f32
    let mut sum_z: f32 = 0.0f32
    let mut j: usize = 0usize
    while j < n_bodies && j < px.len && j < py.len && j < pz.len && j < mass.len {
      let dx: f32 = px[j] - xi
      let dy: f32 = py[j] - yi
      let dz: f32 = pz[j] - zi
      let d2: f32 = dx * dx + dy * dy + dz * dz + eps_safe
      let dist: f32 = sci_sqrt_f32(d2)
      let inv_d3: f32 = 1.0f32 / (d2 * dist)
      let s: f32 = mass[j] * inv_d3
      sum_x = sum_x + dx * s
      sum_y = sum_y + dy * s
      sum_z = sum_z + dz * s
      j = j + 1usize
    }
    ax[i] = sci_clamp_f32(sum_x)
    ay[i] = sci_clamp_f32(sum_y)
    az[i] = sci_clamp_f32(sum_z)
    i = i + 1usize
  }
}

fn main() -> i64 {
  region r {
    let mut passed: i64 = 0
    // Test 1: 64-tap FIR causal impulse response
    let sig = alloc<f32>(16usize) in r
    let coeffs = alloc<f32>(64usize) in r
    let out = alloc<f32>(16usize) in r
    for i in 0usize..16usize { sig[i] = 0.0f32; out[i] = 0.0f32 }
    for k in 0usize..64usize { coeffs[k] = (k as f32) + 1.0f32 }
    sig[0usize] = 1.0f32
    sci_fir_batch(sig, coeffs, out, 1usize, 8usize, 8usize)
    if out[0usize] == 1.0f32 && out[3usize] == 4.0f32 && out[7usize] == 8.0f32 { passed = passed + 1 }

    // Test 2: 3D LiDAR identity + translate (1, 0, 0) range filter
    let px = alloc<f32>(3usize) in r
    let py = alloc<f32>(3usize) in r
    let pz = alloc<f32>(3usize) in r
    let ox = alloc<f32>(3usize) in r
    let oy = alloc<f32>(3usize) in r
    let oz = alloc<f32>(3usize) in r
    let mask = alloc<u8>(3usize) in r
    let rot = alloc<f32>(9usize) in r
    let tr = alloc<f32>(3usize) in r
    for k in 0usize..9usize { rot[k] = 0.0f32 }
    rot[0usize] = 1.0f32; rot[4usize] = 1.0f32; rot[8usize] = 1.0f32
    tr[0usize] = 1.0f32; tr[1usize] = 0.0f32; tr[2usize] = 0.0f32
    px[0usize] = 0.0f32; py[0usize] = 0.0f32; pz[0usize] = 0.0f32
    px[1usize] = 2.0f32; py[1usize] = 0.0f32; pz[1usize] = 0.0f32
    px[2usize] = 10.0f32; py[2usize] = 0.0f32; pz[2usize] = 0.0f32
    let vc: u64 = sci_lidar_transform_filter(px, py, pz, ox, oy, oz, mask, 3usize, rot, tr, 0.5f32, 25.0f32)
    if vc == 2u64 && mask[0usize] == 1u8 && mask[1usize] == 1u8 && mask[2usize] == 0u8 && ox[1usize] == 3.0f32 {
      passed = passed + 1
    }

    // Test 3: 2-body symmetric Plummer gravitational acceleration
    let bx = alloc<f32>(2usize) in r
    let by = alloc<f32>(2usize) in r
    let bz = alloc<f32>(2usize) in r
    let bm = alloc<f32>(2usize) in r
    let ax = alloc<f32>(2usize) in r
    let ay = alloc<f32>(2usize) in r
    let az = alloc<f32>(2usize) in r
    bx[0usize] = 0.0f32; by[0usize] = 0.0f32; bz[0usize] = 0.0f32; bm[0usize] = 1.0f32
    bx[1usize] = 1.0f32; by[1usize] = 0.0f32; bz[1usize] = 0.0f32; bm[1usize] = 1.0f32
    sci_nbody_accel(bx, by, bz, bm, ax, ay, az, 2usize, 1e-3f32)
    if ax[0usize] > 0.99f32 && ax[1usize] < -0.99f32 && ay[0usize] == 0.0f32 {
      passed = passed + 1
    }

    if passed == 3 {
      println("sci_dsp PASS 3/3")
      0
    } else {
      println("sci_dsp FAIL")
      1
    }
  }
}

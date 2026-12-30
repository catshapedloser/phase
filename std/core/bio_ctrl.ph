// std/core/bio_ctrl.ph
// Pure safe Phase replacements for runtime/phase_bio_ctrl_simd.{c,h} + test (-1,860L C).
// Kernels: 6-state EKF batch predict+update, DNA base/GC/CpG/16-mer hash scan, quantum CPhase gate.
// 0 unsafe, 0 extern "C".

fn bio_clamp_pos_f32(x: f32) -> f32 {
  if x < 1e-12f32 { return 1e-12f32 }
  if x > 1e6f32 { return 1e6f32 }
  x
}

fn bio_clamp_state_f32(x: f32) -> f32 {
  if x != x { return 0.0f32 }
  if x < -1e6f32 { return -1e6f32 }
  if x > 1e6f32 { return 1e6f32 }
  x
}

// Kernel A: Batch 6-state Extended Kalman Filter (constant-velocity predict + scalar update).
fn bio_ekf6_batch(
  px: &mut [f32], py: &mut [f32], pz: &mut [f32],
  vx: &mut [f32], vy: &mut [f32], vz: &mut [f32],
  p_pos: &mut [f32], p_vel: &mut [f32],
  mx: &[f32], my: &[f32], mz: &[f32],
  count: usize, ticks: usize,
  dt: f32, q_pos: f32, q_vel: f32, r_meas: f32
) {
  let dt2: f32 = dt * dt
  let r_safe: f32 = bio_clamp_pos_f32(r_meas)
  let mut i: usize = 0usize
  while i < count && i < px.len && i < py.len && i < pz.len && i < vx.len && i < vy.len && i < vz.len && i < p_pos.len && i < p_vel.len && i < mx.len && i < my.len && i < mz.len {
    let mut x: f32 = px[i]; let mut y: f32 = py[i]; let mut z: f32 = pz[i]
    let mut u: f32 = vx[i]; let mut v: f32 = vy[i]; let mut w: f32 = vz[i]
    let mut pp: f32 = p_pos[i]; let mut pv: f32 = p_vel[i]
    let gx: f32 = mx[i]; let mut gy: f32 = my[i]; let gz: f32 = mz[i]
    let mut t: usize = 0usize
    while t < ticks {
      x = x + u * dt; y = y + v * dt; z = z + w * dt
      pp = bio_clamp_pos_f32(pp + dt2 * pv + q_pos)
      pv = bio_clamp_pos_f32(pv + q_vel)
      let denom: f32 = bio_clamp_pos_f32(pp + r_safe)
      let kp: f32 = pp / denom
      let kv: f32 = (pv * dt) / denom
      let omkp: f32 = 1.0f32 - kp
      let omkv: f32 = 1.0f32 - kv * dt
      let rx: f32 = gx - x; let ry: f32 = gy - y; let rz: f32 = gz - z
      x = bio_clamp_state_f32(x + kp * rx)
      y = bio_clamp_state_f32(y + kp * ry)
      z = bio_clamp_state_f32(z + kp * rz)
      u = bio_clamp_state_f32(u + kv * rx)
      v = bio_clamp_state_f32(v + kv * ry)
      w = bio_clamp_state_f32(w + kv * rz)
      pp = bio_clamp_pos_f32((omkp * omkp) * pp + (kp * kp) * r_safe)
      pv = bio_clamp_pos_f32((omkv * omkv) * pv + (kv * kv) * r_safe)
      t = t + 1usize
    }
    px[i] = x; py[i] = y; pz[i] = z
    vx[i] = u; vy[i] = v; vz[i] = w
    p_pos[i] = pp; p_vel[i] = pv
    i = i + 1usize
  }
}

// Kernel B: DNA base counts + CpG dinucleotide count + 2-bit rolling 16-mer XOR hash.
// out_stats: [count_a, count_c, count_g, count_t, count_cpg, kmer_xor_hash]
fn dna_encode_2bit(b: u8) -> u32 {
  if b == 67u8 { return 1u32 } // 'C'
  if b == 71u8 { return 2u32 } // 'G'
  if b == 84u8 { return 3u32 } // 'T'
  0u32
}

fn bio_dna_scan(seq: &[u8], n: usize, out_stats: &mut [u64]) {
  if out_stats.len < 6usize { return }
  let mut ca: u64 = 0u64; let mut cc: u64 = 0u64
  let mut cg: u64 = 0u64; let mut ct: u64 = 0u64
  let mut cpg: u64 = 0u64; let mut prev: u8 = 0u8
  let mut i: usize = 0usize
  while i < n && i < seq.len {
    let b: u8 = seq[i]
    if b == 65u8 { ca = ca + 1u64 }
    else if b == 67u8 { cc = cc + 1u64 }
    else if b == 71u8 {
      cg = cg + 1u64
      if prev == 67u8 { cpg = cpg + 1u64 }
    } else if b == 84u8 { ct = ct + 1u64 }
    prev = b
    i = i + 1usize
  }
  let mut xsum: u64 = 0u64
  if n > 15usize && n <= seq.len {
    let mut h: u32 = 0u32
    let mut k: usize = 0usize
    while k < 15usize {
      h = (h << 2u32) | dna_encode_2bit(seq[k])
      k = k + 1usize
    }
    let mut j: usize = 15usize
    while j < n {
      h = (h << 2u32) | dna_encode_2bit(seq[j])
      xsum = xsum ^ ((h as u64) * 11400714819323198485u64)
      j = j + 1usize
    }
  }
  out_stats[0usize] = ca
  out_stats[1usize] = cc
  out_stats[2usize] = cg
  out_stats[3usize] = ct
  out_stats[4usize] = cpg
  out_stats[5usize] = xsum
}

// Kernel C: Quantum Controlled-Phase (CP) 2-qubit statevector gate.
fn bio_quantum_cphase(
  re: &mut [f64], im: &mut [f64],
  dim: usize, mask_both: usize, cos_t: f64, sin_t: f64
) {
  let mut idx: usize = 0usize
  while idx < dim && idx < re.len && idx < im.len {
    if (idx & mask_both) == mask_both {
      let r: f64 = re[idx]
      let v: f64 = im[idx]
      re[idx] = r * cos_t - v * sin_t
      im[idx] = r * sin_t + v * cos_t
    }
    idx = idx + 1usize
  }
}

fn main() -> i32 {
  region r {
    let mut pass: i32 = 0i32
    // Test 1: EKF6 converges toward measurement (10.0, 20.0, 30.0)
    let mut px = alloc<f32>(2usize) in r; let mut py = alloc<f32>(2usize) in r; let mut pz = alloc<f32>(2usize) in r
    let mut vx = alloc<f32>(2usize) in r; let mut vy = alloc<f32>(2usize) in r; let mut vz = alloc<f32>(2usize) in r
    let mut pp = alloc<f32>(2usize) in r; let mut pv = alloc<f32>(2usize) in r
    let mut mx = alloc<f32>(2usize) in r; let mut my = alloc<f32>(2usize) in r; let mut mz = alloc<f32>(2usize) in r
    px[0usize] = 0.0f32; py[0usize] = 0.0f32; pz[0usize] = 0.0f32
    vx[0usize] = 0.0f32; vy[0usize] = 0.0f32; vz[0usize] = 0.0f32
    pp[0usize] = 1.0f32; pv[0usize] = 1.0f32
    mx[0usize] = 10.0f32; my[0usize] = 20.0f32; mz[0usize] = 30.0f32
    bio_ekf6_batch(px, py, pz, vx, vy, vz, pp, pv, mx, my, mz, 1usize, 50usize, 0.1f32, 0.01f32, 0.01f32, 0.5f32)
    if px[0usize] > 9.0f32 && py[0usize] > 18.0f32 && pz[0usize] > 27.0f32 { pass = pass + 1i32 }

    // Test 2: DNA scan counts ACGT + CpG on "ACGTACGTACGTCGAT" (16 bases -> 3 CpGs, non-zero 16-mer hash)
    let mut seq = alloc<u8>(16usize) in r
    let s: str = "ACGTACGTACGTCGAT"
    let mut k: usize = 0usize
    while k < 16usize { seq[k] = str_byte(s, k); k = k + 1usize }
    let mut st = alloc<u64>(6usize) in r
    bio_dna_scan(seq, 16usize, st)
    if st[0usize] == 4u64 && st[1usize] == 4u64 && st[2usize] == 4u64 && st[3usize] == 4u64 && st[4usize] == 4u64 && st[5usize] != 0u64 {
      pass = pass + 1i32
    }

    // Test 3: Quantum CPhase (pi phase flip on |11> = index 3)
    let mut re = alloc<f64>(4usize) in r; let mut im = alloc<f64>(4usize) in r
    re[0usize] = 0.5f64; re[1usize] = 0.5f64; re[2usize] = 0.5f64; re[3usize] = 0.5f64
    bio_quantum_cphase(re, im, 4usize, 3usize, -1.0f64, 0.0f64)
    if re[0usize] == 0.5f64 && re[1usize] == 0.5f64 && re[2usize] == 0.5f64 && re[3usize] == -0.5f64 {
      pass = pass + 1i32
    }

    println("bio_ctrl PASS {pass}/3")
    if pass == 3i32 { return 0i32 }
    return 1i32
  }
}

// std/core/quantum_rt.ph: Pure safe Phase rewrite of runtime/phase_quantum_rt.c
// Group 1: legacy dense statevector phase_qreg_* gates, measurement, and <Z_i Z_j>.
//
// Zero unsafe blocks. Zero C stdio. Zero malloc. Exact IEEE-754 operation order
// matching runtime/phase_quantum_rt.c so outputs match byte for byte.

pub fn qreg_h(re: &mut [f64], im: &mut [f64], num_qubits: u32, q: u32) {
  let inv_sqrt2: f64 = 0.70710678118654752440
  let num_amps: usize = 1usize << (num_qubits as usize)
  if q == 0u32 {
    let mut i0: usize = 0usize
    while i0 < num_amps {
      let i1: usize = i0 + 1usize
      let r0: f64 = re[i0]
      let m0: f64 = im[i0]
      let r1: f64 = re[i1]
      let m1: f64 = im[i1]
      re[i0] = inv_sqrt2 * (r0 + r1)
      im[i0] = inv_sqrt2 * (m0 + m1)
      re[i1] = inv_sqrt2 * (r0 - r1)
      im[i1] = inv_sqrt2 * (m0 - m1)
      i0 = i0 + 2usize
    }
    return
  }
  let step: usize = 1usize << (q as usize)
  let stride: usize = step << 1usize
  let mut base: usize = 0usize
  while base < num_amps {
    let mut off: usize = 0usize
    while off < step {
      let i0: usize = base + off
      let i1: usize = i0 + step
      let r0: f64 = re[i0]
      let m0: f64 = im[i0]
      let r1: f64 = re[i1]
      let m1: f64 = im[i1]
      re[i0] = inv_sqrt2 * (r0 + r1)
      im[i0] = inv_sqrt2 * (m0 + m1)
      re[i1] = inv_sqrt2 * (r0 - r1)
      im[i1] = inv_sqrt2 * (m0 - m1)
      off = off + 1usize
    }
    base = base + stride
  }
}

pub fn qreg_x(re: &mut [f64], im: &mut [f64], num_qubits: u32, q: u32) {
  let num_amps: usize = 1usize << (num_qubits as usize)
  if q == 0u32 {
    let mut i0: usize = 0usize
    while i0 < num_amps {
      let i1: usize = i0 + 1usize
      let tr: f64 = re[i0]
      let tm: f64 = im[i0]
      re[i0] = re[i1]
      im[i0] = im[i1]
      re[i1] = tr
      im[i1] = tm
      i0 = i0 + 2usize
    }
    return
  }
  let step: usize = 1usize << (q as usize)
  let stride: usize = step << 1usize
  let mut base: usize = 0usize
  while base < num_amps {
    let mut off: usize = 0usize
    while off < step {
      let i0: usize = base + off
      let i1: usize = i0 + step
      let tr: f64 = re[i0]
      let tm: f64 = im[i0]
      re[i0] = re[i1]
      im[i0] = im[i1]
      re[i1] = tr
      im[i1] = tm
      off = off + 1usize
    }
    base = base + stride
  }
}

pub fn qreg_rx(re: &mut [f64], im: &mut [f64], num_qubits: u32, q: u32, theta: f64) {
  let half: f64 = 0.5 * theta
  let c: f64 = cos(half)
  let s: f64 = sin(half)
  let num_amps: usize = 1usize << (num_qubits as usize)
  if q == 0u32 {
    let mut i0: usize = 0usize
    while i0 < num_amps {
      let i1: usize = i0 + 1usize
      let r0: f64 = re[i0]
      let m0: f64 = im[i0]
      let r1: f64 = re[i1]
      let m1: f64 = im[i1]
      re[i0] = c * r0 + s * m1
      im[i0] = c * m0 - s * r1
      re[i1] = c * r1 + s * m0
      im[i1] = c * m1 - s * r0
      i0 = i0 + 2usize
    }
    return
  }
  let step: usize = 1usize << (q as usize)
  let stride: usize = step << 1usize
  let mut base: usize = 0usize
  while base < num_amps {
    let mut off: usize = 0usize
    while off < step {
      let i0: usize = base + off
      let i1: usize = i0 + step
      let r0: f64 = re[i0]
      let m0: f64 = im[i0]
      let r1: f64 = re[i1]
      let m1: f64 = im[i1]
      re[i0] = c * r0 + s * m1
      im[i0] = c * m0 - s * r1
      re[i1] = c * r1 + s * m0
      im[i1] = c * m1 - s * r0
      off = off + 1usize
    }
    base = base + stride
  }
}

pub fn qreg_ry(re: &mut [f64], im: &mut [f64], num_qubits: u32, q: u32, theta: f64) {
  let half: f64 = 0.5 * theta
  let c: f64 = cos(half)
  let s: f64 = sin(half)
  let num_amps: usize = 1usize << (num_qubits as usize)
  if q == 0u32 {
    let mut i0: usize = 0usize
    while i0 < num_amps {
      let i1: usize = i0 + 1usize
      let r0: f64 = re[i0]
      let m0: f64 = im[i0]
      let r1: f64 = re[i1]
      let m1: f64 = im[i1]
      re[i0] = c * r0 - s * r1
      im[i0] = c * m0 - s * m1
      re[i1] = s * r0 + c * r1
      im[i1] = s * m0 + c * m1
      i0 = i0 + 2usize
    }
    return
  }
  let step: usize = 1usize << (q as usize)
  let stride: usize = step << 1usize
  let mut base: usize = 0usize
  while base < num_amps {
    let mut off: usize = 0usize
    while off < step {
      let i0: usize = base + off
      let i1: usize = i0 + step
      let r0: f64 = re[i0]
      let m0: f64 = im[i0]
      let r1: f64 = re[i1]
      let m1: f64 = im[i1]
      re[i0] = c * r0 - s * r1
      im[i0] = c * m0 - s * m1
      re[i1] = s * r0 + c * r1
      im[i1] = s * m0 + c * m1
      off = off + 1usize
    }
    base = base + stride
  }
}

pub fn qreg_rz(re: &mut [f64], im: &mut [f64], num_qubits: u32, q: u32, theta: f64) {
  let half: f64 = 0.5 * theta
  let c: f64 = cos(half)
  let s: f64 = sin(half)
  let num_amps: usize = 1usize << (num_qubits as usize)
  if q == 0u32 {
    let mut i0: usize = 0usize
    while i0 < num_amps {
      let i1: usize = i0 + 1usize
      let r0: f64 = re[i0]
      let m0: f64 = im[i0]
      let r1: f64 = re[i1]
      let m1: f64 = im[i1]
      re[i0] = c * r0 + s * m0
      im[i0] = c * m0 - s * r0
      re[i1] = c * r1 - s * m1
      im[i1] = c * m1 + s * r1
      i0 = i0 + 2usize
    }
    return
  }
  let step: usize = 1usize << (q as usize)
  let stride: usize = step << 1usize
  let mut base: usize = 0usize
  while base < num_amps {
    let mut off: usize = 0usize
    while off < step {
      let i0: usize = base + off
      let i1: usize = i0 + step
      let r0: f64 = re[i0]
      let m0: f64 = im[i0]
      let r1: f64 = re[i1]
      let m1: f64 = im[i1]
      re[i0] = c * r0 + s * m0
      im[i0] = c * m0 - s * r0
      re[i1] = c * r1 - s * m1
      im[i1] = c * m1 + s * r1
      off = off + 1usize
    }
    base = base + stride
  }
}

pub fn qreg_cnot(re: &mut [f64], im: &mut [f64], num_qubits: u32, ctrl: u32, targ: u32) {
  let num_amps: usize = 1usize << (num_qubits as usize)
  let ctrl_mask: usize = 1usize << (ctrl as usize)
  let targ_mask: usize = 1usize << (targ as usize)
  for i in 0usize..num_amps {
    if (i & ctrl_mask) != 0usize && (i & targ_mask) == 0usize {
      let j: usize = i | targ_mask
      let tr: f64 = re[i]
      let tm: f64 = im[i]
      re[i] = re[j]
      im[i] = im[j]
      re[j] = tr
      im[j] = tm
    }
  }
}

pub fn qreg_measure_z(re: &mut [f64], im: &mut [f64], num_qubits: u32, q: u32, u01_in: f64) -> bool {
  let num_amps: usize = 1usize << (num_qubits as usize)
  let mask: usize = 1usize << (q as usize)
  let mut p0: f64 = 0.0
  let mut p1: f64 = 0.0
  for i in 0usize..num_amps {
    let prob: f64 = re[i] * re[i] + im[i] * im[i]
    if (i & mask) != 0usize {
      p1 = p1 + prob
    } else {
      p0 = p0 + prob
    }
  }
  let total: f64 = p0 + p1
  let threshold: f64 = if total > 0.0 { p1 / total } else { 0.0 }
  let mut u01: f64 = u01_in
  if !(u01 >= 0.0) {
    u01 = 0.0
  } else if u01 >= 1.0 {
    u01 = 1.0 - (1.0 / 9007199254740992.0)
  }
  let outcome: bool = u01 < threshold
  let kept_prob: f64 = if outcome { p1 } else { p0 }
  let inv_norm: f64 = if kept_prob > 0.0 { 1.0 / sqrt(kept_prob) } else { 0.0 }
  for i in 0usize..num_amps {
    let bit: bool = (i & mask) != 0usize
    if bit == outcome {
      re[i] = re[i] * inv_norm
      im[i] = im[i] * inv_norm
    } else {
      re[i] = 0.0
      im[i] = 0.0
    }
  }
  return outcome
}

pub fn qreg_exp_zz(re: &[f64], im: &[f64], num_qubits: u32, q0: u32, q1: u32) -> f64 {
  let num_amps: usize = 1usize << (num_qubits as usize)
  let mut acc: f64 = 0.0
  for i in 0usize..num_amps {
    let b0: u32 = ((i >> (q0 as usize)) & 1usize) as u32
    let b1: u32 = ((i >> (q1 as usize)) & 1usize) as u32
    let sign: f64 = if b0 == b1 { 1.0 } else { -1.0 }
    let prob: f64 = re[i] * re[i] + im[i] * im[i]
    acc = acc + sign * prob
  }
  return acc
}

// ============================================================================
// Group 2: Interleaved [re, im] dense statevector phase_sv_* operations
//   sv_apply_u2, sv_apply_h, sv_apply_x, sv_apply_y, sv_apply_z,
//   sv_apply_rx, sv_apply_ry, sv_apply_rz,
//   sv_apply_cnot, sv_apply_cz, sv_apply_swap,
//   sv_measure_z, sv_exp_zz
// ============================================================================

// Pure safe Phase IEEE-754 binary64 FMA (zero extern C, zero unsafe).
// Uses Dekker TwoProduct + Knuth TwoSum + Boldo-Melquiond (IEEE TC 2008)
// round-to-odd to match ARMv8.3 vcmlaq_f64/vcmlaq_rot90_f64 without double rounding.
// Ref: https://rgsafemath.rgoswami.me/rustdoc/rgsafemath_core/eft/index.html
fn sv_fma(x: f64, y: f64, z: f64) -> f64 {
  let bx: u64 = bitcast_f64_u64(x)
  let by: u64 = bitcast_f64_u64(y)
  let bz: u64 = bitcast_f64_u64(z)
  let ex: u64 = (bx >> 52u64) & 0x7FFu64
  let ey: u64 = (by >> 52u64) & 0x7FFu64
  let ez: u64 = (bz >> 52u64) & 0x7FFu64
  if ex == 0x7FFu64 || ey == 0x7FFu64 || ez == 0x7FFu64 {
    let x_nan: bool = ex == 0x7FFu64 && (bx & 0x000FFFFFFFFFFFFFu64) != 0u64
    let y_nan: bool = ey == 0x7FFu64 && (by & 0x000FFFFFFFFFFFFFu64) != 0u64
    let z_nan: bool = ez == 0x7FFu64 && (bz & 0x000FFFFFFFFFFFFFu64) != 0u64
    if z_nan { return bitcast_u64_f64(bz | 0x0008000000000000u64) }
    if x_nan { return bitcast_u64_f64(bx | 0x0008000000000000u64) }
    if y_nan { return bitcast_u64_f64(by | 0x0008000000000000u64) }
    return x * y + z
  }
  if x == 0.0 || y == 0.0 || z == 0.0 {
    return x * y + z
  }
  if ex >= 120u64 && ex <= 1900u64 && ey >= 120u64 && ey <= 1900u64 && ez >= 60u64 && ez <= 1990u64 {
    let pe_est: i64 = (ex as i64) + (ey as i64) - 1023i64
    if pe_est >= 120i64 && pe_est <= 1990i64 {
      let p: f64 = x * y
      let c: f64 = 134217729.0
      let cx: f64 = c * x
      let hx: f64 = cx - (cx - x)
      let lx: f64 = x - hx
      let cy: f64 = c * y
      let hy: f64 = cy - (cy - y)
      let ly: f64 = y - hy
      let e: f64 = ((hx * hy - p) + hx * ly + lx * hy) + lx * ly
      let s: f64 = p + z
      let v: f64 = s - p
      let t: f64 = (p - (s - v)) + (z - v)
      let w: f64 = e + t
      if w == 0.0 {
        return s
      }
      let vw: f64 = w - e
      let ew: f64 = (e - (w - vw)) + (t - vw)
      let mut w_ro: f64 = w
      if ew != 0.0 && (bitcast_f64_u64(w) & 1u64) == 0u64 {
        let bw: u64 = bitcast_f64_u64(w)
        let w_pos: bool = (bw >> 63u64) == 0u64
        let ew_pos: bool = ew > 0.0
        if w_pos == ew_pos {
          w_ro = bitcast_u64_f64(wrapping_add(bw, 1u64))
        } else {
          w_ro = bitcast_u64_f64(wrapping_sub(bw, 1u64))
        }
      }
      return s + w_ro
    }
  }
  let x_tiny: bool = ex < 120u64
  let y_tiny: bool = ey < 120u64
  let s_hi: f64 = bitcast_u64_f64(0x4670000000000000u64)
  let s_lo: f64 = bitcast_u64_f64(0x3970000000000000u64)
  if (x_tiny || y_tiny) && ez < 120u64 {
    let sx: f64 = if x_tiny { x * s_hi } else { x }
    let sy: f64 = if y_tiny { y * s_hi } else { y }
    let mut scale_z: f64 = 1.0
    if x_tiny { scale_z = scale_z * s_hi }
    if y_tiny { scale_z = scale_z * s_hi }
    let sz: f64 = z * scale_z
    let inv: f64 = if x_tiny && y_tiny { s_lo * s_lo } else { s_lo }
    let r: f64 = sv_fma(sx, sy, sz)
    return r * inv
  }
  return x * y + z
}

pub fn sv_apply_u2(psi: &mut [f64], n_qubits: u32, q: u32, u00r: f64, u00i: f64, u01r: f64, u01i: f64, u10r: f64, u10i: f64, u11r: f64, u11i: f64) {
  let ok_q: bool = n_qubits > 0u32 && n_qubits <= 24u32 && q < n_qubits
  let n_amps: usize = if ok_q { 1usize << (n_qubits as usize) } else { 0usize }
  let valid: bool = ok_q && psi.len() >= n_amps * 2usize
  let step: usize = if valid { 1usize << (q as usize) } else { 1usize }
  let stride: usize = step << 1usize
  let total_pairs: usize = if valid { n_amps >> 1usize } else { 0usize }
  let mask_lo: usize = step - 1usize
  for pair in 0usize..total_pairs {
    let hi: usize = (pair >> (q as usize)) * stride
    let lo: usize = pair & mask_lo
    let i0: usize = (hi + lo) * 2usize
    let i1: usize = (hi + lo + step) * 2usize
    let a0r: f64 = psi[i0]
    let a0i: f64 = psi[i0 + 1usize]
    let a1r: f64 = psi[i1]
    let a1i: f64 = psi[i1 + 1usize]
    // Matches ARMv8.3 vcmlaq_rot90_f64(vcmlaq_f64(acc, u, a), u, a):
    // Note: in NEON fcmla(acc, u, a, #0), lane 0 multiplies u.re * a.re, lane 1 multiplies u.re * a.im;
    // then fcmla(..., #90) adds -u.im * a.im to lane 0 and +u.im * a.re to lane 1.
    let mut t0r: f64 = sv_fma(u00r, a0r, 0.0)
    let mut t0i: f64 = sv_fma(u00r, a0i, 0.0)
    t0r = sv_fma(-u00i, a0i, t0r)
    t0i = sv_fma(u00i, a0r, t0i)
    t0r = sv_fma(u01r, a1r, t0r)
    t0i = sv_fma(u01r, a1i, t0i)
    t0r = sv_fma(-u01i, a1i, t0r)
    t0i = sv_fma(u01i, a1r, t0i)

    let mut t1r: f64 = sv_fma(u10r, a0r, 0.0)
    let mut t1i: f64 = sv_fma(u10r, a0i, 0.0)
    t1r = sv_fma(-u10i, a0i, t1r)
    t1i = sv_fma(u10i, a0r, t1i)
    t1r = sv_fma(u11r, a1r, t1r)
    t1i = sv_fma(u11r, a1i, t1i)
    t1r = sv_fma(-u11i, a1i, t1r)
    t1i = sv_fma(u11i, a1r, t1i)
    psi[i0] = t0r
    psi[i0 + 1usize] = t0i
    psi[i1] = t1r
    psi[i1 + 1usize] = t1i
  }
}

pub fn sv_apply_h(psi: &mut [f64], n_qubits: u32, q: u32) {
  let s: f64 = 0.70710678118654752440
  sv_apply_u2(psi, n_qubits, q, s, 0.0, s, 0.0, s, 0.0, -s, 0.0)
}

pub fn sv_apply_x(psi: &mut [f64], n_qubits: u32, q: u32) {
  sv_apply_u2(psi, n_qubits, q, 0.0, 0.0, 1.0, 0.0, 1.0, 0.0, 0.0, 0.0)
}

pub fn sv_apply_y(psi: &mut [f64], n_qubits: u32, q: u32) {
  sv_apply_u2(psi, n_qubits, q, 0.0, 0.0, 0.0, -1.0, 0.0, 1.0, 0.0, 0.0)
}

pub fn sv_apply_z(psi: &mut [f64], n_qubits: u32, q: u32) {
  sv_apply_u2(psi, n_qubits, q, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, -1.0, 0.0)
}

pub fn sv_apply_rx(psi: &mut [f64], n_qubits: u32, q: u32, theta: f64) {
  let c: f64 = cos(0.5 * theta)
  let s: f64 = sin(0.5 * theta)
  sv_apply_u2(psi, n_qubits, q, c, 0.0, 0.0, -s, 0.0, -s, c, 0.0)
}

pub fn sv_apply_ry(psi: &mut [f64], n_qubits: u32, q: u32, theta: f64) {
  let c: f64 = cos(0.5 * theta)
  let s: f64 = sin(0.5 * theta)
  sv_apply_u2(psi, n_qubits, q, c, 0.0, -s, 0.0, s, 0.0, c, 0.0)
}

pub fn sv_apply_rz(psi: &mut [f64], n_qubits: u32, q: u32, theta: f64) {
  let c: f64 = cos(0.5 * theta)
  let s: f64 = sin(0.5 * theta)
  sv_apply_u2(psi, n_qubits, q, c, -s, 0.0, 0.0, 0.0, 0.0, c, s)
}

pub fn sv_apply_cnot(psi: &mut [f64], n_qubits: u32, ctrl: u32, targ: u32) {
  let ok_q: bool = n_qubits > 0u32 && n_qubits <= 24u32 && ctrl < n_qubits && targ < n_qubits && ctrl != targ
  let n_amps_raw: usize = if ok_q { 1usize << (n_qubits as usize) } else { 0usize }
  let valid: bool = ok_q && psi.len() >= n_amps_raw * 2usize
  let n_amps: usize = if valid { n_amps_raw } else { 0usize }
  let cm: usize = if valid { 1usize << (ctrl as usize) } else { 0usize }
  let tm: usize = if valid { 1usize << (targ as usize) } else { 0usize }
  for i in 0usize..n_amps {
    if (i & cm) != 0usize && (i & tm) == 0usize {
      let j: usize = i | tm
      let i2: usize = i * 2usize
      let j2: usize = j * 2usize
      let tr: f64 = psi[i2]
      let ti: f64 = psi[i2 + 1usize]
      psi[i2] = psi[j2]
      psi[i2 + 1usize] = psi[j2 + 1usize]
      psi[j2] = tr
      psi[j2 + 1usize] = ti
    }
  }
}

pub fn sv_apply_cz(psi: &mut [f64], n_qubits: u32, a: u32, b: u32) {
  let ok_q: bool = n_qubits > 0u32 && n_qubits <= 24u32 && a < n_qubits && b < n_qubits && a != b
  let n_amps_raw: usize = if ok_q { 1usize << (n_qubits as usize) } else { 0usize }
  let valid: bool = ok_q && psi.len() >= n_amps_raw * 2usize
  let n_amps: usize = if valid { n_amps_raw } else { 0usize }
  let both: usize = if valid { (1usize << (a as usize)) | (1usize << (b as usize)) } else { 0usize }
  for i in 0usize..n_amps {
    if (i & both) == both {
      let i2: usize = i * 2usize
      psi[i2] = -psi[i2]
      psi[i2 + 1usize] = -psi[i2 + 1usize]
    }
  }
}

pub fn sv_apply_swap(psi: &mut [f64], n_qubits: u32, a: u32, b: u32) {
  let ok_q: bool = n_qubits > 0u32 && n_qubits <= 24u32 && a < n_qubits && b < n_qubits && a != b
  let n_amps_raw: usize = if ok_q { 1usize << (n_qubits as usize) } else { 0usize }
  let valid: bool = ok_q && psi.len() >= n_amps_raw * 2usize
  let n_amps: usize = if valid { n_amps_raw } else { 0usize }
  let cm: usize = if valid { 1usize << (a as usize) } else { 0usize }
  let tm: usize = if valid { 1usize << (b as usize) } else { 0usize }
  for i in 0usize..n_amps {
    if (i & cm) == 0usize && (i & tm) != 0usize {
      let j: usize = (i | cm) & (0usize ^ (0xFFFFFFFFFFFFFFFFusize ^ tm))
      let i2: usize = i * 2usize
      let j2: usize = j * 2usize
      let tr: f64 = psi[i2]
      let ti: f64 = psi[i2 + 1usize]
      psi[i2] = psi[j2]
      psi[i2 + 1usize] = psi[j2 + 1usize]
      psi[j2] = tr
      psi[j2 + 1usize] = ti
    }
  }
}

pub fn sv_measure_z(psi: &mut [f64], n_qubits: u32, q: u32, u01: f64) -> bool {
  let ok_q: bool = n_qubits > 0u32 && n_qubits <= 24u32 && q < n_qubits
  let n_amps_raw: usize = if ok_q { 1usize << (n_qubits as usize) } else { 0usize }
  let valid: bool = ok_q && psi.len() >= n_amps_raw * 2usize
  let n_amps: usize = if valid { n_amps_raw } else { 0usize }
  let mask: usize = if valid { 1usize << (q as usize) } else { 0usize }
  let mut p0: f64 = 0.0
  let mut p1: f64 = 0.0
  for i in 0usize..n_amps {
    let i2: usize = i * 2usize
    let re: f64 = psi[i2]
    let im: f64 = psi[i2 + 1usize]
    let p: f64 = re * re + im * im
    if (i & mask) == 0usize {
      p0 = p0 + p
    } else {
      p1 = p1 + p
    }
  }
  let tot: f64 = p0 + p1
  let outcome: bool = (p1 > 0.0) && (p0 <= 0.0 || (tot > 0.0 && u01 >= (p0 / tot)))
  let p_keep: f64 = if outcome { p1 } else { p0 }
  let inv_norm: f64 = if p_keep > 0.0 { 1.0 / sqrt(p_keep) } else { 0.0 }
  for i in 0usize..n_amps {
    let i2: usize = i * 2usize
    let is_one: bool = (i & mask) != 0usize
    if is_one == outcome {
      psi[i2] = psi[i2] * inv_norm
      psi[i2 + 1usize] = psi[i2 + 1usize] * inv_norm
    } else {
      psi[i2] = 0.0
      psi[i2 + 1usize] = 0.0
    }
  }
  return outcome
}

pub fn sv_exp_zz(psi: &[f64], n_qubits: u32, q0: u32, q1: u32) -> f64 {
  let ok_q: bool = n_qubits > 0u32 && n_qubits <= 24u32 && q0 < n_qubits && q1 < n_qubits
  let n_amps_raw: usize = if ok_q { 1usize << (n_qubits as usize) } else { 0usize }
  let valid: bool = ok_q && psi.len() >= n_amps_raw * 2usize
  let n_amps: usize = if valid { n_amps_raw } else { 0usize }
  let m0: usize = if valid { 1usize << (q0 as usize) } else { 0usize }
  let m1: usize = if valid { 1usize << (q1 as usize) } else { 0usize }
  let mut acc: f64 = 0.0
  for i in 0usize..n_amps {
    let i2: usize = i * 2usize
    let re: f64 = psi[i2]
    let im: f64 = psi[i2 + 1usize]
    let p: f64 = re * re + im * im
    let b0: u32 = if (i & m0) != 0usize { 1u32 } else { 0u32 }
    let b1: u32 = if (i & m1) != 0usize { 1u32 } else { 0u32 }
    if b0 == b1 { acc = acc + p } else { acc = acc - p }
  }
  return acc
}

// ============================================================================
// Group 3: 2-Level Hierarchical Walker-Vose O(1) Shot Sampler (phase_wv_sampler_*)
//   wv_splitmix64, vose_build_slice, wv_build_from_psi, wv_draw, wv_draw_batch
//   Matches runtime/phase_quantum_rt.c Part 1C bit for bit (flat & 16-block hier).
// ============================================================================

pub fn wv_splitmix64(state: &mut [u64]) -> u64 {
  let s: u64 = wrapping_add(state[0], 0x9e3779b97f4a7c15u64)
  state[0] = s
  let mut z: u64 = s
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  return z ^ (z >> 31u64)
}

pub fn vose_build_slice(
  scaled: &mut [f64],
  thresh: &mut [f64],
  alias: &mut [u32],
  small_buf: &mut [u32],
  large_buf: &mut [u32],
  base: usize,
  n: usize
) {
  let mut ns: usize = 0usize
  let mut nl: usize = 0usize
  for i in 0usize..n {
    if scaled[base + i] < 1.0 {
      small_buf[base + ns] = i as u32
      ns = ns + 1usize
    } else {
      large_buf[base + nl] = i as u32
      nl = nl + 1usize
    }
  }
  while ns > 0usize && nl > 0usize {
    ns = ns - 1usize
    nl = nl - 1usize
    let s: usize = small_buf[base + ns] as usize
    let l: usize = large_buf[base + nl] as usize
    thresh[base + s] = scaled[base + s]
    alias[base + s] = l as u32
    let next_sc: f64 = (scaled[base + l] + scaled[base + s]) - 1.0
    scaled[base + l] = next_sc
    if next_sc < 1.0 {
      small_buf[base + ns] = l as u32
      ns = ns + 1usize
    } else {
      large_buf[base + nl] = l as u32
      nl = nl + 1usize
    }
  }
  while nl > 0usize {
    nl = nl - 1usize
    let l: usize = large_buf[base + nl] as usize
    thresh[base + l] = 1.0
    alias[base + l] = l as u32
  }
  while ns > 0usize {
    ns = ns - 1usize
    let s: usize = small_buf[base + ns] as usize
    thresh[base + s] = 1.0
    alias[base + s] = s as u32
  }
}

fn wv_is_finite(x: f64) -> bool {
  return (x == x) && ((x - x) == 0.0)
}

pub fn wv_build_from_psi(
  psi: &[f64],
  n_qubits: u32,
  top_thresh: &mut [f64],
  top_alias: &mut [u32],
  thresh: &mut [f64],
  alias: &mut [u32],
  scaled: &mut [f64],
  small_buf: &mut [u32],
  large_buf: &mut [u32]
) -> bool {
  let m: usize = 1usize << (n_qubits as usize)
  let blocks: usize = 16usize
  if m >= 4096usize && (m % blocks) == 0usize {
    let bl: usize = m / blocks
    let mut block_sums: [f64; 16] = [0.0; 16]
    for blk in 0usize..blocks {
      let base: usize = blk * bl
      let mut sum: f64 = 0.0
      for i in 0usize..bl {
        let idx: usize = (base + i) * 2usize
        let re: f64 = psi[idx]
        let im: f64 = psi[idx + 1usize]
        let p: f64 = re * re + im * im
        scaled[base + i] = p
        sum = sum + p
      }
      block_sums[blk] = sum
      if sum > 0.0 && wv_is_finite(sum) {
        let scale: f64 = (bl as f64) / sum
        if wv_is_finite(scale) {
          for i in 0usize..bl {
            scaled[base + i] = scaled[base + i] * scale
          }
        } else {
          for i in 0usize..bl {
            scaled[base + i] = (scaled[base + i] / sum) * (bl as f64)
          }
        }
        vose_build_slice(scaled, thresh, alias, small_buf, large_buf, base, bl)
      } else {
        for i in 0usize..bl {
          thresh[base + i] = 1.0
          alias[base + i] = i as u32
        }
      }
    }
    let mut total: f64 = 0.0
    for b in 0usize..blocks { total = total + block_sums[b] }
    let mut top_sc: [f64; 16] = [0.0; 16]
    let mut top_sm: [u32; 16] = [0u32; 16]
    let mut top_lg: [u32; 16] = [0u32; 16]
    if total > 0.0 && wv_is_finite(total) {
      let scale: f64 = (blocks as f64) / total
      for b in 0usize..blocks { top_sc[b] = block_sums[b] * scale }
      vose_build_slice(&mut top_sc, top_thresh, top_alias, &mut top_sm, &mut top_lg, 0usize, blocks)
    } else {
      for b in 0usize..blocks {
        top_thresh[b] = 1.0
        top_alias[b] = b as u32
      }
    }
    return true
  }

  let mut norm_sq: f64 = 0.0
  for i in 0usize..m {
    let idx: usize = i * 2usize
    let re: f64 = psi[idx]
    let im: f64 = psi[idx + 1usize]
    let p: f64 = re * re + im * im
    scaled[i] = p
    norm_sq = norm_sq + p
  }
  if norm_sq > 0.0 && wv_is_finite(norm_sq) {
    let scale: f64 = (m as f64) / norm_sq
    if wv_is_finite(scale) {
      for i in 0usize..m { scaled[i] = scaled[i] * scale }
    } else {
      for i in 0usize..m { scaled[i] = (scaled[i] / norm_sq) * (m as f64) }
    }
    vose_build_slice(scaled, thresh, alias, small_buf, large_buf, 0usize, m)
  } else {
    for i in 0usize..m {
      thresh[i] = 1.0
      alias[i] = i as u32
    }
  }
  return false
}

pub fn wv_draw(
  n_states: usize,
  use_hier: bool,
  block_len: usize,
  top_thresh: &[f64],
  top_alias: &[u32],
  thresh: &[f64],
  alias: &[u32],
  rng: &mut [u64]
) -> u64 {
  if n_states <= 1usize { return 0u64 }
  let inv_2p53: f64 = 1.11022302462515654042e-16
  if use_hier {
    let r1: u64 = wv_splitmix64(rng)
    let tb: usize = (r1 & 15u64) as usize
    let u_top: f64 = ((r1 >> 11u64) as f64) * inv_2p53
    let blk: usize = if u_top < top_thresh[tb] { tb } else { top_alias[tb] as usize }
    let r2: u64 = wv_splitmix64(rng)
    let idx: usize = (r2 & ((block_len - 1usize) as u64)) as usize
    let r3: u64 = wv_splitmix64(rng)
    let u_loc: f64 = ((r3 >> 11u64) as f64) * inv_2p53
    let base: usize = blk * block_len
    let off: usize = base + idx
    let local: usize = if u_loc < thresh[off] { idx } else { alias[off] as usize }
    return (base + local) as u64
  }
  let r1: u64 = wv_splitmix64(rng)
  let idx: usize = (r1 & ((n_states - 1usize) as u64)) as usize
  let r2: u64 = wv_splitmix64(rng)
  let u: f64 = ((r2 >> 11u64) as f64) * inv_2p53
  return if u < thresh[idx] { idx as u64 } else { alias[idx] as u64 }
}

pub fn wv_draw_batch(
  n_states: usize,
  use_hier: bool,
  block_len: usize,
  top_thresh: &[f64],
  top_alias: &[u32],
  thresh: &[f64],
  alias: &[u32],
  n_shots: usize,
  rng: &mut [u64],
  out_shots: &mut [u32]
) {
  for i in 0usize..n_shots {
    out_shots[i] = wv_draw(n_states, use_hier, block_len, top_thresh, top_alias, thresh, alias, rng) as u32
  }
}

// ============================================================================
// Group 4: Column-Major (Stim-Style) Bit-Packed Clifford Stabilizer Tableau
//   cliff_reset, cliff_h, cliff_s, cliff_sdg, cliff_x, cliff_y, cliff_z,
//   cliff_cnot, cliff_cz, cliff_swap,
//   cliff_expect_z, cliff_measure_z_forced, cliff_measure_z,
//   cliff_reset_z, cliff_sample_syndrome
//   Matches runtime/phase_quantum_rt.c Part 2 bit for bit (zero unsafe).
// ============================================================================

fn cliff_get_bit(buf: &[u64], base: usize, row: usize) -> bool {
  return ((buf[base + (row >> 6usize)] >> ((row & 63usize) as u64)) & 1u64) != 0u64
}

fn cliff_set_bit(buf: &mut [u64], base: usize, row: usize, val: bool) {
  let w: usize = base + (row >> 6usize)
  let m: u64 = 1u64 << ((row & 63usize) as u64)
  if val {
    buf[w] = buf[w] | m
  } else {
    buf[w] = buf[w] & (0xFFFFFFFFFFFFFFFFu64 ^ m)
  }
}

fn cliff_ctz64(v_in: u64) -> usize {
  let mut v: u64 = v_in
  let mut n: usize = 0usize
  if (v & 0xFFFFFFFFu64) == 0u64 { n = n + 32usize; v = v >> 32u64 }
  if (v & 0xFFFFu64) == 0u64 { n = n + 16usize; v = v >> 16u64 }
  if (v & 0xFFu64) == 0u64 { n = n + 8usize; v = v >> 8u64 }
  if (v & 0xFu64) == 0u64 { n = n + 4usize; v = v >> 4u64 }
  if (v & 0x3u64) == 0u64 { n = n + 2usize; v = v >> 2u64 }
  if (v & 0x1u64) == 0u64 { n = n + 1usize }
  return n
}

fn cliff_pauli_g(x1: bool, z1: bool, x2: bool, z2: bool) -> i32 {
  if !x1 && !z1 { return 0i32 }
  let ix2: i32 = if x2 { 1i32 } else { 0i32 }
  let iz2: i32 = if z2 { 1i32 } else { 0i32 }
  if x1 && z1 { return iz2 - ix2 }
  if x1 { return iz2 * (2i32 * ix2 - 1i32) }
  return ix2 * (1i32 - 2i32 * iz2)
}

pub fn cliff_reset(x_slab: &mut [u64], z_slab: &mut [u64], r: &mut [u64], n: usize, words: usize) {
  let total: usize = n * words
  for i in 0usize..total {
    x_slab[i] = 0u64
    z_slab[i] = 0u64
  }
  for w in 0usize..words { r[w] = 0u64 }
  for i in 0usize..n {
    cliff_set_bit(x_slab, i * words, i, true)
    cliff_set_bit(z_slab, i * words, n + i, true)
  }
}

pub fn cliff_h(x_slab: &mut [u64], z_slab: &mut [u64], r: &mut [u64], words: usize, q: usize) {
  let base: usize = q * words
  for w in 0usize..words {
    let xv: u64 = x_slab[base + w]
    let zv: u64 = z_slab[base + w]
    r[w] = r[w] ^ (xv & zv)
    x_slab[base + w] = zv
    z_slab[base + w] = xv
  }
}

pub fn cliff_s(x_slab: &[u64], z_slab: &mut [u64], r: &mut [u64], words: usize, q: usize) {
  let base: usize = q * words
  for w in 0usize..words {
    let xv: u64 = x_slab[base + w]
    let zv: u64 = z_slab[base + w]
    r[w] = r[w] ^ (xv & zv)
    z_slab[base + w] = zv ^ xv
  }
}

pub fn cliff_sdg(x_slab: &[u64], z_slab: &mut [u64], r: &mut [u64], words: usize, q: usize) {
  let base: usize = q * words
  for w in 0usize..words {
    let xv: u64 = x_slab[base + w]
    let zv: u64 = z_slab[base + w]
    r[w] = r[w] ^ (xv & (0xFFFFFFFFFFFFFFFFu64 ^ zv))
    z_slab[base + w] = zv ^ xv
  }
}

pub fn cliff_x(z_slab: &[u64], r: &mut [u64], words: usize, q: usize) {
  let base: usize = q * words
  for w in 0usize..words {
    r[w] = r[w] ^ z_slab[base + w]
  }
}

pub fn cliff_z(x_slab: &[u64], r: &mut [u64], words: usize, q: usize) {
  let base: usize = q * words
  for w in 0usize..words {
    r[w] = r[w] ^ x_slab[base + w]
  }
}

pub fn cliff_y(x_slab: &[u64], z_slab: &[u64], r: &mut [u64], words: usize, q: usize) {
  let base: usize = q * words
  for w in 0usize..words {
    r[w] = r[w] ^ x_slab[base + w] ^ z_slab[base + w]
  }
}

pub fn cliff_cnot(x_slab: &mut [u64], z_slab: &mut [u64], r: &mut [u64], words: usize, ctrl: usize, targ: usize) {
  if ctrl == targ { return }
  let bc: usize = ctrl * words
  let bt: usize = targ * words
  for w in 0usize..words {
    let xcv: u64 = x_slab[bc + w]
    let zcv: u64 = z_slab[bc + w]
    let xtv: u64 = x_slab[bt + w]
    let ztv: u64 = z_slab[bt + w]
    r[w] = r[w] ^ (xcv & ztv & (xtv ^ zcv ^ 0xFFFFFFFFFFFFFFFFu64))
    x_slab[bt + w] = xtv ^ xcv
    z_slab[bc + w] = zcv ^ ztv
  }
}

pub fn cliff_cz(x_slab: &[u64], z_slab: &mut [u64], r: &mut [u64], words: usize, a: usize, b: usize) {
  if a == b { return }
  let ba: usize = a * words
  let bb: usize = b * words
  for w in 0usize..words {
    let xav: u64 = x_slab[ba + w]
    let xbv: u64 = x_slab[bb + w]
    let zav: u64 = z_slab[ba + w]
    let zbv: u64 = z_slab[bb + w]
    r[w] = r[w] ^ (xav & xbv & (zav ^ zbv))
    z_slab[ba + w] = zav ^ xbv
    z_slab[bb + w] = zbv ^ xav
  }
}

pub fn cliff_swap(x_slab: &mut [u64], z_slab: &mut [u64], words: usize, a: usize, b: usize) {
  if a == b { return }
  let ba: usize = a * words
  let bb: usize = b * words
  for w in 0usize..words {
    let tx: u64 = x_slab[ba + w]
    x_slab[ba + w] = x_slab[bb + w]
    x_slab[bb + w] = tx
    let tz: u64 = z_slab[ba + w]
    z_slab[ba + w] = z_slab[bb + w]
    z_slab[bb + w] = tz
  }
}

fn cliff_find_anticommuting(x_slab: &[u64], n: usize, words: usize, a: usize) -> usize {
  let base: usize = a * words
  let w_start: usize = n >> 6usize
  let bit_start: usize = n & 63usize
  let two_n: usize = 2usize * n
  for w in w_start..words {
    let mut word: u64 = x_slab[base + w]
    if w == w_start && bit_start > 0usize {
      let lo_mask: u64 = (1u64 << (bit_start as u64)) - 1u64
      word = word & (0xFFFFFFFFFFFFFFFFu64 ^ lo_mask)
    }
    if word != 0u64 {
      let p: usize = (w << 6usize) + cliff_ctz64(word)
      if p < two_n { return p }
    }
  }
  return two_n
}

fn cliff_deterministic_z(
  x_slab: &[u64],
  z_slab: &[u64],
  r: &[u64],
  n: usize,
  words: usize,
  a: usize,
  destabs: &mut [u32]
) -> bool {
  let base: usize = a * words
  let max_w: usize = (n + 63usize) >> 6usize
  let mut d_count: usize = 0usize
  for w in 0usize..max_w {
    let mut word: u64 = x_slab[base + w]
    if (w + 1usize) * 64usize > n {
      let rem: usize = n - w * 64usize
      if rem < 64usize {
        word = word & ((1u64 << (rem as u64)) - 1u64)
      }
    }
    while word != 0u64 {
      let tz: usize = cliff_ctz64(word)
      destabs[d_count] = ((w << 6usize) + tz) as u32
      d_count = d_count + 1usize
      word = word & (word - 1u64)
    }
  }
  if d_count == 0usize { return false }
  if d_count == 1usize {
    return cliff_get_bit(r, 0usize, n + (destabs[0] as usize))
  }
  let mut phase_mod4: i32 = 0i32
  for idx in 0usize..d_count {
    let s: usize = n + (destabs[idx] as usize)
    if cliff_get_bit(r, 0usize, s) {
      phase_mod4 = phase_mod4 + 2i32
    }
  }
  for q in 0usize..n {
    let bq: usize = q * words
    let mut acc_x: bool = false
    let mut acc_z: bool = false
    for idx in 0usize..d_count {
      let s: usize = n + (destabs[idx] as usize)
      let x1: bool = cliff_get_bit(x_slab, bq, s)
      let z1: bool = cliff_get_bit(z_slab, bq, s)
      if x1 || z1 {
        phase_mod4 = phase_mod4 + cliff_pauli_g(x1, z1, acc_x, acc_z)
        acc_x = acc_x != x1
        acc_z = acc_z != z1
      }
    }
  }
  let rem: i32 = ((phase_mod4 % 4i32) + 4i32) % 4i32
  return rem == 2i32
}

pub fn cliff_expect_z(
  x_slab: &[u64],
  z_slab: &[u64],
  r: &[u64],
  n: usize,
  words: usize,
  q: usize,
  destabs: &mut [u32]
) -> i32 {
  if cliff_find_anticommuting(x_slab, n, words, q) < 2usize * n {
    return 0i32
  }
  return if cliff_deterministic_z(x_slab, z_slab, r, n, words, q, destabs) { -1i32 } else { 1i32 }
}

pub fn cliff_measure_z_forced(
  x_slab: &mut [u64],
  z_slab: &mut [u64],
  r: &mut [u64],
  n: usize,
  words: usize,
  q_idx: usize,
  forced_random_bit: bool,
  mask: &mut [u64],
  c0: &mut [u64],
  c1: &mut [u64],
  destabs: &mut [u32],
  out_is_det: &mut [bool]
) -> bool {
  let p: usize = cliff_find_anticommuting(x_slab, n, words, q_idx)
  if p >= 2usize * n {
    out_is_det[0] = true
    return cliff_deterministic_z(x_slab, z_slab, r, n, words, q_idx, destabs)
  }

  let bqi: usize = q_idx * words
  for w in 0usize..words {
    mask[w] = x_slab[bqi + w]
    c0[w] = 0u64
    c1[w] = 0u64
  }
  cliff_set_bit(mask, 0usize, p, false)
  cliff_set_bit(mask, 0usize, p - n, false)

  let r_p: bool = cliff_get_bit(r, 0usize, p)
  let ones: u64 = 0xFFFFFFFFFFFFFFFFu64
  for q in 0usize..n {
    let bq: usize = q * words
    let xp: bool = cliff_get_bit(x_slab, bq, p)
    let zp: bool = cliff_get_bit(z_slab, bq, p)
    if xp || zp {
      for w in 0usize..words {
        let m: u64 = mask[w]
        if m != 0u64 {
          let x2: u64 = x_slab[bq + w]
          let z2: u64 = z_slab[bq + w]
          let mut pos: u64 = 0u64
          let mut neg: u64 = 0u64
          if xp && zp {
            pos = z2 & (ones ^ x2)
            neg = x2 & (ones ^ z2)
          } else if xp {
            pos = z2 & x2
            neg = z2 & (ones ^ x2)
          } else {
            pos = x2 & (ones ^ z2)
            neg = x2 & z2
          }
          let pm: u64 = pos & m
          let nm: u64 = neg & m
          c1[w] = c1[w] ^ ((c0[w] & pm) | ((ones ^ c0[w]) & nm))
          c0[w] = c0[w] ^ (pm | nm)
          if xp { x_slab[bq + w] = x2 ^ m }
          if zp { z_slab[bq + w] = z2 ^ m }
        }
      }
    }
  }

  for w in 0usize..words {
    let m: u64 = mask[w]
    if m != 0u64 {
      let rp_m: u64 = if r_p { m } else { 0u64 }
      r[w] = r[w] ^ ((c1[w] & m) ^ rp_m)
    }
  }

  let d_row: usize = p - n
  for q in 0usize..n {
    let bq: usize = q * words
    let xp: bool = cliff_get_bit(x_slab, bq, p)
    let zp: bool = cliff_get_bit(z_slab, bq, p)
    cliff_set_bit(x_slab, bq, d_row, xp)
    cliff_set_bit(z_slab, bq, d_row, zp)
    cliff_set_bit(x_slab, bq, p, false)
    cliff_set_bit(z_slab, bq, p, q == q_idx)
  }
  cliff_set_bit(r, 0usize, d_row, r_p)
  cliff_set_bit(r, 0usize, p, forced_random_bit)
  out_is_det[0] = false
  return forced_random_bit
}

pub fn cliff_measure_z(
  x_slab: &mut [u64],
  z_slab: &mut [u64],
  r: &mut [u64],
  n: usize,
  words: usize,
  q: usize,
  rng: &mut [u64],
  mask: &mut [u64],
  c0: &mut [u64],
  c1: &mut [u64],
  destabs: &mut [u32],
  out_is_det: &mut [bool]
) -> bool {
  let bit: bool = (wv_splitmix64(rng) & 1u64) != 0u64
  return cliff_measure_z_forced(x_slab, z_slab, r, n, words, q, bit, mask, c0, c1, destabs, out_is_det)
}

pub fn cliff_reset_z(
  x_slab: &mut [u64],
  z_slab: &mut [u64],
  r: &mut [u64],
  n: usize,
  words: usize,
  q: usize,
  rng: &mut [u64],
  mask: &mut [u64],
  c0: &mut [u64],
  c1: &mut [u64],
  destabs: &mut [u32],
  out_is_det: &mut [bool]
) {
  if cliff_measure_z(x_slab, z_slab, r, n, words, q, rng, mask, c0, c1, destabs, out_is_det) {
    cliff_x(z_slab, r, words, q)
  }
}

pub fn cliff_sample_syndrome(
  x_slab: &mut [u64],
  z_slab: &mut [u64],
  r: &mut [u64],
  n: usize,
  words: usize,
  ancillas: &[u32],
  num_ancillas: usize,
  rng: &mut [u64],
  out_bits: &mut [u8],
  reset_ancillas: bool,
  mask: &mut [u64],
  c0: &mut [u64],
  c1: &mut [u64],
  destabs: &mut [u32],
  out_is_det: &mut [bool]
) -> usize {
  let mut ones: usize = 0usize
  for i in 0usize..num_ancillas {
    let q: usize = ancillas[i] as usize
    let bit: bool = cliff_measure_z(x_slab, z_slab, r, n, words, q, rng, mask, c0, c1, destabs, out_is_det)
    out_bits[i] = if bit { 1u8 } else { 0u8 }
    if bit {
      ones = ones + 1usize
      if reset_ancillas {
        cliff_x(z_slab, r, words, q)
      }
    }
  }
  return ones
}

// ============================================================================
// Group 5: Dense Statevector V4 Fused-Permutation Engine (phase_qreg_v4_fused_perm)
//   qreg_v4_mat2_mul, qreg_v4_fuse_ry_rz_rx, qreg_v4_fused_perm
//   Matches runtime/phase_quantum_rt.c Part 1 bit for bit (zero unsafe).
// ============================================================================

fn qreg_v4_mat2_mul(a: &[f64], b: &[f64], out: &mut [f64]) {
  let a00r: f64 = a[0]; let a00i: f64 = a[1]
  let a01r: f64 = a[2]; let a01i: f64 = a[3]
  let a10r: f64 = a[4]; let a10i: f64 = a[5]
  let a11r: f64 = a[6]; let a11i: f64 = a[7]
  let b00r: f64 = b[0]; let b00i: f64 = b[1]
  let b01r: f64 = b[2]; let b01i: f64 = b[3]
  let b10r: f64 = b[4]; let b10i: f64 = b[5]
  let b11r: f64 = b[6]; let b11i: f64 = b[7]
  out[0] = (a00r * b00r - a00i * b00i) + (a01r * b10r - a01i * b10i)
  out[1] = (a00r * b00i + a00i * b00r) + (a01r * b10i + a01i * b10r)
  out[2] = (a00r * b01r - a00i * b01i) + (a01r * b11r - a01i * b11i)
  out[3] = (a00r * b01i + a00i * b01r) + (a01r * b11i + a01i * b11r)
  out[4] = (a10r * b00r - a10i * b00i) + (a11r * b10r - a11i * b10i)
  out[5] = (a10r * b00i + a10i * b00r) + (a11r * b10i + a11i * b10r)
  out[6] = (a10r * b01r - a10i * b01i) + (a11r * b11r - a11i * b11i)
  out[7] = (a10r * b01i + a10i * b01r) + (a11r * b11i + a11i * b11r)
}

pub fn qreg_v4_fuse_ry_rz_rx(ty: f64, tz: f64, tx: f64, prepend_h: bool, out: &mut [f64]) {
  let cy: f64 = cos(0.5 * ty); let sy: f64 = sin(0.5 * ty)
  let cz: f64 = cos(0.5 * tz); let sz: f64 = sin(0.5 * tz)
  let cx: f64 = cos(0.5 * tx); let sx: f64 = sin(0.5 * tx)
  let mut m: [f64; 8] = [cy, 0.0, -sy, 0.0, sy, 0.0, cy, 0.0]
  let mut tmp: [f64; 8] = [0.0; 8]
  if prepend_h {
    let s: f64 = 0.70710678118654752440
    let hm: [f64; 8] = [s, 0.0, s, 0.0, s, 0.0, -s, 0.0]
    qreg_v4_mat2_mul(&m, &hm, &mut tmp)
    for k in 0usize..8usize { m[k] = tmp[k] }
  }
  let rz: [f64; 8] = [cz, -sz, 0.0, 0.0, 0.0, 0.0, cz, sz]
  qreg_v4_mat2_mul(&rz, &m, &mut tmp)
  for k in 0usize..8usize { m[k] = tmp[k] }
  let rx: [f64; 8] = [cx, 0.0, 0.0, -sx, 0.0, -sx, cx, 0.0]
  qreg_v4_mat2_mul(&rx, &m, out)
}

// Safe 4-arg Phase API (no tmp scratch buffer needed; unlike the 6-arg C API where
// n_qubits > 11 && tmp == NULL is a no-op, this executes for all 1..=24 qubits).
pub fn qreg_v4_fused_perm(psi: &mut [f64], n_qubits: u32, layers: u32, angles: &[f64]) {
  if n_qubits == 0u32 || n_qubits > 24u32 { return }
  let nq: usize = n_qubits as usize
  let n_amps: usize = 1usize << nq
  if psi.len() < n_amps * 2usize { return }
  if layers == 0u32 {
    for q in 0u32..n_qubits {
      sv_apply_h(psi, n_qubits, q)
    }
    return
  }
  let need_angles: usize = (layers as usize) * nq * 3usize
  if angles.len() < need_angles { return }
  let mut u: [f64; 8] = [0.0; 8]
  let mut aidx: usize = 0usize
  for l in 0u32..layers {
    let prepend_h: bool = l == 0u32
    for q in 0u32..n_qubits {
      let ty: f64 = angles[aidx]
      let tz: f64 = angles[aidx + 1usize]
      let tx: f64 = angles[aidx + 2usize]
      aidx = aidx + 3usize
      qreg_v4_fuse_ry_rz_rx(ty, tz, tx, prepend_h, &mut u)
      sv_apply_u2(psi, n_qubits, q, u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7])
    }
    if nq >= 2usize {
      let mut cq: u32 = 0u32
      while cq + 1u32 < n_qubits {
        sv_apply_cnot(psi, n_qubits, cq, cq + 1u32)
        cq = cq + 1u32
      }
    }
  }
}

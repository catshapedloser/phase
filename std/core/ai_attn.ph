// std/core/ai_attn.ph
// Pure safe Phase replacements for runtime/phase_ai_attn_simd.{c,h} + test (-1,551L C).
// Kernels: fused RMSNorm, Rotary Position Embedding (RoPE), 1-pass online-softmax SDPA.
// 0 unsafe, 0 extern "C".

fn ai_sqrt_f32(x: f32) -> f32 {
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

fn ai_exp_f32(x: f32) -> f32 {
  let mut xc: f32 = x
  if xc < -80.0f32 { return 0.0f32 }
  if xc > 80.0f32 { xc = 80.0f32 }
  // Range reduction: e^x = 2^k * e^r, where r in [-ln2/2, ln2/2]
  let inv_ln2: f32 = 1.4426950408889634f32
  let ln2: f32 = 0.6931471805599453f32
  let kf: f32 = xc * inv_ln2
  let mut k: i64 = kf as i64
  if kf < 0.0f32 && (k as f32) > kf { k = k - 1 }
  let r: f32 = xc - (k as f32) * ln2
  let r2: f32 = r * r
  let r3: f32 = r2 * r
  let r4: f32 = r3 * r
  let r5: f32 = r4 * r
  let poly: f32 = 1.0f32 + r + r2 * 0.5f32 + r3 * 0.16666667f32 + r4 * 0.041666668f32 + r5 * 0.008333334f32
  let mut pow2: f32 = 1.0f32
  if k >= 0 {
    let mut i: i64 = 0
    while i < k {
      pow2 = pow2 * 2.0f32
      i = i + 1
    }
  } else {
    let mut i: i64 = 0
    while i > k {
      pow2 = pow2 * 0.5f32
      i = i - 1
    }
  }
  poly * pow2
}

// Kernel 1: Fused RMSNorm
// out[b * dim + i] = (x[b * dim + i] / sqrt(mean(x[b, :]^2) + eps)) * weight[i]
fn ai_rmsnorm_f32(
  x: &[f32],
  weight: &[f32],
  out: &mut [f32],
  batch_size: usize,
  dim: usize,
  eps: f32
) {
  if dim == 0usize { return }
  let eps_safe: f32 = if eps < 1e-12f32 { 1e-12f32 } else { eps }
  let mut b: usize = 0usize
  while b < batch_size {
    let base: usize = b * dim
    let mut ss: f32 = 0.0f32
    let mut i: usize = 0usize
    while i < dim && base + i < x.len {
      let v: f32 = x[base + i]
      ss = ss + v * v
      i = i + 1usize
    }
    let mean_sq: f32 = ss / (dim as f32)
    let inv_rms: f32 = 1.0f32 / ai_sqrt_f32(mean_sq + eps_safe)
    let mut j: usize = 0usize
    while j < dim && base + j < x.len && base + j < out.len && j < weight.len {
      out[base + j] = (x[base + j] * inv_rms) * weight[j]
      j = j + 1usize
    }
    b = b + 1usize
  }
}

// Kernel 2: Rotary Position Embedding (RoPE)
// x, out: [seq_len, num_heads, head_dim]; cos_table, sin_table: [seq_len, head_dim / 2]
fn ai_rope_f32(
  x: &[f32],
  cos_table: &[f32],
  sin_table: &[f32],
  out: &mut [f32],
  seq_len: usize,
  num_heads: usize,
  head_dim: usize
) {
  let half: usize = head_dim / 2usize
  let mut pos: usize = 0usize
  while pos < seq_len {
    let cs_base: usize = pos * half
    let mut h: usize = 0usize
    while h < num_heads {
      let base: usize = (pos * num_heads + h) * head_dim
      let mut p: usize = 0usize
      while p < half {
        let ie: usize = base + p * 2usize
        let io: usize = ie + 1usize
        let ic: usize = cs_base + p
        if io < x.len && io < out.len && ic < cos_table.len && ic < sin_table.len {
          let xe: f32 = x[ie]
          let xo: f32 = x[io]
          let c: f32 = cos_table[ic]
          let s: f32 = sin_table[ic]
          out[ie] = xe * c - xo * s
          out[io] = xe * s + xo * c
        }
        p = p + 1usize
      }
      if (head_dim & 1usize) == 1usize {
        let last: usize = base + head_dim - 1usize
        if last < x.len && last < out.len {
          out[last] = x[last]
        }
      }
      h = h + 1usize
    }
    pos = pos + 1usize
  }
}

// Kernel 3: Zero-Alloc Online-Softmax Scaled Dot-Product Attention (SDPA)
// q, k, v, out: [num_heads, seq_len, head_dim]
fn ai_sdpa_f32(
  q: &[f32],
  k: &[f32],
  v: &[f32],
  out: &mut [f32],
  num_heads: usize,
  seq_len: usize,
  head_dim: usize
) {
  if head_dim == 0usize || seq_len == 0usize { return }
  let scale: f32 = 1.0f32 / ai_sqrt_f32(head_dim as f32)
  let mut h: usize = 0usize
  while h < num_heads {
    let hbase: usize = h * seq_len * head_dim
    let mut qi: usize = 0usize
    while qi < seq_len {
      let qbase: usize = hbase + qi * head_dim
      let mut m: f32 = -1e30f32
      let mut l: f32 = 0.0f32
      let mut d0: usize = 0usize
      while d0 < head_dim && qbase + d0 < out.len {
        out[qbase + d0] = 0.0f32
        d0 = d0 + 1usize
      }
      let mut ki: usize = 0usize
      while ki < seq_len {
        let kbase: usize = hbase + ki * head_dim
        let mut dot: f32 = 0.0f32
        let mut d: usize = 0usize
        while d < head_dim && qbase + d < q.len && kbase + d < k.len {
          dot = dot + q[qbase + d] * k[kbase + d]
          d = d + 1usize
        }
        let score: f32 = dot * scale
        let new_m: f32 = if score > m { score } else { m }
        let alpha: f32 = if ki == 0usize { 0.0f32 } else { ai_exp_f32(m - new_m) }
        let beta: f32 = ai_exp_f32(score - new_m)
        l = l * alpha + beta
        let mut dv: usize = 0usize
        while dv < head_dim && qbase + dv < out.len && kbase + dv < v.len {
          out[qbase + dv] = out[qbase + dv] * alpha + beta * v[kbase + dv]
          dv = dv + 1usize
        }
        m = new_m
        ki = ki + 1usize
      }
      if l > 0.0f32 {
        let inv_l: f32 = 1.0f32 / l
        let mut dn: usize = 0usize
        while dn < head_dim && qbase + dn < out.len {
          out[qbase + dn] = out[qbase + dn] * inv_l
          dn = dn + 1usize
        }
      }
      qi = qi + 1usize
    }
    h = h + 1usize
  }
}

fn main() -> i64 {
  region r {
    let mut passed: i64 = 0
    // Test 1: RMSNorm on [3.0, 4.0] -> mean_sq = 12.5, rms = sqrt(12.5) ~ 3.535534
    let x = alloc<f32>(2usize) in r
    let w = alloc<f32>(2usize) in r
    let out = alloc<f32>(2usize) in r
    x[0usize] = 3.0f32; x[1usize] = 4.0f32
    w[0usize] = 1.0f32; w[1usize] = 1.0f32
    ai_rmsnorm_f32(x, w, out, 1usize, 2usize, 1e-6f32)
    if out[0usize] > 0.848f32 && out[0usize] < 0.849f32 && out[1usize] > 1.131f32 && out[1usize] < 1.132f32 {
      passed = passed + 1
    }

    // Test 2: RoPE 90-degree rotation (cos=0, sin=1) + odd tail passthrough
    let rx = alloc<f32>(3usize) in r
    let rc = alloc<f32>(1usize) in r
    let rs = alloc<f32>(1usize) in r
    let ro = alloc<f32>(3usize) in r
    rx[0usize] = 1.0f32; rx[1usize] = 2.0f32; rx[2usize] = 9.0f32
    rc[0usize] = 0.0f32; rs[0usize] = 1.0f32
    ai_rope_f32(rx, rc, rs, ro, 1usize, 1usize, 3usize)
    if ro[0usize] == -2.0f32 && ro[1usize] == 1.0f32 && ro[2usize] == 9.0f32 {
      passed = passed + 1
    }

    // Test 3: SDPA with uniform zero Q/K -> exact mean of V rows ([1, 3] and [5, 7] => [3, 5])
    let q = alloc<f32>(4usize) in r
    let k = alloc<f32>(4usize) in r
    let v = alloc<f32>(4usize) in r
    let ao = alloc<f32>(4usize) in r
    for i in 0usize..4usize { q[i] = 0.0f32; k[i] = 0.0f32; ao[i] = 0.0f32 }
    v[0usize] = 1.0f32; v[1usize] = 3.0f32; v[2usize] = 5.0f32; v[3usize] = 7.0f32
    ai_sdpa_f32(q, k, v, ao, 1usize, 2usize, 2usize)
    if ao[0usize] > 2.999f32 && ao[0usize] < 3.001f32 && ao[1usize] > 4.999f32 && ao[1usize] < 5.001f32 {
      passed = passed + 1
    }

    if passed == 3 {
      println("ai_attn PASS 3/3")
      0
    } else {
      println("ai_attn FAIL")
      1
    }
  }
}

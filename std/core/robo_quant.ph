// std/core/robo_quant.ph
// Pure safe Phase replacements for runtime/phase_robo_quant_simd.{c,h} + test (-1,855L C).
// Kernels: 6-DOF DH forward kinematics, 1-qubit unitary gate, 2D 5-point FTCS heat diffusion.
// 0 unsafe, 0 extern "C".

fn rq_dh_ca(j: usize) -> f32 {
  if j == 0usize || j == 3usize || j == 4usize { return 0.0f32 }
  1.0f32
}

fn rq_dh_sa(j: usize) -> f32 {
  if j == 0usize || j == 3usize { return 1.0f32 }
  if j == 4usize { return -1.0f32 }
  0.0f32
}

// Kernel 1: 6-DOF Robotics Forward Kinematics (Standard DH chain, SoA sin/cos buffers).
fn robo_fk6_batch(
  s_all: &[f32], c_all: &[f32],
  a: &[f32], d: &[f32],
  ex: &mut [f32], ey: &mut [f32], ez: &mut [f32],
  zx: &mut [f32], zy: &mut [f32], zz: &mut [f32],
  n: usize
) {
  if a.len < 6usize || d.len < 6usize || s_all.len < n * 6usize || c_all.len < n * 6usize { return }
  let mut i: usize = 0usize
  while i < n && i < ex.len && i < ey.len && i < ez.len && i < zx.len && i < zy.len && i < zz.len {
    let mut r00: f32 = 1.0f32; let mut r01: f32 = 0.0f32; let mut r02: f32 = 0.0f32; let mut p0: f32 = 0.0f32
    let mut r10: f32 = 0.0f32; let mut r11: f32 = 1.0f32; let mut r12: f32 = 0.0f32; let mut p1: f32 = 0.0f32
    let mut r20: f32 = 0.0f32; let mut r21: f32 = 0.0f32; let mut r22: f32 = 1.0f32; let mut p2: f32 = 0.0f32
    let mut j: usize = 0usize
    while j < 6usize {
      let idx: usize = j * n + i
      let sj: f32 = s_all[idx]; let cj: f32 = c_all[idx]
      let aj: f32 = a[j]; let dj: f32 = d[j]
      let caj: f32 = rq_dh_ca(j); let saj: f32 = rq_dh_sa(j)
      let t00: f32 = cj; let t01: f32 = -sj * caj; let t02: f32 = sj * saj; let t03: f32 = aj * cj
      let t10: f32 = sj; let t11: f32 = cj * caj; let t12: f32 = -cj * saj; let t13: f32 = aj * sj
      let t21: f32 = saj; let t22: f32 = caj; let t23: f32 = dj
      let np0: f32 = p0 + r00 * t03 + r01 * t13 + r02 * t23
      let np1: f32 = p1 + r10 * t03 + r11 * t13 + r12 * t23
      let np2: f32 = p2 + r20 * t03 + r21 * t13 + r22 * t23
      let nr00: f32 = r00 * t00 + r01 * t10
      let nr01: f32 = r00 * t01 + r01 * t11 + r02 * t21
      let nr02: f32 = r00 * t02 + r01 * t12 + r02 * t22
      let nr10: f32 = r10 * t00 + r11 * t10
      let nr11: f32 = r10 * t01 + r11 * t11 + r12 * t21
      let nr12: f32 = r10 * t02 + r11 * t12 + r12 * t22
      let nr20: f32 = r20 * t00 + r21 * t10
      let nr21: f32 = r20 * t01 + r21 * t11 + r22 * t21
      let nr22: f32 = r20 * t02 + r21 * t12 + r22 * t22
      r00 = nr00; r01 = nr01; r02 = nr02; p0 = np0
      r10 = nr10; r11 = nr11; r12 = nr12; p1 = np1
      r20 = nr20; r21 = nr21; r22 = nr22; p2 = np2
      j = j + 1usize
    }
    ex[i] = p0; ey[i] = p1; ez[i] = p2
    zx[i] = r02; zy[i] = r12; zz[i] = r22
    i = i + 1usize
  }
}

// Kernel 2: Quantum statevector 1-qubit general 2x2 unitary gate (in-place, f64).
fn quant_u2_f64(
  re: &mut [f64], im: &mut [f64],
  num_qubits: usize, target_q: usize,
  u00_r: f64, u00_i: f64, u01_r: f64, u01_i: f64,
  u10_r: f64, u10_i: f64, u11_r: f64, u11_i: f64
) {
  if num_qubits == 0usize || target_q >= num_qubits || num_qubits >= 62usize { return }
  let n: usize = 1usize << num_qubits
  let stride: usize = 1usize << target_q
  let step: usize = stride << 1usize
  if re.len < n || im.len < n { return }
  let mut base: usize = 0usize
  while base < n {
    let mut k: usize = 0usize
    while k < stride {
      let i0: usize = base + k
      let i1: usize = i0 + stride
      let ar: f64 = re[i0]; let ai: f64 = im[i0]
      let br: f64 = re[i1]; let bi: f64 = im[i1]
      re[i0] = (u00_r * ar - u00_i * ai) + (u01_r * br - u01_i * bi)
      im[i0] = (u00_r * ai + u00_i * ar) + (u01_r * bi + u01_i * br)
      re[i1] = (u10_r * ar - u10_i * ai) + (u11_r * br - u11_i * bi)
      im[i1] = (u10_r * ai + u10_i * ar) + (u11_r * bi + u11_i * br)
      k = k + 1usize
    }
    base = base + step
  }
}

// Kernel 3: 2D 5-point FTCS heat-diffusion stencil.
fn sci_stencil2d_f32(u: &[f32], out: &mut [f32], width: usize, height: usize, alpha: f32) {
  if width == 0usize || height == 0usize || u.len < width * height || out.len < width * height { return }
  let mut y: usize = 0usize
  while y < height {
    let row: usize = y * width
    let mut x: usize = 0usize
    while x < width {
      if x == 0usize || y == 0usize || x + 1usize == width || y + 1usize == height {
        out[row + x] = u[row + x]
      } else {
        let c: f32 = u[row + x]
        let lap: f32 = u[row + x - 1usize] + u[row + x + 1usize] + u[row - width + x] + u[row + width + x] - 4.0f32 * c
        out[row + x] = c + alpha * lap
      }
      x = x + 1usize
    }
    y = y + 1usize
  }
}

fn main() -> i32 {
  region r {
    let mut pass: i32 = 0i32
    // Test 1: 6-DOF zero angles with d[0]=1.0, a[1]=2.0 -> ez=1.0, ex=2.0
    let mut sa = alloc<f32>(6usize) in r; let mut ca = alloc<f32>(6usize) in r
    let mut a = alloc<f32>(6usize) in r; let mut d = alloc<f32>(6usize) in r
    let mut j: usize = 0usize
    while j < 6usize { sa[j] = 0.0f32; ca[j] = 1.0f32; a[j] = 0.0f32; d[j] = 0.0f32; j = j + 1usize }
    d[0usize] = 1.0f32; a[1usize] = 2.0f32
    let mut ex = alloc<f32>(1usize) in r; let mut ey = alloc<f32>(1usize) in r; let mut ez = alloc<f32>(1usize) in r
    let mut zx = alloc<f32>(1usize) in r; let mut zy = alloc<f32>(1usize) in r; let mut zz = alloc<f32>(1usize) in r
    robo_fk6_batch(sa, ca, a, d, ex, ey, ez, zx, zy, zz, 1usize)
    if ex[0usize] == 2.0f32 && ey[0usize] == 0.0f32 && ez[0usize] == 1.0f32 { pass = pass + 1i32 }

    // Test 2: Pauli-X gate flips |0> to |1>
    let mut re = alloc<f64>(2usize) in r; let mut im = alloc<f64>(2usize) in r
    re[0usize] = 1.0f64; re[1usize] = 0.0f64
    quant_u2_f64(re, im, 1usize, 0usize, 0.0f64, 0.0f64, 1.0f64, 0.0f64, 1.0f64, 0.0f64, 0.0f64, 0.0f64)
    if re[0usize] == 0.0f64 && re[1usize] == 1.0f64 { pass = pass + 1i32 }

    // Test 3: 3x3 heat stencil center 1.0 with alpha=0.25 -> 0.0
    let mut u = alloc<f32>(9usize) in r; let mut out = alloc<f32>(9usize) in r
    u[4usize] = 1.0f32
    sci_stencil2d_f32(u, out, 3usize, 3usize, 0.25f32)
    if out[4usize] == 0.0f32 && out[0usize] == 0.0f32 { pass = pass + 1i32 }

    println("robo_quant PASS {pass}/3")
    if pass == 3i32 { return 0i32 }
    return 1i32
  }
}

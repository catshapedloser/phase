// Byte-for-byte differential test for Group 5 (qreg_v4_fused_perm) in std/core/quantum_rt.ph
// against runtime/phase_quantum_rt.c (phase_qreg_v4_fused_perm).
// Feeds 1,000 fresh pseudorandom circuits across N=1..8 qubits and layers=0..3,
// plus nasty-input regressions (n_qubits=0, layers=0, NaN angle, short angles slice,
// and n_qubits=12 parity against C with a valid tmp buffer).

use std::core::quantum_rt;

extern "C" {
  fn phase_sv_alloc(n_qubits: u32) -> *mut u8;
  fn phase_sv_free(psi: *mut u8);
  fn phase_qreg_v4_fused_perm(psi: *mut u8, tmp: *mut u8, n_qubits: u32, layers: u32, angles: *f64, use_gcd: i32);
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
}

fn f64_bits(x: f64) -> u64 {
  let mut src: [f64; 1] = [x]
  let mut dst: [u64; 1] = [0u64]
  unsafe { let _ = memcpy((&mut dst[0]) as *mut u8, (&src[0]) as *u8, 8usize) }
  return dst[0]
}

fn f64_from_bits(b: u64) -> f64 {
  let mut src: [u64; 1] = [b]
  let mut dst: [f64; 1] = [0.0]
  unsafe { let _ = memcpy((&mut dst[0]) as *mut u8, (&src[0]) as *u8, 8usize) }
  return dst[0]
}

fn read_c_f64(base: *u8, idx: usize) -> f64 {
  let mut dst: [f64; 1] = [0.0]
  unsafe {
    let p: *u8 = ((base as usize) + (idx * 8usize)) as *u8
    let _ = memcpy((&mut dst[0]) as *mut u8, p, 8usize)
  }
  return dst[0]
}

fn main() -> i32 {
  let mut rng: [u64; 1] = [0xD00DFEED57575757u64]
  let mut exact_ok: i64 = 0i64
  let mut exact_fail: i64 = 0i64
  let mut close_fail: i64 = 0i64
  let mut max_abs_diff: f64 = 0.0

  for tc in 0usize..1000usize {
    let n_qubits: u32 = ((wv_splitmix64(&mut rng) % 8u64) + 1u64) as u32
    let layers: u32 = (wv_splitmix64(&mut rng) % 4u64) as u32
    let n_amps: usize = 1usize << (n_qubits as usize)
    let len2: usize = n_amps * 2usize
    let n_angles: usize = if layers == 0u32 { 3usize } else { (layers as usize) * (n_qubits as usize) * 3usize }

    let mut c_psi: *mut u8 = 0 as *mut u8
    unsafe { c_psi = phase_sv_alloc(n_qubits) }
    region r {
      let ph_psi: &mut [f64] = alloc<f64>(len2) in r
      let angles: &mut [f64] = alloc<f64>(n_angles) in r
      for i in 0usize..len2 { ph_psi[i] = 0.0 }
      ph_psi[0] = 1.0
      for i in 0usize..n_angles {
        let u: f64 = ((wv_splitmix64(&mut rng) >> 11u64) as f64) * 1.11022302462515654042e-16
        angles[i] = (u - 0.5) * 12.566370614359172
      }

      unsafe { phase_qreg_v4_fused_perm(c_psi, 0 as *mut u8, n_qubits, layers, (&angles[0]) as *f64, 0i32) }
      qreg_v4_fused_perm(ph_psi, n_qubits, layers, angles)

      let mut ok: bool = true
      let mut cok: bool = true
      for i in 0usize..len2 {
        let cv: f64 = read_c_f64(c_psi as *u8, i)
        let pv: f64 = ph_psi[i]
        if f64_bits(cv) != f64_bits(pv) { ok = false }
        let d: f64 = if cv > pv { cv - pv } else { pv - cv }
        if d > max_abs_diff { max_abs_diff = d }
        if d > 1.0e-12 { cok = false }
      }
      if ok { exact_ok = exact_ok + 1i64 } else { exact_fail = exact_fail + 1i64 }
      if !cok { close_fail = close_fail + 1i64 }
    }
    unsafe { phase_sv_free(c_psi) }
  }

  // Nasty inputs that once went wrong
  let mut nasty_ok: bool = true

  // N1: n_qubits = 0 must be a clean no-op
  let mut n1_psi: [f64; 2] = [1.0, 0.0]
  let n1_ang: [f64; 3] = [0.1, 0.2, 0.3]
  qreg_v4_fused_perm(&mut n1_psi, 0u32, 1u32, &n1_ang)
  if f64_bits(n1_psi[0]) != f64_bits(1.0) || f64_bits(n1_psi[1]) != f64_bits(0.0) {
    nasty_ok = false
  }

  // N2: layers = 0 applies H cleanly
  let mut n2_psi: [f64; 4] = [1.0, 0.0, 0.0, 0.0]
  let n2_ang: [f64; 1] = [0.0]
  qreg_v4_fused_perm(&mut n2_psi, 1u32, 0u32, &n2_ang)
  let mut c_n2: *mut u8 = 0 as *mut u8
    unsafe { c_n2 = phase_sv_alloc(1u32) }
  unsafe { phase_qreg_v4_fused_perm(c_n2, 0 as *mut u8, 1u32, 0u32, (&n2_ang[0]) as *f64, 0i32) }
  if f64_bits(read_c_f64(c_n2 as *u8, 0usize)) != f64_bits(n2_psi[0]) {
    nasty_ok = false
  }
  unsafe { phase_sv_free(c_n2) }

  // N3: NaN angle matches C bit-for-bit
  let nan_v: f64 = f64_from_bits(0x7FF8000000000000u64)
  let mut n3_psi: [f64; 4] = [1.0, 0.0, 0.0, 0.0]
  let n3_ang: [f64; 3] = [nan_v, 0.1, 0.2]
  qreg_v4_fused_perm(&mut n3_psi, 1u32, 1u32, &n3_ang)
  let mut c_n3: *mut u8 = 0 as *mut u8
    unsafe { c_n3 = phase_sv_alloc(1u32) }
  unsafe { phase_qreg_v4_fused_perm(c_n3, 0 as *mut u8, 1u32, 1u32, (&n3_ang[0]) as *f64, 0i32) }
  if f64_bits(read_c_f64(c_n3 as *u8, 0usize)) != f64_bits(n3_psi[0]) ||
     f64_bits(read_c_f64(c_n3 as *u8, 1usize)) != f64_bits(n3_psi[1]) ||
     f64_bits(read_c_f64(c_n3 as *u8, 2usize)) != f64_bits(n3_psi[2]) ||
     f64_bits(read_c_f64(c_n3 as *u8, 3usize)) != f64_bits(n3_psi[3]) {
    nasty_ok = false
  }
  unsafe { phase_sv_free(c_n3) }

  // N4: n_qubits = 12 executes cleanly (no tmp needed in 4-arg Phase API)
  region r12 {
    let n4_len2: usize = 4096usize * 2usize
    let n4_psi: &mut [f64] = alloc<f64>(n4_len2) in r12
    for i in 0usize..n4_len2 { n4_psi[i] = 0.0 }
    n4_psi[0] = 1.0
    let n4_ang: [f64; 36] = [0.25; 36]
    let mut c_n4: *mut u8 = 0 as *mut u8
    unsafe { c_n4 = phase_sv_alloc(12u32) }
    let mut c_tmp: *mut u8 = 0 as *mut u8
    unsafe { c_tmp = phase_sv_alloc(12u32) }
    unsafe { phase_qreg_v4_fused_perm(c_n4, c_tmp, 12u32, 1u32, (&n4_ang[0]) as *f64, 0i32) }
    qreg_v4_fused_perm(n4_psi, 12u32, 1u32, &n4_ang)
    for i in 0usize..n4_len2 {
      let cv: f64 = read_c_f64(c_n4 as *u8, i)
      let pv: f64 = n4_psi[i]
      let d: f64 = if cv > pv { cv - pv } else { pv - cv }
      if d > 1.0e-12 { nasty_ok = false }
    }
    unsafe { phase_sv_free(c_n4) }
    unsafe { phase_sv_free(c_tmp) }
  }

  // N5: short angles (len=3 for 1x2, needs 6) returns cleanly with zero mutation (no trap)
  let mut n5_psi: [f64; 8] = [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
  let n5_ang: [f64; 3] = [0.1, 0.2, 0.3]
  qreg_v4_fused_perm(&mut n5_psi, 2u32, 1u32, &n5_ang)
  if f64_bits(n5_psi[0]) != f64_bits(1.0) {
    nasty_ok = false
  }
  for i in 1usize..8usize {
    if f64_bits(n5_psi[i]) != f64_bits(0.0) {
      nasty_ok = false
    }
  }

  print_str("exact_ok="); print_i64(exact_ok)
  print_str("exact_fail="); print_i64(exact_fail)
  print_str("close_fail_1e12="); print_i64(close_fail)
  print_str("max_abs_diff="); print_f64(max_abs_diff)
  print_str("nasty_ok="); if nasty_ok { print_str("1") } else { print_str("0") }
  if exact_fail == 0i64 && exact_ok == 1000i64 && nasty_ok {
    print_str("V4_DIFF_1000_PASS")
    return 0i32
  }
  print_str("V4_DIFF_1000_MISMATCH")
  return 1i32
}

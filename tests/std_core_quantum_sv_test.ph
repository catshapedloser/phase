// Byte-for-byte differential test for Group 2 (sv_*) in std/core/quantum_rt.ph
// against runtime/phase_quantum_rt.c (phase_sv_*).
// Feeds 1,000 fresh pseudorandom circuits across N=1..6 qubits and all 13 ops:
//   u2, h, x, y, z, rx, ry, rz, cnot, cz, swap, measure_z, exp_zz

use std::core::quantum_rt;

extern "C" {
  fn phase_sv_alloc(n_qubits: u32) -> *mut u8;
  fn phase_sv_free(psi: *mut u8);
  fn phase_sv_apply_u2(psi: *mut u8, n_qubits: u32, q: u32, u8: *f64, use_gcd: i32);
  fn phase_sv_apply_h(psi: *mut u8, n_qubits: u32, q: u32, use_gcd: i32);
  fn phase_sv_apply_x(psi: *mut u8, n_qubits: u32, q: u32, use_gcd: i32);
  fn phase_sv_apply_y(psi: *mut u8, n_qubits: u32, q: u32, use_gcd: i32);
  fn phase_sv_apply_z(psi: *mut u8, n_qubits: u32, q: u32, use_gcd: i32);
  fn phase_sv_apply_rx(psi: *mut u8, n_qubits: u32, q: u32, theta: f64, use_gcd: i32);
  fn phase_sv_apply_ry(psi: *mut u8, n_qubits: u32, q: u32, theta: f64, use_gcd: i32);
  fn phase_sv_apply_rz(psi: *mut u8, n_qubits: u32, q: u32, theta: f64, use_gcd: i32);
  fn phase_sv_apply_cnot(psi: *mut u8, n_qubits: u32, ctrl: u32, targ: u32, use_gcd: i32);
  fn phase_sv_apply_cz(psi: *mut u8, n_qubits: u32, a: u32, b: u32, use_gcd: i32);
  fn phase_sv_apply_swap(psi: *mut u8, n_qubits: u32, a: u32, b: u32, use_gcd: i32);
  fn phase_sv_measure_z(psi: *mut u8, n_qubits: u32, q: u32, u01: f64) -> bool;
  fn phase_sv_exp_zz(psi: *u8, n_qubits: u32, q0: u32, q1: u32) -> f64;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
}

fn splitmix64(state: &mut [u64]) -> u64 {
  let mut z: u64 = wrapping_add(state[0], 0x9E3779B97F4A7C15u64)
  state[0] = z
  z = wrapping_mul(z ^ (z >> 30u64), 0xBF58476D1CE4E5B9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94D049BB133111EBu64)
  return z ^ (z >> 31u64)
}

fn rand_f64(state: &mut [u64]) -> f64 {
  let raw: u64 = splitmix64(state)
  let r: u64 = raw / 2048u64
  return (r as f64) * (1.0 / 9007199254740992.0)
}

fn f64_bits(x: f64) -> u64 {
  let mut src: [f64; 1] = [x]
  let mut dst: [u64; 1] = [0u64]
  unsafe {
    memcpy((&mut dst[0]) as *mut u8, (&src[0]) as *u8, 8usize)
  }
  return dst[0]
}

fn read_c_f64(base: *u8, idx: usize) -> f64 {
  let mut dst: [f64; 1] = [0.0]
  unsafe {
    let elem_ptr: *u8 = ((base as usize) + (idx * 8usize)) as *u8
    memcpy((&mut dst[0]) as *mut u8, elem_ptr, 8usize)
  }
  return dst[0]
}

fn main() -> i32 {
  let mut rng: [u64; 1] = [0xBEEF123498765432u64]
  let mut exact_ok: i64 = 0i64
  let mut exact_fail: i64 = 0i64
  let mut max_ulp_fail: i64 = 0i64
  let mut max_abs_diff: f64 = 0.0

  for tc in 0usize..1000usize {
    let n_qubits: u32 = ((splitmix64(&mut rng) % 6u64) + 1u64) as u32
    let n_amps: usize = 1usize << (n_qubits as usize)
    let len2: usize = n_amps * 2usize
    let mut c_psi: *mut u8 = 0 as *mut u8
    unsafe { c_psi = phase_sv_alloc(n_qubits) }

    region r {
      let ph_psi: &mut [f64] = alloc<f64>(len2) in r
      for i in 0usize..len2 { ph_psi[i] = 0.0 }
      ph_psi[0] = 1.0

      for g in 0usize..8usize {
        let op: u64 = splitmix64(&mut rng) % 11u64
        let q: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
        let theta: f64 = (rand_f64(&mut rng) - 0.5) * 12.566370614359172
        if op == 0u64 {
          let a: f64 = rand_f64(&mut rng) * 3.141592653589793
          let b: f64 = rand_f64(&mut rng) * 6.283185307179586
          let ca: f64 = cos(a); let sa: f64 = sin(a)
          let cb: f64 = cos(b); let sb: f64 = sin(b)
          let u: [f64; 8] = [ca, 0.0, 0.0 - sa * cb, 0.0 - sa * sb, sa * cb, sa * sb, ca, 0.0]
          unsafe { phase_sv_apply_u2(c_psi, n_qubits, q, (&u[0]) as *f64, 0i32) }
          sv_apply_u2(ph_psi, n_qubits, q, u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7])
        } else if op == 1u64 {
          unsafe { phase_sv_apply_h(c_psi, n_qubits, q, 0i32) }
          sv_apply_h(ph_psi, n_qubits, q)
        } else if op == 2u64 {
          unsafe { phase_sv_apply_x(c_psi, n_qubits, q, 0i32) }
          sv_apply_x(ph_psi, n_qubits, q)
        } else if op == 3u64 {
          unsafe { phase_sv_apply_y(c_psi, n_qubits, q, 0i32) }
          sv_apply_y(ph_psi, n_qubits, q)
        } else if op == 4u64 {
          unsafe { phase_sv_apply_z(c_psi, n_qubits, q, 0i32) }
          sv_apply_z(ph_psi, n_qubits, q)
        } else if op == 5u64 {
          unsafe { phase_sv_apply_rx(c_psi, n_qubits, q, theta, 0i32) }
          sv_apply_rx(ph_psi, n_qubits, q, theta)
        } else if op == 6u64 {
          unsafe { phase_sv_apply_ry(c_psi, n_qubits, q, theta, 0i32) }
          sv_apply_ry(ph_psi, n_qubits, q, theta)
        } else if op == 7u64 {
          unsafe { phase_sv_apply_rz(c_psi, n_qubits, q, theta, 0i32) }
          sv_apply_rz(ph_psi, n_qubits, q, theta)
        } else if op == 8u64 && n_qubits >= 2u32 {
          let mut q2: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
          if q2 == q { q2 = (q + 1u32) % n_qubits }
          unsafe { phase_sv_apply_cnot(c_psi, n_qubits, q, q2, 0i32) }
          sv_apply_cnot(ph_psi, n_qubits, q, q2)
        } else if op == 9u64 && n_qubits >= 2u32 {
          let mut q2: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
          if q2 == q { q2 = (q + 1u32) % n_qubits }
          unsafe { phase_sv_apply_cz(c_psi, n_qubits, q, q2, 0i32) }
          sv_apply_cz(ph_psi, n_qubits, q, q2)
        } else if op == 10u64 && n_qubits >= 2u32 {
          let mut q2: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
          if q2 == q { q2 = (q + 1u32) % n_qubits }
          unsafe { phase_sv_apply_swap(c_psi, n_qubits, q, q2, 0i32) }
          sv_apply_swap(ph_psi, n_qubits, q, q2)
        } else {
          unsafe { phase_sv_apply_h(c_psi, n_qubits, q, 0i32) }
          sv_apply_h(ph_psi, n_qubits, q)
        }
      }

      let mut ok: bool = true
      let mut close_ok: bool = true
      if n_qubits >= 2u32 {
        let q0: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
        let mut q1: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
        if q1 == q0 { q1 = (q0 + 1u32) % n_qubits }
        let mut zz_c: f64 = 0.0
        unsafe { zz_c = phase_sv_exp_zz(c_psi as *u8, n_qubits, q0, q1) }
        let zz_ph: f64 = sv_exp_zz(ph_psi, n_qubits, q0, q1)
        if f64_bits(zz_c) != f64_bits(zz_ph) { ok = false }
        let d: f64 = if zz_c > zz_ph { zz_c - zz_ph } else { zz_ph - zz_c }
        if d > max_abs_diff { max_abs_diff = d }
        if d > 1.0e-12 { close_ok = false }
      }

      let mq: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
      let u01: f64 = rand_f64(&mut rng)
      let mut out_c: bool = false
      unsafe { out_c = phase_sv_measure_z(c_psi, n_qubits, mq, u01) }
      let out_ph: bool = sv_measure_z(ph_psi, n_qubits, mq, u01)
      if out_c != out_ph { ok = false; close_ok = false }

      for i in 0usize..len2 {
        let cv: f64 = read_c_f64(c_psi as *u8, i)
        let pv: f64 = ph_psi[i]
        if f64_bits(cv) != f64_bits(pv) { ok = false }
        let d: f64 = if cv > pv { cv - pv } else { pv - cv }
        if d > max_abs_diff { max_abs_diff = d }
        if d > 1.0e-12 { close_ok = false }
      }

      if ok { exact_ok = exact_ok + 1i64 } else { exact_fail = exact_fail + 1i64 }
      if !close_ok { max_ulp_fail = max_ulp_fail + 1i64 }
    }
    unsafe { phase_sv_free(c_psi) }
  }

  print_str("exact_ok="); print_i64(exact_ok)
  print_str("exact_fail="); print_i64(exact_fail)
  print_str("close_fail_1e12="); print_i64(max_ulp_fail)
  print_str("max_abs_diff="); print_f64(max_abs_diff)
  if exact_fail == 0i64 && exact_ok == 1000i64 {
    print_str("SV_DIFF_1000_PASS")
    return 0i32
  }
  print_str("SV_DIFF_1000_MISMATCH")
  return 1i32
}

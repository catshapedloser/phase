// Byte-for-byte differential test for std/core/quantum_rt.ph against runtime/phase_quantum_rt.c
// Feeds 1,000 fresh pseudorandom inputs across N=1..6 qubits and all 8 ops:
//   qreg_h, qreg_x, qreg_rx, qreg_ry, qreg_rz, qreg_cnot, qreg_measure_z, qreg_exp_zz

use std::core::quantum_rt;

extern "C" {
  fn phase_qreg_new(num_qubits: u32) -> *mut u8;
  fn phase_qreg_free(qr: *mut u8);
  fn phase_qreg_h(qr: *mut u8, q: u32);
  fn phase_qreg_x(qr: *mut u8, q: u32);
  fn phase_qreg_rx(qr: *mut u8, q: u32, theta: f64);
  fn phase_qreg_ry(qr: *mut u8, q: u32, theta: f64);
  fn phase_qreg_rz(qr: *mut u8, q: u32, theta: f64);
  fn phase_qreg_cnot(qr: *mut u8, ctrl: u32, targ: u32);
  fn phase_qreg_measure_z(qr: *mut u8, q: u32, u01: f64) -> bool;
  fn phase_qreg_exp_zz(qr: *mut u8, q0: u32, q1: u32) -> f64;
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

fn bits_eq(a: f64, b: f64) -> bool {
  return f64_bits(a) == f64_bits(b)
}

fn read_c_f64(base: *u8, idx: usize) -> f64 {
  let mut dst: [f64; 1] = [0.0]
  unsafe {
    let elem_ptr: *u8 = ((base as usize) + (idx * 8usize)) as *u8
    memcpy((&mut dst[0]) as *mut u8, elem_ptr, 8usize)
  }
  return dst[0]
}

fn read_c_ptr(base: *u8, byte_off: usize) -> *u8 {
  let mut dst: [usize; 1] = [0usize]
  unsafe {
    let p: *u8 = ((base as usize) + byte_off) as *u8
    memcpy((&mut dst[0]) as *mut u8, p, 8usize)
  }
  return dst[0] as *u8
}

fn main() -> i32 {
  let mut rng: [u64; 1] = [0xC0FFEE123456789Au64]
  let mut passed: i64 = 0i64
  let mut failed: i64 = 0i64

  for tc in 0usize..1000usize {
    let n_qubits: u32 = ((splitmix64(&mut rng) % 6u64) + 1u64) as u32
    let n_amps: usize = 1usize << (n_qubits as usize)
    let mut qr: *mut u8 = 0 as *mut u8
    unsafe { qr = phase_qreg_new(n_qubits) }

    region r {
      let ph_re: &mut [f64] = alloc<f64>(n_amps) in r
      let ph_im: &mut [f64] = alloc<f64>(n_amps) in r

      for i in 0usize..n_amps {
        ph_re[i] = 0.0
        ph_im[i] = 0.0
      }
      ph_re[0] = 1.0

      // Apply random sequence of 6 gates to both C phase_qreg_* and pure-Phase qreg_*
      let mut ok: bool = true
      for g in 0usize..6usize {
        let op: u64 = splitmix64(&mut rng) % 6u64
        let q: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
        let theta: f64 = (rand_f64(&mut rng) - 0.5) * 12.566370614359172
        if op == 0u64 {
          unsafe { phase_qreg_h(qr, q) }
          qreg_h(ph_re, ph_im, n_qubits, q)
        } else if op == 1u64 {
          unsafe { phase_qreg_x(qr, q) }
          qreg_x(ph_re, ph_im, n_qubits, q)
        } else if op == 2u64 {
          unsafe { phase_qreg_rx(qr, q, theta) }
          qreg_rx(ph_re, ph_im, n_qubits, q, theta)
        } else if op == 3u64 {
          unsafe { phase_qreg_ry(qr, q, theta) }
          qreg_ry(ph_re, ph_im, n_qubits, q, theta)
        } else if op == 4u64 {
          unsafe { phase_qreg_rz(qr, q, theta) }
          qreg_rz(ph_re, ph_im, n_qubits, q, theta)
        } else {
          if n_qubits >= 2u32 {
            let mut q2: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
            if q2 == q { q2 = (q + 1u32) % n_qubits }
            unsafe { phase_qreg_cnot(qr, q, q2) }
            qreg_cnot(ph_re, ph_im, n_qubits, q, q2)
          } else {
            unsafe { phase_qreg_h(qr, q) }
            qreg_h(ph_re, ph_im, n_qubits, q)
          }
        }
      }

      // Check <Z_i Z_j> byte for byte when N >= 2
      if n_qubits >= 2u32 {
        let q0: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
        let mut q1: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
        if q1 == q0 { q1 = (q0 + 1u32) % n_qubits }
        let mut zz_c: f64 = 0.0
        unsafe { zz_c = phase_qreg_exp_zz(qr, q0, q1) }
        let zz_ph: f64 = qreg_exp_zz(ph_re, ph_im, n_qubits, q0, q1)
        if !bits_eq(zz_c, zz_ph) { ok = false }
      }

      // Check measure_z outcome + collapsed state byte for byte
      let mq: u32 = (splitmix64(&mut rng) % (n_qubits as u64)) as u32
      let u01: f64 = rand_f64(&mut rng)
      let mut out_c: bool = false
      unsafe { out_c = phase_qreg_measure_z(qr, mq, u01) }
      let out_ph: bool = qreg_measure_z(ph_re, ph_im, n_qubits, mq, u01)
      if out_c != out_ph { ok = false }

      // Read C statevector via phase_qreg_t layout { u32 n; u32 pad; u64 num_amps; double* re; double* im; }
      let ptr_re: *u8 = read_c_ptr(qr as *u8, 16usize)
      let ptr_im: *u8 = read_c_ptr(qr as *u8, 24usize)
      for i in 0usize..n_amps {
        let cre: f64 = read_c_f64(ptr_re, i)
        let cim: f64 = read_c_f64(ptr_im, i)
        if !bits_eq(cre, ph_re[i]) || !bits_eq(cim, ph_im[i]) {
          ok = false
        }
      }

      if ok {
        passed = passed + 1i64
      } else {
        failed = failed + 1i64
      }
    }
    unsafe { phase_qreg_free(qr) }
  }

  print_str("passed="); print_i64(passed)
  print_str("failed="); print_i64(failed)
  if failed == 0i64 && passed == 1000i64 {
    print_str("QREG_DIFF_1000_PASS")
    return 0i32
  }
  print_str("QREG_DIFF_1000_FAIL")
  return 1i32
}

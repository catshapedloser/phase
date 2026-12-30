// Byte-for-byte differential test for Group 3 (wv_*) in std/core/quantum_rt.ph
// against runtime/phase_quantum_rt.c (phase_wv_sampler_*).
// Tests 1,000 fresh pseudorandom statevectors (both flat N=1..11 and 16-block hier N=12),
// comparing every thresh/alias table entry bit-for-bit and 64 drawn shots each (64,000 shots).

use std::core::quantum_rt;

extern "C" {
  fn phase_sv_alloc(n_qubits: u32) -> *mut u8;
  fn phase_sv_free(psi: *mut u8);
  fn phase_wv_sampler_build_from_psi(psi: *u8, n_qubits: u32, use_gcd: i32) -> *mut u8;
  fn phase_wv_sampler_draw(s: *u8, rng_state: *mut u64) -> u64;
  fn phase_wv_sampler_free(s: *mut u8);
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
}

fn f64_bits(x: f64) -> u64 {
  let mut src: [f64; 1] = [x]
  let mut dst: [u64; 1] = [0u64]
  unsafe { let _ = memcpy((&mut dst[0]) as *mut u8, (&src[0]) as *u8, 8usize) }
  return dst[0]
}

fn write_c_f64(base: *mut u8, idx: usize, v: f64) {
  let mut src: [f64; 1] = [v]
  unsafe {
    let p: *mut u8 = ((base as usize) + (idx * 8usize)) as *mut u8
    let _ = memcpy(p, (&src[0]) as *u8, 8usize)
  }
}

fn read_c_f64(base: *u8, idx: usize) -> f64 {
  let mut dst: [f64; 1] = [0.0]
  unsafe {
    let p: *u8 = ((base as usize) + (idx * 8usize)) as *u8
    let _ = memcpy((&mut dst[0]) as *mut u8, p, 8usize)
  }
  return dst[0]
}

fn read_c_u32(base: *u8, idx: usize) -> u32 {
  let mut dst: [u32; 1] = [0u32]
  unsafe {
    let p: *u8 = ((base as usize) + (idx * 4usize)) as *u8
    let _ = memcpy((&mut dst[0]) as *mut u8, p, 4usize)
  }
  return dst[0]
}

fn read_c_ptr(base: *u8, byte_off: usize) -> *u8 {
  let mut dst: [usize; 1] = [0usize]
  unsafe {
    let p: *u8 = ((base as usize) + byte_off) as *u8
    let _ = memcpy((&mut dst[0]) as *mut u8, p, 8usize)
  }
  return dst[0] as *u8
}

fn main() -> i32 {
  let mut rng: [u64; 1] = [0x9E3779B912345678u64]
  let mut passed: i64 = 0i64
  let mut failed: i64 = 0i64
  let mut hier_count: i64 = 0i64

  for tc in 0usize..1000usize {
    // 10% hierarchical 12-qubit (4096 states, 16 blocks), 90% flat N=1..10
    let sel: u64 = wv_splitmix64(&mut rng) % 10u64
    let n_qubits: u32 = if sel == 0u64 { 12u32 } else { ((wv_splitmix64(&mut rng) % 10u64) + 1u64) as u32 }
    let m: usize = 1usize << (n_qubits as usize)
    let len2: usize = m * 2usize
    let mut c_psi: *mut u8 = 0 as *mut u8
    unsafe { c_psi = phase_sv_alloc(n_qubits) }

    region r {
      let ph_psi: &mut [f64] = alloc<f64>(len2) in r
      let top_th: &mut [f64] = alloc<f64>(16usize) in r
      let top_al: &mut [u32] = alloc<u32>(16usize) in r
      let thresh: &mut [f64] = alloc<f64>(m) in r
      let alias: &mut [u32] = alloc<u32>(m) in r
      let scaled: &mut [f64] = alloc<f64>(m) in r
      let sm: &mut [u32] = alloc<u32>(m) in r
      let lg: &mut [u32] = alloc<u32>(m) in r

      for i in 0usize..len2 {
        let u: f64 = ((wv_splitmix64(&mut rng) >> 11u64) as f64) * 1.11022302462515654042e-16
        let v: f64 = u - 0.5
        ph_psi[i] = v
        write_c_f64(c_psi, i, v)
      }

      let use_hier: bool = wv_build_from_psi(ph_psi, n_qubits, top_th, top_al, thresh, alias, scaled, sm, lg)
      let mut c_s: *mut u8 = 0 as *mut u8
      unsafe { c_s = phase_wv_sampler_build_from_psi(c_psi as *u8, n_qubits, 0i32) }

      let mut ok: bool = true
      if use_hier {
        hier_count = hier_count + 1i64
        for b in 0usize..16usize {
          let ct: f64 = read_c_f64(c_s as *u8, 4usize + b) // byte offset 32 = index 4 in f64
          let ca: u32 = read_c_u32(c_s as *u8, 40usize + b) // byte offset 160 = index 40 in u32
          if f64_bits(ct) != f64_bits(top_th[b]) || ca != top_al[b] {
            ok = false
          }
        }
      }

      let c_th_ptr: *u8 = read_c_ptr(c_s as *u8, 224usize)
      let c_al_ptr: *u8 = read_c_ptr(c_s as *u8, 232usize)
      for i in 0usize..m {
        if f64_bits(read_c_f64(c_th_ptr, i)) != f64_bits(thresh[i]) || read_c_u32(c_al_ptr, i) != alias[i] {
          ok = false
        }
      }

      let seed: u64 = wv_splitmix64(&mut rng)
      let mut ph_rng: [u64; 1] = [seed]
      let mut c_rng: [u64; 1] = [seed]
      let bl: usize = if use_hier { m / 16usize } else { m }
      for d in 0usize..64usize {
        let ph_shot: u64 = wv_draw(m, use_hier, bl, top_th, top_al, thresh, alias, &mut ph_rng)
        let mut c_shot: u64 = 0u64
        unsafe { c_shot = phase_wv_sampler_draw(c_s as *u8, (&mut c_rng[0]) as *mut u64) }
        if ph_shot != c_shot { ok = false }
      }

      if ok { passed = passed + 1i64 } else { failed = failed + 1i64 }
      unsafe { phase_wv_sampler_free(c_s) }
    }
    unsafe { phase_sv_free(c_psi) }
  }

  print_str("passed="); print_i64(passed)
  print_str("failed="); print_i64(failed)
  print_str("hier_cases="); print_i64(hier_count)
  if failed == 0i64 && passed == 1000i64 && hier_count > 0i64 {
    print_str("WV_DIFF_1000_PASS")
    return 0i32
  }
  print_str("WV_DIFF_1000_FAIL")
  return 1i32
}

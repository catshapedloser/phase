// Byte-for-byte differential test for Group 4 (cliff_*) in std/core/quantum_rt.ph
// against runtime/phase_quantum_rt.c (phase_clifford_*).
// Feeds 1,000 fresh pseudorandom Clifford circuits across N=2..80 qubits (words=1..3),
// verifying expect_z, measure_z, out_is_det, reset_z, sample_syndrome, and the full
// X/Z/R bit-packed tableau match bit for bit.

use std::core::quantum_rt;

extern "C" {
  fn phase_clifford_new(num_qubits: u32) -> *mut u8;
  fn phase_clifford_free(tab: *mut u8);
  fn phase_clifford_h(tab: *mut u8, q: u32);
  fn phase_clifford_s(tab: *mut u8, q: u32);
  fn phase_clifford_sdg(tab: *mut u8, q: u32);
  fn phase_clifford_x(tab: *mut u8, q: u32);
  fn phase_clifford_y(tab: *mut u8, q: u32);
  fn phase_clifford_z(tab: *mut u8, q: u32);
  fn phase_clifford_cnot(tab: *mut u8, ctrl: u32, targ: u32);
  fn phase_clifford_cz(tab: *mut u8, a: u32, b: u32);
  fn phase_clifford_swap(tab: *mut u8, a: u32, b: u32);
  fn phase_clifford_expect_z(tab: *u8, q: u32) -> i32;
  fn phase_clifford_measure_z(tab: *mut u8, q: u32, rng_state: *mut u64, out_is_det: *mut bool) -> bool;
  fn phase_clifford_reset_z(tab: *mut u8, q: u32, rng_state: *mut u64);
  fn phase_clifford_sample_syndrome(tab: *mut u8, ancillas: *u32, num_ancillas: usize, rng_state: *mut u64, out_bits: *mut u8, reset_ancillas: bool) -> usize;
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
}

fn read_c_ptr(base: *u8, byte_off: usize) -> *u8 {
  let mut dst: [usize; 1] = [0usize]
  unsafe {
    let p: *u8 = ((base as usize) + byte_off) as *u8
    let _ = memcpy((&mut dst[0]) as *mut u8, p, 8usize)
  }
  return dst[0] as *u8
}

fn read_c_u64(base: *u8, idx: usize) -> u64 {
  let mut dst: [u64; 1] = [0u64]
  unsafe {
    let p: *u8 = ((base as usize) + (idx * 8usize)) as *u8
    let _ = memcpy((&mut dst[0]) as *mut u8, p, 8usize)
  }
  return dst[0]
}

fn main() -> i32 {
  let mut rng: [u64; 1] = [0xCAFEBABE57123456u64]
  let mut passed: i64 = 0i64
  let mut failed: i64 = 0i64
  let mut multi_word: i64 = 0i64

  for tc in 0usize..1000usize {
    let n: usize = ((wv_splitmix64(&mut rng) % 79u64) + 2u64) as usize
    let rows: usize = 2usize * n
    let words: usize = (rows + 63usize) / 64usize
    if words > 1usize { multi_word = multi_word + 1i64 }
    let mut tab: *mut u8 = 0 as *mut u8
    unsafe { tab = phase_clifford_new(n as u32) }

    region r {
      let x_slab: &mut [u64] = alloc<u64>(n * words) in r
      let z_slab: &mut [u64] = alloc<u64>(n * words) in r
      let rv: &mut [u64] = alloc<u64>(words) in r
      let mask: &mut [u64] = alloc<u64>(words) in r
      let c0: &mut [u64] = alloc<u64>(words) in r
      let c1: &mut [u64] = alloc<u64>(words) in r
      let destabs: &mut [u32] = alloc<u32>(n) in r
      let mut out_det_ph: [bool; 1] = [false]
      let mut out_det_c: [bool; 1] = [false]

      cliff_reset(x_slab, z_slab, rv, n, words)

      // Apply 24 random Clifford gates
      for g in 0usize..24usize {
        let op: u64 = wv_splitmix64(&mut rng) % 9u64
        let q: usize = (wv_splitmix64(&mut rng) % (n as u64)) as usize
        if op == 0u64 {
          unsafe { phase_clifford_h(tab, q as u32) }
          cliff_h(x_slab, z_slab, rv, words, q)
        } else if op == 1u64 {
          unsafe { phase_clifford_s(tab, q as u32) }
          cliff_s(x_slab, z_slab, rv, words, q)
        } else if op == 2u64 {
          unsafe { phase_clifford_sdg(tab, q as u32) }
          cliff_sdg(x_slab, z_slab, rv, words, q)
        } else if op == 3u64 {
          unsafe { phase_clifford_x(tab, q as u32) }
          cliff_x(z_slab, rv, words, q)
        } else if op == 4u64 {
          unsafe { phase_clifford_y(tab, q as u32) }
          cliff_y(x_slab, z_slab, rv, words, q)
        } else if op == 5u64 {
          unsafe { phase_clifford_z(tab, q as u32) }
          cliff_z(x_slab, rv, words, q)
        } else {
          let mut q2: usize = (wv_splitmix64(&mut rng) % (n as u64)) as usize
          if q2 == q { q2 = (q + 1usize) % n }
          if op == 6u64 {
            unsafe { phase_clifford_cnot(tab, q as u32, q2 as u32) }
            cliff_cnot(x_slab, z_slab, rv, words, q, q2)
          } else if op == 7u64 {
            unsafe { phase_clifford_cz(tab, q as u32, q2 as u32) }
            cliff_cz(x_slab, z_slab, rv, words, q, q2)
          } else {
            unsafe { phase_clifford_swap(tab, q as u32, q2 as u32) }
            cliff_swap(x_slab, z_slab, words, q, q2)
          }
        }
      }

      let mut ok: bool = true

      // Check expect_z on 4 random qubits
      for k in 0usize..4usize {
        let eq: usize = (wv_splitmix64(&mut rng) % (n as u64)) as usize
        let mut ec: i32 = 0i32
        unsafe { ec = phase_clifford_expect_z(tab as *u8, eq as u32) }
        let eph: i32 = cliff_expect_z(x_slab, z_slab, rv, n, words, eq, destabs)
        if ec != eph { ok = false }
      }

      // Check measure_z + reset_z + sample_syndrome with identical RNG seed
      let seed: u64 = wv_splitmix64(&mut rng)
      let mut ph_rng: [u64; 1] = [seed]
      let mut c_rng: [u64; 1] = [seed]

      let mq: usize = (wv_splitmix64(&mut rng) % (n as u64)) as usize
      let mut mc: bool = false
      unsafe { mc = phase_clifford_measure_z(tab, mq as u32, (&mut c_rng[0]) as *mut u64, (&mut out_det_c[0]) as *mut bool) }
      let mph: bool = cliff_measure_z(x_slab, z_slab, rv, n, words, mq, &mut ph_rng, mask, c0, c1, destabs, &mut out_det_ph)
      if mc != mph || out_det_c[0] != out_det_ph[0] { ok = false }

      let rq: usize = (wv_splitmix64(&mut rng) % (n as u64)) as usize
      unsafe { phase_clifford_reset_z(tab, rq as u32, (&mut c_rng[0]) as *mut u64) }
      cliff_reset_z(x_slab, z_slab, rv, n, words, rq, &mut ph_rng, mask, c0, c1, destabs, &mut out_det_ph)

      let mut anc: [u32; 3] = [0u32, 1u32, (n - 1usize) as u32]
      let n_anc: usize = if n >= 3usize { 3usize } else { 2usize }
      let mut bits_c: [u8; 3] = [0u8; 3]
      let mut bits_ph: [u8; 3] = [0u8; 3]
      let mut ones_c: usize = 0usize
      unsafe { ones_c = phase_clifford_sample_syndrome(tab, (&anc[0]) as *u32, n_anc, (&mut c_rng[0]) as *mut u64, (&mut bits_c[0]) as *mut u8, true) }
      let ones_ph: usize = cliff_sample_syndrome(x_slab, z_slab, rv, n, words, &anc, n_anc, &mut ph_rng, &mut bits_ph, true, mask, c0, c1, destabs, &mut out_det_ph)
      if ones_c != ones_ph { ok = false }
      for i in 0usize..n_anc {
        if bits_c[i] != bits_ph[i] { ok = false }
      }

      // Compare full X, Z, R bit-packed tableau word-for-word
      // phase_clifford layout: 0:n(4)+pad(4), 8:words(8), 16:x**(8), 24:z**(8), 32:r*(8)
      let c_x_pp: *u8 = read_c_ptr(tab as *u8, 16usize)
      let c_z_pp: *u8 = read_c_ptr(tab as *u8, 24usize)
      let c_r_p: *u8 = read_c_ptr(tab as *u8, 32usize)
      for w in 0usize..words {
        if read_c_u64(c_r_p, w) != rv[w] { ok = false }
      }
      for q in 0usize..n {
        let c_xq: *u8 = read_c_ptr(c_x_pp, q * 8usize)
        let c_zq: *u8 = read_c_ptr(c_z_pp, q * 8usize)
        let bq: usize = q * words
        for w in 0usize..words {
          if read_c_u64(c_xq, w) != x_slab[bq + w] { ok = false }
          if read_c_u64(c_zq, w) != z_slab[bq + w] { ok = false }
        }
      }

      if ok { passed = passed + 1i64 } else { failed = failed + 1i64 }
    }
    unsafe { phase_clifford_free(tab) }
  }

  print_str("passed="); print_i64(passed)
  print_str("failed="); print_i64(failed)
  print_str("multi_word_cases="); print_i64(multi_word)
  if failed == 0i64 && passed == 1000i64 && multi_word > 0i64 {
    print_str("CLIFF_DIFF_1000_PASS")
    return 0i32
  }
  print_str("CLIFF_DIFF_1000_FAIL")
  return 1i32
}

// Parity test for pure safe Phase bitnet_flash_gqa_decode (std/core/bitnet.ph)
// Verifies 1,000 fresh random + adversarial NaN/Inf/extreme inputs and 8 error-code
// cases against runtime/phase_bitnet.c phase_bitnet_cpu_flash_gqa_decode.

use std::core::bitnet;

extern "C" {
  fn memcpy(dst: *mut u8, src: *u8, n: usize) -> *mut u8;
  fn phase_bitnet_cpu_flash_gqa_decode(
    q: *f32,
    k_cache: *f32,
    v_cache: *f32,
    out: *mut f32,
    n_heads: usize,
    n_kv_heads: usize,
    head_dim: usize,
    seq_len: usize,
    kv_stride: usize,
    pos: usize
  ) -> i64;
}

fn rng_next(s: u64) -> u64 {
  wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
}

fn bits_to_f32(bits: u32) -> f32 {
  let mut out = 0.0f32
  let b = bits
  unsafe {
    let _ = memcpy(&mut out as *mut f32 as *mut u8, &b as *u32 as *u8, 4)
  }
  out
}

fn f32_to_bits(x: f32) -> u32 {
  let mut bits = 0u32
  let v = x
  unsafe {
    let _ = memcpy(&mut bits as *mut u32 as *mut u8, &v as *f32 as *u8, 4)
  }
  bits
}

fn main() -> i32 {
  let mut rng = 0x27f1a54c0de2026u64
  let mut q = tensor<f32>[512](0.0f32)
  let mut k = tensor<f32>[10240](0.0f32)
  let mut v = tensor<f32>[10240](0.0f32)
  let mut out_c = tensor<f32>[512](0.0f32)
  let mut out_ph = tensor<f32>[512](0.0f32)

  let err_nh: [usize; 8] = [0, 4, 5, 4, 4, 4, 4, 4]
  let err_nkv: [usize; 8] = [1, 0, 2, 1, 1, 1, 1, 1]
  let err_hd: [usize; 8] = [16, 16, 16, 0, 512, 6, 16, 16]
  let err_sl: [usize; 8] = [4, 4, 4, 4, 4, 4, 0, 8]
  let err_st: [usize; 8] = [4, 4, 4, 4, 4, 4, 4, 4]
  let mut ei = 0usize
  while ei < 8 {
    let mut rc_c = 0i64
    unsafe {
      rc_c = phase_bitnet_cpu_flash_gqa_decode(
        &q[0] as *f32, &k[0] as *f32, &v[0] as *f32, &mut out_c[0] as *mut f32,
        err_nh[ei], err_nkv[ei], err_hd[ei], err_sl[ei], err_st[ei], 0
      )
    }
    let rc_ph = bitnet_flash_gqa_decode(
      q.as_flat(), k.as_flat(), v.as_flat(), out_ph.as_flat_mut(),
      err_nh[ei], err_nkv[ei], err_hd[ei], err_sl[ei], err_st[ei], 0
    )
    if rc_c != rc_ph {
      return (10 + ei) as i32
    }
    ei = ei + 1
  }

  let mut total_floats = 0u64
  let mut mismatches = 0u64
  let hds: [usize; 5] = [4, 8, 16, 32, 64]
  let nhs: [usize; 4] = [1, 2, 4, 8]

  let mut t = 0usize
  while t < 1000 {
    rng = rng_next(rng)
    let hd = hds[((rng >> 32u64) % 5u64) as usize]
    rng = rng_next(rng)
    let nh = nhs[((rng >> 32u64) % 4u64) as usize]
    rng = rng_next(rng)
    let mut nkv = nhs[((rng >> 32u64) % 4u64) as usize]
    while nkv > nh || (nh % nkv) != 0 {
      nkv = nkv / 2
      if nkv == 0 { nkv = 1 }
    }
    rng = rng_next(rng)
    let seq = (((rng >> 32u64) % 16u64) + 1u64) as usize
    rng = rng_next(rng)
    let stride = seq + (((rng >> 32u64) % 4u64) as usize)

    let q_len = nh * hd
    let kv_len = nkv * stride * hd

    let mut i = 0usize
    while i < q_len {
      rng = rng_next(rng)
      let r = ((rng >> 40u64) & 0xFFFFu64) as i32 - 32768i32
      let mut val = (r as f32) * 0.0001f32
      if (t % 20 == 0) && (i % 13 == 0) {
        let mode = (i / 13) % 5
        if mode == 0 { val = bits_to_f32(0x7FC00000u32) }
        else if mode == 1 { val = bits_to_f32(0x7F800000u32) }
        else if mode == 2 { val = bits_to_f32(0xFF800000u32) }
        else if mode == 3 { val = 1.0e35f32 }
        else { val = -1.0e35f32 }
      }
      q[i] = val
      out_c[i] = -999.0f32
      out_ph[i] = 999.0f32
      i = i + 1
    }

    let mut j = 0usize
    while j < kv_len {
      rng = rng_next(rng)
      let r = ((rng >> 40u64) & 0xFFFFu64) as i32 - 32768i32
      let mut val = (r as f32) * 0.0001f32
      if (t % 25 == 0) && (j % 37 == 0) {
        let mode = (j / 37) % 4
        if mode == 0 { val = bits_to_f32(0x7FC00000u32) }
        else if mode == 1 { val = bits_to_f32(0x7F800000u32) }
        else if mode == 2 { val = bits_to_f32(0xFF800000u32) }
        else { val = 1.0e34f32 }
      }
      k[j] = val
      rng = rng_next(rng)
      let rv = ((rng >> 40u64) & 0xFFFFu64) as i32 - 32768i32
      v[j] = (rv as f32) * 0.0002f32
      j = j + 1
    }

    let mut rc_c = 0i64
    unsafe {
      rc_c = phase_bitnet_cpu_flash_gqa_decode(
        &q[0] as *f32, &k[0] as *f32, &v[0] as *f32, &mut out_c[0] as *mut f32,
        nh, nkv, hd, seq, stride, seq - 1
      )
    }
    let rc_ph = bitnet_flash_gqa_decode(
      q.as_flat(), k.as_flat(), v.as_flat(), out_ph.as_flat_mut(),
      nh, nkv, hd, seq, stride, seq - 1
    )
    if rc_c != rc_ph || rc_c != 0i64 {
      return 100i32
    }

    let mut d = 0usize
    while d < q_len {
      if f32_to_bits(out_c[d]) != f32_to_bits(out_ph[d]) {
        mismatches = mismatches + 1u64
      }
      total_floats = total_floats + 1u64
      d = d + 1
    }
    t = t + 1
  }

  if mismatches != 0u64 {
    print_i64(mismatches as i64)
    return 1i32
  }
  print_i64(total_floats as i64)
  0i32
}

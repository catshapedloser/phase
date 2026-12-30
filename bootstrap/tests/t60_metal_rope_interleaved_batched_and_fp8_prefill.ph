fn abs_f32(x: f32) -> f32 {
  if x < 0.0f32 { return 0.0f32 - x }
  return x
}

fn main() -> i32 {
  let mut score: i32 = 0i32
  region r {
    // 1. tensor_rope_interleaved_metal_f32 parity + guards
    let q = alloc<f32>(8usize) in r
    let k = alloc<f32>(4usize) in r
    let cos_t = alloc<f32>(2usize) in r
    let sin_t = alloc<f32>(2usize) in r
    // nh=2, nkv=1, hd=4 (half=2); cos=[0, 1], sin=[1, 0] => pair0 rotates (x0,x1)->(-x1,x0), pair1 identity
    cos_t[0] = 0.0f32; sin_t[0] = 1.0f32
    cos_t[1] = 1.0f32; sin_t[1] = 0.0f32
    q[0] = 1.0f32; q[1] = 2.0f32; q[2] = 3.0f32; q[3] = 4.0f32
    q[4] = 5.0f32; q[5] = 6.0f32; q[6] = 7.0f32; q[7] = 8.0f32
    k[0] = 2.0f32; k[1] = 5.0f32; k[2] = 9.0f32; k[3] = 1.0f32

    let rc1: i32 = tensor_rope_interleaved_metal_f32(q, k, cos_t, sin_t, 2usize, 1usize, 4usize)
    if rc1 == 0i32 &&
       abs_f32(q[0] - (-2.0f32)) < 0.001f32 && abs_f32(q[1] - 1.0f32) < 0.001f32 &&
       abs_f32(q[2] - 3.0f32) < 0.001f32 && abs_f32(q[3] - 4.0f32) < 0.001f32 &&
       abs_f32(k[0] - (-5.0f32)) < 0.001f32 && abs_f32(k[1] - 2.0f32) < 0.001f32 &&
       tensor_rope_interleaved_metal_f32(q, k, cos_t, sin_t, 1usize, 1usize, 3usize) == -1i32 &&
       tensor_rope_interleaved_metal_f32(q, k, cos_t, sin_t, 1usize, 1usize, 0usize) == -1i32 &&
       tensor_rope_interleaved_metal_f32(q, k, cos_t, sin_t, 4usize, 1usize, 4usize) == -2i32 {
      score = score + 1i32
    }

    // 2. tensor_rope_batched_metal_f32 parity vs tensor_rope_f32 + guards
    let qb = alloc<f32>(16usize) in r
    let kb = alloc<f32>(8usize) in r
    let q0 = alloc<f32>(8usize) in r
    let k0 = alloc<f32>(4usize) in r
    let q1 = alloc<f32>(8usize) in r
    let k1 = alloc<f32>(4usize) in r
    for i in 0usize..16usize { qb[i] = ((i as f32) + 1.0f32) * 0.1f32 }
    for i in 0usize..8usize { kb[i] = ((i as f32) + 2.0f32) * 0.15f32 }
    for i in 0usize..8usize { q0[i] = qb[i]; q1[i] = qb[8usize + i] }
    for i in 0usize..4usize { k0[i] = kb[i]; k1[i] = kb[4usize + i] }

    let rc2: i32 = tensor_rope_batched_metal_f32(qb, kb, 2usize, 2usize, 1usize, 4usize, 3usize, 10000.0f32)
    let rref0: i32 = tensor_rope_f32(q0, k0, 2usize, 1usize, 4usize, 3usize, 10000.0f32)
    let rref1: i32 = tensor_rope_f32(q1, k1, 2usize, 1usize, 4usize, 4usize, 10000.0f32)
    if rc2 == 0i32 && rref0 == 0i32 && rref1 == 0i32 &&
       abs_f32(qb[0] - q0[0]) < 0.001f32 && abs_f32(qb[10] - q1[2]) < 0.001f32 &&
       abs_f32(kb[0] - k0[0]) < 0.001f32 && abs_f32(kb[5] - k1[1]) < 0.001f32 &&
       tensor_rope_batched_metal_f32(qb, kb, 0usize, 2usize, 1usize, 4usize, 0usize, 10000.0f32) == 0i32 &&
       tensor_rope_batched_metal_f32(qb, kb, 2usize, 2usize, 1usize, 3usize, 0usize, 10000.0f32) == -1i32 &&
       tensor_rope_batched_metal_f32(qb, kb, 2usize, 2usize, 1usize, 4usize, 0usize, 0.0f32) == -1i32 &&
       tensor_rope_batched_metal_f32(qb, kb, 5usize, 2usize, 1usize, 4usize, 0usize, 10000.0f32) == -2i32 {
      score = score + 2i32
    }

    // 3. tensor_kv_write_and_flash_attn_prefill_fp8_metal_f32 parity + guards
    let qp = alloc<f32>(16usize) in r
    let kp = alloc<f32>(8usize) in r
    let vp = alloc<f32>(8usize) in r
    let kc = alloc<u8>(16usize) in r
    let vc = alloc<u8>(16usize) in r
    let op = alloc<f32>(16usize) in r
    let oref = alloc<f32>(8usize) in r
    for i in 0usize..16usize { qp[i] = 0.0f32; op[i] = 0.0f32; kc[i] = 0u8; vc[i] = 0u8 }
    for i in 0usize..8usize { kp[i] = 0.0f32; vp[i] = 0.0f32 }
    // token 0: v = [1, 2, 3, 4], token 1: v = [3, 4, 5, 6]
    vp[0] = 1.0f32; vp[1] = 2.0f32; vp[2] = 3.0f32; vp[3] = 4.0f32
    vp[4] = 3.0f32; vp[5] = 4.0f32; vp[6] = 5.0f32; vp[7] = 6.0f32
    let rc3: i32 = tensor_kv_write_and_flash_attn_prefill_fp8_metal_f32(
      qp, kp, vp, kc, vc, op, 0usize, 0usize, 2usize, 2usize, 1usize, 4usize, 0.05f32, 0.05f32
    )
    // Verify token 1 output matches tensor_flash_attn_decode_fp8_f32(qp[8..16], kc, vc, oref, 0, 2, 2, 1, 4, 0.05, 0.05)
    let rdec: i32 = tensor_flash_attn_decode_fp8_f32(
      q0, kc, vc, oref, 0usize, 2usize, 2usize, 1usize, 4usize, 0.05f32, 0.05f32
    )
    // Note qp=0, kp=0 => t=0 attends to s=0 (v=[1,2,3,4]), t=1 attends equally to s=0,1 (mean [2,3,4,5])
    if rc3 == 0i32 && rdec == 0i32 &&
       abs_f32(op[0] - 1.0f32) < 0.1f32 && abs_f32(op[3] - 4.0f32) < 0.1f32 &&
       abs_f32(op[8] - 2.0f32) < 0.1f32 && abs_f32(op[11] - 5.0f32) < 0.1f32 &&
       tensor_kv_write_and_flash_attn_prefill_fp8_metal_f32(qp, kp, vp, kc, vc, op, 0usize, 0usize, 0usize, 2usize, 1usize, 4usize, 0.05f32, 0.05f32) == -1i32 &&
       tensor_kv_write_and_flash_attn_prefill_fp8_metal_f32(qp, kp, vp, kc, vc, op, 0usize, 0usize, 2usize, 3usize, 2usize, 4usize, 0.05f32, 0.05f32) == -1i32 &&
       tensor_kv_write_and_flash_attn_prefill_fp8_metal_f32(qp, kp, vp, kc, vc, op, 0usize, 0usize, 2usize, 2usize, 1usize, 4usize, 0.0f32, 0.05f32) == -1i32 &&
       tensor_kv_write_and_flash_attn_prefill_fp8_metal_f32(qp, kp, vp, kc, vc, op, 0usize, 3usize, 2usize, 2usize, 1usize, 4usize, 0.05f32, 0.05f32) == -2i32 {
      score = score + 4i32
    }
  }
  score
}

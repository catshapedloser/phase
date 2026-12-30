// Stage-2 bootstrap parity test for Metal transformer layer ops (bid 79..83):
// tensor_vec_add_metal_f32, tensor_bias_add_metal_f32, tensor_rmsnorm_offset_metal_f32,
// tensor_kv_cache_write_f32_metal, tensor_kv_cache_write_fp8_metal_f32.

fn abs_f32(x: f32) -> f32 {
  if x < 0.0f32 {
    return 0.0f32 - x
  }
  return x
}

fn main() -> i64 {
  let mut mask: i64 = 0

  region r {
    // Bit 0: tensor_vec_add_metal_f32 + guards
    let a = alloc<f32>(8) in r
    let b = alloc<f32>(8) in r
    let mut i: usize = 0
    while i < 8 {
      a[i] = (i as f32) * 1.5f32
      b[i] = 0.5f32 + (i as f32) * 0.25f32
      i = i + 1
    }
    let rc0 = tensor_vec_add_metal_f32(a, b, 8)
    let rc0_z = tensor_vec_add_metal_f32(a, b, 0)
    let rc0_bad = tensor_vec_add_metal_f32(a, b, 9)
    let mut ok0: i64 = 1
    if rc0 != 0 || rc0_z != 0 || rc0_bad != -2 {
      ok0 = 0
    }
    if abs_f32(a[0] - 0.5f32) >= 0.001f32 || abs_f32(a[7] - 12.75f32) >= 0.001f32 {
      ok0 = 0
    }
    if ok0 == 1 {
      mask = mask + 1
    }

    // Bit 1: tensor_bias_add_metal_f32 + offset + guards
    let mat = alloc<f32>(12) in r
    let bias_tbl = alloc<f32>(12) in r
    i = 0
    while i < 12 {
      mat[i] = (i as f32) * 0.5f32
      bias_tbl[i] = (i as f32) * 0.1f32 + 1.0f32
      i = i + 1
    }
    let rc1 = tensor_bias_add_metal_f32(mat, bias_tbl, 4, 3, 4)
    let rc1_z = tensor_bias_add_metal_f32(mat, bias_tbl, 4, 0, 4)
    let rc1_bad = tensor_bias_add_metal_f32(mat, bias_tbl, 9, 3, 4)
    let mut ok1: i64 = 1
    if rc1 != 0 || rc1_z != 0 || rc1_bad != -2 {
      ok1 = 0
    }
    if abs_f32(mat[0] - 1.4f32) >= 0.001f32 || abs_f32(mat[11] - 7.2f32) >= 0.001f32 {
      ok1 = 0
    }
    if ok1 == 1 {
      mask = mask + 2
    }

    // Bit 2: tensor_rmsnorm_offset_metal_f32 matches tensor_rmsnorm_f32 + guards
    let x = alloc<f32>(8) in r
    let w_tbl = alloc<f32>(12) in r
    let w_sub = alloc<f32>(4) in r
    let o_ref = alloc<f32>(8) in r
    let o_off = alloc<f32>(8) in r
    i = 0
    while i < 8 {
      x[i] = ((i as i64) - 4) as f32 * 0.5f32 + 0.25f32
      i = i + 1
    }
    i = 0
    while i < 12 {
      w_tbl[i] = 0.8f32 + (i as f32) * 0.1f32
      i = i + 1
    }
    i = 0
    while i < 4 {
      w_sub[i] = w_tbl[4 + i]
      i = i + 1
    }
    let rc2_r = tensor_rmsnorm_f32(x, w_sub, o_ref, 2, 4, 0.00001f32)
    let rc2_o = tensor_rmsnorm_offset_metal_f32(x, w_tbl, 4, o_off, 2, 4, 0.00001f32)
    let rc2_b1 = tensor_rmsnorm_offset_metal_f32(x, w_tbl, 4, o_off, 2, 4, -0.5f32)
    let rc2_b2 = tensor_rmsnorm_offset_metal_f32(x, w_tbl, 9, o_off, 2, 4, 0.00001f32)
    let mut ok2: i64 = 1
    if rc2_r != 0 || rc2_o != 0 || rc2_b1 != -1 || rc2_b2 != -2 {
      ok2 = 0
    }
    i = 0
    while i < 8 {
      if abs_f32(o_ref[i] - o_off[i]) >= 0.001f32 {
        ok2 = 0
      }
      i = i + 1
    }
    if ok2 == 1 {
      mask = mask + 4
    }

    // Bit 3: tensor_kv_cache_write_f32_metal + guards
    let ks = alloc<f32>(4) in r
    let vs = alloc<f32>(4) in r
    let kc = alloc<f32>(20) in r
    let vc = alloc<f32>(20) in r
    i = 0
    while i < 4 {
      ks[i] = 1.0f32 + (i as f32) * 0.5f32
      vs[i] = -2.0f32 + (i as f32) * 0.25f32
      i = i + 1
    }
    let rc3 = tensor_kv_cache_write_f32_metal(ks, vs, kc, vc, 4, 2, 4)
    let rc3_bad = tensor_kv_cache_write_f32_metal(ks, vs, kc, vc, 4, 4, 4)
    let mut ok3: i64 = 1
    if rc3 != 0 || rc3_bad != -2 {
      ok3 = 0
    }
    if abs_f32(kc[12] - 1.0f32) >= 0.001f32 || abs_f32(vc[15] - (-1.25f32)) >= 0.001f32 {
      ok3 = 0
    }
    if ok3 == 1 {
      mask = mask + 8
    }

    // Bit 4: tensor_kv_cache_write_fp8_metal_f32 matches tensor_fp8_e4m3_quant_f32 + guards
    let k_fp8 = alloc<u8>(20) in r
    let v_fp8 = alloc<u8>(20) in r
    let k_ref = alloc<u8>(4) in r
    let v_ref = alloc<u8>(4) in r
    let rc4_rk = tensor_fp8_e4m3_quant_f32(ks, k_ref, 4, 0.5f32)
    let rc4_rv = tensor_fp8_e4m3_quant_f32(vs, v_ref, 4, 0.25f32)
    let rc4 = tensor_kv_cache_write_fp8_metal_f32(ks, vs, k_fp8, v_fp8, 4, 2, 4, 0.5f32, 0.25f32)
    let rc4_z = tensor_kv_cache_write_fp8_metal_f32(ks, vs, k_fp8, v_fp8, 4, 2, 0, 0.5f32, 0.25f32)
    let rc4_b1 = tensor_kv_cache_write_fp8_metal_f32(ks, vs, k_fp8, v_fp8, 4, 2, 4, 0.0f32, 0.25f32)
    let rc4_b2 = tensor_kv_cache_write_fp8_metal_f32(ks, vs, k_fp8, v_fp8, 4, 4, 4, 0.5f32, 0.25f32)
    let mut ok4: i64 = 1
    if rc4_rk != 0 || rc4_rv != 0 || rc4 != 0 || rc4_z != 0 || rc4_b1 != -1 || rc4_b2 != -2 {
      ok4 = 0
    }
    i = 0
    while i < 4 {
      if k_fp8[12 + i] != k_ref[i] || v_fp8[12 + i] != v_ref[i] {
        ok4 = 0
      }
      i = i + 1
    }
    if ok4 == 1 {
      mask = mask + 16
    }
  }

  return mask
}

// Stage-2 bootstrap parity test for Metal LLM tensor & batch builtins (bid 39..56, 76..78).

fn abs_f32(x: f32) -> f32 {
  if x < 0.0f32 {
    return 0.0f32 - x
  }
  return x
}

fn main() -> i64 {
  let mut mask: i64 = 0

  // Bit 0: tensor_metal_available() == 1 on Apple Silicon
  if tensor_metal_available() == 1 {
    mask = mask + 1
  }

  region r {
    // Bit 1: tensor_silu_mul_metal_f32 parity + guard
    let gate = alloc<f32>(16) in r
    let up = alloc<f32>(16) in r
    let o_cpu = alloc<f32>(16) in r
    let o_gpu = alloc<f32>(16) in r
    let mut i: usize = 0
    while i < 16 {
      gate[i] = ((i as i64) - 8) as f32 * 0.25f32
      up[i] = ((i % 5) as f32 - 2.0f32) * 0.5f32
      i = i + 1
    }
    let rc1_c = tensor_silu_mul_f32(gate, up, o_cpu, 16)
    let rc1_g = tensor_silu_mul_metal_f32(gate, up, o_gpu, 16)
    let rc1_bad = tensor_silu_mul_metal_f32(gate, up, o_gpu, 17)
    let mut ok1: i64 = 1
    if rc1_c != 0 || rc1_g != 0 || rc1_bad != -2 {
      ok1 = 0
    }
    i = 0
    while i < 16 {
      if abs_f32(o_cpu[i] - o_gpu[i]) >= 0.001f32 {
        ok1 = 0
      }
      i = i + 1
    }
    if ok1 == 1 {
      mask = mask + 2
    }

    // Bit 2: tensor_softmax_metal_f32 parity + guard
    let sm_c = alloc<f32>(16) in r
    let sm_g = alloc<f32>(16) in r
    let rc2_c = tensor_softmax_f32(gate, sm_c, 2, 8)
    let rc2_g = tensor_softmax_metal_f32(gate, sm_g, 2, 8)
    let rc2_bad = tensor_softmax_metal_f32(gate, sm_g, 2, 0)
    let mut ok2: i64 = 1
    if rc2_c != 0 || rc2_g != 0 || rc2_bad != -1 {
      ok2 = 0
    }
    i = 0
    while i < 16 {
      if abs_f32(sm_c[i] - sm_g[i]) >= 0.001f32 {
        ok2 = 0
      }
      i = i + 1
    }
    if ok2 == 1 {
      mask = mask + 4
    }

    // Bit 3: tensor_rmsnorm_metal_f32 parity
    let w = alloc<f32>(8) in r
    let rn_c = alloc<f32>(16) in r
    let rn_g = alloc<f32>(16) in r
    i = 0
    while i < 8 {
      w[i] = 1.0f32 + (i as f32) * 0.1f32
      i = i + 1
    }
    let rc3_c = tensor_rmsnorm_f32(gate, w, rn_c, 2, 8, 0.00001f32)
    let rc3_g = tensor_rmsnorm_metal_f32(gate, w, rn_g, 2, 8, 0.00001f32)
    let mut ok3: i64 = 1
    if rc3_c != 0 || rc3_g != 0 {
      ok3 = 0
    }
    i = 0
    while i < 16 {
      if abs_f32(rn_c[i] - rn_g[i]) >= 0.001f32 {
        ok3 = 0
      }
      i = i + 1
    }
    if ok3 == 1 {
      mask = mask + 8
    }

    // Bit 4: tensor_argmax_metal_f32 parity + guards
    gate[11] = 99.5f32
    let am_c = tensor_argmax_f32(gate, 16)
    let am_g = tensor_argmax_metal_f32(gate, 16)
    let am_bad0 = tensor_argmax_metal_f32(gate, 0)
    let am_bad1 = tensor_argmax_metal_f32(gate, 17)
    if am_c == 11 && am_g == 11 && am_bad0 == -1 && am_bad1 == -2 {
      mask = mask + 16
    }

    // Bit 5: tensor_rope_metal_f32 parity + guard
    let q_c = alloc<f32>(16) in r
    let k_c = alloc<f32>(8) in r
    let q_g = alloc<f32>(16) in r
    let k_g = alloc<f32>(8) in r
    i = 0
    while i < 16 {
      let v: f32 = (i as f32) * 0.125f32 - 0.75f32
      q_c[i] = v
      q_g[i] = v
      i = i + 1
    }
    i = 0
    while i < 8 {
      let v: f32 = (i as f32) * 0.25f32 - 0.5f32
      k_c[i] = v
      k_g[i] = v
      i = i + 1
    }
    let rc5_c = tensor_rope_f32(q_c, k_c, 2, 1, 8, 5, 10000.0f32)
    let rc5_g = tensor_rope_metal_f32(q_g, k_g, 2, 1, 8, 5, 10000.0f32)
    let rc5_bad = tensor_rope_metal_f32(q_g, k_g, 2, 1, 7, 5, 10000.0f32)
    let mut ok5: i64 = 1
    if rc5_c != 0 || rc5_g != 0 || rc5_bad != -1 {
      ok5 = 0
    }
    i = 0
    while i < 16 {
      if abs_f32(q_c[i] - q_g[i]) >= 0.001f32 {
        ok5 = 0
      }
      i = i + 1
    }
    if ok5 == 1 {
      mask = mask + 32
    }

    // Bit 6: tensor_fp8_e4m3_quant_metal_f32 + tensor_matmul_metal_fp8_e4m3_f32
    let src_w = alloc<f32>(16) in r
    let q_u8_c = alloc<u8>(16) in r
    let q_u8_g = alloc<u8>(16) in r
    let x_fp8 = alloc<f32>(8) in r
    let y_fp8_c = alloc<f32>(8) in r
    let y_fp8_g = alloc<f32>(8) in r
    i = 0
    while i < 16 {
      src_w[i] = ((i as i64) - 8) as f32 * 0.5f32
      i = i + 1
    }
    i = 0
    while i < 8 {
      x_fp8[i] = 0.5f32 + (i as f32) * 0.25f32
      i = i + 1
    }
    let rc6_qc = tensor_fp8_e4m3_quant_f32(src_w, q_u8_c, 16, 1.0f32)
    let rc6_qg = tensor_fp8_e4m3_quant_metal_f32(src_w, q_u8_g, 16, 1.0f32)
    let rc6_mc = tensor_matmul_fp8_e4m3_f32(x_fp8, q_u8_c, y_fp8_c, 2, 4, 4, 1.0f32)
    let rc6_mg = tensor_matmul_metal_fp8_e4m3_f32(x_fp8, q_u8_g, y_fp8_g, 2, 4, 4, 1.0f32)
    let mut ok6: i64 = 1
    if rc6_qc != 0 || rc6_qg != 0 || rc6_mc != 0 || rc6_mg != 0 {
      ok6 = 0
    }
    i = 0
    while i < 16 {
      if q_u8_c[i] != q_u8_g[i] {
        ok6 = 0
      }
      i = i + 1
    }
    i = 0
    while i < 8 {
      if abs_f32(y_fp8_c[i] - y_fp8_g[i]) >= 0.01f32 {
        ok6 = 0
      }
      i = i + 1
    }
    if ok6 == 1 {
      mask = mask + 64
    }

    // Bit 7: tensor_matmul_metal_bf16_f32 + tensor_matmul_metal_f16_f32
    let w_bf16 = alloc<u16>(16) in r
    let w_f16 = alloc<u16>(16) in r
    let y_bf_c = alloc<f32>(8) in r
    let y_bf_g = alloc<f32>(8) in r
    let y_f16_c = alloc<f32>(8) in r
    let y_f16_g = alloc<f32>(8) in r
    i = 0
    while i < 16 {
      w_bf16[i] = 16256u16
      w_f16[i] = 15360u16
      i = i + 1
    }
    let rc7_bc = tensor_matmul_bf16_f32(x_fp8, w_bf16, y_bf_c, 2, 4, 4)
    let rc7_bg = tensor_matmul_metal_bf16_f32(x_fp8, w_bf16, y_bf_g, 2, 4, 4)
    let rc7_fc = tensor_matmul_f16_f32(x_fp8, w_f16, y_f16_c, 2, 4, 4)
    let rc7_fg = tensor_matmul_metal_f16_f32(x_fp8, w_f16, y_f16_g, 2, 4, 4)
    let mut ok7: i64 = 1
    if rc7_bc != 0 || rc7_bg != 0 || rc7_fc != 0 || rc7_fg != 0 {
      ok7 = 0
    }
    i = 0
    while i < 8 {
      if abs_f32(y_bf_c[i] - y_bf_g[i]) >= 0.01f32 || abs_f32(y_f16_c[i] - y_f16_g[i]) >= 0.01f32 {
        ok7 = 0
      }
      i = i + 1
    }
    if ok7 == 1 {
      mask = mask + 128
    }

    // Bit 8: tensor_metal_batch_begin / barrier / commit state machine
    let b0 = tensor_metal_batch_barrier()
    let b1 = tensor_metal_batch_begin()
    let b2 = tensor_metal_batch_barrier()
    let b3 = tensor_metal_batch_commit()
    let b4 = tensor_metal_batch_barrier()
    if b0 == -1 && b1 == 0 && b2 == 0 && b3 == 0 && b4 == -1 {
      mask = mask + 256
    }
  }

  return mask
}

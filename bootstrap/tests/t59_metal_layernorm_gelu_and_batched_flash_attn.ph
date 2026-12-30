fn abs_f32(x: f32) -> f32 {
  if x < 0.0f32 { return 0.0f32 - x }
  return x
}

fn main() -> i32 {
  let mut score: i32 = 0i32
  region r {
    // 1. tanh builtin parity
    let th0: f64 = tanh(0.0)
    let th1: f64 = tanh(1.0)
    if th0 > -0.0001 && th0 < 0.0001 && th1 > 0.7615 && th1 < 0.7617 {
      score = score + 1i32
    }

    // 2. tensor_layernorm_metal_f32 with offsets + guards
    let rows: usize = 2usize
    let dim: usize = 4usize
    let x = alloc<f32>(8usize) in r
    let w = alloc<f32>(8usize) in r
    let b = alloc<f32>(8usize) in r
    let out = alloc<f32>(8usize) in r
    let short_buf = alloc<f32>(2usize) in r

    x[0] = 1.0f32; x[1] = 2.0f32; x[2] = 3.0f32; x[3] = 4.0f32
    x[4] = -2.0f32; x[5] = 0.0f32; x[6] = 2.0f32; x[7] = 4.0f32
    for i in 0usize..8usize {
      w[i] = 1.0f32
      b[i] = 0.0f32
    }
    // Put non-trivial weights/bias at offset 4
    w[4] = 2.0f32; w[5] = 2.0f32; w[6] = 2.0f32; w[7] = 2.0f32
    b[4] = 0.5f32; b[5] = 0.5f32; b[6] = 0.5f32; b[7] = 0.5f32

    let rc_ln: i32 = tensor_layernorm_metal_f32(x, w, 4usize, b, 4usize, out, rows, dim, 0.000001f32)
    // For [1,2,3,4]: mean=2.5, var=1.25, inv=1/sqrt(1.250001)=0.8944268
    // out[0] = (-1.5 * 0.8944268) * 2 + 0.5 = -2.18328
    // out[3] = (1.5 * 0.8944268) * 2 + 0.5 = 3.18328
    if rc_ln == 0i32 && abs_f32(out[0] - (-2.18328f32)) < 0.002f32 && abs_f32(out[3] - 3.18328f32) < 0.002f32 {
      score = score + 2i32
    }

    // LayerNorm guards
    if tensor_layernorm_metal_f32(x, w, 0usize, b, 0usize, out, rows, 0usize, 0.000001f32) == -1i32 &&
       tensor_layernorm_metal_f32(x, w, 0usize, b, 0usize, out, rows, dim, -1.0f32) == -1i32 &&
       tensor_layernorm_metal_f32(x, w, 5usize, b, 0usize, out, rows, dim, 0.000001f32) == -2i32 &&
       tensor_layernorm_metal_f32(x, w, 0usize, b, 0usize, short_buf, rows, dim, 0.000001f32) == -2i32 &&
       tensor_layernorm_metal_f32(x, w, 0usize, b, 0usize, out, 0usize, dim, 0.000001f32) == 0i32 {
      score = score + 4i32
    }

    // 3. tensor_gelu_metal_f32 + guards
    let g = alloc<f32>(4usize) in r
    g[0] = -1.0f32; g[1] = 0.0f32; g[2] = 1.0f32; g[3] = 2.0f32
    let rc_g: i32 = tensor_gelu_metal_f32(g, 4usize)
    // GELU(-1) ~= -0.1588, GELU(0) = 0, GELU(1) ~= 0.8412, GELU(2) ~= 1.9546
    if rc_g == 0i32 &&
       abs_f32(g[0] - (-0.1588f32)) < 0.002f32 &&
       abs_f32(g[1]) < 0.001f32 &&
       abs_f32(g[2] - 0.8412f32) < 0.002f32 &&
       abs_f32(g[3] - 1.9546f32) < 0.002f32 &&
       tensor_gelu_metal_f32(short_buf, 4usize) == -2i32 &&
       tensor_gelu_metal_f32(short_buf, 0usize) == 0i32 {
      score = score + 8i32
    }

    // 4. tensor_flash_attn_batched_metal_f32 (batch=2, q_seq=2, kv_seq=2, nh=2, nkv=1, hd=2, causal=1) + guards
    let q = alloc<f32>(16usize) in r
    let k = alloc<f32>(8usize) in r
    let v = alloc<f32>(8usize) in r
    let ao = alloc<f32>(16usize) in r
    for i in 0usize..16usize { q[i] = 0.0f32; ao[i] = 0.0f32 }
    for i in 0usize..8usize { k[i] = 0.0f32; v[i] = 0.0f32 }
    // batch 0: s=0 has v=[10, 20], s=1 has v=[30, 40]
    v[0] = 10.0f32; v[1] = 20.0f32
    v[2] = 30.0f32; v[3] = 40.0f32
    // batch 1: s=0 has v=[5, 15], s=1 has v=[25, 35]
    v[4] = 5.0f32; v[5] = 15.0f32
    v[6] = 25.0f32; v[7] = 35.0f32

    let rc_a: i32 = tensor_flash_attn_batched_metal_f32(q, k, v, ao, 2usize, 2usize, 2usize, 2usize, 1usize, 2usize, 1i32)
    // causal=1, q=k=0 => t=0 attends only to s=0 (v[0..2]), t=1 attends equally to s=0,1 (mean)
    // batch 0, t=0, h=0 => [10, 20]; batch 0, t=1, h=1 => [20, 30]
    // batch 1, t=0, h=0 => [5, 15];  batch 1, t=1, h=1 => [15, 25]
    if rc_a == 0i32 &&
       abs_f32(ao[0] - 10.0f32) < 0.01f32 &&
       abs_f32(ao[6] - 20.0f32) < 0.01f32 &&
       abs_f32(ao[8] - 5.0f32) < 0.01f32 &&
       abs_f32(ao[14] - 15.0f32) < 0.01f32 &&
       tensor_flash_attn_batched_metal_f32(q, k, v, ao, 0usize, 2usize, 2usize, 2usize, 1usize, 2usize, 0i32) == -1i32 &&
       tensor_flash_attn_batched_metal_f32(q, k, v, ao, 2usize, 2usize, 2usize, 3usize, 2usize, 2usize, 0i32) == -1i32 &&
       tensor_flash_attn_batched_metal_f32(q, k, v, short_buf, 2usize, 2usize, 2usize, 2usize, 1usize, 2usize, 0i32) == -2i32 {
      score = score + 16i32
    }
  }
  score
}

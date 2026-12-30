// Deterministic parity test for FP8 E4M3 dequant, FP8 KV-cache GQA decode,
// deduplicated repetition penalty, and O(V log K) top-k/top-p sampling.

fn abs_f32(x: f32) -> f32 {
  if x < 0.0f32 { return -x }
  x
}

pub fn main() -> i64 {
  let mut score: i64 = 0

  region r {
    // 1. FP8 E4M3 quant + dequant exact roundtrip and bounds
    let mut src = alloc<f32>(8usize) in r
    let mut q8 = alloc<u8>(8usize) in r
    let mut dq = alloc<f32>(8usize) in r
    src[0] = 0.0f32
    src[1] = 1.0f32
    src[2] = -1.0f32
    src[3] = 448.0f32
    src[4] = 1000.0f32
    src[5] = -900.0f32
    src[6] = 0.001953125f32
    src[7] = 1.5f32

    if tensor_fp8_e4m3_quant_f32(src, q8, 8usize, 1.0f32) == 0i32 { score = score + 1 }
    if tensor_fp8_e4m3_dequant_f32(q8, dq, 8usize, 1.0f32) == 0i32 { score = score + 2 }
    if abs_f32(dq[0] - 0.0f32) < 1.0e-6f32 { score = score + 4 }
    if abs_f32(dq[1] - 1.0f32) < 1.0e-6f32 { score = score + 8 }
    if abs_f32(dq[2] + 1.0f32) < 1.0e-6f32 { score = score + 16 }
    if abs_f32(dq[3] - 448.0f32) < 1.0e-4f32 { score = score + 32 }
    if abs_f32(dq[4] - 448.0f32) < 1.0e-4f32 { score = score + 64 }
    if abs_f32(dq[5] + 448.0f32) < 1.0e-4f32 { score = score + 128 }
    if abs_f32(dq[6] - 0.001953125f32) < 1.0e-6f32 { score = score + 256 }
    if abs_f32(dq[7] - 1.5f32) < 1.0e-6f32 { score = score + 512 }
    // Bounds check: n > buffer len -> -2
    if tensor_fp8_e4m3_dequant_f32(q8, dq, 16usize, 1.0f32) == -2i32 { score = score + 1024 }

    // 2. FP8 KV-cache FlashAttention decode parity vs f32 decode
    let n_heads: usize = 4usize
    let n_kv_heads: usize = 2usize
    let head_dim: usize = 4usize
    let seq_len: usize = 3usize
    let kv_dim: usize = n_kv_heads * head_dim
    let kv_base: usize = 24usize
    let k_scale: f32 = 0.125f32
    let v_scale: f32 = 0.25f32

    let q: [f32; 16] = [
      1.0f32, 0.5f32, -0.5f32, 0.25f32,
      -0.5f32, 1.0f32, 0.25f32, 0.5f32,
      0.25f32, -0.25f32, 1.0f32, 0.5f32,
      0.5f32, 0.25f32, -0.5f32, 1.0f32
    ]
    let mut k_f32 = alloc<f32>(48usize) in r
    let mut v_f32 = alloc<f32>(48usize) in r
    let mut k_fp8 = alloc<u8>(48usize) in r
    let mut v_fp8 = alloc<u8>(48usize) in r
    let mut k_deq = alloc<f32>(48usize) in r
    let mut v_deq = alloc<f32>(48usize) in r
    for i in 0usize..48usize {
      k_f32[i] = 0.0f32
      v_f32[i] = 0.0f32
    }
    for t in 0usize..seq_len {
      for kh in 0usize..n_kv_heads {
        for d in 0usize..head_dim {
          let idx: usize = kv_base + t * kv_dim + kh * head_dim + d
          k_f32[idx] = ((t + 1usize) as f32) * 0.25f32 - (d as f32) * 0.125f32
          v_f32[idx] = ((t + 1usize) as f32) * 0.5f32 + (kh as f32) * 0.5f32
        }
      }
    }
    let _ = tensor_fp8_e4m3_quant_f32(k_f32, k_fp8, 48usize, k_scale)
    let _ = tensor_fp8_e4m3_quant_f32(v_f32, v_fp8, 48usize, v_scale)
    let _ = tensor_fp8_e4m3_dequant_f32(k_fp8, k_deq, 48usize, k_scale)
    let _ = tensor_fp8_e4m3_dequant_f32(v_fp8, v_deq, 48usize, v_scale)

    let mut out_ref = alloc<f32>(16usize) in r
    let mut out_fp8 = alloc<f32>(16usize) in r
    let rc_ref: i32 = tensor_flash_attn_decode_f32(&q, k_deq, v_deq, out_ref, kv_base, seq_len, n_heads, n_kv_heads, head_dim)
    let rc_fp8: i32 = tensor_flash_attn_decode_fp8_f32(&q, k_fp8, v_fp8, out_fp8, kv_base, seq_len, n_heads, n_kv_heads, head_dim, k_scale, v_scale)
    if rc_ref == 0i32 && rc_fp8 == 0i32 { score = score + 2048 }

    let mut attn_ok: i64 = 1
    for i in 0usize..16usize {
      if abs_f32(out_fp8[i] - out_ref[i]) >= 0.001f32 { attn_ok = 0 }
    }
    if attn_ok == 1 { score = score + 4096 }
    // Bounds check: kv_base=40 overflows 48-element cache -> -2
    if tensor_flash_attn_decode_fp8_f32(&q, k_fp8, v_fp8, out_fp8, 40usize, seq_len, n_heads, n_kv_heads, head_dim, k_scale, v_scale) == -2i32 {
      score = score + 8192
    }

    // 3. Repetition penalty dedup, signs, and bounds
    let mut logits: [f32; 5] = [4.0f32, -2.0f32, 3.0f32, 1.0f32, -0.5f32]
    let recent: [i64; 4] = [0i64, 1i64, 0i64, 99i64]
    if tensor_apply_rep_penalty_f32(&mut logits, 5usize, &recent, 4usize, 2.0f32) == 0i32 { score = score + 16384 }
    if abs_f32(logits[0] - 2.0f32) < 0.001f32 && abs_f32(logits[1] + 4.0f32) < 0.001f32 && abs_f32(logits[2] - 3.0f32) < 0.001f32 {
      score = score + 32768
    }
    if tensor_apply_rep_penalty_f32(&mut logits, 10usize, &recent, 4usize, 1.2f32) == -2i32 { score = score + 65536 }
    if tensor_apply_rep_penalty_f32(&mut logits, 5usize, &recent, 4usize, 0.0f32) == -1i32 { score = score + 131072 }

    // 4. Top-k + top-p nucleus sampling (greedy, top_k=1, top_k=2, nucleus, 1024-vocab min-heap)
    let slog: [f32; 5] = [1.0f32, 5.0f32, 4.0f32, 0.0f32, -2.0f32]
    if tensor_sample_top_p_f32(&slog, 5usize, 0.0f32, 5usize, 0.9f32, 0.99f32) == 1i64 { score = score + 262144 }
    if tensor_sample_top_p_f32(&slog, 5usize, 1.0f32, 1usize, 0.9f32, 0.99f32) == 1i64 { score = score + 524288 }
    if tensor_sample_top_p_f32(&slog, 5usize, 1.0f32, 2usize, 1.0f32, 0.05f32) == 1i64 { score = score + 1048576 }
    if tensor_sample_top_p_f32(&slog, 5usize, 1.0f32, 2usize, 1.0f32, 0.95f32) == 2i64 { score = score + 2097152 }
    if tensor_sample_top_p_f32(&slog, 5usize, 1.0f32, 5usize, 0.5f32, 0.99f32) == 1i64 { score = score + 4194304 }

    let mut vocab = alloc<f32>(1024usize) in r
    for i in 0usize..1024usize { vocab[i] = -10.0f32 }
    vocab[333usize] = 8.0f32
    vocab[888usize] = 8.0f32
    let t_lo: i64 = tensor_sample_top_p_f32(vocab, 1024usize, 1.0f32, 8usize, 0.95f32, 0.1f32)
    let t_hi: i64 = tensor_sample_top_p_f32(vocab, 1024usize, 1.0f32, 8usize, 0.95f32, 0.9f32)
    if t_lo == 333i64 && t_hi == 888i64 { score = score + 8388608 }
  }

  // Expected: 2^24 - 1 = 16777215
  score
}

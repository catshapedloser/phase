// Test 49: Single-token GQA KV-cache FlashAttention decode + zero-copy mmap BF16/F16 prefill matmul

#test
fn test_decode_and_mmap_prefill() {
  // 1. Single-token GQA KV-cache FlashAttention decode (n_heads=2, n_kv_heads=1, head_dim=2, seq_len=2, kv_base=4)
  let q: [f32; 4] = [1.0f32, 0.0f32, 0.0f32, 1.0f32]
  let k_cache: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 1.0f32, 0.0f32, 0.0f32, 1.0f32]
  let v_cache: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 10.0f32, 20.0f32, 30.0f32, 40.0f32]
  let mut out: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  assert(tensor_flash_attn_decode_f32(&q, &k_cache, &v_cache, &mut out, 4usize, 2usize, 2usize, 1usize, 2usize) == 0i32)
  assert(tensor_flash_attn_decode_f32(&q, &k_cache, &v_cache, &mut out, 6usize, 2usize, 2usize, 1usize, 2usize) == -2i32)

  // 2. Zero-copy mmap BF16/F16 matmul
  let path: str = "/tmp/t49_mmap_weights.bin"
  let raw: [u8; 32] = [
    128u8, 63u8, 0u8, 64u8, 128u8, 191u8, 0u8, 63u8,
    0u8, 63u8, 128u8, 63u8, 128u8, 63u8, 128u8, 191u8,
    0u8, 60u8, 0u8, 64u8, 0u8, 188u8, 0u8, 56u8,
    0u8, 56u8, 0u8, 60u8, 0u8, 60u8, 0u8, 188u8
  ]
  assert(write_bytes(path, &raw) == 32i64)
  let h: i64 = mmap_open(path)
  assert(h > 0i64)

  let x: [f32; 8] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, -1.0f32, 0.5f32, 2.0f32, 1.0f32]
  let mut ob: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  let mut oh: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  assert(mmap_matmul_bf16_f32(h, 0i64, &x, &mut ob, 2usize, 2usize, 4usize) == 0i32)
  assert(mmap_matmul_f16_f32(h, 16i64, &x, &mut oh, 2usize, 2usize, 4usize) == 0i32)
  assert(mmap_matmul_bf16_f32(h, 24i64, &x, &mut ob, 2usize, 2usize, 4usize) == -4i32)
  assert(((ob[0] * 10.0f32) as i64) == 40)
  assert(((oh[1] * 10.0f32) as i64) == 15)
  assert(mmap_close(h) == 0i64)
  assert(mmap_live_handles() == 0i64)
}

pub fn main() -> i64 {
  let q: [f32; 4] = [1.0f32, 0.0f32, 0.0f32, 1.0f32]
  let k_cache: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 1.0f32, 0.0f32, 0.0f32, 1.0f32]
  let v_cache: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 10.0f32, 20.0f32, 30.0f32, 40.0f32]
  let mut out: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  let _r0 = tensor_flash_attn_decode_f32(&q, &k_cache, &v_cache, &mut out, 4usize, 2usize, 2usize, 1usize, 2usize)

  let path: str = "/tmp/t49_mmap_weights.bin"
  let raw: [u8; 32] = [
    128u8, 63u8, 0u8, 64u8, 128u8, 191u8, 0u8, 63u8,
    0u8, 63u8, 128u8, 63u8, 128u8, 63u8, 128u8, 191u8,
    0u8, 60u8, 0u8, 64u8, 0u8, 188u8, 0u8, 56u8,
    0u8, 56u8, 0u8, 60u8, 0u8, 60u8, 0u8, 188u8
  ]
  let _wb = write_bytes(path, &raw)
  let h: i64 = mmap_open(path)
  let x: [f32; 8] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, -1.0f32, 0.5f32, 2.0f32, 1.0f32]
  let mut ob: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  let mut oh: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  let _r1 = mmap_matmul_bf16_f32(h, 0i64, &x, &mut ob, 2usize, 2usize, 4usize)
  let _r2 = mmap_matmul_f16_f32(h, 16i64, &x, &mut oh, 2usize, 2usize, 4usize)
  let _cl = mmap_close(h)
  // (out[0]+out[1]+out[2]+out[3]) ~ 100 (symmetric), ob[0]*10=40, oh[1]*10=15 -> 155
  ((out[0] + out[1] + out[2] + out[3] + 0.5f32) as i64) + ((ob[0] * 10.0f32) as i64) + ((oh[1] * 10.0f32) as i64)
}

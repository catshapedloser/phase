// Test 48: Quantized BF16/F16/FP8 E4M3 matmul, RoPE, causal FlashAttention, and >32-arg function calls

pub fn sum36(
  a0: i64, a1: i64, a2: i64, a3: i64, a4: i64, a5: i64,
  a6: i64, a7: i64, a8: i64, a9: i64, a10: i64, a11: i64,
  a12: i64, a13: i64, a14: i64, a15: i64, a16: i64, a17: i64,
  a18: i64, a19: i64, a20: i64, a21: i64, a22: i64, a23: i64,
  a24: i64, a25: i64, a26: i64, a27: i64, a28: i64, a29: i64,
  a30: i64, a31: i64, a32: i64, a33: i64, a34: i64, a35: i64
) -> i64 {
  a0 + a1 + a2 + a3 + a4 + a5 +
  a6 + a7 + a8 + a9 + a10 + a11 +
  a12 + a13 + a14 + a15 + a16 + a17 +
  a18 + a19 + a20 + a21 + a22 + a23 +
  a24 + a25 + a26 + a27 + a28 + a29 +
  a30 + a31 + a32 + a33 + a34 + a35
}

fn write_view(q: &[f32], k: &[f32], v: &[f32], target: &mut [f32]) {
  assert(tensor_flash_attn_f32(q, k, v, &mut target[1usize..9usize], 2, 1, 1, 4, 1) == 0)
}

#test
fn test_quant_transformer_and_high_arity() {
  let s36 = sum36(
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12
  )
  assert(s36 == 234)

  // BF16 & F16 matmul
  let a: [f32; 8] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, -1.0f32, 0.5f32, 2.0f32, 1.0f32]
  let w_bf16: [u16; 8] = [16256, 16384, 49024, 16128, 16128, 16256, 16256, 49024]
  let mut o_bf16: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  assert(tensor_matmul_bf16_f32(&a, &w_bf16, &mut o_bf16, 2, 2, 4) == 0)
  assert(((o_bf16[0] * 10.0f32) as i64) == 40)
  assert(((o_bf16[1] * 10.0f32) as i64) == 15)

  let w_f16: [u16; 8] = [15360, 16384, 48128, 14336, 14336, 15360, 15360, 48128]
  let mut o_f16: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  assert(tensor_matmul_f16_f32(&a, &w_f16, &mut o_f16, 2, 2, 4) == 0)
  assert(((o_f16[0] * 10.0f32) as i64) == 40)

  // FP8 E4M3 quant + matmul
  let w_f32: [f32; 8] = [1.0f32, 0.5f32, -1.0f32, 2.0f32, 0.5f32, 1.0f32, 2.0f32, -0.5f32]
  let mut w_fp8: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 0]
  assert(tensor_fp8_e4m3_quant_f32(&w_f32, &mut w_fp8, 8, 1.0f32) == 0)
  let mut o_fp8: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  assert(tensor_matmul_fp8_e4m3_f32(&a, &w_fp8, &mut o_fp8, 2, 2, 4, 0.5f32) == 0)
  assert(((o_fp8[0] * 10.0f32) as i64) == 35)

  // RoPE + Causal FlashAttention
  let mut q: [f32; 8] = [1.0f32, 0.0f32, 0.5f32, 0.5f32, 0.5f32, 1.0f32, 0.0f32, 0.5f32]
  let mut k: [f32; 8] = [1.0f32, 0.0f32, 0.5f32, 0.5f32, 0.5f32, 1.0f32, 0.0f32, 0.5f32]
  let v: [f32; 8] = [2.0f32, 4.0f32, 6.0f32, 8.0f32, 1.0f32, 3.0f32, 5.0f32, 7.0f32]
  assert(tensor_rope_f32(&mut q, &mut k, 1, 1, 4, 1, 10000.0f32) == 0)
  let mut ao: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
  assert(tensor_flash_attn_f32(&q, &k, &v, &mut ao, 2, 1, 1, 4, 1) == 0)
  // Causal token 0 attends only to token 0 -> ao[0..4] == v[0..4] = 2+4+6+8 = 20
  let s0 = (ao[0] + ao[1] + ao[2] + ao[3] + 0.01f32) as i64
  assert(s0 == 20)

  // A borrowed output is a window into its parent, even through
  // another call. The two neighboring cells must stay untouched.
  region arena {
    let mut frame = alloc<f32>(12usize) in arena
    frame[1usize] = 9.0f32
    frame[10usize] = 11.0f32
    write_view(&q, &k, &v, &mut frame[1usize..11usize])
    assert(frame[1usize] == 9.0f32 && frame[10usize] == 11.0f32)
    assert(frame[2usize] == 2.0f32 && frame[5usize] == 8.0f32)
  }

  // Only the four consumed input cells matter. A result shifted one
  // cell to the right would overwrite a future dot product without a copy.
  region overlap {
    let mut m = alloc<f32>(6usize) in overlap
    for i in 0usize..6usize { m[i] = (i + 1usize) as f32 }
    let b = [5.0f32, 6.0f32, 7.0f32, 8.0f32]
    assert(tensor_matmul_f32(&m[0usize..4usize], &b, &mut m[1usize..5usize], 2, 2, 2) == 0)
    assert(m[1] == 19.0f32 && m[2] == 22.0f32)
    assert(m[3] == 43.0f32 && m[4] == 50.0f32)
    assert(m[0] == 1.0f32 && m[5] == 6.0f32)
  }

  // An invalid request must leave the previous answer untouched.
  assert(tensor_flash_attn_f32(&q, &k, &v, &mut ao, 0x4000000000000000usize, 2, 1, 4, 1) == -2i32)
  q[0] = bitcast_u32_f32(0x7f800000u32)
  assert(tensor_flash_attn_f32(&q, &k, &v, &mut ao, 2, 1, 1, 4, 1) == -3i32)
  assert(ao[0] == 2.0f32)
  assert(tensor_fp8_e4m3_quant_f32(&q, &mut w_fp8, 8, q[0]) == -1i32)
  assert(tensor_matmul_fp8_e4m3_f32(&a, &w_fp8, &mut ao, 1, 1, 1, q[0]) == -1i32)
  assert(tensor_matmul_fp8_e4m3_f32(&a, &w_fp8, &mut ao, 2, 2, 0x8000000000000000usize, 1.0f32) == -2i32)
  assert(ao[0] == 2.0f32)

  // Preserve both zero signs, the two NaN codes and ties to even.
  q[0] = bitcast_u32_f32(0x80000000u32)
  q[1] = bitcast_u32_f32(0x7fc00000u32)
  q[2] = bitcast_u32_f32(0xffc00000u32)
  q[3] = 1.0625f32
  q[4] = 1.1875f32
  q[5] = 0.0f32
  assert(tensor_fp8_e4m3_quant_f32(&q, &mut w_fp8, 8, 1.0f32) == 0)
  assert(w_fp8[0] == 128u8 && w_fp8[1] == 127u8 && w_fp8[2] == 255u8)
  assert(w_fp8[3] == 56u8 && w_fp8[4] == 58u8 && w_fp8[5] == 0u8)
  assert(tensor_fp8_e4m3_dequant_f32(&w_fp8, &mut ao, 8, 1.0f32) == 0)
  assert(bitcast_f32_u32(ao[0]) == 0x80000000u32)
  assert(ao[1] != ao[1] && ao[2] != ao[2])
}

// Phase-LM advances a mutable position and uses the same field names
// at different offsets in a fresh choice. A saved value must not alias it.
struct Position {
  step: usize,
  scale: f32,
}

struct Choice {
  scale: f64,
  step: usize,
}

fn advance(pos: &mut Position) {
  pos.step += 1usize
  pos.scale = 1.0f32 / (1.0f32 - pow(0.9f32, pos.step as f32))
}

fn observe(pos: Position, tick: usize) -> usize {
  pos.step + tick
}

fn tick(pos: &mut Position) -> usize {
  let borrowed = pos
  borrowed.step += 1usize
  0usize
}

fn snapshot(pos: &Position) -> Choice {
  Choice(pos.scale as f64, pos.step)
}

#test
fn training_state() -> bool {
  let mut pos = Position(14usize, 0.0f32)
  let before = pos
  advance(&mut pos)
  let saved = snapshot(&pos)
  let mut next = if saved.step > before.step { saved } else { Choice(0.0, 0usize) }
  next.step = 16usize
  let saved_step = observe(pos, tick(&mut pos))
  let borrow = &mut pos
  borrow.step += 1usize
  let mut left = Position(4usize, 0.0f32)
  let mut right = Position(1usize, 0.0f32)
  let mut other = Position(2usize, 0.0f32)
  let mut selected = if pos.step > other.step { &mut left } else { &mut right }
  selected.step += 1usize
  selected = &mut other
  selected.step += 3usize
  let draw = prng_u64(900101u64, 0u64) % 10000007u64
  let weight = prng_f64(181031u64, 0u64) as f32
  saved_step == 15usize && pos.step == 17usize && left.step == 5usize && right.step == 1usize && other.step == 5usize && before.step == 14usize && saved.step == 15usize && next.step == 16usize &&
    bitcast_f32_u32(saved.scale as f32) == 1067528156u32 &&
    draw == 7156609u64 && bitcast_f32_u32(weight) == 1063123135u32 &&
    wrapping_add(65535u16, 1u16) == 0u16 && wrapping_sub(0u8, 1u8) == 255u8
}

pub fn main() -> i64 {
  if !training_state() { return -1 }
  let s36 = sum36(
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12
  )
  let a: [f32; 8] = [1.0f32, 2.0f32, 3.0f32, 4.0f32, -1.0f32, 0.5f32, 2.0f32, 1.0f32]
  let w_bf16: [u16; 8] = [16256, 16384, 49024, 16128, 16128, 16256, 16256, 49024]
  let mut o_bf16: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  let _r0 = tensor_matmul_bf16_f32(&a, &w_bf16, &mut o_bf16, 2, 2, 4)
  let w_f32: [f32; 8] = [1.0f32, 0.5f32, -1.0f32, 2.0f32, 0.5f32, 1.0f32, 2.0f32, -0.5f32]
  let mut w_fp8: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 0]
  let _r1 = tensor_fp8_e4m3_quant_f32(&w_f32, &mut w_fp8, 8, 1.0f32)
  let mut o_fp8: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
  let _r2 = tensor_matmul_fp8_e4m3_f32(&a, &w_fp8, &mut o_fp8, 2, 2, 4, 0.5f32)
  let mut q: [f32; 8] = [1.0f32, 0.0f32, 0.5f32, 0.5f32, 0.5f32, 1.0f32, 0.0f32, 0.5f32]
  let mut k: [f32; 8] = [1.0f32, 0.0f32, 0.5f32, 0.5f32, 0.5f32, 1.0f32, 0.0f32, 0.5f32]
  let v: [f32; 8] = [2.0f32, 4.0f32, 6.0f32, 8.0f32, 1.0f32, 3.0f32, 5.0f32, 7.0f32]
  let _r3 = tensor_rope_f32(&mut q, &mut k, 1, 1, 4, 1, 10000.0f32)
  let mut ao: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
  let _r4 = tensor_flash_attn_f32(&q, &k, &v, &mut ao, 2, 1, 1, 4, 1)
  // s36=234, o_bf16[0]*10=40, o_fp8[0]*10=35, s0=20 -> 329
  s36 + ((o_bf16[0] * 10.0f32) as i64) + ((o_fp8[0] * 10.0f32) as i64) + ((ao[0] + ao[1] + ao[2] + ao[3] + 0.01f32) as i64)
}

// Unit & regression test for pure safe Phase std/core/tensor_rt.ph
// Covers Group 1:
//   - mpo_ad_region_tape_bytes (overflow + normal cases)
//   - mpo_linear_forward_ltr (exact 4-core LTR contraction)

use std::core::tensor_rt;

fn approx_eq(a: f32, b: f32, eps: f32) -> bool {
  let d = if a > b { a - b } else { b - a }
  return d <= eps
}

fn main() -> i32 {
  // 1. Overflow and edge cases for mpo_ad_region_tape_bytes
  let umax: usize = 18446744073709551615usize
  if mpo_ad_region_tape_bytes(0usize, 1usize, 1usize, 1usize, 1usize) != 0usize { return 1i32 }
  if mpo_ad_region_tape_bytes(16usize, 0usize, 0usize, 0usize, 4usize) != 0usize { return 2i32 }
  if mpo_ad_region_tape_bytes(16usize, 2usize, 3usize, 4usize, 0usize) != 0usize { return 3i32 }
  if mpo_ad_region_tape_bytes(umax, 1usize, 1usize, 1usize, 2usize) != 0usize { return 4i32 }
  if mpo_ad_region_tape_bytes(4usize, umax, 1usize, 1usize, 1usize) != 0usize { return 5i32 }
  if mpo_ad_region_tape_bytes(4usize, 1usize, umax, 1usize, 1usize) != 0usize { return 6i32 }
  if mpo_ad_region_tape_bytes(4usize, 1usize, 1usize, umax, 1usize) != 0usize { return 7i32 }
  if mpo_ad_region_tape_bytes(1024usize, 64usize, 64usize, 64usize, 32usize) != 25165824usize { return 8i32 }

  // 2. Identity 4-core MPO forward LTR test (dims=[2,2,2,2], ranks=[1,1,1,1,1], d_tot=16)
  let dims: [usize; 4] = [2usize, 2usize, 2usize, 2usize]
  let ranks: [usize; 5] = [1usize, 1usize, 1usize, 1usize, 1usize]
  let mut cores: [f32; 16] = [
    1.0f32, 0.0f32, 0.0f32, 1.0f32,
    1.0f32, 0.0f32, 0.0f32, 1.0f32,
    1.0f32, 0.0f32, 0.0f32, 1.0f32,
    1.0f32, 0.0f32, 0.0f32, 1.0f32,
  ]
  let offs: [usize; 4] = [0usize, 4usize, 8usize, 12usize]
  let x: [f32; 16] = [
    1.0f32, 2.0f32, 3.0f32, 4.0f32,
    5.0f32, 6.0f32, 7.0f32, 8.0f32,
    -1.0f32, -2.0f32, -3.0f32, -4.0f32,
    0.5f32, 1.5f32, 2.5f32, 3.5f32,
  ]
  let mut y: [f32; 16] = [0.0f32; 16]
  let mut ba: [f32; 16] = [0.0f32; 16]
  let mut bb: [f32; 16] = [0.0f32; 16]
  let rc = mpo_linear_forward_ltr(
    16usize,
    &dims,
    &ranks,
    &cores,
    &offs,
    &x,
    &mut y,
    1usize,
    &mut ba,
    &mut bb
  )
  if rc != 0usize { return 9i32 }
  let mut i = 0usize
  while i < 16usize {
    if !approx_eq(x[i], y[i], 0.0f32) { return 10i32 }
    i = i + 1usize
  }
  return 0i32
}

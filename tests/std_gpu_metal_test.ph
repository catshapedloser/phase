// Headless-safe unit + live Apple Silicon Metal compute tests for std/gpu_metal.ph.
// Zero unsafe, zero extern "C", zero raw pointers.

use std::gpu_metal::{
  metal_dims_valid,
  metal_rgb_len_ok,
  metal_f32_count_ok,
  metal_live_allocs,
  metal_shader_load,
  metal_shader_load_str,
  metal_shader_free,
  metal_dispatch_rgb,
  metal_buf_alloc_f32,
  metal_buf_free,
  metal_buf_read_f32,
  metal_begin_batch,
  metal_end_batch,
  metal_dispatch_f32
};

fn main() -> i32 {
  // 1. Cold state and invalid handle safety
  if metal_live_allocs() != 0i64 { return 1i32 }
  if metal_end_batch() != -1i32 { return 2i32 }
  metal_shader_free(0i64)
  metal_shader_free(-9i64)
  metal_buf_free(0i64)
  metal_buf_free(-7i64)

  // 2. Pure bounds and overflow validation helpers
  if !metal_dims_valid(16usize, 8usize) { return 3i32 }
  if metal_dims_valid(0usize, 8usize) { return 4i32 }
  if metal_dims_valid(16385usize, 8usize) { return 5i32 }
  if !metal_rgb_len_ok(4usize, 4usize, 48usize) { return 6i32 }
  if metal_rgb_len_ok(4usize, 4usize, 47usize) { return 7i32 }
  if metal_rgb_len_ok(18446744073709551615usize, 2usize, 64usize) { return 8i32 }
  if !metal_f32_count_ok(1usize) { return 9i32 }
  if metal_f32_count_ok(0usize) { return 10i32 }
  if metal_f32_count_ok(18446744073709551615usize) { return 11i32 }

  // 3. Fail-closed shader load validation
  let empty_b = tensor<u8>[0usize](0u8)
  let dummy = tensor<u8>[4usize](107u8)
  if metal_shader_load(empty_b.as_flat(), dummy.as_flat()) != -1i64 { return 12i32 }
  if metal_shader_load(dummy.as_flat(), empty_b.as_flat()) != -1i64 { return 13i32 }
  if metal_shader_load_str("", "kern") != -1i64 { return 14i32 }
  if metal_shader_load_str("not valid metal {{{{", "missing") != -3i64 { return 15i32 }

  // 4. Fail-closed buffer alloc/read checks
  if metal_buf_alloc_f32(0usize) != -1i64 { return 16i32 }
  if metal_buf_alloc_f32(18446744073709551615usize) != -1i64 { return 17i32 }
  let empty_f = tensor<f32>[0usize](0.0f32)
  let mut host16 = tensor<f32>[16usize](0.0f32)
  if metal_buf_read_f32(0i64, host16.as_flat_mut()) != -1i32 { return 18i32 }
  let mut empty_fm = tensor<f32>[0usize](0.0f32)
  if metal_buf_read_f32(1i64, empty_fm.as_flat_mut()) != -1i32 { return 19i32 }

  // 5. Load real Metal compute shaders
  let msl: str = "#include <metal_stdlib>\nusing namespace metal;\nkernel void rgb_test(device uchar *out_rgb [[buffer(0)]], constant float *u [[buffer(1)]], constant uint2 *dims [[buffer(2)]], uint2 gid [[thread_position_in_grid]]) {\n  uint w = dims->x; uint h = dims->y;\n  if (gid.x >= w || gid.y >= h) return;\n  uint idx = (gid.y * w + gid.x) * 3u;\n  out_rgb[idx + 0u] = (uchar)(gid.x * 2u + (uint)u[0]);\n  out_rgb[idx + 1u] = (uchar)(gid.y * 3u + (uint)u[1]);\n  out_rgb[idx + 2u] = (uchar)((uint)u[2]);\n}\nkernel void fill_add_f32(device const float *a [[buffer(0)]], device float *b [[buffer(1)]], constant float *u [[buffer(2)]], uint2 gid [[thread_position_in_grid]]) {\n  uint idx = gid.y * 4u + gid.x;\n  b[idx] = a[idx] * u[0] + u[1] + float(idx);\n}\n"

  if metal_shader_load_str(msl, "no_such_kernel_xyz") != -4i64 { return 20i32 }
  if metal_live_allocs() != 0i64 { return 21i32 }

  let sh_rgb: i64 = metal_shader_load_str(msl, "rgb_test")
  let sh_f32: i64 = metal_shader_load_str(msl, "fill_add_f32")
  if sh_rgb <= 0i64 || sh_f32 <= 0i64 { return 22i32 }
  if metal_live_allocs() != 2i64 { return 23i32 }

  // 6. Fail-closed dispatch_rgb checks
  let mut rgb_out = tensor<u8>[192usize](0u8)
  let mut uni = tensor<f32>[4usize](0.0f32)
  uni[0usize] = 5.0f32
  uni[1usize] = 10.0f32
  uni[2usize] = 99.0f32
  if metal_dispatch_rgb(0i64, uni.as_flat(), rgb_out.as_flat_mut(), 8usize, 8usize) != -1i32 { return 24i32 }
  if metal_dispatch_rgb(sh_rgb, uni.as_flat(), rgb_out.as_flat_mut(), 0usize, 8usize) != -2i32 { return 25i32 }
  if metal_dispatch_rgb(sh_rgb, uni.as_flat(), rgb_out.as_flat_mut(), 16385usize, 8usize) != -2i32 { return 26i32 }
  if metal_dispatch_rgb(sh_rgb, uni.as_flat(), rgb_out.as_flat_mut(), 9usize, 8usize) != -2i32 { return 27i32 }

  // 7. Real RGB dispatch verification
  if metal_dispatch_rgb(sh_rgb, uni.as_flat(), rgb_out.as_flat_mut(), 8usize, 8usize) != 0i32 { return 28i32 }
  if rgb_out[0usize] != 5u8 || rgb_out[1usize] != 10u8 || rgb_out[2usize] != 99u8 { return 29i32 }
  let p_last: usize = (7usize * 8usize + 7usize) * 3usize
  if rgb_out[p_last] != 19u8 || rgb_out[p_last + 1usize] != 31u8 || rgb_out[p_last + 2usize] != 99u8 {
    return 30i32
  }

  // 8. Fail-closed dispatch_f32 checks
  let empty_h = tensor<i64>[0usize](0i64)
  let too_many_h = tensor<i64>[17usize](0i64)
  let too_many_u = tensor<f32>[1025usize](0.0f32)
  if metal_dispatch_f32(0i64, empty_h.as_flat(), empty_f.as_flat(), 4usize, 4usize) != -1i32 { return 31i32 }
  if metal_dispatch_f32(sh_f32, empty_h.as_flat(), empty_f.as_flat(), 0usize, 4usize) != -2i32 { return 32i32 }
  if metal_dispatch_f32(sh_f32, too_many_h.as_flat(), empty_f.as_flat(), 4usize, 4usize) != -2i32 { return 33i32 }
  if metal_dispatch_f32(sh_f32, empty_h.as_flat(), too_many_u.as_flat(), 4usize, 4usize) != -2i32 { return 34i32 }

  // 9. Batched f32 buffer allocation, dispatch, readback, and invalid handle rejection
  let buf_a: i64 = metal_buf_alloc_f32(16usize)
  let buf_b: i64 = metal_buf_alloc_f32(16usize)
  if buf_a <= 0i64 || buf_b <= 0i64 { return 35i32 }
  if metal_live_allocs() != 4i64 { return 36i32 }

  let mut handles = tensor<i64>[2usize](0i64)
  handles[0usize] = buf_a
  handles[1usize] = buf_b
  let mut bad_handles = tensor<i64>[2usize](0i64)
  bad_handles[0usize] = buf_a
  bad_handles[1usize] = 999999i64
  if metal_dispatch_f32(sh_f32, bad_handles.as_flat(), uni.as_flat(), 4usize, 4usize) != -5i32 {
    return 37i32
  }

  if metal_begin_batch() != 0i32 { return 38i32 }
  if metal_dispatch_f32(sh_f32, handles.as_flat(), uni.as_flat(), 4usize, 4usize) != 0i32 { return 39i32 }
  if metal_end_batch() != 0i32 { return 40i32 }

  if metal_buf_read_f32(buf_b, host16.as_flat_mut()) != 0i32 { return 41i32 }
  for idx in 0usize..16usize {
    let want: f32 = 10.0f32 + (idx as f32)
    let got: f32 = host16[idx]
    let diff: f32 = if got > want { got - want } else { want - got }
    if diff > 0.001f32 { return 42i32 }
  }

  // 10. Free everything and verify zero leaks + stale handle rejection
  metal_buf_free(buf_a)
  metal_buf_free(buf_b)
  metal_shader_free(sh_rgb)
  metal_shader_free(sh_f32)
  if metal_live_allocs() != 0i64 { return 43i32 }
  if metal_buf_read_f32(buf_b, host16.as_flat_mut()) != -3i32 { return 44i32 }

  println("STD_GPU_METAL_TEST_PASS checks=44 live=0")
  0i32
}

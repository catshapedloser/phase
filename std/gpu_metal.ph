// std/gpu_metal.ph: Safe public Metal GPU compute API (0 unsafe, 0 extern "C", 0 raw pointers).
// Delegates to audited std/core/gpu_metal_rt.ph backed by pure-Phase runtime/phase_gfx_metal.ph.

use std::core::gpu_metal_rt::{
  rt_metal_dims_valid,
  rt_metal_rgb_len_ok,
  rt_metal_f32_count_ok,
  rt_metal_live_allocs,
  rt_metal_shader_load,
  rt_metal_shader_load_str,
  rt_metal_shader_free,
  rt_metal_dispatch_rgb,
  rt_metal_buf_alloc_f32,
  rt_metal_buf_free,
  rt_metal_buf_read_f32,
  rt_metal_buf_read_u32,
  rt_metal_begin_batch,
  rt_metal_end_batch,
  rt_metal_dispatch_f32
};

pub fn metal_dims_valid(w: usize, h: usize) -> bool {
  rt_metal_dims_valid(w, h)
}

pub fn metal_rgb_len_ok(w: usize, h: usize, out_len: usize) -> bool {
  rt_metal_rgb_len_ok(w, h, out_len)
}

pub fn metal_f32_count_ok(count: usize) -> bool {
  rt_metal_f32_count_ok(count)
}

pub fn metal_live_allocs() -> i64 {
  rt_metal_live_allocs()
}

pub fn metal_shader_load(src: &[u8], kernel_name: &[u8]) -> i64 {
  rt_metal_shader_load(src, kernel_name)
}

pub fn metal_shader_load_str(src: str, kernel_name: str) -> i64 {
  rt_metal_shader_load_str(src, kernel_name)
}

pub fn metal_shader_free(shader: i64) {
  rt_metal_shader_free(shader)
}

pub fn metal_dispatch_rgb(
  shader: i64,
  uniforms: &[f32],
  out_rgb: &mut [u8],
  w: usize,
  h: usize
) -> i32 {
  rt_metal_dispatch_rgb(shader, uniforms, out_rgb, w, h)
}

pub fn metal_buf_alloc_f32(count: usize) -> i64 {
  rt_metal_buf_alloc_f32(count)
}

pub fn metal_buf_free(buf: i64) {
  rt_metal_buf_free(buf)
}

pub fn metal_buf_read_f32(buf: i64, out: &mut [f32]) -> i32 {
  rt_metal_buf_read_f32(buf, out)
}

pub fn metal_buf_read_u32(buf: i64, out: &mut [u32]) -> i32 {
  rt_metal_buf_read_u32(buf, out)
}

pub fn metal_begin_batch() -> i32 {
  rt_metal_begin_batch()
}

pub fn metal_end_batch() -> i32 {
  rt_metal_end_batch()
}

pub fn metal_dispatch_f32(
  shader: i64,
  buf_handles: &[i64],
  uniforms: &[f32],
  w: usize,
  h: usize
) -> i32 {
  rt_metal_dispatch_f32(shader, buf_handles, uniforms, w, h)
}

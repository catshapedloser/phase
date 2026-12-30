// std/macos_ui.ph: Safe macOS UI wrappers (0 unsafe, 0 extern "C", 0 raw pointers).
// Replaces legacy unguarded extern "C" pass-throughs with audited std/core/macos_win_rt.ph
// adapters using opaque i64 handles and bounds-checked slices.
// Prefer std/window.ph and std/audio.ph for new window and CoreAudio code.

use std::core::macos_win_rt::{
  rt_ui_sin_f64,
  rt_ui_sqrt_f64,
  rt_ui_str_len_bytes,
  rt_ui_copy_bytes,
  rt_ui_parse_i64_bytes,
  rt_ui_monotonic_ns,
  rt_ui_env_get_bytes,
  rt_ui_env_is_set,
  rt_ui_read_cstr_bytes,
  rt_ui_read_f32_from_handle,
  rt_ui_write_f32_to_handle,
  rt_ui_f32_buf_handle,
  rt_ui_f64_le_bytes,
  rt_ui_f32_to_bits,
  rt_ui_bits_to_f32,
  rt_ui_buf_table_handle,
  rt_ui_buf_live_allocs,
  rt_ui_buf_alloc_zero,
  rt_ui_buf_free,
  rt_ui_buf_len_bytes,
  rt_ui_buf_tbl_get_f32_byte,
  rt_ui_buf_tbl_set_f32_byte,
  rt_ui_buf_tbl_get_u32_byte,
  rt_ui_buf_tbl_set_u32_byte,
  rt_ui_buf_tbl_get_u64_byte,
  rt_ui_buf_tbl_set_u64_byte,
  rt_ui_buf_get_f32,
  rt_ui_buf_set_f32,
  rt_ui_buf_get_u32,
  rt_ui_buf_set_u32,
  rt_ui_buf_get_u64,
  rt_ui_buf_set_u64,
  rt_ui_buf_get_u64_at_f32,
  rt_ui_buf_set_u64_at_f32,
  rt_ui_buf_get_usize_at_f32,
  rt_ui_buf_set_usize_at_f32,
  rt_ui_buf_get_f32_byte,
  rt_ui_buf_set_f32_byte,
  rt_ui_buf_get_u32_byte,
  rt_ui_buf_set_u32_byte,
  rt_ui_buf_get_u64_byte,
  rt_ui_buf_set_u64_byte,
  rt_cg_draw_buf_image,
  rt_objc_msg_timer,
  rt_dlopen,
  rt_dlsym,
  rt_ui_fd_open_ro,
  rt_ui_fd_create,
  rt_ui_fd_read,
  rt_ui_fd_write,
  rt_ui_fd_close,
  rt_audio_open_output,
  rt_audio_init,
  rt_audio_uninit,
  rt_audio_dispose,
  rt_audio_set_property_bytes,
  rt_audio_render_bytes,
  rt_cg_ctx_valid,
  rt_cg_image_size_valid,
  rt_cg_fill_rect,
  rt_cg_set_rgb_fill,
  rt_cg_set_rgb_stroke,
  rt_cg_set_line_width,
  rt_cg_begin_path,
  rt_cg_move_to,
  rt_cg_line_to,
  rt_cg_stroke_path,
  rt_cg_draw_rgba_image,
  rt_objc_get_class,
  rt_objc_sel,
  rt_objc_allocate_class_pair,
  rt_objc_register_class_pair,
  rt_objc_class_add_method,
  rt_objc_get_assoc,
  rt_objc_set_assoc,
  rt_objc_msg0,
  rt_objc_msg0_i64,
  rt_objc_msg0_f64,
  rt_objc_msg1_h,
  rt_objc_msg1_cstr,
  rt_objc_msg1_i64,
  rt_objc_msg1_f64,
  rt_objc_msg2_h,
  rt_objc_msg_menu_item,
  rt_objc_msg_rect_init,
  rt_objc_msg_win_init
};

// Pure-Phase math and byte/string utilities (0 runtime calls)
pub fn ui_sin(x: f64) -> f64 {
  rt_ui_sin_f64(x)
}

pub fn ui_sqrt(x: f64) -> f64 {
  rt_ui_sqrt_f64(x)
}

pub fn ui_strlen_bytes(s: &[u8]) -> usize {
  rt_ui_str_len_bytes(s)
}

pub fn ui_copy_bytes(dst: &mut [u8], src: &[u8]) -> usize {
  rt_ui_copy_bytes(dst, src)
}

pub fn ui_parse_i64_bytes(s: &[u8], default_val: i64) -> i64 {
  rt_ui_parse_i64_bytes(s, default_val)
}

// Time, env, dynamic symbol lookup, and fd helpers
pub fn ui_monotonic_ns() -> u64 {
  rt_ui_monotonic_ns()
}

pub fn ui_env_get_bytes(name: &[u8], out: &mut [u8]) -> i64 {
  rt_ui_env_get_bytes(name, out)
}

pub fn ui_env_is_set(name: &[u8]) -> bool {
  rt_ui_env_is_set(name)
}

pub fn ui_read_cstr_bytes(addr_h: i64, out: &mut [u8]) -> i64 {
  rt_ui_read_cstr_bytes(addr_h, out)
}

pub fn ui_read_f32_from_handle(addr_h: i64, out: &mut [f32]) -> i32 {
  rt_ui_read_f32_from_handle(addr_h, out)
}

pub fn ui_write_f32_to_handle(addr_h: i64, src: &[f32]) -> i32 {
  rt_ui_write_f32_to_handle(addr_h, src)
}

pub fn ui_f32_buf_handle(buf: &[f32]) -> i64 {
  rt_ui_f32_buf_handle(buf)
}

pub fn ui_f64_le_bytes(v: f64, out: &mut [u8], off: usize) -> i32 {
  rt_ui_f64_le_bytes(v, out, off)
}

pub fn ui_f32_to_bits(x: f32) -> i32 {
  rt_ui_f32_to_bits(x)
}

pub fn ui_bits_to_f32(bits: i32) -> f32 {
  rt_ui_bits_to_f32(bits)
}

// ASan-safe generational slot-table heap buffers (double-free, post-free, and ABA safe).
pub fn ui_buf_table_handle() -> i64 {
  rt_ui_buf_table_handle()
}

pub fn ui_buf_live_allocs() -> i64 {
  rt_ui_buf_live_allocs()
}

pub fn ui_buf_alloc_zero(count: usize, elem_sz: usize) -> i64 {
  rt_ui_buf_alloc_zero(count, elem_sz)
}

pub fn ui_buf_tbl_get_f32_byte(tbl_h: i64, h: i64, byte_off: usize) -> f32 {
  rt_ui_buf_tbl_get_f32_byte(tbl_h, h, byte_off)
}

pub fn ui_buf_tbl_set_f32_byte(tbl_h: i64, h: i64, byte_off: usize, v: f32) {
  rt_ui_buf_tbl_set_f32_byte(tbl_h, h, byte_off, v)
}

pub fn ui_buf_tbl_get_u32_byte(tbl_h: i64, h: i64, byte_off: usize) -> u32 {
  rt_ui_buf_tbl_get_u32_byte(tbl_h, h, byte_off)
}

pub fn ui_buf_tbl_set_u32_byte(tbl_h: i64, h: i64, byte_off: usize, v: u32) {
  rt_ui_buf_tbl_set_u32_byte(tbl_h, h, byte_off, v)
}

pub fn ui_buf_tbl_get_u64_byte(tbl_h: i64, h: i64, byte_off: usize) -> u64 {
  rt_ui_buf_tbl_get_u64_byte(tbl_h, h, byte_off)
}

pub fn ui_buf_tbl_set_u64_byte(tbl_h: i64, h: i64, byte_off: usize, v: u64) {
  rt_ui_buf_tbl_set_u64_byte(tbl_h, h, byte_off, v)
}

pub fn ui_buf_free(h: i64) {
  rt_ui_buf_free(h)
}

pub fn ui_buf_len_bytes(h: i64) -> usize {
  rt_ui_buf_len_bytes(h)
}

pub fn ui_buf_get_f32(h: i64, idx: usize) -> f32 {
  rt_ui_buf_get_f32(h, idx)
}

pub fn ui_buf_set_f32(h: i64, idx: usize, v: f32) {
  rt_ui_buf_set_f32(h, idx, v)
}

pub fn ui_buf_get_u32(h: i64, idx: usize) -> u32 {
  rt_ui_buf_get_u32(h, idx)
}

pub fn ui_buf_set_u32(h: i64, idx: usize, v: u32) {
  rt_ui_buf_set_u32(h, idx, v)
}

pub fn ui_buf_get_u64(h: i64, idx: usize) -> u64 {
  rt_ui_buf_get_u64(h, idx)
}

pub fn ui_buf_set_u64(h: i64, idx: usize, v: u64) {
  rt_ui_buf_set_u64(h, idx, v)
}

pub fn ui_buf_get_u64_at_f32(h: i64, f32_idx: usize) -> u64 {
  rt_ui_buf_get_u64_at_f32(h, f32_idx)
}

pub fn ui_buf_set_u64_at_f32(h: i64, f32_idx: usize, v: u64) {
  rt_ui_buf_set_u64_at_f32(h, f32_idx, v)
}

pub fn ui_buf_get_usize_at_f32(h: i64, f32_idx: usize) -> usize {
  rt_ui_buf_get_usize_at_f32(h, f32_idx)
}

pub fn ui_buf_set_usize_at_f32(h: i64, f32_idx: usize, v: usize) {
  rt_ui_buf_set_usize_at_f32(h, f32_idx, v)
}

pub fn ui_buf_get_f32_byte(h: i64, byte_off: usize) -> f32 {
  rt_ui_buf_get_f32_byte(h, byte_off)
}

pub fn ui_buf_set_f32_byte(h: i64, byte_off: usize, v: f32) {
  rt_ui_buf_set_f32_byte(h, byte_off, v)
}

pub fn ui_buf_get_u32_byte(h: i64, byte_off: usize) -> u32 {
  rt_ui_buf_get_u32_byte(h, byte_off)
}

pub fn ui_buf_set_u32_byte(h: i64, byte_off: usize, v: u32) {
  rt_ui_buf_set_u32_byte(h, byte_off, v)
}

pub fn ui_buf_get_u64_byte(h: i64, byte_off: usize) -> u64 {
  rt_ui_buf_get_u64_byte(h, byte_off)
}

pub fn ui_buf_set_u64_byte(h: i64, byte_off: usize, v: u64) {
  rt_ui_buf_set_u64_byte(h, byte_off, v)
}

pub fn ui_cg_draw_buf_image(
  ctx_h: i64,
  buf_h: i64,
  byte_off: usize,
  img_w: usize,
  img_h: usize,
  bitmap_info: u32,
  dst_x: f64,
  dst_y: f64,
  dst_w: f64,
  dst_h: f64
) -> i32 {
  rt_cg_draw_buf_image(ctx_h, buf_h, byte_off, img_w, img_h, bitmap_info, dst_x, dst_y, dst_w, dst_h)
}

pub fn ui_objc_msg_timer(
  cls_h: i64,
  sel_h: i64,
  interval: f64,
  target_h: i64,
  action_sel: i64,
  user_info_h: i64,
  repeats: i32
) -> i64 {
  rt_objc_msg_timer(cls_h, sel_h, interval, target_h, action_sel, user_info_h, repeats)
}

pub fn ui_dlopen(path: &[u8], mode: i32) -> i64 {
  rt_dlopen(path, mode)
}

pub fn ui_dlsym(handle: i64, sym: &[u8]) -> i64 {
  rt_dlsym(handle, sym)
}

pub fn ui_fd_open_ro(path: &[u8]) -> i32 {
  rt_ui_fd_open_ro(path)
}

pub fn ui_fd_create(path: &[u8], mode: i32) -> i32 {
  rt_ui_fd_create(path, mode)
}

pub fn ui_fd_read(fd: i32, out: &mut [u8]) -> i64 {
  rt_ui_fd_read(fd, out)
}

pub fn ui_fd_write(fd: i32, data: &[u8]) -> i64 {
  rt_ui_fd_write(fd, data)
}

pub fn ui_fd_close(fd: i32) -> i32 {
  rt_ui_fd_close(fd)
}

// CoreAudio (deprecated aliases; prefer std::audio)
pub fn ui_audio_open_output(comp_type: u32, comp_subtype: u32, comp_mfr: u32) -> i64 {
  rt_audio_open_output(comp_type, comp_subtype, comp_mfr)
}

pub fn ui_audio_init(unit_h: i64) -> i32 {
  rt_audio_init(unit_h)
}

pub fn ui_audio_uninit(unit_h: i64) -> i32 {
  rt_audio_uninit(unit_h)
}

pub fn ui_audio_dispose(unit_h: i64) -> i32 {
  rt_audio_dispose(unit_h)
}

pub fn ui_audio_set_property_bytes(
  unit_h: i64,
  prop: u32,
  scope: u32,
  elem: u32,
  data: &[u8]
) -> i32 {
  rt_audio_set_property_bytes(unit_h, prop, scope, elem, data)
}

pub fn ui_audio_render_bytes(
  unit_h: i64,
  flags_out: &mut [u32],
  ts_bytes: &[u8],
  bus: u32,
  frames: u32,
  io_data: &mut [u8]
) -> i32 {
  rt_audio_render_bytes(unit_h, flags_out, ts_bytes, bus, frames, io_data)
}

// CoreGraphics 2D Canvas (opaque i64 ctx handle, zero raw pointers)
pub fn ui_cg_ctx_valid(ctx_h: i64) -> bool {
  rt_cg_ctx_valid(ctx_h)
}

pub fn ui_cg_image_size_valid(w: usize, h: usize, buf_len: usize) -> bool {
  rt_cg_image_size_valid(w, h, buf_len)
}

pub fn ui_cg_fill_rect(ctx_h: i64, x: f64, y: f64, w: f64, h: f64) -> i32 {
  rt_cg_fill_rect(ctx_h, x, y, w, h)
}

pub fn ui_cg_set_rgb_fill(ctx_h: i64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  rt_cg_set_rgb_fill(ctx_h, r, g, b, a)
}

pub fn ui_cg_set_rgb_stroke(ctx_h: i64, r: f64, g: f64, b: f64, a: f64) -> i32 {
  rt_cg_set_rgb_stroke(ctx_h, r, g, b, a)
}

pub fn ui_cg_set_line_width(ctx_h: i64, width: f64) -> i32 {
  rt_cg_set_line_width(ctx_h, width)
}

pub fn ui_cg_begin_path(ctx_h: i64) -> i32 {
  rt_cg_begin_path(ctx_h)
}

pub fn ui_cg_move_to(ctx_h: i64, x: f64, y: f64) -> i32 {
  rt_cg_move_to(ctx_h, x, y)
}

pub fn ui_cg_line_to(ctx_h: i64, x: f64, y: f64) -> i32 {
  rt_cg_line_to(ctx_h, x, y)
}

pub fn ui_cg_stroke_path(ctx_h: i64) -> i32 {
  rt_cg_stroke_path(ctx_h)
}

pub fn ui_cg_draw_rgba_image(
  ctx_h: i64,
  pixels: &[u8],
  img_w: usize,
  img_h: usize,
  bitmap_info: u32,
  dst_x: f64,
  dst_y: f64,
  dst_w: f64,
  dst_h: f64
) -> i32 {
  rt_cg_draw_rgba_image(ctx_h, pixels, img_w, img_h, bitmap_info, dst_x, dst_y, dst_w, dst_h)
}

// libobjc / AppKit opaque-handle bridge (zero raw pointers)
pub fn ui_objc_get_class(name: &[u8]) -> i64 {
  rt_objc_get_class(name)
}

pub fn ui_objc_sel(name: &[u8]) -> i64 {
  rt_objc_sel(name)
}

pub fn ui_objc_allocate_class_pair(super_h: i64, name: &[u8], extra_bytes: usize) -> i64 {
  rt_objc_allocate_class_pair(super_h, name, extra_bytes)
}

pub fn ui_objc_register_class_pair(cls_h: i64) -> i32 {
  rt_objc_register_class_pair(cls_h)
}

pub fn ui_objc_class_add_method(cls_h: i64, sel_h: i64, imp_h: i64, types: &[u8]) -> i32 {
  rt_objc_class_add_method(cls_h, sel_h, imp_h, types)
}

pub fn ui_objc_get_assoc(obj_h: i64, key: usize) -> i64 {
  rt_objc_get_assoc(obj_h, key)
}

pub fn ui_objc_set_assoc(obj_h: i64, key: usize, val_h: i64, policy: usize) -> i32 {
  rt_objc_set_assoc(obj_h, key, val_h, policy)
}

pub fn ui_objc_msg0(obj_h: i64, sel_h: i64) -> i64 {
  rt_objc_msg0(obj_h, sel_h)
}

pub fn ui_objc_msg0_i64(obj_h: i64, sel_h: i64) -> i64 {
  rt_objc_msg0_i64(obj_h, sel_h)
}

pub fn ui_objc_msg0_f64(obj_h: i64, sel_h: i64) -> f64 {
  rt_objc_msg0_f64(obj_h, sel_h)
}

pub fn ui_objc_msg1_h(obj_h: i64, sel_h: i64, a0: i64) -> i64 {
  rt_objc_msg1_h(obj_h, sel_h, a0)
}

pub fn ui_objc_msg1_cstr(obj_h: i64, sel_h: i64, text: &[u8]) -> i64 {
  rt_objc_msg1_cstr(obj_h, sel_h, text)
}

pub fn ui_objc_msg1_i64(obj_h: i64, sel_h: i64, a0: i64) -> i64 {
  rt_objc_msg1_i64(obj_h, sel_h, a0)
}

pub fn ui_objc_msg1_f64(obj_h: i64, sel_h: i64, a0: f64) -> i64 {
  rt_objc_msg1_f64(obj_h, sel_h, a0)
}

pub fn ui_objc_msg2_h(obj_h: i64, sel_h: i64, a0: i64, a1: i64) -> i64 {
  rt_objc_msg2_h(obj_h, sel_h, a0, a1)
}

pub fn ui_objc_msg_menu_item(
  obj_h: i64,
  sel_h: i64,
  title_h: i64,
  action_sel: i64,
  key_eq_h: i64
) -> i64 {
  rt_objc_msg_menu_item(obj_h, sel_h, title_h, action_sel, key_eq_h)
}

pub fn ui_objc_msg_rect_init(obj_h: i64, sel_h: i64, x: f64, y: f64, w: f64, h: f64) -> i64 {
  rt_objc_msg_rect_init(obj_h, sel_h, x, y, w, h)
}

pub fn ui_objc_msg_win_init(
  obj_h: i64,
  sel_h: i64,
  x: f64,
  y: f64,
  w: f64,
  h: f64,
  style: i64,
  backing: i64,
  defer: i32
) -> i64 {
  rt_objc_msg_win_init(obj_h, sel_h, x, y, w, h, style, backing, defer)
}

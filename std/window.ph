// std/window.ph: Safe public macOS window API (0 unsafe, 0 extern "C", 0 raw pointers).
// Delegates to audited std/core/macos_win_rt.ph backed by pure-Phase orb_window_macos.ph.

use std::core::macos_win_rt::{
  rt_win_dims_valid,
  rt_win_pixel_buf_ok,
  rt_win_keycode_to_bit,
  rt_win_env_key_valid,
  rt_win_format_hud,
  rt_win_init,
  rt_win_poll,
  rt_win_keys,
  rt_win_mouse_dx_milli,
  rt_win_present_u32,
  rt_win_env_i64,
  rt_win_set_title_utf8,
  rt_win_close
};

pub fn win_dims_valid(w: i32, h: i32) -> bool {
  rt_win_dims_valid(w, h)
}

pub fn win_pixel_buf_ok(w: i32, h: i32, pixels_len: usize) -> bool {
  rt_win_pixel_buf_ok(w, h, pixels_len)
}

pub fn win_keycode_to_bit(kc: u64) -> i64 {
  rt_win_keycode_to_bit(kc)
}

pub fn win_env_key_valid(key_id: i32) -> bool {
  rt_win_env_key_valid(key_id)
}

pub fn win_format_hud(
  out: &mut [u8],
  title_mode: i32,
  width: i32,
  height: i32,
  fps_x10: i64,
  score: i64,
  orbs: i64,
  combo: i64,
  lives: i64,
  wave: i64
) -> i64 {
  rt_win_format_hud(out, title_mode, width, height, fps_x10, score, orbs, combo, lives, wave)
}

pub fn win_init(w: i32, h: i32, title_mode: i32) -> i32 {
  rt_win_init(w, h, title_mode)
}

pub fn win_poll() -> i32 {
  rt_win_poll()
}

pub fn win_keys() -> i64 {
  rt_win_keys()
}

pub fn win_mouse_dx_milli() -> i64 {
  rt_win_mouse_dx_milli()
}

pub fn win_present_u32(pixels: &[u32], w: i32, h: i32) -> i32 {
  rt_win_present_u32(pixels, w, h)
}

pub fn win_env_i64(key_id: i32, default_val: i64) -> i64 {
  rt_win_env_i64(key_id, default_val)
}

pub fn win_set_title_utf8(title: &[u8]) -> i32 {
  rt_win_set_title_utf8(title)
}

pub fn win_close() {
  rt_win_close()
}

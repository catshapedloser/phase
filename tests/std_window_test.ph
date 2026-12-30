// Headless-safe unit tests for std/window.ph, std/audio.ph, and std/macos_ui.ph.
// Zero unsafe, zero extern "C", zero raw pointers.

use std::window::{
  win_dims_valid,
  win_pixel_buf_ok,
  win_keycode_to_bit,
  win_env_key_valid,
  win_format_hud
};
use std::audio::{
  audio_handle_valid,
  audio_params_valid
};
use std::macos_ui::{
  ui_sin,
  ui_sqrt,
  ui_strlen_bytes,
  ui_copy_bytes,
  ui_parse_i64_bytes,
  ui_monotonic_ns,
  ui_env_get_bytes,
  ui_cg_ctx_valid,
  ui_cg_image_size_valid,
  ui_fd_open_ro,
  ui_fd_read,
  ui_fd_write,
  ui_fd_close,
  ui_fd_create,
  ui_f32_to_bits,
  ui_bits_to_f32,
  ui_buf_alloc_zero,
  ui_buf_free,
  ui_buf_live_allocs,
  ui_buf_len_bytes,
  ui_buf_get_f32,
  ui_buf_set_f32,
  ui_buf_get_u32,
  ui_buf_set_u32,
  ui_buf_get_u64,
  ui_buf_set_u64,
  ui_buf_get_f32_byte,
  ui_buf_get_u64_byte
};

fn put_str(dst: &mut [u8], s: str) -> usize {
  let n: usize = s.len()
  let lim: usize = if n < dst.len() { n } else { dst.len() }
  for i in 0usize..lim {
    dst[i] = str_byte(s, i)
  }
  lim
}

fn eq_str(buf: &[u8], len: usize, want: str) -> bool {
  if len != want.len() || len > buf.len() {
    return false
  }
  for i in 0usize..len {
    if buf[i] != str_byte(want, i) {
      return false
    }
  }
  true
}

fn main() -> i32 {
  // 1. Window dimension and pixel buffer bounds checks
  if !win_dims_valid(1920i32, 1080i32) { return 1i32 }
  if !win_dims_valid(1i32, 16384i32) { return 2i32 }
  if win_dims_valid(0i32, 1080i32) { return 3i32 }
  if win_dims_valid(-4i32, 1080i32) { return 4i32 }
  if win_dims_valid(16385i32, 1080i32) { return 5i32 }
  if !win_pixel_buf_ok(4i32, 4i32, 16usize) { return 6i32 }
  if win_pixel_buf_ok(4i32, 4i32, 15usize) { return 7i32 }
  if win_pixel_buf_ok(0i32, 4i32, 16usize) { return 8i32 }

  // 2. Window keycode bit mapping parity (orb_window_macos.ph)
  if win_keycode_to_bit(13u64) != 1i64 { return 9i32 }
  if win_keycode_to_bit(126u64) != 1i64 { return 10i32 }
  if win_keycode_to_bit(1u64) != 2i64 { return 11i32 }
  if win_keycode_to_bit(0u64) != 4i64 { return 12i32 }
  if win_keycode_to_bit(2u64) != 8i64 { return 13i32 }
  if win_keycode_to_bit(12u64) != 16i64 { return 14i32 }
  if win_keycode_to_bit(14u64) != 32i64 { return 15i32 }
  if win_keycode_to_bit(49u64) != 64i64 { return 16i32 }
  if win_keycode_to_bit(53u64) != 128i64 { return 17i32 }
  if win_keycode_to_bit(6u64) != 256i64 { return 18i32 }
  if win_keycode_to_bit(46u64) != 512i64 { return 19i32 }
  if win_keycode_to_bit(8u64) != 1024i64 { return 20i32 }
  if win_keycode_to_bit(999u64) != 0i64 { return 21i32 }

  // 3. Env key id validation
  if !win_env_key_valid(0i32) || !win_env_key_valid(3i32) { return 22i32 }
  if win_env_key_valid(-1i32) || win_env_key_valid(4i32) { return 23i32 }

  // 4. HUD formatting (mode 0 and mode 1 + invalid buffer / dims)
  let mut hud = tensor<u8>[256usize](0u8)
  let hlen0: i64 = win_format_hud(hud.as_flat_mut(), 0i32, 1920i32, 1080i32, 1205i64, 42i64, 7i64, 3i64, 5i64, 2i64)
  if hlen0 <= 0i64 { return 24i32 }
  if !eq_str(hud.as_flat(), hlen0 as usize, "Orb Chase 3D [Phase] 1920x1080 | 120.5 FPS | Wave 2 | Score 42 | Orbs 7 | Combo 3 | Lives 5") {
    return 25i32
  }
  let hlen1: i64 = win_format_hud(hud.as_flat_mut(), 1i32, 640i32, 480i32, 600i64, 0i64, 0i64, 1i64, 3i64, 1i64)
  if hlen1 <= 0i64 { return 26i32 }
  if !eq_str(hud.as_flat(), hlen1 as usize, "Orb Chase 3D [C++20] 640x480 | 60.0 FPS | Wave 1 | Score 0 | Orbs 0 | Combo 1 | Lives 3") {
    return 27i32
  }
  let mut tiny = tensor<u8>[8usize](0u8)
  if win_format_hud(tiny.as_flat_mut(), 0i32, 640i32, 480i32, 600i64, 0i64, 0i64, 0i64, 0i64, 0i64) != -1i64 {
    return 28i32
  }
  if win_format_hud(hud.as_flat_mut(), 0i32, 0i32, 480i32, 600i64, 0i64, 0i64, 0i64, 0i64, 0i64) != -1i64 {
    return 29i32
  }

  // 5. Audio validation & handle checks
  if audio_handle_valid(0i64) || audio_handle_valid(-5i64) { return 30i32 }
  if !audio_handle_valid(4096i64) { return 31i32 }
  if !audio_params_valid(48000.0, 2u32, 256u32) { return 32i32 }
  if audio_params_valid(4000.0, 2u32, 256u32) { return 33i32 }
  if audio_params_valid(48000.0, 0u32, 256u32) { return 34i32 }
  if audio_params_valid(48000.0, 2u32, 0u32) { return 35i32 }

  // 6. CoreGraphics validation & overflow-safe image bounds
  if ui_cg_ctx_valid(0i64) || ui_cg_ctx_valid(-1i64) { return 36i32 }
  if !ui_cg_ctx_valid(8192i64) { return 37i32 }
  if !ui_cg_image_size_valid(8usize, 8usize, 256usize) { return 38i32 }
  if ui_cg_image_size_valid(8usize, 8usize, 255usize) { return 39i32 }
  if ui_cg_image_size_valid(0usize, 8usize, 256usize) { return 40i32 }
  if ui_cg_image_size_valid(16385usize, 8usize, 1000000usize) { return 41i32 }

  // 7. Pure-Phase math, string length, copy, and i64 parser helpers
  let s0: f64 = ui_sin(0.0)
  let s1: f64 = ui_sin(1.5707963267948966)
  let q9: f64 = ui_sqrt(9.0)
  if s0 != 0.0 || s1 < 0.999999 || q9 != 3.0 { return 42i32 }

  let mut cbuf = tensor<u8>[6usize](0u8)
  cbuf[0usize] = 65u8
  cbuf[1usize] = 66u8
  cbuf[2usize] = 67u8
  cbuf[3usize] = 0u8
  cbuf[4usize] = 68u8
  if ui_strlen_bytes(cbuf.as_flat()) != 3usize { return 43i32 }

  let mut dst = tensor<u8>[2usize](0u8)
  if ui_copy_bytes(dst.as_flat_mut(), cbuf.as_flat()) != 2usize { return 44i32 }
  if dst[0usize] != 65u8 || dst[1usize] != 66u8 { return 45i32 }

  let mut nbuf = tensor<u8>[32usize](0u8)
  let n1: usize = put_str(nbuf.as_flat_mut(), "  -427")
  if ui_parse_i64_bytes(&nbuf.as_flat()[0usize..n1], 99i64) != -427i64 { return 46i32 }
  let n2: usize = put_str(nbuf.as_flat_mut(), "abc")
  if ui_parse_i64_bytes(&nbuf.as_flat()[0usize..n2], 77i64) != 77i64 { return 47i32 }
  let n3: usize = put_str(nbuf.as_flat_mut(), "999999999999999999999999")
  if ui_parse_i64_bytes(&nbuf.as_flat()[0usize..n3], 55i64) != 55i64 { return 48i32 }

  // 8. Monotonic clock, env, and fd safe wrappers (libSystem only)
  let t0: u64 = ui_monotonic_ns()
  let t1: u64 = ui_monotonic_ns()
  if t0 == 0u64 || t1 < t0 { return 49i32 }

  let mut kpath = tensor<u8>[4usize](0u8)
  let _ = put_str(kpath.as_flat_mut(), "PATH")
  let mut ev = tensor<u8>[4096usize](0u8)
  if ui_env_get_bytes(kpath.as_flat(), ev.as_flat_mut()) <= 0i64 { return 50i32 }
  let mut kmiss = tensor<u8>[24usize](0u8)
  let _ = put_str(kmiss.as_flat_mut(), "PHASE_WIN_TEST_MISSING_X")
  if ui_env_get_bytes(kmiss.as_flat(), ev.as_flat_mut()) != -1i64 { return 51i32 }
  let empty_b = tensor<u8>[0usize](0u8)
  if ui_env_get_bytes(empty_b.as_flat(), ev.as_flat_mut()) != -1i64 { return 52i32 }

  if ui_fd_read(-1i32, ev.as_flat_mut()) != -1i64 { return 53i32 }
  if ui_fd_write(-1i32, kpath.as_flat()) != -1i64 { return 54i32 }
  if ui_fd_close(-1i32) != -1i32 { return 55i32 }
  let mut tmp_p = tensor<u8>[10usize](0u8)
  let _ = put_str(tmp_p.as_flat_mut(), "/dev/null\n")
  if ui_fd_create(&tmp_p.as_flat()[0usize..9usize], -1i32) != -1i32 { return 59i32 }
  if ui_fd_create(&tmp_p.as_flat()[0usize..9usize], 512i32) != -1i32 { return 60i32 }
  let mut devnull = tensor<u8>[9usize](0u8)
  let _ = put_str(devnull.as_flat_mut(), "/dev/null")
  let fd: i32 = ui_fd_open_ro(devnull.as_flat())
  if fd < 0i32 { return 56i32 }
  if ui_fd_read(fd, ev.as_flat_mut()) != 0i64 {
    let _ = ui_fd_close(fd)
    return 57i32
  }
  if ui_fd_close(fd) != 0i32 { return 58i32 }

  // 9. Safe f32 bit-cast and magic/bounds-checked heap buffer helpers
  let fb: i32 = ui_f32_to_bits(1.0f32)
  if fb != 1065353216i32 { return 61i32 }
  if ui_bits_to_f32(fb) != 1.0f32 { return 62i32 }
  if ui_buf_alloc_zero(0usize, 4usize) != 0i64 { return 63i32 }
  if ui_buf_alloc_zero(18446744073709551615usize, 4usize) != 0i64 { return 64i32 }
  let bh: i64 = ui_buf_alloc_zero(4usize, 8usize)
  if bh <= 0i64 || ui_buf_len_bytes(bh) != 32usize { return 65i32 }
  ui_buf_set_f32(bh, 0usize, 2.5f32)
  ui_buf_set_u32(bh, 1usize, 12345u32)
  ui_buf_set_u64(bh, 2usize, 9876543210u64)
  ui_buf_set_f32(bh, 999usize, 9.0f32)
  if ui_buf_get_f32(bh, 0usize) != 2.5f32 { return 66i32 }
  if ui_buf_get_u32(bh, 1usize) != 12345u32 { return 67i32 }
  if ui_buf_get_u64(bh, 2usize) != 9876543210u64 { return 68i32 }
  if ui_buf_get_f32(bh, 999usize) != 0.0f32 { return 69i32 }
  // Unaligned byte offsets must be rejected cleanly
  if ui_buf_get_f32_byte(bh, 1usize) != 0.0f32 { return 70i32 }
  if ui_buf_get_u64_byte(bh, 4usize) != 0u64 { return 71i32 }
  // Generational double-free, post-free, and ABA reuse rejection (ASan-safe, 0 UAF)
  if ui_buf_live_allocs() != 1i64 { return 72i32 }
  ui_buf_free(bh)
  ui_buf_free(bh)
  if ui_buf_live_allocs() != 0i64 { return 73i32 }
  if ui_buf_len_bytes(bh) != 0usize { return 74i32 }
  if ui_buf_get_f32(bh, 0usize) != 0.0f32 { return 75i32 }
  let bh2: i64 = ui_buf_alloc_zero(4usize, 8usize)
  if bh2 <= 0i64 || bh2 == bh { return 76i32 }
  if ui_buf_len_bytes(bh) != 0usize { return 77i32 }
  if ui_buf_len_bytes(bh2) != 32usize { return 78i32 }
  ui_buf_free(bh2)
  ui_buf_free(0i64)
  ui_buf_free(-5i64)
  if ui_buf_live_allocs() != 0i64 { return 79i32 }

  println("STD_WINDOW_TEST_PASS checks=79")
  0i32
}

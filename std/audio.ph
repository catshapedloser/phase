// std/audio.ph: Safe public CoreAudio output API (0 unsafe, 0 extern "C", 0 raw pointers).
// Uses opaque i64 handles and bounds-checked byte/u32 slices via std/core/macos_win_rt.ph.

use std::core::macos_win_rt::{
  rt_audio_handle_valid,
  rt_audio_params_valid,
  rt_audio_open_output,
  rt_audio_init,
  rt_audio_uninit,
  rt_audio_dispose,
  rt_audio_set_property_bytes,
  rt_audio_render_bytes
};

pub fn audio_handle_valid(handle: i64) -> bool {
  rt_audio_handle_valid(handle)
}

pub fn audio_params_valid(sample_rate: f64, channels: u32, frames: u32) -> bool {
  rt_audio_params_valid(sample_rate, channels, frames)
}

pub fn audio_open_output(comp_type: u32, comp_subtype: u32, comp_mfr: u32) -> i64 {
  rt_audio_open_output(comp_type, comp_subtype, comp_mfr)
}

pub fn audio_init(unit_h: i64) -> i32 {
  rt_audio_init(unit_h)
}

pub fn audio_uninit(unit_h: i64) -> i32 {
  rt_audio_uninit(unit_h)
}

pub fn audio_dispose(unit_h: i64) -> i32 {
  rt_audio_dispose(unit_h)
}

pub fn audio_set_property_bytes(
  unit_h: i64,
  prop: u32,
  scope: u32,
  elem: u32,
  data: &[u8]
) -> i32 {
  rt_audio_set_property_bytes(unit_h, prop, scope, elem, data)
}

pub fn audio_render_bytes(
  unit_h: i64,
  flags_out: &mut [u32],
  ts_bytes: &[u8],
  bus: u32,
  frames: u32,
  io_data: &mut [u8]
) -> i32 {
  rt_audio_render_bytes(unit_h, flags_out, ts_bytes, bus, frames, io_data)
}

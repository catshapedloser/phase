// std/core/write_wgsl.ph: Pure safe Phase MIR -> WebGPU Shading Language (.wgsl).
// Zero unsafe, zero extern "C", zero raw pointers, zero kernel-specific hacks.
// Shares the single general MIR -> shader lowering in std::core::write_metal.
// Enforces WGSL type rules (no f64, no 64-bit storage buffers, u32 shift RHS).

use std::core::write_metal::chip_emit_from_mir;

pub fn emit_wgsl_from_mir(
  mir_src: &[u8],
  fn_filter: &[u8],
  out_buf: &mut [u8],
  err_buf: &mut [u8]
) -> i64 {
  chip_emit_from_mir(mir_src, fn_filter, 1i32, out_buf, err_buf)
}

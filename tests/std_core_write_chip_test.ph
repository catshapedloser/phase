// tests/std_core_write_chip_test.ph: Pure safe Phase unit & integration tests
// for std::core::write_metal and std::core::write_wgsl.
// Covers:
//   1. warm (5bb01411d:tests/ultra/07_on_the_chip.ph; f32 suffixes for pre-float-sides phasec)
//   2. matmul (examples/side_by_side/02_matmul_tile/phase.ph)
//   3. fill_studio_canvas (apps/phase_photo/phase_photo.ph)
//   4. fill_overlay_layer (apps/phase_photo/phase_photo.ph)
//   5. adjust_color (apps/phase_photo/phase_photo.ph)
//   6. Fail-closed errors (empty, bad header, truncated, missing fn, non-gpu,
//      unsupported op, WGSL f64/i64 rejection, tiny output buffer overflow)

use std::core::write_metal::emit_metal_from_mir;
use std::core::write_wgsl::emit_wgsl_from_mir;

fn contains(hay: &[u8], needle: str) -> bool {
  let n: usize = needle.len()
  if n == 0usize || n > hay.len { return false }
  let mut i: usize = 0usize
  while i + n <= hay.len {
    let mut ok: bool = true
    let mut j: usize = 0usize
    while j < n {
      if hay[i + j] != str_byte(needle, j) { ok = false; break }
      j += 1usize
    }
    if ok { return true }
    i += 1usize
  }
  false
}

fn check_ok(name: str, mir: str, filter: str, want_msl: str, want_wgsl: str) -> i32 {
  region r {
    let mut out_m = alloc<u8>(32768usize) in r
    let mut out_w = alloc<u8>(32768usize) in r
    let mut err_b = alloc<u8>(512usize) in r
    let nm: i64 = emit_metal_from_mir(mir.as_bytes(), filter.as_bytes(), out_m, err_b)
    if nm <= 0i64 {
      println("FAIL {name} metal emit")
      return 1i32
    }
    if !contains(&out_m[0usize..(nm as usize)], want_msl) {
      println("FAIL {name} metal missing expected snippet")
      return 1i32
    }
    let nw: i64 = emit_wgsl_from_mir(mir.as_bytes(), filter.as_bytes(), out_w, err_b)
    if nw <= 0i64 {
      println("FAIL {name} wgsl emit")
      return 1i32
    }
    if !contains(&out_w[0usize..(nw as usize)], want_wgsl) {
      println("FAIL {name} wgsl missing expected snippet")
      return 1i32
    }
  }
  0i32
}

fn check_err(name: str, mir: str, filter: str, wgsl: bool, out_cap: usize, want_err: str) -> i32 {
  region r {
    let mut out_b = alloc<u8>(out_cap) in r
    let mut err_b = alloc<u8>(512usize) in r
    let n: i64 = if wgsl {
      emit_wgsl_from_mir(mir.as_bytes(), filter.as_bytes(), out_b, err_b)
    } else {
      emit_metal_from_mir(mir.as_bytes(), filter.as_bytes(), out_b, err_b)
    }
    if n >= 0i64 {
      println("FAIL {name} expected error but succeeded")
      return 1i32
    }
    if !contains(err_b, want_err) {
      println("FAIL {name} missing expected error reason")
      return 1i32
    }
  }
  0i32
}

fn main() -> i32 {
  let mir_warm: str =
    "mir_module \"main\" {
  #gpu
  fn warm(let %0 \"src\": &[f32], inout %1 \"out\": &mut [f32]) -> ()
  {
    bb0:
      %2: u64 = const uint 0 [0..=0]
      %3: u64 = field_get %0, \"len\"
      goto bb1
    bb1:
      %4: u64 = phi [bb0: %2, bb3: %12] [0..=_]
      %5: bool = binop lt %4, %3
      branch %5, bb2, bb4
    bb2:
      %6: f32 = index_get %0, %4 checked
      %7: f32 = const float 0.5
      %8: f32 = binop mul %6, %7
      %9: f32 = const float 1.0
      %10: f32 = binop add %8, %9
      index_set %1, %4, %10 checked
      goto bb3
    bb3:
      %11: u64 = const uint 1 [1..=1]
      %12: u64 = binop add %4, %11
      goto bb1
    bb4:
      return
  }
  fn helper_plain(let %0 \"x\": f32) -> f32
  {
    bb0:
      return %0
  }
}
"

  if check_ok("warm", mir_warm, "", "kernel void warm(", "@compute @workgroup_size(64)\nfn warm(") != 0i32 { return 1i32 }
  if check_ok("warm_guard", mir_warm, "warm", "if (_gid >= _len) { return; }", "if (_gid >= _len) { return; }") != 0i32 { return 1i32 }
  if check_ok("warm_math", mir_warm, "warm", "float v7 = 0.5f;", "let v9: f32 = 1.0f;") != 0i32 { return 1i32 }

  // Kernel 1: matmul (examples/side_by_side/02_matmul_tile/phase.ph)
  let mir_matmul: str =
    "mir_module \"main\" {
  fn __par_body_matmul_0(let %0 \"i\": u64, let %1 \"a\": &[f32], let %2 \"b\": &[f32], inout %3 \"c\": &mut [f32], let %4 \"k\": u64, let %5 \"n\": u64) -> ()
  {
    bb0:
      %6: u64 = const uint 0 [0..=0]
      goto bb1
    bb1:
      %7: u64 = phi [bb0: %6, bb3: %20] [0..=_]
      %8: bool = binop lt %7, %5
      branch %8, bb2, bb4
    bb2:
      %9: f32 = const float 0.0
      %10: *mut f32 = slot_alloc f32
      store %10, %9
      %11: u64 = binop mul %0, %4
      %12: f32 = index_get %1, %11 checked
      %13: f32 = index_get %2, %7 checked
      %14: f32 = binop mul %12, %13
      %15: f32 = load %10
      %16: f32 = binop add %15, %14
      store %10, %16
      %17: f32 = load %10
      %18: u64 = binop mul %0, %5
      %19: u64 = binop add %18, %7
      index_set %3, %19, %17 checked
      goto bb3
    bb3:
      %21: u64 = const uint 1 [1..=1]
      %20: u64 = binop add %7, %21
      goto bb1
    bb4:
      return
  }
  #gpu #tile
  fn matmul(let %0 \"a\": &[f32], let %1 \"b\": &[f32], inout %2 \"c\": &mut [f32], let %3 \"m\": u64, let %4 \"n\": u64, let %5 \"k\": u64) -> ()
  {
    bb0:
      %6: u64 = const uint 0 [0..=0]
      par_for %6..%3 __par_body_matmul_0(%0, %1, %2, %5, %4)
      return
  }
}
"
  if check_ok("matmul", mir_matmul, "matmul", "float v10 = 0.0f;", "var v10: f32 = 0.0f;") != 0i32 { return 1i32 }

  // Kernel 2: fill_studio_canvas (apps/phase_photo/phase_photo.ph) with helper pack_rgba
  let mir_studio: str =
    "mir_module \"main\" {
  fn pack_rgba(let %0 \"r\": u32, let %1 \"g\": u32, let %2 \"b\": u32, let %3 \"a\": u32) -> u32
  {
    bb0:
      %4: u32 = const uint 8 [8..=8]
      %5: u32 = binop shl %1, %4
      %6: u32 = binop bitor %0, %5
      %7: u32 = const uint 16 [16..=16]
      %8: u32 = binop shl %2, %7
      %9: u32 = binop bitor %6, %8
      %10: u32 = const uint 24 [24..=24]
      %11: u32 = binop shl %3, %10
      %12: u32 = binop bitor %9, %11
      return %12
  }
  fn __par_body_fill_studio_canvas_0(let %0 \"i\": u64, inout %1 \"buf\": &mut [u32], let %2 \"h\": u64, let %3 \"w\": u64) -> ()
  {
    bb0:
      %4: u64 = binop div %0, %3
      %5: u32 = cast %4 to u32
      %6: u32 = const uint 255 [255..=255]
      %7: u32 = call pack_rgba(%5, %5, %5, %6)
      index_set %1, %0, %7 checked
      return
  }
  fn fill_studio_canvas(inout %0 \"buf\": &mut [u32], let %1 \"w\": u64, let %2 \"h\": u64) -> i32
  {
    bb0:
      %3: u64 = const uint 0 [0..=0]
      %4: u64 = binop mul %1, %2
      par_for %3..%4 __par_body_fill_studio_canvas_0(%0, %2, %1)
      %5: i32 = const int 0 [0..=0]
      return %5
  }
}
"
  if check_ok("fill_studio_canvas", mir_studio, "fill_studio_canvas", "static inline uint pack_rgba(", "(g << u32(v4))") != 0i32 { return 1i32 }

  // Kernel 3: fill_overlay_layer (apps/phase_photo/phase_photo.ph) with branch + phi
  let mir_overlay: str =
    "mir_module \"main\" {
  fn __par_body_fill_overlay_layer_1(let %0 \"i\": u64, inout %1 \"buf\": &mut [u32], let %2 \"gold\": u32, let %3 \"w\": u64) -> ()
  {
    bb0:
      %4: u64 = binop div %0, %3
      %5: u64 = binop mul %4, %3
      %6: u64 = binop sub %0, %5
      %7: u64 = binop add %6, %4
      %8: u64 = const uint 511 [511..=511]
      %9: u64 = binop bitand %7, %8
      %10: u64 = const uint 192 [192..=192]
      %11: bool = binop lt %9, %10
      branch %11, bb1, bb2
    bb1:
      goto bb3
    bb2:
      %12: u32 = const uint 0 [0..=0]
      goto bb3
    bb3:
      %13: u32 = phi [bb1: %2, bb2: %12]
      index_set %1, %0, %13 checked
      return
  }
  fn fill_overlay_layer(inout %0 \"buf\": &mut [u32], let %1 \"w\": u64, let %2 \"h\": u64) -> i32
  {
    bb0:
      %3: u64 = const uint 0 [0..=0]
      %4: u64 = binop mul %1, %2
      %5: u32 = const uint 110 [110..=110]
      par_for %3..%4 __par_body_fill_overlay_layer_1(%0, %5, %1)
      %6: i32 = const int 0 [0..=0]
      return %6
  }
}
"
  if check_ok("fill_overlay_layer", mir_overlay, "fill_overlay_layer", "v13 = gold;", "v13 = gold;") != 0i32 { return 1i32 }

  // Kernel 4: adjust_color (apps/phase_photo/phase_photo.ph) signed shr + multi-BB helper clamp_u32
  let mir_adjust: str =
    "mir_module \"main\" {
  fn clamp_u32(let %0 \"v\": i32) -> u32
  {
    bb0:
      %1: i32 = const int 0 [0..=0]
      %2: bool = binop lt %0, %1
      branch %2, bb1, bb2
    bb1:
      %3: u32 = const uint 0 [0..=0]
      goto bb3
    bb2:
      %4: i32 = const int 255 [255..=255]
      %5: bool = binop gt %0, %4
      branch %5, bb4, bb5
    bb3:
      %9: u32 = phi [bb1: %3, bb6: %8]
      return %9
    bb4:
      %6: u32 = const uint 255 [255..=255]
      goto bb6
    bb5:
      %7: u32 = cast %0 to u32
      goto bb6
    bb6:
      %8: u32 = phi [bb4: %6, bb5: %7]
      goto bb3
  }
  fn __par_body_adjust_color_2(let %0 \"i\": u64, let %1 \"brightness\": i32, inout %2 \"buf\": &mut [u32], let %3 \"contrast_q8\": i32) -> ()
  {
    bb0:
      %4: u32 = index_get %2, %0 checked
      %5: i32 = cast %4 to i32
      %6: i32 = binop mul %5, %3
      %7: i32 = const int 8 [8..=8]
      %8: i32 = binop shr %6, %7
      %9: i32 = binop add %8, %1
      %10: u32 = call clamp_u32(%9)
      index_set %2, %0, %10 checked
      return
  }
  fn adjust_color(inout %0 \"buf\": &mut [u32], let %1 \"w\": u64, let %2 \"h\": u64, let %3 \"brightness\": i32, let %4 \"contrast_q8\": i32) -> i32
  {
    bb0:
      %5: u64 = const uint 0 [0..=0]
      %6: u64 = binop mul %1, %2
      par_for %5..%6 __par_body_adjust_color_2(%3, %0, %4)
      %7: i32 = const int 0 [0..=0]
      return %7
  }
}
"
  if check_ok("adjust_color", mir_adjust, "adjust_color", "static inline uint clamp_u32(", ">> u32(v7)") != 0i32 { return 1i32 }

  // Fail-closed checks
  if check_err("empty", "", "", false, 1024usize, "empty MIR input") != 0i32 { return 1i32 }
  if check_err("bad_hdr", "not mir
", "", false, 1024usize, "mir_module") != 0i32 { return 1i32 }
  if check_err("trunc", "mir_module \"m\" {\n  fn f() -> () {
", "", true, 1024usize, "unclosed brace") != 0i32 { return 1i32 }
  if check_err("missing_fn", mir_warm, "nope", false, 1024usize, "not found") != 0i32 { return 1i32 }
  if check_err("non_gpu", mir_warm, "helper_plain", false, 1024usize, "not #gpu") != 0i32 { return 1i32 }
  if check_err("overflow", mir_warm, "", false, 32usize, "output buffer full") != 0i32 { return 1i32 }

  let mir_i64_buf: str =
    "mir_module \"m\" {
  fn __par_body_k_0(let %0 \"i\": u64, inout %1 \"out\": &mut [i64]) -> ()
  {
    bb0:
      %2: i64 = const int 1 [1..=1]
      index_set %1, %0, %2 checked
      return
  }
  fn k(inout %0 \"out\": &mut [i64], let %1 \"n\": u64) -> ()
  {
    bb0:
      %2: u64 = const uint 0 [0..=0]
      par_for %2..%1 __par_body_k_0(%0)
      return
  }
}
"
  if check_err("wgsl_i64_buf", mir_i64_buf, "k", true, 4096usize, "64-bit buffer") != 0i32 { return 1i32 }

  let mir_bad_op: str =
    "mir_module \"m\" {
  #gpu
  fn bad(let %0 \"src\": &[f32], inout %1 \"out\": &mut [f32]) -> ()
  {
    bb0:
      region_enter r1 \"r\"
      return
  }
}
"
  if check_err("bad_op", mir_bad_op, "bad", false, 4096usize, "canonical") != 0i32 { return 1i32 }

  println("PASS: std_core_write_chip_test (5 kernels + 8 fail-closed checks)")
  0i32
}

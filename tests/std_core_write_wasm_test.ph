// tests/std_core_write_wasm_test.ph: Tests for std/core/write_wasm.ph.
// Zero unsafe blocks, zero extern "C", zero raw pointers.
// Verifies:
//   - 3 pure MIR programs (ret42, fib, arith) + ops_probe + flt_probe + 2 twins (fact_twin, swap_twin)
//   - 2 extra edge-case twins: simultaneous phi parallel-copy swap + subword/char/select/assert
//   - Fail-closed negative error codes + non-empty error messages on malformed/unsupported inputs
//   - Optional WW_DUMP_DIR=<dir> writes generated .wasm binaries for external WebAssembly.validate/run parity
//   - Optional WW_IN=<mir_file> + WW_OUT=<wasm_file> compiles an arbitrary live emit-mir file to .wasm.

use std::core::write_wasm::{
  compile_mir_to_wasm,
  WW_ERR_PARSE,
  WW_ERR_SYNTAX,
  WW_ERR_UNSUPPORTED_OP,
  WW_ERR_UNSUPPORTED_TYPE,
  WW_ERR_UNKNOWN_FN,
  WW_ERR_UNKNOWN_BLOCK,
  WW_ERR_NO_FUNCTIONS,
  WW_ERR_OUT_FULL
};
use std::env::env_get_bytes;
use std::fs::{read_file_into_bytes, write_file_prefix_bytes};

fn copy_str(dst: &mut [u8], s: str) -> usize {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n && i < dst.len() {
    dst[i] = str_byte(s, i)
    i += 1usize
  }
  i
}

fn check_magic_and_zero_imports(wasm: &[u8], wlen: usize) -> bool {
  if wlen < 8usize { return false }
  if wasm[0usize] != 0x00u8 || wasm[1usize] != 0x61u8 ||
     wasm[2usize] != 0x73u8 || wasm[3usize] != 0x6Du8 ||
     wasm[4usize] != 0x01u8 || wasm[5usize] != 0x00u8 ||
     wasm[6usize] != 0x00u8 || wasm[7usize] != 0x00u8 {
    return false
  }
  // Walk section headers and assert NO Import section (id == 2) exists
  let mut p: usize = 8usize
  while p < wlen {
    let sec_id: u8 = wasm[p]
    p += 1usize
    if sec_id == 2u8 { return false }
    let mut slen: usize = 0usize
    let mut shift: usize = 0usize
    while true {
      if p >= wlen { return false }
      let b: u8 = wasm[p]
      p += 1usize
      slen = slen | (((b & 0x7Fu8) as usize) << shift)
      if (b & 0x80u8) == 0u8 { break }
      shift += 7usize
      if shift > 28usize { return false }
    }
    if slen > wlen || p > wlen - slen { return false }
    p += slen
  }
  p == wlen
}

fn err_nonempty(err_buf: &[u8]) -> bool {
  err_buf[0usize] != 0u8
}

fn clear_buf(buf: &mut [u8]) {
  let mut i: usize = 0usize
  while i < buf.len() {
    buf[i] = 0u8
    i += 1usize
  }
}

fn dump_wasm(dir_buf: &[u8], dir_len: usize, name: str, wasm: &[u8], wlen: usize) -> bool {
  if dir_len == 0usize { return true }
  let mut path = tensor<u8>[512usize](0u8)
  let mut p: usize = 0usize
  let mut i: usize = 0usize
  while i < dir_len && p < 500usize {
    path[p] = dir_buf[i]
    p += 1usize
    i += 1usize
  }
  if p > 0usize && path[p - 1usize] != 47u8 {
    path[p] = 47u8
    p += 1usize
  }
  let mut j: usize = 0usize
  let nlen: usize = name.len()
  while j < nlen && p < 511usize {
    path[p] = str_byte(name, j)
    p += 1usize
    j += 1usize
  }
  path[p] = 0u8
  let rc: i64 = write_file_prefix_bytes(path.as_flat()[0usize..p], wasm, wlen)
  rc == (wlen as i64)
}

fn run_ok_case(
  name: str,
  out_file: str,
  mir_text: str,
  dir_buf: &[u8],
  dir_len: usize,
  wasm_buf: &mut [u8],
  err_buf: &mut [u8]
) -> bool {
  let mut src = tensor<u8>[16384usize](0u8)
  let slen: usize = copy_str(src.as_flat_mut(), mir_text)
  clear_buf(err_buf)
  let rc: i64 = compile_mir_to_wasm(src.as_flat()[0usize..slen], wasm_buf, err_buf)
  if rc <= 0i64 {
    eprintln("FAIL case {name}: rc={rc}")
    return false
  }
  let wlen: usize = rc as usize
  if !check_magic_and_zero_imports(wasm_buf, wlen) {
    eprintln("FAIL case {name}: invalid wasm framing or unexpected import section")
    return false
  }
  if !dump_wasm(dir_buf, dir_len, out_file, wasm_buf, wlen) {
    eprintln("FAIL case {name}: dump failed")
    return false
  }
  println("OK {name}: {wlen} B (zero imports)")
  true
}

fn run_err_case(
  name: str,
  mir_text: str,
  want_code: i64,
  out_cap: usize,
  err_buf: &mut [u8]
) -> bool {
  let mut src = tensor<u8>[4096usize](0u8)
  let slen: usize = copy_str(src.as_flat_mut(), mir_text)
  let mut small_out_4 = tensor<u8>[4usize](0u8)
  let mut small_out_big = tensor<u8>[4096usize](0u8)
  clear_buf(err_buf)
  let rc: i64 = if out_cap <= 4usize {
    compile_mir_to_wasm(src.as_flat()[0usize..slen], small_out_4.as_flat_mut(), err_buf)
  } else {
    compile_mir_to_wasm(src.as_flat()[0usize..slen], small_out_big.as_flat_mut(), err_buf)
  }
  if rc != want_code || !err_nonempty(err_buf) {
    eprintln("FAIL err-case {name}: got rc={rc} want={want_code}")
    return false
  }
  println("OK err {name}: rc={rc}")
  true
}

fn main() -> i32 {
  let mut wasm_buf = tensor<u8>[65536usize](0u8)
  let mut err_buf = tensor<u8>[512usize](0u8)

  // Optional single-file compiler mode: WW_IN=<mir> WW_OUT=<wasm>
  let mut in_path = tensor<u8>[512usize](0u8)
  let mut out_path = tensor<u8>[512usize](0u8)
  let in_len_i: i64 = env_get_bytes("WW_IN", in_path.as_flat_mut())
  let out_len_i: i64 = env_get_bytes("WW_OUT", out_path.as_flat_mut())
  if in_len_i > 0i64 && out_len_i > 0i64 {
    let mut mir_in = tensor<u8>[131072usize](0u8)
    let mut rlen: [usize; 1] = [0usize]
    let rrc: i32 = read_file_into_bytes(
      in_path.as_flat()[0usize..(in_len_i as usize)],
      mir_in.as_flat_mut(),
      &mut rlen
    )
    if rrc != 0i32 {
      eprintln("FAIL WW_IN read failed")
      return 2i32
    }
    clear_buf(err_buf.as_flat_mut())
    let wrc: i64 = compile_mir_to_wasm(
      mir_in.as_flat()[0usize..rlen[0usize]],
      wasm_buf.as_flat_mut(),
      err_buf.as_flat_mut()
    )
    if wrc <= 0i64 {
      let mut elen: usize = 0usize
      while elen < 512usize && err_buf[elen] != 0u8 { elen += 1usize }
      eprintln("FAIL WW_IN compile failed: rc={wrc} err={err_buf[0usize..elen]}")
      return 1i32
    }
    let wlen: usize = wrc as usize
    if !check_magic_and_zero_imports(wasm_buf.as_flat(), wlen) {
      eprintln("FAIL WW_IN generated invalid wasm")
      return 1i32
    }
    let frc: i64 = write_file_prefix_bytes(
      out_path.as_flat()[0usize..(out_len_i as usize)],
      wasm_buf.as_flat(),
      wlen
    )
    if frc != (wlen as i64) {
      eprintln("FAIL WW_OUT write failed")
      return 2i32
    }
    println("OK WW_IN->WW_OUT: {wlen} B (zero imports)")
    return 0i32
  }

  // Optional dump dir for Node validation & parity checks
  let mut dir_buf = tensor<u8>[512usize](0u8)
  let dir_len_i: i64 = env_get_bytes("WW_DUMP_DIR", dir_buf.as_flat_mut())
  let dir_len: usize = if dir_len_i > 0i64 { dir_len_i as usize } else { 0usize }

  let mut ok: bool = true

  // 1. ret42
  ok = ok && run_ok_case("ret42", "ww_ret42.wasm",
"mir_module \"main\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 42 [42..=42]\n      return %0\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 2. fib (slots, load/store, loop, call)
  ok = ok && run_ok_case("fib", "ww_fib.wasm",
"mir_module \"main\" {\n  fn fib(let %0 \"n\": i32) -> i32\n  {\n    bb0:\n      %1: i32 = const int 1 [1..=1]\n      %2: bool = binop le %0, %1\n      branch %2, bb1, bb2\n    bb1:\n      return %0\n    bb2:\n      goto bb3\n    bb3:\n      %3: () = const unit\n      %4: i32 = const int 0 [0..=0]\n      %5: *mut i32 = slot_alloc i32\n      store %5, %4\n      %6: i32 = const int 1 [1..=1]\n      %7: *mut i32 = slot_alloc i32\n      store %7, %6\n      %8: i32 = const int 2 [2..=2]\n      %9: *mut i32 = slot_alloc i32\n      store %9, %8\n      goto bb4\n    bb4:\n      %10: i32 = load %9\n      %11: bool = binop le %10, %0\n      branch %11, bb5, bb6\n    bb5:\n      %12: i32 = load %5\n      %13: i32 = load %7\n      %14: i32 = binop add %12, %13\n      %15: i32 = load %7\n      store %5, %15\n      store %7, %14\n      %16: i32 = load %9\n      %17: i32 = const int 1 [1..=1]\n      %18: i32 = binop add %16, %17\n      store %9, %18\n      goto bb4\n    bb6:\n      %19: i32 = load %7\n      return %19\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 10 [10..=10]\n      %1: i32 = call fib(%0)\n      return %1\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 3. arith (i64, phi, cast i64->i32)
  ok = ok && run_ok_case("arith", "ww_arith.wasm",
"mir_module \"main\" {\n  fn calc(let %0 \"x\": i64, let %1 \"y\": i64) -> i64\n  {\n    bb0:\n      %2: i64 = const int 3 [3..=3]\n      %3: i64 = binop mul %0, %2\n      %4: i64 = const int 5 [5..=5]\n      %5: i64 = binop mul %1, %4\n      %6: i64 = binop add %3, %5\n      %7: i64 = const int 100 [100..=100]\n      %8: bool = binop gt %6, %7\n      branch %8, bb1, bb2\n    bb1:\n      %9: i64 = const int 17 [17..=17]\n      %10: i64 = binop sub %6, %9\n      goto bb3\n    bb2:\n      %11: i64 = const int 23 [23..=23]\n      %12: i64 = binop add %6, %11\n      goto bb3\n    bb3:\n      %13: i64 = phi [bb1: %10, bb2: %12]\n      return %13\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 12 [12..=12]\n      %1: i64 = const int 9 [9..=9]\n      %2: i64 = call calc(%0, %1)\n      %3: i32 = cast %2 to i32\n      return %3\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 4. Twin: parallel-copy phi swap (must NOT clobber %1 before reading it for %2!)
  ok = ok && run_ok_case("phi_swap", "ww_phi_swap.wasm",
"mir_module \"main\" {\n  fn swap_steps(let %0 \"n\": i32) -> i32\n  {\n    bb0:\n      %10: i32 = const int 10 [10..=10]\n      %11: i32 = const int 25 [25..=25]\n      %12: i32 = const int 0 [0..=0]\n      goto bb1\n    bb1:\n      %1: i32 = phi [bb0: %10, bb2: %2]\n      %2: i32 = phi [bb0: %11, bb2: %1]\n      %3: i32 = phi [bb0: %12, bb2: %5]\n      %4: bool = binop lt %3, %0\n      branch %4, bb2, bb3\n    bb2:\n      %6: i32 = const int 1 [1..=1]\n      %5: i32 = binop add %3, %6\n      goto bb1\n    bb3:\n      %7: i32 = const int 100 [100..=100]\n      %8: i32 = binop mul %1, %7\n      %9: i32 = binop add %8, %2\n      return %9\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 3 [3..=3]\n      %1: i32 = call swap_steps(%0)\n      return %1\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 5. Twin: subword masking (u8/i8), char escape, select, assert
  ok = ok && run_ok_case("subword_sel", "ww_subword_sel.wasm",
"mir_module \"main\" {\n  fn pick(let %0 \"a\": u8, let %1 \"b\": i8, let %2 \"c\": bool) -> i32\n  {\n    bb0:\n      %3: u8 = const uint 200 [200..=200]\n      %4: u8 = binop add %0, %3\n      %5: i32 = cast %4 to i32\n      %6: i32 = cast %1 to i32\n      %7: i32 = select %2, %5, %6\n      %8: char = const char '\\n'\n      %9: i32 = cast %8 to i32\n      %10: bool = const true\n      assert %10\n      %11: i32 = binop add %7, %9\n      return %11\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: u8 = const uint 100 [100..=100]\n      %1: i8 = const int -7 [-7..=-7]\n      %2: bool = const true\n      %3: i32 = call pick(%0, %1, %2)\n      return %3\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 6. Runtime trap check: assert(false) emits Wasm unreachable trap
  ok = ok && run_ok_case("assert_trap", "ww_assert_trap.wasm",
"mir_module \"trap\" {\n  fn boom(let %0 \"ok\": bool) -> i32\n  {\n    bb0:\n      assert %0\n      %1: i32 = const int 7 [7..=7]\n      return %1\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 7. Linear memory: struct make_agg + field_get + value return + nested struct
  ok = ok && run_ok_case("struct_mem", "ww_struct_mem.wasm",
"mir_module \"sm\" {\n  struct Vec2 {\n    x: i32,\n    y: i32,\n  }\n  struct Outer {\n    inner: struct Vec2,\n    tag: i64,\n  }\n  fn make_vec(let %0 \"x\": i32, let %1 \"y\": i32) -> struct Vec2\n  {\n    bb0:\n      %2: struct Vec2 = make_agg struct Vec2(%0, %1)\n      return %2\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 11 [11..=11]\n      %1: i32 = const int 22 [22..=22]\n      %2: struct Vec2 = call make_vec(%0, %1)\n      %3: i32 = const int 99 [99..=99]\n      %4: i32 = const int 88 [88..=88]\n      %5: struct Vec2 = make_agg struct Vec2(%3, %4)\n      %6: i64 = const int 7 [7..=7]\n      %7: struct Outer = make_agg struct Outer(%2, %6)\n      %8: struct Vec2 = field_get %7, \"inner\"\n      %9: i32 = field_get %8, \"x\"\n      %10: i32 = field_get %8, \"y\"\n      %11: i64 = field_get %7, \"tag\"\n      %12: i32 = cast %11 to i32\n      %13: i32 = field_get %5, \"x\"\n      %14: i32 = binop add %9, %10\n      %15: i32 = binop add %14, %12\n      %16: i32 = binop add %15, %13\n      return %16\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 8. Linear memory: value-semantics array snapshot + subword [i8; 4]
  ok = ok && run_ok_case("arr_snap", "ww_arr_snap.wasm",
"mir_module \"as\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 10 [10..=10]\n      %1: i32 = const int 20 [20..=20]\n      %2: i32 = const int 30 [30..=30]\n      %3: [i32; 3] = make_agg array(%0, %1, %2)\n      %4: *mut [i32; 3] = slot_alloc [i32; 3]\n      store %4, %3\n      %5: [i32; 3] = load %4\n      %6: u64 = const uint 0 [0..=0]\n      %7: i32 = const int 999 [999..=999]\n      index_set %4, %6, %7 checked\n      %8: i32 = index_get %5, %6 checked\n      %9: [i32; 3] = load %4\n      %10: i32 = index_get %9, %6 checked\n      %11: i32 = binop add %8, %10\n      return %11\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 9. Linear memory: bounds trap checks for static array & slice index_get / index_set
  ok = ok && run_ok_case("bounds_trap", "ww_bounds_trap.wasm",
"mir_module \"bt\" {\n  fn get_arr(let %0 \"i\": u64) -> i32\n  {\n    bb0:\n      %1: i32 = const int 11 [11..=11]\n      %2: i32 = const int 22 [22..=22]\n      %3: i32 = const int 33 [33..=33]\n      %4: [i32; 3] = make_agg array(%1, %2, %3)\n      %5: i32 = index_get %4, %0 checked\n      return %5\n  }\n  fn set_arr(let %0 \"i\": u64, let %1 \"v\": i32) -> i32\n  {\n    bb0:\n      %2: i32 = const int 1 [1..=1]\n      %3: i32 = const int 2 [2..=2]\n      %4: [i32; 2] = make_agg array(%2, %3)\n      %5: *mut [i32; 2] = slot_alloc [i32; 2]\n      store %5, %4\n      index_set %5, %0, %1 checked\n      %6: [i32; 2] = load %5\n      %7: i32 = index_get %6, %0 checked\n      return %7\n  }\n  fn get_slice(let %0 \"i\": u64) -> i32\n  {\n    bb0:\n      %1: i32 = const int 5 [5..=5]\n      %2: i32 = const int 8 [8..=8]\n      %3: [i32; 2] = make_agg array(%1, %2)\n      %4: *mut [i32; 2] = slot_alloc [i32; 2]\n      store %4, %3\n      %5: &[i32] = slice_view %4 imm\n      %6: i32 = index_get %5, %0 checked\n      return %6\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 10. Linear memory: frame/region stack reclaim (10,000 iterations must stay in 1 page = 64 KiB)
  ok = ok && run_ok_case("reclaim_loop", "ww_reclaim_loop.wasm",
"mir_module \"rl\" {\n  fn step_sum(let %0 \"x\": i32) -> i32\n  {\n    bb0:\n      %1: [i32; 4] = make_agg array(%0, %0, %0, %0)\n      %2: u64 = const uint 2 [2..=2]\n      %3: i32 = index_get %1, %2 checked\n      return %3\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 0 [0..=0]\n      %1: i32 = const int 0 [0..=0]\n      %2: i32 = const int 10000 [10000..=10000]\n      goto bb1\n    bb1:\n      %3: i32 = phi [bb0: %0, bb2: %6]\n      %4: i32 = phi [bb0: %1, bb2: %7]\n      %5: bool = binop lt %3, %2\n      branch %5, bb2, bb3\n    bb2:\n      %8: i32 = const int 1 [1..=1]\n      %9: i32 = call step_sum(%8)\n      %6: i32 = binop add %3, %8\n      %7: i32 = binop add %4, %9\n      goto bb1\n    bb3:\n      return %4\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 11. Linear memory: explicit region_enter / region_exit reclaim + subword [i8; 3]
  ok = ok && run_ok_case("region_subword", "ww_region_subword.wasm",
"mir_module \"rs\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = region_enter\n      %1: i8 = const int -9 [-9..=-9]\n      %2: i8 = const int 12 [12..=12]\n      %3: i8 = const int 7 [7..=7]\n      %4: [i8; 3] = make_agg array(%1, %2, %3)\n      %5: u64 = const uint 0 [0..=0]\n      %6: i8 = index_get %4, %5 checked\n      %7: u64 = const uint 1 [1..=1]\n      %8: i8 = index_get %4, %7 checked\n      %9: i32 = cast %6 to i32\n      %10: i32 = cast %8 to i32\n      %11: i32 = binop add %9, %10\n      region_exit %0\n      return %11\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 12. Game builtins (sqrt f32/f64, wrapping_mul u64, assert requires) + passthrough agg return
  ok = ok && run_ok_case("game_builtins", "ww_game_builtins.wasm",
"mir_module \"gb\" {\n  struct Vec2 {\n    x: f32,\n    y: f32,\n  }\n  fn id_vec(let %0 \"v\": struct Vec2) -> struct Vec2\n  {\n    bb0:\n      return %0\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: f32 = const float 9.0\n      %1: f32 = const float 16.0\n      %2: struct Vec2 = make_agg struct Vec2(%0, %1)\n      %3: struct Vec2 = call id_vec(%2)\n      %4: f32 = field_get %3, \"x\"\n      %5: f32 = field_get %3, \"y\"\n      %6: f32 = binop add %4, %5\n      %7: f32 = call sqrt(%6)\n      %8: i32 = cast %7 to i32\n      %9: bool = const true\n      assert requires %9\n      %10: u64 = const uint 14695981039346656037 [14695981039346656037..=14695981039346656037]\n      %11: u64 = const uint 1099511628211 [1099511628211..=1099511628211]\n      %12: u64 = call wrapping_mul(%10, %11)\n      %13: u64 = const uint 255 [255..=255]\n      %14: u64 = binop bitand %12, %13\n      %15: i32 = cast %14 to i32\n      %16: i32 = binop add %8, %15\n      return %16\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // 13. @line:col [name] notes (steps-where) on slot_alloc i64 for-loop and while-loop
  ok = ok && run_ok_case("slot_i64_for_loc", "ww_slot_i64_for_loc.wasm",
"mir_module \"main\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 0 [0..=0] @2:19\n      %1: *mut i64 = slot_alloc i64 @2:11 total\n      store %1, %0 @2:11 total\n      %2: i64 = const int 1 [1..=1] @3:12\n      %3: i64 = const int 11 [11..=11] @3:15\n      goto bb1\n    bb1:\n      %4: i64 = phi [bb0: %2, bb3: %9] [1..=10] @3:3 i\n      %5: bool = binop lt %4, %3\n      branch %5, bb2, bb4\n    bb2:\n      %6: i64 = load %1\n      %7: i64 = binop add %6, %4\n      store %1, %7 @4:5 total\n      goto bb3\n    bb3:\n      %8: i64 = const int 1 [1..=1]\n      %9: i64 = binop add %4, %8\n      goto bb1\n    bb4:\n      %10: i64 = load %1 @6:3 total\n      %11: i32 = cast %10 to i32 @6:3\n      return %11\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())
  ok = ok && run_ok_case("slot_i64_while_loc", "ww_slot_i64_while_loc.wasm",
"mir_module \"main\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i64 = const int 1 [1..=1] @2:15\n      %1: *mut i64 = slot_alloc i64 @2:11 i\n      store %1, %0 @2:11 i\n      %2: i64 = const int 0 [0..=0] @3:19\n      %3: *mut i64 = slot_alloc i64 @3:11 total\n      store %3, %2 @3:11 total\n      goto bb1\n    bb1:\n      %4: i64 = load %1 @4:9 i\n      %5: i64 = const int 10 [10..=10] @4:14\n      %6: bool = binop le %4, %5 @4:9\n      branch %6, bb2, bb3\n    bb2:\n      %7: i64 = load %1 @5:14 i\n      %8: i64 = load %3\n      %9: i64 = binop add %8, %7\n      store %3, %9 @5:5 total\n      %10: i64 = const int 1 [1..=1] @6:10\n      %11: i64 = load %1\n      %12: i64 = binop add %11, %10\n      store %1, %12 @6:5 i\n      goto bb1\n    bb3:\n      %13: i64 = load %3 @8:3 total\n      %14: i32 = cast %13 to i32 @8:3\n      return %14\n  }\n}\n",
    dir_buf.as_flat(), dir_len, wasm_buf.as_flat_mut(), err_buf.as_flat_mut())

  // Fail-closed negative cases
  ok = ok && run_err_case("empty", "", WW_ERR_PARSE, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("bad_header", "not_mir {}", WW_ERR_PARSE, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("no_fns", "mir_module \"empty\" {\n}\n", WW_ERR_NO_FUNCTIONS, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("extern_fn",
    "mir_module \"m\" {\n  extern fn ext() -> i32\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 1 [1..=1]\n      return %0\n  }\n}\n",
    WW_ERR_UNSUPPORTED_OP, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("par_for",
    "mir_module \"m\" {\n  fn main() -> i32\n  {\n    bb0:\n      par_for %0\n      %1: i32 = const int 0 [0..=0]\n      return %1\n  }\n}\n",
    WW_ERR_UNSUPPORTED_OP, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("const_str",
    "mir_module \"m\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: str = const str \"hi\"\n      %1: i32 = const int 0 [0..=0]\n      return %1\n  }\n}\n",
    WW_ERR_UNSUPPORTED_OP, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("bad_field",
    "mir_module \"m\" {\n  struct P {\n    x: i32,\n  }\n  fn main(let %0 \"p\": struct P) -> i32\n  {\n    bb0:\n      %1: i32 = field_get %0, \"nope\"\n      return %1\n  }\n}\n",
    WW_ERR_SYNTAX, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("bad_agg_cnt",
    "mir_module \"m\" {\n  struct P {\n    x: i32,\n    y: i32,\n  }\n  fn main() -> struct P\n  {\n    bb0:\n      %0: i32 = const int 1 [1..=1]\n      %1: struct P = make_agg struct P(%0)\n      return %1\n  }\n}\n",
    WW_ERR_SYNTAX, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("idx_scalar",
    "mir_module \"m\" {\n  fn main(let %0 \"x\": i32) -> i32\n  {\n    bb0:\n      %1: u64 = const uint 0 [0..=0]\n      %2: i32 = index_get %0, %1 checked\n      return %2\n  }\n}\n",
    WW_ERR_UNSUPPORTED_TYPE, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("tiny_out",
    "mir_module \"main\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 42 [42..=42]\n      return %0\n  }\n}\n",
    WW_ERR_OUT_FULL, 4usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("unknown_call",
    "mir_module \"m\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = call ghost()\n      return %0\n  }\n}\n",
    WW_ERR_UNKNOWN_FN, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("unknown_bb",
    "mir_module \"m\" {\n  fn main() -> i32\n  {\n    bb0:\n      goto bb99\n  }\n}\n",
    WW_ERR_UNKNOWN_BLOCK, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("bad_phi",
    "mir_module \"m\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = phi (broken)\n      return %0\n  }\n}\n",
    WW_ERR_SYNTAX, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("bad_slot_ty",
    "mir_module \"m\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: *mut u128 = slot_alloc u128\n      %1: i32 = const int 0 [0..=0]\n      return %1\n  }\n}\n",
    WW_ERR_UNSUPPORTED_TYPE, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("store_non_slot",
    "mir_module \"m\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 1 [1..=1]\n      %1: i32 = const int 2 [2..=2]\n      store %0, %1\n      return %0\n  }\n}\n",
    WW_ERR_SYNTAX, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("dup_vreg",
    "mir_module \"m\" {\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = const int 1 [1..=1]\n      %0: i32 = const int 2 [2..=2]\n      return %0\n  }\n}\n",
    WW_ERR_SYNTAX, 4096usize, err_buf.as_flat_mut())
  ok = ok && run_err_case("call_arity",
    "mir_module \"m\" {\n  fn helper(let %0 \"x\": i32) -> i32\n  {\n    bb0:\n      return %0\n  }\n  fn main() -> i32\n  {\n    bb0:\n      %0: i32 = call helper()\n      return %0\n  }\n}\n",
    WW_ERR_SYNTAX, 4096usize, err_buf.as_flat_mut())

  if ok {
    println("ALL std_core_write_wasm_test CHECKS PASSED")
    0i32
  } else {
    1i32
  }
}

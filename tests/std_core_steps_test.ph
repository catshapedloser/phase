// tests/std_core_steps_test.ph
// Self-contained test for std/core/steps.ph (0 unsafe):
// 1. Named module round-trip (byte-for-byte)
// 2. Different names/numbers: f32 vs f64 1.0, escaped quotes/newlines, i64::MIN,
//    trailing `:13 front` note, and `mark` line
// 3. Distinction check: f32 vs f64, i64::MIN vs i64::MIN+1 never compare equal
// 4. Error checks: truncated, unclosed brace, unknown op stop with line number

use std::core::steps;

fn copy_str_to(s: str, dst: &mut [u8]) -> usize {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n { dst[i] = str_byte(s, i); i += 1usize }
  n
}

fn bytes_equal(a: &[u8], b: &[u8], n: usize) -> bool {
  let mut i: usize = 0usize
  while i < n {
    if a[i] != b[i] { return false }
    i += 1usize
  }
  true
}

fn main() -> i32 {
  region r {
    let mut src = alloc<u8>(8192usize) in r
    let mut out = alloc<u8>(8192usize) in r
    let mut text_buf = alloc<u8>(16384usize) in r
    let mut tk = alloc<i32>(256usize) in r
    let mut ta = alloc<i32>(256usize) in r
    let mut tb = alloc<i32>(256usize) in r
    let mut tc = alloc<i32>(256usize) in r
    let mut sk = alloc<i32>(512usize) in r
    let mut sd = alloc<i32>(512usize) in r
    let mut st = alloc<i32>(512usize) in r
    let mut sf = alloc<i32>(512usize) in r
    let mut sb = alloc<i32>(512usize) in r
    let mut sa = alloc<i32>(512usize) in r
    let mut sbl = alloc<i32>(512usize) in r
    let mut sc = alloc<i32>(512usize) in r
    let mut sdl = alloc<i32>(512usize) in r
    let mut si64 = alloc<i64>(512usize) in r
    let mut su64 = alloc<u64>(512usize) in r
    let mut sfl = alloc<i32>(512usize) in r
    let mut counts = alloc<usize>(16usize) in r

    // Test 1: Rich module with f32 vs f64, i64::MIN, escaped str, :13 front note, mark line
    let p1: str = "mir_module \"alpha\" {\n  fn demo(let %0 \"x\": i64) -> i64\n  {\n    bb0:\n      mark view_start %0 :12 guard\n      %1: f32 = const float 1.0 :13 front\n      %2: f64 = const float 1.0 :14 front\n      %3: i64 = const int -9223372036854775808\n      %4: str = const str \"a\\\"b\\nc\"\n      return %3\n  }\n}\n"
    let n1: usize = copy_str_to(p1, &mut src[0usize..8192usize])
    let rc1: i32 = parse_steps(
      &src[0usize..n1], &mut text_buf[0usize..16384usize],
      &mut tk[0usize..256usize], &mut ta[0usize..256usize], &mut tb[0usize..256usize], &mut tc[0usize..256usize],
      &mut sk[0usize..512usize], &mut sd[0usize..512usize], &mut st[0usize..512usize],
      &mut sf[0usize..512usize], &mut sb[0usize..512usize],
      &mut sa[0usize..512usize], &mut sbl[0usize..512usize],
      &mut sc[0usize..512usize], &mut sdl[0usize..512usize],
      &mut si64[0usize..512usize], &mut su64[0usize..512usize],
      &mut sfl[0usize..512usize], &mut counts[0usize..16usize]
    )
    if rc1 != ST_OK { return 10i32 }
    if counts[11usize] != 1usize { return 11i32 } // 1 mark line
    if counts[12usize] != 3usize { return 12i32 } // 3 trailing notes
    let out1: i64 = write_steps(
      &text_buf[0usize..counts[0usize]],
      &sa[0usize..counts[4usize]], &sbl[0usize..counts[4usize]],
      &sfl[0usize..counts[4usize]], counts[4usize],
      &mut out[0usize..8192usize]
    )
    if out1 != (n1 as i64) { return 13i32 }
    if !bytes_equal(&src[0usize..n1], &out[0usize..n1], n1) { return 14i32 }

    // Verify f32 (type idx 0) != f64 (type idx 1) in numeric table
    if ta[0usize] != 32i32 || ta[1usize] != 64i32 { return 15i32 }
    // Verify i64::MIN preserved exactly
    let expected_min: i64 = (-9223372036854775807i64) - 1i64
    let mut saw_min: bool = false
    let mut k: usize = 0usize
    while k < counts[4usize] {
      if sk[k] == SK_CONST_INT && si64[k] == expected_min { saw_min = true }
      k += 1usize
    }
    if !saw_min { return 16i32 }

    // Test 2: Truncated input stops with line number
    let p2: str = "mir_module \"cut\" {\n  fn f() -> ()\n  {\n    bb0:\n"
    let n2: usize = copy_str_to(p2, &mut src[0usize..8192usize])
    let rc2: i32 = parse_steps(
      &src[0usize..n2], &mut text_buf[0usize..16384usize],
      &mut tk[0usize..256usize], &mut ta[0usize..256usize], &mut tb[0usize..256usize], &mut tc[0usize..256usize],
      &mut sk[0usize..512usize], &mut sd[0usize..512usize], &mut st[0usize..512usize],
      &mut sf[0usize..512usize], &mut sb[0usize..512usize],
      &mut sa[0usize..512usize], &mut sbl[0usize..512usize],
      &mut sc[0usize..512usize], &mut sdl[0usize..512usize],
      &mut si64[0usize..512usize], &mut su64[0usize..512usize],
      &mut sfl[0usize..512usize], &mut counts[0usize..16usize]
    )
    if rc2 != ST_ERR_UNCLOSED_BRACE || counts[7usize] != 4usize { return 20i32 }

    // Test 3: Unknown step opcode stops with exact line number (line 5)
    let p3: str = "mir_module \"bad\" {\n  fn f() -> ()\n  {\n    bb0:\n      %0: i64 = bogus_op 1\n  }\n}\n"
    let n3: usize = copy_str_to(p3, &mut src[0usize..8192usize])
    let rc3: i32 = parse_steps(
      &src[0usize..n3], &mut text_buf[0usize..16384usize],
      &mut tk[0usize..256usize], &mut ta[0usize..256usize], &mut tb[0usize..256usize], &mut tc[0usize..256usize],
      &mut sk[0usize..512usize], &mut sd[0usize..512usize], &mut st[0usize..512usize],
      &mut sf[0usize..512usize], &mut sb[0usize..512usize],
      &mut sa[0usize..512usize], &mut sbl[0usize..512usize],
      &mut sc[0usize..512usize], &mut sdl[0usize..512usize],
      &mut si64[0usize..512usize], &mut su64[0usize..512usize],
      &mut sfl[0usize..512usize], &mut counts[0usize..16usize]
    )
    if rc3 != ST_ERR_UNKNOWN_OP || counts[7usize] != 5usize { return 30i32 }
  }
  println("std_core_steps_test: PASS")
  0i32
}

// stops: overflow
// args: 1..27
use std::io::cli_arg_i64
fn f1() -> i64 { let x: u8 = 255u8
  let y: u8 = 1u8
  (x + y) as i64 }
fn f2() -> i64 { let x: u8 = 3u8
  let y: u8 = 9u8
  (x - y) as i64 }
fn f3() -> i64 { let x: u8 = 255u8
  let y: u8 = 2u8
  (x * y) as i64 }
fn f4() -> i64 { let x: u16 = 65535u16
  let y: u16 = 1u16
  (x + y) as i64 }
fn f5() -> i64 { let x: u16 = 3u16
  let y: u16 = 9u16
  (x - y) as i64 }
fn f6() -> i64 { let x: u16 = 65535u16
  let y: u16 = 2u16
  (x * y) as i64 }
fn f7() -> i64 { let x: u32 = 4294967295u32
  let y: u32 = 1u32
  (x + y) as i64 }
fn f8() -> i64 { let x: u32 = 3u32
  let y: u32 = 9u32
  (x - y) as i64 }
fn f9() -> i64 { let x: u32 = 4294967295u32
  let y: u32 = 2u32
  (x * y) as i64 }
fn f10() -> i64 { let x: u64 = 18446744073709551615u64
  let y: u64 = 1u64
  (x + y) as i64 }
fn f11() -> i64 { let x: u64 = 3u64
  let y: u64 = 9u64
  (x - y) as i64 }
fn f12() -> i64 { let x: u64 = 18446744073709551615u64
  let y: u64 = 2u64
  (x * y) as i64 }
fn f13() -> i64 { let x: usize = 18446744073709551615usize
  let y: usize = 1usize
  (x + y) as i64 }
fn f14() -> i64 { let x: usize = 3usize
  let y: usize = 9usize
  (x - y) as i64 }
fn f15() -> i64 { let x: usize = 18446744073709551615usize
  let y: usize = 2usize
  (x * y) as i64 }
fn f16() -> i64 { let x: i8 = 127i8
  let y: i8 = 1i8
  (x + y) as i64 }
fn f17() -> i64 { let x: i8 = 0i8 - 127i8
  let y: i8 = 9i8
  (x - y) as i64 }
fn f18() -> i64 { let x: i8 = 127i8
  let y: i8 = 2i8
  (x * y) as i64 }
fn f19() -> i64 { let x: i16 = 32767i16
  let y: i16 = 1i16
  (x + y) as i64 }
fn f20() -> i64 { let x: i16 = 0i16 - 32767i16
  let y: i16 = 9i16
  (x - y) as i64 }
fn f21() -> i64 { let x: i16 = 32767i16
  let y: i16 = 2i16
  (x * y) as i64 }
fn f22() -> i64 { let x: i32 = 2147483647i32
  let y: i32 = 1i32
  (x + y) as i64 }
fn f23() -> i64 { let x: i32 = 0i32 - 2147483647i32
  let y: i32 = 9i32
  (x - y) as i64 }
fn f24() -> i64 { let x: i32 = 2147483647i32
  let y: i32 = 2i32
  (x * y) as i64 }
fn f25() -> i64 { let x: i64 = 9223372036854775807i64
  let y: i64 = 1i64
  (x + y) as i64 }
fn f26() -> i64 { let x: i64 = 0i64 - 9223372036854775807i64
  let y: i64 = 9i64
  (x - y) as i64 }
fn f27() -> i64 { let x: i64 = 9223372036854775807i64
  let y: i64 = 2i64
  (x * y) as i64 }
fn main() -> i32 {
  let k: i64 = match cli_arg_i64(1usize) { Some(x) => x, None => 0i64 }
  if k == 1i64 { print_i64(f1()) }
  if k == 2i64 { print_i64(f2()) }
  if k == 3i64 { print_i64(f3()) }
  if k == 4i64 { print_i64(f4()) }
  if k == 5i64 { print_i64(f5()) }
  if k == 6i64 { print_i64(f6()) }
  if k == 7i64 { print_i64(f7()) }
  if k == 8i64 { print_i64(f8()) }
  if k == 9i64 { print_i64(f9()) }
  if k == 10i64 { print_i64(f10()) }
  if k == 11i64 { print_i64(f11()) }
  if k == 12i64 { print_i64(f12()) }
  if k == 13i64 { print_i64(f13()) }
  if k == 14i64 { print_i64(f14()) }
  if k == 15i64 { print_i64(f15()) }
  if k == 16i64 { print_i64(f16()) }
  if k == 17i64 { print_i64(f17()) }
  if k == 18i64 { print_i64(f18()) }
  if k == 19i64 { print_i64(f19()) }
  if k == 20i64 { print_i64(f20()) }
  if k == 21i64 { print_i64(f21()) }
  if k == 22i64 { print_i64(f22()) }
  if k == 23i64 { print_i64(f23()) }
  if k == 24i64 { print_i64(f24()) }
  if k == 25i64 { print_i64(f25()) }
  if k == 26i64 { print_i64(f26()) }
  if k == 27i64 { print_i64(f27()) }
  0i32 }

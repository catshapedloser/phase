// stops: overflow
fn f(a: u64) -> u64 { let x = a & 0x3fffffffffffffffu64
  x * 5u64 + x * 3u64 }
pub fn main() -> i32 { print_i64((f(18446744073709551615u64) >> 1u64) as i64)
  0i32 }

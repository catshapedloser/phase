// stops: integer add overflow
fn f() -> i64 { let mut a = [255u8, 1u8]
  a[0usize] += 1u8
  a[0usize] as i64 }
pub fn main() -> i32 { print_i64(f())
  0i32 }

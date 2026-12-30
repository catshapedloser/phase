// prints: 2
fn f(p: &mut u8) { *p = 2 }
pub fn main() -> i32 {
  let mut a = 1u8; f(&mut a); print_i64(a as i64)
  0i32
}

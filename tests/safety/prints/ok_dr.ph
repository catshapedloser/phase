// prints: 5
fn f(p: &mut i64) { *p = 2; *p += 3 }
pub fn main() -> i32 {
  let mut a = 1i64; f(&mut a); print_i64(a)
  0i32
}

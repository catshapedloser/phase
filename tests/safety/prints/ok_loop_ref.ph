// prints: 3
fn g(a: &i64) -> i64 { *a }
pub fn main() -> i32 {
  let mut s = 0i64; for i in 0..3 { let r = &i; s += g(r) }; print_i64(s)
  0i32
}

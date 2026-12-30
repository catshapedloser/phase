// prints: 4
fn g(a: &i64) -> i64 { *a }
pub fn main() -> i32 {
  let k = 3i64; print_i64(g(&(k + 1)))
  0i32
}

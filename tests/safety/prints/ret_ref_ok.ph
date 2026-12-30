// prints: 2
fn f(a: &[i64]) -> &i64 { &a[1] }
pub fn main() -> i32 {
  let a = [1, 2]; print_i64(*f(&a))
  0i32
}

// prints: 1 2.5
fn pick<T>(a: T, b: T, c: bool) -> T { if c { a } else { b } }
pub fn main() -> i32 {
  print_i64(pick(1, 2, true)); print_f64(pick(1.5, 2.5, false))
  0i32
}

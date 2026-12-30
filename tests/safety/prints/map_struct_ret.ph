// prints: 7
struct P { v: &[i64], n: i64 }
fn mk(a: &[i64]) -> P { P(a, 1i64) }
pub fn main() -> i32 { let a = [6i64, 5i64]
  let p = mk(&a[0usize..2usize])
  print_i64(p.v[0] + p.n)
  0i32 }

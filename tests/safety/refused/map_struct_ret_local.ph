// refused: E_REGION_ESCAPE
struct P { v: &[i64], n: i64 }
fn mk() -> P { let a = [6i64, 5i64]
  P(&a[0usize..2usize], 1i64) }
pub fn main() -> i32 { let p = mk()
  print_i64(p.v[0] + p.n)
  0i32 }

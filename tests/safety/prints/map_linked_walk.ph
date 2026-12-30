// prints: 6
struct N { v: i64, w: i64 }
fn best(a: &[N]) -> &N { let mut b = &a[0]
  for i in 1usize..a.len { if a[i].v > b.v { b = &a[i] } }
  b }
pub fn main() -> i32 { let a = [N(1i64, 2i64), N(5i64, 6i64)]
  print_i64(best(&a[0usize..2usize]).w)
  0i32 }

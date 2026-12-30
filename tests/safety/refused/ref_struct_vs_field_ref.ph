// refused: E_BORROW_ALIAS
struct S { x: i64, y: i64 }
fn go(p: &mut S, q: &mut i64) -> i64 { p.x = 1i64
  *q = 5i64
  p.x }
fn run(a: &mut [S], i: usize, j: usize) -> i64 { go(&mut a[i], &mut a[j].x) }
fn main() -> i32 { let mut a = [S(0i64, 0i64), S(0i64, 0i64)]
  print_i64(run(&mut a, 1usize, 1usize))
  0i32 }

// refused: E_BORROW_ALIAS
struct Two { a: &mut [i64], b: &mut [i64] }
fn mk(p: &mut [i64], q: &mut [i64]) -> Two { Two(p, q) }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  let t = mk(&mut a[0usize..8usize], &mut a[4usize..12usize])
  t.a[4] = 1i64
  t.b[0] = 5i64
  print_i64(t.a[4]) }
  0i32 }

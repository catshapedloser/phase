// refused: E_BORROW_ALIAS
struct Im { a: &mut [i64], b: &mut [i64] }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  let m = Im(&mut a[0usize..8usize], &mut a[0usize..8usize])
  m.a[0] = 1i64
  m.b[0] = 5i64
  print_i64(m.a[0]) }
  0i32 }

// stops: aliasing mutable borrows: indices must be distinct
fn go(p: &mut i64, q: &mut i64) -> i64 { *p = 1i64
  *q = 5i64
  *p }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  let i = 3usize
  print_i64(go(&mut a[i], &mut a[3usize])) }
  0i32 }

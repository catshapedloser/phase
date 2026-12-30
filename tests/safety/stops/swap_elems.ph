// stops: aliasing mutable borrows: indices must be distinct
fn sw(p: &mut i64, q: &mut i64) -> i64 { *p = 1i64
  *q = 5i64
  *p }
fn run(a: &mut [i64], i: usize, j: usize) -> i64 { sw(&mut a[i], &mut a[j]) }
fn main() -> i32 { region r { let a = alloc<i64>(4) in r
  print_i64(run(a, 2usize, 2usize)) }
  0i32 }

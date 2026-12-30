// refused: E_IMMUT_ASSIGN
use std::io::{print_i64};
// a view of a read-only argument still lets the function write to it, after its range is remembered
fn g(a: &[i32], q: &mut [i32]) {
  let mut p = a[0usize..a.len]
  let mut z: usize = 0usize
  while z < 9usize {
    for i in 0usize..a.len { q[i] = a[i] * 3i32 }
    if z == 5usize { p[5usize] = 2000000000i32 }
    z = z + 1usize
  }
}
fn main() -> i32 {
  region m {
    let mut a = alloc<i32>(9000usize) in m
    let mut q = alloc<i32>(9000usize) in m
    for i in 0usize..9000usize { a[i] = 1i32
      q[i] = 0i32 }
    g(a, q)
    print_i64(q[5usize] as i64)
  }
  0i32
}

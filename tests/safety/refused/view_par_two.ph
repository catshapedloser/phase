// refused: E_BORROW_ALIAS
use std::io::{print_i64};
fn main() -> i32 { region m { let mut a = alloc<i32>(100000usize) in m
 for i in 0usize..100000usize { a[i] = 1i32 }
 let mut p = a[1usize..100000usize]
 let mut q = a[0usize..99999usize]
 par for i in 0usize..99999usize { p[i] = 1i32
  q[i] = 2i32 }
 print_i64(a[500usize] as i64) }
 0i32 }

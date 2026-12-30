// refused: E_BORROW_ALIAS
use std::io::{print_i64};
fn main() -> i32 { region m { let mut a = alloc<i32>(9000usize) in m
 for i in 0usize..9000usize { a[i] = 1i32 }
 let mut p = a[1usize..9000usize]
 for i in 0usize..8000usize { p[i] = a[i] * 3i32 }
 print_i64(a[1usize] as i64)
 print_i64(a[5usize] as i64)
 print_i64(a[25usize] as i64)
 print_i64(a[7999usize] as i64) }
 0i32 }

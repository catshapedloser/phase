// refused: E_BORROW_ALIAS
use std::io::{print_i64};
fn main() -> i32 { let mut a: [i32; 40] = [1i32; 40]
 let mut p = a[1usize..40usize]
 for i in 0usize..39usize { p[i] = a[i] * 3i32 }
 print_i64(a[25usize] as i64)
 0i32 }

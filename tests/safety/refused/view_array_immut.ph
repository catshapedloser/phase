// refused: E_IMMUT_ASSIGN
use std::io::{print_i64};
fn main() -> i32 { let a: [i32; 40] = [1i32; 40]
 let mut p = a[0usize..40usize]
 p[3usize] = 7i32
 print_i64(a[3usize] as i64)
 0i32 }

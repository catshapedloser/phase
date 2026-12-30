// stops: integer mul overflow
use std::io::{print_i64};
fn main() -> i32 { region m { let mut a = alloc<i32>(100usize) in m
 let mut b = alloc<i32>(100usize) in m
 for i in 0usize..100usize { a[i] = 1i32
  b[i] = 1i32 }
 let mut p = if a[0usize] == 1i32 { a[0usize..50usize] } else { b[0usize..50usize] }
 p[5usize] = 2000000000i32
 print_i64((a[5usize] * 3i32) as i64) }
 0i32 }

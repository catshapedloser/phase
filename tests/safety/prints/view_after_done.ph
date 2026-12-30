// prints: 12
use std::io::{print_i64};
// good: the view is finished before the array is used again
fn main() -> i32 { region m { let mut a = alloc<i32>(100usize) in m
 for i in 0usize..100usize { a[i] = 1i32 }
 let mut p = a[0usize..50usize]
 for i in 0usize..50usize { p[i] = 4i32 }
 print_i64((a[5usize] * 3i32) as i64) }
 0i32 }

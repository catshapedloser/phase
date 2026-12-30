// prints: 15
use std::io::{print_i64};
// good: the view is made and finished inside the loop body
fn main() -> i32 { region m { let mut a = alloc<i32>(100usize) in m
 for i in 0usize..100usize { a[i] = 1i32 }
 let mut s = 0i32
 for k in 0usize..3usize {
  let mut p = a[0usize..50usize]
  p[7usize] = 5i32
  s = s + a[7usize] }
 print_i64(s as i64) }
 0i32 }

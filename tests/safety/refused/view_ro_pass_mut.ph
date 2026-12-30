// refused: E_TYPE_MISMATCH
use std::io::{print_i64};
fn set(p: &mut [i32]) { p[0usize] = 9i32 }
fn g(a: &[i32]) -> i32 { let x = a[0usize]
 let mut p = a[0usize..a.len]
 set(p)
 x + a[0usize] }
fn main() -> i32 { region m { let mut a = alloc<i32>(100usize) in m
 for i in 0usize..100usize { a[i] = 1i32 }
 print_i64(g(&a) as i64) }
 0i32 }

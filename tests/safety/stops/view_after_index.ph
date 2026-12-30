// stops: index out of bounds
use std::io::{print_i64};
fn set(p: &mut [usize]) { p[3usize] = 5000000000usize }
fn main() -> i32 { region m { let mut ix = alloc<usize>(100usize) in m
 let mut d = alloc<i64>(100usize) in m
 for i in 0usize..100usize { ix[i] = i
  d[i] = 7i64 }
 let mut h = ix[0usize..100usize]
 set(&mut h)
 let mut s: i64 = 0i64
 for i in 0usize..100usize { s = s + d[ix[i]] }
 print_i64(s) }
 0i32 }

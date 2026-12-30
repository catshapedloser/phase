// prints: 2 200
use std::io::{print_i64};
// good: a read-only cursor that moves along a slice, next to the whole slice
fn sum(a: &[i32]) -> i32 { let mut rest = a[0usize..a.len]
 let mut s = 0i32
 while rest.len > 0usize { s = s + rest[0usize] + a[0usize]
  rest = rest[1usize..rest.len] }
 s }
fn main() -> i32 { region m { let mut a = alloc<i32>(100usize) in m
 for i in 0usize..100usize { a[i] = 1i32 }
 let mut c = a[0usize..100usize]
 print_i64((c[3usize] + a[3usize]) as i64)
 print_i64(sum(&a) as i64) }
 0i32 }

// refused: E_IMMUT_ASSIGN
use std::io::{print_i64};
struct H { v: &mut [i32] }
fn f(h: &H) { h.v[0usize] = 2000000000i32 }
fn main() -> i32 { region m { let mut a = alloc<i32>(100usize) in m
 for i in 0usize..100usize { a[i] = 1i32 }
 let h = H(&mut a[0usize..50usize])
 f(&h)
 print_i64(h.v[0usize] as i64) }
 0i32 }

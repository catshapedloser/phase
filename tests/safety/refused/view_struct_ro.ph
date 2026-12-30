// refused: E_IMMUT_ASSIGN
use std::io::{print_i64};
struct H { v: &[i32] }
fn main() -> i32 { region m { let mut a = alloc<i32>(100usize) in m
 for i in 0usize..100usize { a[i] = 1i32 }
 let mut h = H(&a[0usize..100usize])
 let mut p = h.v[0usize..100usize]
 p[5usize] = 2000000000i32
 print_i64((a[5usize] * 3i32) as i64) }
 0i32 }

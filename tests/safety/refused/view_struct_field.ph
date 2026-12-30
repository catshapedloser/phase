// refused: E_BORROW_ALIAS
use std::io::{print_i64};
struct H { v: &mut [i32] }
fn main() -> i32 { region m { let mut a = alloc<i32>(100usize) in m
 for i in 0usize..100usize { a[i] = 1i32 }
 let h = H(&mut a[1usize..100usize])
 for i in 0usize..99usize { h.v[i] = a[i] * 3i32 }
 print_i64(a[25usize] as i64) }
 0i32 }

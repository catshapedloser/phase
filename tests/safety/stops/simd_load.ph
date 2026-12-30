// stops: SIMD load out of bounds
fn f(s: &[i32], n: usize) -> i32 { let mut acc = i32x4::splat(0i32)
 let mut i = 0usize
 while i < n { acc = acc + i32x4::load(s, i)
  i = i + 4usize }
 acc.reduce_add() }
pub fn main() -> i32 { region r {
  let a = alloc<i64>(16) in r
  let b = alloc<i64>(4) in r
  for i in 0usize..16usize { a[i] = 1i64 }

let c = alloc<i32>(6) in r
 print_i64(f(c, 6usize) as i64)
}
 0i32 }

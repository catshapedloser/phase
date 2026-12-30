// refused: E_BORROW_ALIAS
struct H { d: &mut [i32], n: i32 }
fn ro(p: &mut [i32]) -> &[i32] { p }
fn same(p: &mut [i32]) -> &mut [i32] { p }
fn two(p: &mut [i32], q: &[i32]) -> &mut [i32] { p }
fn cnt(p: &mut [i32]) -> usize { p.len }
fn go(a: &mut [i32], b: &mut [i32]) -> i64 {
  let mut h = H(same(a), 1i32)
  par for i in 0usize..4usize { h.d[i] = a[3usize - i] }
  h.d[0usize] as i64
}
pub fn main() -> i32 {
  region r {
    let a: &mut [i32] = alloc<i32>(4usize) in r
    let b: &mut [i32] = alloc<i32>(4usize) in r
    for i in 0usize..4usize { a[i] = i as i32
      b[i] = 9i32 }
    print_i64(go(a, b))
  }
  0i32
}

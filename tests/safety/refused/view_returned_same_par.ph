// refused: E_BORROW_ALIAS
fn same(p: &mut [i32]) -> &mut [i32] { p }
fn part(p: &mut [i32]) -> &mut [i32] { &mut p[1usize..3usize] }
fn go(a: &mut [i32]) -> i64 {
  let mut k = same(a)
  par for i in 0usize..4usize { k[i] = a[3usize - i] }
  a[0usize] as i64
}
pub fn main() -> i32 {
  region r {
    let a: &mut [i32] = alloc<i32>(4usize) in r
    for i in 0usize..4usize { a[i] = i as i32 }
    print_i64(go(a))
  }
  0i32
}

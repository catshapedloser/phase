// refused: E_IMMUT_BORROW
struct S { d: &mut [i32], n: i32 }
struct O { s: S, k: i32 }
fn set(p: &mut [i32]) -> () { p[0usize] = 7i32 }
fn f(q: &S, w: &[i32]) -> () { q.d.copy_from(w) }
pub fn main() -> i32 {
  region r {
    let a: &mut [i32] = alloc<i32>(4usize) in r
    for i in 0usize..4usize { a[i] = 1i32 }
    let w = alloc<i32>(4usize) in r
    for i in 0usize..4usize { w[i] = 7i32 }
    let mut s = S(a, 1i32)
    f(&s, w)
    print_i64(s.d[0usize] as i64)
  }
  0i32
}

// refused: E_IMMUT_BORROW
struct S { d: &mut [i32], n: i32 }
struct O { s: S, k: i32 }
fn set(p: &mut [i32]) -> () { p[0usize] = 7i32 }
impl O { fn go(&self, p: &mut [i32]) -> () { p[0usize] = 7i32 } }
fn f(o: &O, q: &S) -> () { o.go(q.d) }
pub fn main() -> i32 {
  region r {
    let a: &mut [i32] = alloc<i32>(4usize) in r
    for i in 0usize..4usize { a[i] = 1i32 }
    let b: &mut [i32] = alloc<i32>(4usize) in r
    let mut o = O(S(b, 1i32), 2i32)
    let mut s = S(a, 1i32)
    f(&o, &s)
    print_i64(s.d[0usize] as i64)
  }
  0i32
}
